package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/portal"
	"github.com/bradlnz/kiwidefender/internal/transport"
)

var version = "dev"
var commit = "unknown"
var buildDate = "unknown"

func main() {
	if err := run(); err != nil {
		slog.Error("portal stopped", "error", err)
		os.Exit(1)
	}
}
func run() error {
	listen := flag.String("listen", "127.0.0.1:4320", "literal IP:port; non-loopback access requires TLS and users authentication")
	publicOrigin := flag.String("public-origin", "", "exact HTTPS browser origin when accessed through a port forward")
	stateDir := flag.String("state-dir", "./portal-data", "private portal state directory; separate from collector data")
	eventsDir := flag.String("events-dir", "./data", "collector JSONL directory (read-only access)")
	tokenFile := flag.String("admin-token-file", "", "private portal administrator token file; not the ingestion token")
	authMode := flag.String("auth-mode", "users", "portal login mode: local (no login after setup), users (RBAC), or token (legacy)")
	couchURL := flag.String("couchdb-url", "", "CouchDB database URL; empty retains legacy file storage")
	couchCredentials := flag.String("couchdb-credentials-file", "", "private CouchDB username/password JSON file")
	couchMigrate := flag.Bool("couchdb-migrate", false, "import existing local portal state into an empty CouchDB database")
	keyFile := flag.String("master-key-file", "", "private file with a separate random 64-hex-character encryption key")
	tlsCert := flag.String("tls-cert", "", "optional TLS certificate for the local listener")
	tlsKey := flag.String("tls-key", "", "optional TLS private key")
	ingestListen := flag.String("ingest-listen", "", "optional literal IP:port for appliance scan ingestion")
	ingestTokens := flag.String("appliance-tokens-file", "", "private JSON map of appliance IDs to ingestion tokens")
	ingestCert := flag.String("ingest-tls-cert", "", "TLS certificate for appliance ingestion")
	ingestKey := flag.String("ingest-tls-key", "", "TLS private key for appliance ingestion")
	showVersion := flag.Bool("version", false, "print build identity")
	repositoriesRoot := flag.String("repositories-root", "", "read-only root directory for portal repository browsing and scans")
	ssoConfig := flag.String("sso-config", "", "private Keycloak/OIDC configuration JSON; disabled when empty")
	mcpConfig := flag.String("mcp-config", "", "private OAuth MCP resource configuration JSON; disabled when empty")
	localAI := flag.Bool("local-ai", true, "detect the current user's Codex, Claude and Gemini CLI logins for AI explanations")
	jevKey := flag.String("jev-key-file", "", "private TypeSafe key file for optional Jev indicator classification")
	jevModel := flag.String("jev-model", "jev-1.14.0", "TypeSafe Jev model for severity classification")
	flag.Parse()
	if *showVersion {
		fmt.Printf("%s commit=%s built=%s\n", version, commit, buildDate)
		return nil
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil || net.ParseIP(host).IsUnspecified() || net.ParseIP(host).IsMulticast() {
		return errors.New("portal must listen on a concrete literal IP and port")
	}
	if (!net.ParseIP(host).IsLoopback() || *publicOrigin != "") && (*tlsCert == "" || *tlsKey == "" || *authMode != "users") {
		return errors.New("LAN access requires TLS and users authentication")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("both TLS certificate and key are required")
	}
	if *authMode != "local" && *authMode != "users" && *authMode != "token" {
		return errors.New("auth-mode must be local, users or token")
	}
	if *keyFile == "" || (*authMode == "token" && *tokenFile == "") {
		return errors.New("master-key-file is required; legacy token mode also requires admin-token-file")
	}
	if (*ingestCert == "") != (*ingestKey == "") {
		return errors.New("both appliance ingestion TLS certificate and key are required")
	}
	if *ingestListen != "" && *ingestTokens == "" {
		return errors.New("appliance-tokens-file is required when ingestion is enabled")
	}
	stateAbs, err := filepath.Abs(*stateDir)
	if err != nil {
		return err
	}
	eventsAbs, err := filepath.Abs(*eventsDir)
	if err != nil {
		return err
	}
	if within(stateAbs, eventsAbs) || within(eventsAbs, stateAbs) {
		return errors.New("portal state and collector events must be separate, not nested")
	}
	secretFiles := []string{*keyFile}
	if *authMode == "token" {
		secretFiles = append(secretFiles, *tokenFile)
	}
	if *ingestTokens != "" {
		secretFiles = append(secretFiles, *ingestTokens)
	}
	for _, path := range secretFiles {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if within(stateAbs, abs) || within(eventsAbs, abs) {
			return errors.New("portal secrets must live outside state and event directories")
		}
		if err := localio.CheckDir(filepath.Dir(abs), true); err != nil {
			return fmt.Errorf("secrets directory: %w", err)
		}
	}
	admin := ""
	if *authMode == "token" {
		admin, err = localio.Token(*tokenFile)
		if err != nil {
			return err
		}
	}
	master, err := localio.Token(*keyFile)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(admin), []byte(master)) == 1 {
		return errors.New("administrator token and encryption key must be different")
	}
	key, err := hex.DecodeString(master)
	if err != nil || len(key) != 32 {
		return errors.New("master key must contain exactly 64 hexadecimal characters")
	}
	var store *portal.Store
	if *couchURL != "" {
		store, err = portal.OpenCouchStore(stateAbs, key, *couchURL, *couchCredentials, *couchMigrate)
	} else {
		if *couchMigrate || *couchCredentials != "" {
			return errors.New("CouchDB options require couchdb-url")
		}
		store, err = portal.OpenStore(stateAbs, key)
	}
	if err != nil {
		return err
	}
	defer store.Close()
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	events := portal.NewEvents(eventsAbs)
	origin := scheme + "://" + listener.Addr().String()
	if *publicOrigin != "" {
		if !strings.HasPrefix(*publicOrigin, "https://") {
			return errors.New("public-origin requires HTTPS")
		}
		origin = *publicOrigin
	}
	app, err := portal.NewServerWithAuth(store, events, admin, origin, *authMode)
	if err != nil {
		return err
	}
	defer app.Close()
	if *jevKey != "" {
		if err := app.ConfigureJev(*jevKey, *jevModel); err != nil {
			return err
		}
	}
	if *repositoriesRoot != "" {
		if err := app.ConfigureRepositories(*repositoriesRoot); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *localAI {
		app.DetectLocalAI(ctx)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); events.Run(ctx) }()
	if *ssoConfig != "" {
		if err := app.ConfigureSSO(ctx, *ssoConfig); err != nil {
			return fmt.Errorf("portal SSO: %w", err)
		}
	}
	handler := app.Handler()
	if *mcpConfig != "" {
		mcp, err := portal.NewMCP(store, *mcpConfig)
		if err != nil {
			return fmt.Errorf("MCP OAuth: %w", err)
		}
		defer mcp.Close()
		app.MCPResource = mcp.Resource()
		handler = mcp.Wrap(handler)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 95 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	failures := make(chan error, 2)
	go func() {
		l := transport.Limit(listener, make(chan struct{}, 64))
		if *tlsCert != "" {
			failures <- server.ServeTLS(l, *tlsCert, *tlsKey)
		} else {
			failures <- server.Serve(l)
		}
	}()
	var indexServer *http.Server
	var ingest *portal.Ingest
	if *ingestListen != "" {
		ingestHost, _, err := net.SplitHostPort(*ingestListen)
		ip := net.ParseIP(ingestHost)
		if err != nil || ip == nil {
			return errors.New("ingest-listen must use a literal IP address")
		}
		if !ip.IsLoopback() && *ingestCert == "" {
			return errors.New("non-loopback appliance ingestion requires TLS")
		}
		ingest, err = portal.NewIngest(store, *ingestTokens)
		if err != nil {
			return fmt.Errorf("appliance ingestion: %w", err)
		}
		indexListener, err := net.Listen("tcp", *ingestListen)
		if err != nil {
			return err
		}
		defer indexListener.Close()
		indexServer = &http.Server{Handler: ingest, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 95 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		go func() {
			limited := transport.Limit(indexListener, make(chan struct{}, 64))
			if *ingestCert != "" {
				failures <- indexServer.ServeTLS(limited, *ingestCert, *ingestKey)
			} else {
				failures <- indexServer.Serve(limited)
			}
		}()
		slog.Info("scan index ingestion started", "address", indexListener.Addr().String(), "tls", *ingestCert != "")
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-reload:
				if ingest != nil {
					if err := ingest.Reload(); err != nil {
						slog.Error("appliance credentials reload rejected", "error", err)
					} else {
						slog.Info("appliance credentials reloaded")
					}
				}
			case <-ticker.C:
				if err := store.Prune(); err != nil {
					slog.Error("index retention failed", "error", err)
				}
			}
		}
	}()
	slog.Info("portal started", "origin", scheme+"://"+listener.Addr().String(), "mode", *authMode, "version", version)
	var result error
	select {
	case <-ctx.Done():
	case result = <-failures:
		stop()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		server.Close()
		if result == nil {
			result = err
		}
	}
	if indexServer != nil {
		if err := indexServer.Shutdown(shutdown); err != nil {
			indexServer.Close()
			if result == nil {
				result = err
			}
		}
	}
	stop()
	wg.Wait()
	if errors.Is(result, http.ErrServerClosed) {
		return nil
	}
	return result
}
func within(parent, path string) bool {
	rel, err := filepath.Rel(parent, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
