package main

import (
	"context"
	"crypto/subtle"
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
	listen := flag.String("listen", "127.0.0.1:4320", "literal loopback address for the local portal")
	stateDir := flag.String("state-dir", "./portal-data", "private portal state directory; separate from collector data")
	eventsDir := flag.String("events-dir", "./data", "collector JSONL directory (read-only access)")
	tokenFile := flag.String("admin-token-file", "", "private portal administrator token file; not the ingestion token")
	keyFile := flag.String("master-key-file", "", "private file with a separate random 64-hex-character encryption key")
	tlsCert := flag.String("tls-cert", "", "optional TLS certificate for the local listener")
	tlsKey := flag.String("tls-key", "", "optional TLS private key")
	showVersion := flag.Bool("version", false, "print build identity")
	flag.Parse()
	if *showVersion {
		fmt.Printf("%s commit=%s built=%s\n", version, commit, buildDate)
		return nil
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("portal must listen on a literal loopback IP; use an SSH tunnel for remote access")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("both TLS certificate and key are required")
	}
	if *tokenFile == "" || *keyFile == "" {
		return errors.New("admin-token-file and master-key-file are required; see docs/portal.md")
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
		return errors.New("portal and collector state directories must be separate, not nested")
	}
	for _, path := range []string{*tokenFile, *keyFile} {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if within(stateAbs, abs) || within(eventsAbs, abs) {
			return errors.New("portal secrets must live outside both state directories")
		}
		if err := localio.CheckDir(filepath.Dir(abs), true); err != nil {
			return fmt.Errorf("secrets directory: %w", err)
		}
	}
	admin, err := localio.Token(*tokenFile)
	if err != nil {
		return err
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
	store, err := portal.OpenStore(stateAbs, key)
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
	app, err := portal.NewServer(store, events, admin, scheme+"://"+listener.Addr().String())
	if err != nil {
		return err
	}
	defer app.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); events.Run(ctx) }()
	server := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	failures := make(chan error, 1)
	go func() {
		l := transport.Limit(listener, make(chan struct{}, 64))
		if *tlsCert != "" {
			failures <- server.ServeTLS(l, *tlsCert, *tlsKey)
		} else {
			failures <- server.Serve(l)
		}
	}()
	slog.Info("portal started", "origin", scheme+"://"+listener.Addr().String(), "mode", "single-admin local-only", "version", version)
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
