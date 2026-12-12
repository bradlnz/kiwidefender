package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/appliance"
	"github.com/bradlnz/kiwidefender/internal/detection"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/pkg/inspection"
)

func ingressTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Port() == "" || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("upstream must be an HTTP origin with a literal loopback IP and port, e.g. http://127.0.0.1:8780")
	}
	return u, nil
}

func ingressHandler(target *url.URL, mode string) (http.Handler, *inspection.Inspector, *http.Transport, error) {
	i, err := inspection.New(inspection.Profile{Mode: mode, MaxBytes: 256 << 10, MaxConcurrent: 8, Timeout: 2 * time.Second,
		MediaTypes: []string{"application/json", "application/x-www-form-urlencoded", "text/plain"},
		Signals:    []string{"sql_syntax", "xss_syntax", "shell_syntax", "path_traversal", "nosql_operator", "template_syntax", "xml_entity"},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second, MaxConnsPerHost: 8, MaxIdleConnsPerHost: 8, DisableCompression: true}
	proxy := &httputil.ReverseProxy{Transport: transport, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			// ReverseProxy already removes standard forwarding headers in Rewrite mode.
			for _, name := range []string{"X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
				r.Out.Header.Del(name)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	checked := i.Middleware(proxy)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil || (host != "localhost" && !net.ParseIP(host).IsLoopback()) {
			http.Error(w, "loopback host required", http.StatusBadRequest)
			return
		}
		if r.URL.IsAbs() || r.Header.Get("Upgrade") != "" {
			http.Error(w, "unsupported protocol", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			http.Error(w, "method not supported", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		checked.ServeHTTP(w, r.WithContext(ctx))
	})
	return handler, i, transport, nil
}

func runIngress(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("kiwidefender ingress", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "local HTTP listen address")
	upstream := fs.String("upstream", "", "required fixed local HTTP upstream origin")
	mode := fs.String("mode", "enforce", "enforce blocks selected signals; observe reports would_block")
	portalURL := fs.String("portal-url", "", "optional local portal ingestion origin for risk alerts")
	tokenFile := fs.String("appliance-token-file", "", "private portal ingestion token file")
	spoolDir := fs.String("spool-dir", "./runtime/ingress-spool", "private durable queue for portal risk alerts")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kiwidefender ingress --upstream http://127.0.0.1:8780 [flags]\n\nLocal ingress preview. JSON inspection decisions go to stdout; no request values are logged.")
		fs.PrintDefaults()
		fmt.Fprintln(fs.Output(), "\nSupports JSON, URL-encoded forms and text; max body 256 KiB.\nMalformed, compressed, multipart and XML requests are rejected in both modes.\nSelected signatures only: not full OWASP CRS coverage or an authorization boundary.\nAuthentication, tenant/object authorization and egress protection remain application controls.")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &usageError{err}
	}
	if fs.NArg() != 0 {
		return &usageError{errors.New("ingress accepts flags only")}
	}
	target, err := ingressTarget(*upstream)
	if err != nil {
		return &usageError{err}
	}
	host, port, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() || port == "" {
		return &usageError{errors.New("ingress listen address must use a literal loopback IP and port")}
	}
	if net.ParseIP(host).Equal(net.ParseIP(target.Hostname())) && port == target.Port() {
		return &usageError{errors.New("upstream cannot be the ingress listener")}
	}
	if (*portalURL == "") != (*tokenFile == "") {
		return &usageError{errors.New("portal-url and appliance-token-file must be supplied together")}
	}
	if *portalURL != "" {
		if _, err := ingressTarget(*portalURL); err != nil {
			return &usageError{errors.New("portal-url must be a literal loopback HTTP origin")}
		}
		if _, err := localio.Token(*tokenFile); err != nil {
			return errors.New("cannot read private ingestion token")
		}
	}
	handler, inspector, transport, err := ingressHandler(target, *mode)
	if err != nil {
		return &usageError{err}
	}
	defer transport.CloseIdleConnections()
	var delivery *appliance.Delivery
	if *portalURL != "" {
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		delivery, err = appliance.Open(*spoolDir, *portalURL, *tokenFile, client)
		if err != nil {
			return err
		}
		defer delivery.Close()
	}

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return errors.New("cannot bind ingress listener")
	}
	defer listener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	fmt.Fprintf(stderr, "Ingress listening on http://%s → %s (%s; selected signatures only)\n", listener.Addr(), target.String(), strings.ToLower(*mode))
	encoder := json.NewEncoder(stdout)
	retry := time.NewTicker(2 * time.Second)
	defer retry.Stop()

	defer func() {
		if n := inspector.DroppedEvents(); n > 0 {
			fmt.Fprintf(stderr, "Dropped inspection reports: %d\n", n)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := server.Shutdown(shutdown); err != nil {
				_ = server.Close()
				return err
			}
			return nil
		case err := <-finished:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return errors.New("ingress listener failed")
		case <-retry.C:
			if delivery != nil {
				flush, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := delivery.FlushBatch(flush)
				cancel()
				if err != nil {
					fmt.Fprintln(stderr, "Risk alert delivery pending; alerts remain queued")
				}
			}
		case report := <-inspector.Events():
			if alert, ok := detection.Ingress(report); ok {
				var id [16]byte
				if _, err := rand.Read(id[:]); err != nil {
					_ = server.Close()
					return errors.New("cannot identify risk alert")
				}
				event := model.Event{SchemaVersion: 1, ID: hex.EncodeToString(id[:]), ObservedAt: time.Now().UTC(), BootID: "ingress", Kind: "security.indicator", Data: alert}
				if delivery != nil {
					if err := delivery.Enqueue("/v1/events", map[string]any{"format": "kiwidefender.events/v1", "events": []model.Event{event}}); err != nil {
						_ = server.Close()
						return errors.New("risk alert could not be queued; ingress stopped")
					}
				}
				if err := encoder.Encode(event); err != nil {
					_ = server.Close()
					return errors.New("cannot write risk alert")
				}
			}
			if err := encoder.Encode(report); err != nil {
				_ = server.Close()
				return errors.New("cannot write inspection report")
			}
		}
	}
}
