package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/ingest"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/pipeline"
	"github.com/bradlnz/kiwidefender/internal/procfs"
	"github.com/bradlnz/kiwidefender/internal/transport"
)

var version = "dev"
var commit = "unknown"
var buildDate = "unknown"

func main() {
	if err := runCLI(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "kiwidefender:", err)
		code := 1
		var usage *usageError
		if errors.As(err, &usage) {
			code = 2
		}
		os.Exit(code)
	}
}
func runCollector(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("kiwidefender collect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kiwidefender collect [flags]\n\nCollect Linux process and optional Docker telemetry. Requires a token.\nExisting kiwidefender --flags invocations are also supported.")
		fs.PrintDefaults()
	}
	procRoot := fs.String("proc", "/proc", "Linux host procfs path")
	dataDir := fs.String("data-dir", "./data", "private 0700 rolling-log directory")
	listen := fs.String("listen", "127.0.0.1:4319", "loopback HTTP address; empty disables TCP")
	unixPath := fs.String("ingest-socket", "", "optional Unix HTTP socket (0660); parent must already exist")
	tokenFile := fs.String("token-file", "", "private file containing a random >=32-character token; otherwise KIWIDEFENDER_TOKEN")
	dockerSocket := fs.String("docker-socket", "/var/run/docker.sock", "Docker Unix socket; empty disables Docker")
	interval := fs.Duration("interval", 2*time.Second, "process sampling interval")
	dockerInterval := fs.Duration("docker-interval", 10*time.Second, "container stats interval")
	queueSize := fs.Int("queue-size", 4096, "bounded event queue capacity")
	maxBytes := fs.Int64("rotate-bytes", 32*1024*1024, "maximum bytes per rolling log")
	files := fs.Int("rotate-files", 5, "total rolling files retained, including active log")
	maxConnections := fs.Int("max-connections", 128, "shared inbound connection limit")
	ingestRate := fs.Int("ingest-rate", 1000, "maximum sustained agent calls per second")
	ingestBurst := fs.Int("ingest-burst", 2000, "agent call burst allowance")
	minFree := fs.Uint64("min-free-bytes", 64*1024*1024, "stop writing below this free-space reserve")
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &usageError{err}
	}
	if fs.NArg() != 0 {
		return &usageError{errors.New("collect accepts flags only; see 'kiwidefender help collect'")}
	}
	if *showVersion {
		printVersion(stdout)
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("this implementation requires Linux; native macOS/Windows collectors are not implemented")
	}
	if *interval < 100*time.Millisecond || *interval > time.Hour || *dockerInterval < time.Second || *dockerInterval > time.Hour {
		return errors.New("process interval must be 100ms..1h and Docker interval 1s..1h")
	}
	if *maxConnections < 16 || *maxConnections > 4096 {
		return errors.New("max-connections must be 16..4096")
	}
	if *listen == "" && *unixPath == "" {
		return errors.New("at least one ingestion listener is required")
	}
	token := os.Getenv("KIWIDEFENDER_TOKEN")
	if *tokenFile != "" {
		var err error
		token, err = localio.Token(*tokenFile)
		if err != nil {
			return fmt.Errorf("load ingestion token: %w", err)
		}
	}
	if !localio.ValidToken(token) {
		return errors.New("set a random 32..256-character KIWIDEFENDER_TOKEN or --token-file")
	}
	reader, err := procfs.New(*procRoot)
	if err != nil {
		return err
	}
	store, err := pipeline.NewRolling(*dataDir, *maxBytes, *files)
	if err != nil {
		return err
	}
	store.MinFreeBytes = *minFree
	recoveredBytes := store.RecoveredBytes // capture before the writer owns the store
	pipe, err := pipeline.New(store, *queueSize, reader.BootID)
	if err != nil {
		store.Close()
		return err
	}
	index := &procfs.Index{MaxAge: 3 * *interval}
	calls, err := ingest.New(pipe, index, token)
	if err != nil {
		pipe.Close()
		<-pipe.Done()
		return err
	}
	if err := calls.SetRate(*ingestRate, *ingestBurst); err != nil {
		pipe.Close()
		<-pipe.Done()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var procOK, dockerOK, streamOK atomic.Bool
	var procErrors atomic.Uint64
	var procLast, dockerLast, procDuration atomic.Int64
	healthy := func(ok bool, last int64, interval time.Duration) bool {
		return ok && last > 0 && time.Since(time.Unix(0, last)) < 3*interval+5*time.Second
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !pipe.Ready() {
			http.Error(w, "unhealthy", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.Handle("POST /v1/agent-calls", calls.Auth(calls))
	mux.Handle("POST /v1/logs", calls.Auth(calls))
	mux.Handle("GET /readyz", calls.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !pipe.Ready() || !healthy(procOK.Load(), procLast.Load(), *interval) || (*dockerSocket != "" && (!healthy(dockerOK.Load(), dockerLast.Load(), *dockerInterval) || !streamOK.Load())) {
			w.WriteHeader(503)
		}
		json.NewEncoder(w).Encode(map[string]any{"storage_queue_ready": pipe.Ready(), "process_collector_ready": healthy(procOK.Load(), procLast.Load(), *interval), "docker_enabled": *dockerSocket != "", "docker_snapshot_ready": healthy(dockerOK.Load(), dockerLast.Load(), *dockerInterval), "docker_stream_ready": streamOK.Load(), "queue": pipe.Stats()})
	})))
	mux.Handle("GET /metrics", calls.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		stats := pipe.Stats()
		for _, key := range []string{"accepted", "dropped", "written", "synced"} {
			fmt.Fprintf(w, "kiwidefender_events_%s_total %d\n", key, stats[key])
		}
		fmt.Fprintf(w, "kiwidefender_queue_depth %d\nkiwidefender_queue_capacity %d\nkiwidefender_proc_read_errors_total %d\n", stats["queue_depth"], stats["queue_capacity"], procErrors.Load())
		fmt.Fprintf(w, "kiwidefender_storage_syncs_total %d\nkiwidefender_storage_last_sync_seconds %d\nkiwidefender_process_last_snapshot_seconds %g\nkiwidefender_process_snapshot_duration_seconds %g\nkiwidefender_goroutines %d\n", stats["flushes"], stats["last_sync_unix_seconds"], float64(procLast.Load())/1e9, float64(procDuration.Load())/1e9, runtime.NumGoroutine())
		for k, v := range calls.Stats() {
			fmt.Fprintf(w, "kiwidefender_ingest_%s_total %d\n", k, v)
		}
	})))

	var servers []*http.Server
	var listeners []net.Listener
	var wg sync.WaitGroup
	serverErrors := make(chan error, 2)
	cleanup := func() {
		cancel()
		shutdown, end := context.WithTimeout(context.Background(), 5*time.Second)
		defer end()
		for _, server := range servers {
			if err := server.Shutdown(shutdown); err != nil {
				server.Close()
			}
		}
		for _, listener := range listeners {
			listener.Close()
		}
		wg.Wait()
		pipe.Close()
	}
	// Listener setup finishes before any collectors start, so failed startup does
	// not leave worker goroutines behind.
	if *listen != "" {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			cleanup()
			<-pipe.Done()
			return errors.New("HTTP must bind a literal loopback IP; use Unix sockets for containers")
		}
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			cleanup()
			<-pipe.Done()
			return err
		}
		listeners = append(listeners, listener)
	}
	if *unixPath != "" {
		listener, err := transport.ListenUnix(*unixPath)
		if err != nil {
			cleanup()
			<-pipe.Done()
			return err
		}
		listeners = append(listeners, listener)

	}
	connectionSlots := make(chan struct{}, *maxConnections)
	for i, listener := range listeners {
		listener = transport.Limit(listener, connectionSlots)
		listeners[i] = listener
		server := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 * 1024}
		servers = append(servers, server)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				serverErrors <- err
			}
		}()
	}
	tracker := &procfs.Tracker{Hz: reader.Hz}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			started := time.Now()
			snapshot, err := reader.SnapshotContext(ctx)
			procDuration.Store(time.Since(started).Nanoseconds())
			if err != nil {
				procOK.Store(false)
				index.Replace(nil)
				slog.Warn("process snapshot unavailable", "error", err)
			} else {
				procOK.Store(len(snapshot.Processes) > 0)
				procLast.Store(time.Now().UnixNano())
				procErrors.Add(uint64(snapshot.ReadErrors))
				tracker.Apply(snapshot, pipe.Emit)
				index.Replace(snapshot.Processes)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	if *dockerSocket != "" {
		client, err := docker.New(*dockerSocket)
		if err != nil {
			cleanup()
			<-pipe.Done()
			return err
		}
		defer client.Close()
		wg.Add(2)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(*dockerInterval)
			defer ticker.Stop()
			for {
				err := client.Poll(ctx, pipe.Emit)
				dockerOK.Store(err == nil)
				if err == nil {
					dockerLast.Store(time.Now().UnixNano())
				}
				if err != nil && ctx.Err() == nil {
					slog.Warn("Docker snapshot unavailable", "error", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		go func() {
			defer wg.Done()
			client.Events(ctx, pipe.Emit, func(ok bool, err error) {
				streamOK.Store(ok)
				if err != nil && ctx.Err() == nil {
					slog.Warn("Docker event stream unavailable", "error", err)
				}
			})
		}()
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-reload:
				if *tokenFile == "" {
					slog.Warn("token reload requires --token-file")
					continue
				}
				next, err := localio.Token(*tokenFile)
				if err == nil {
					err = calls.RotateToken(next)
				}
				if err != nil {
					slog.Warn("token reload rejected; previous credential retained", "error", err)
				} else {
					slog.Info("ingestion token reloaded")
				}
			}
		}
	}()
	pipe.Emit("agent.started", map[string]any{"version": version, "commit": commit, "proc_clock_ticks_per_second": reader.Hz, "recovered_partial_bytes": recoveredBytes, "process_collection": "polling"})
	slog.Info("kiwidefender started", "version", version, "listen", *listen, "docker_enabled", *dockerSocket != "")
	var result error
	pipeFinished := false
	select {
	case <-ctx.Done():
	case result = <-serverErrors:
	case result = <-pipe.Done():
		pipeFinished = true
	}
	cleanup()
	if !pipeFinished {
		if err := <-pipe.Done(); result == nil {
			result = err
		}
	}
	return result
}
