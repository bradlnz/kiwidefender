package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/ingest"
	"github.com/bradlnz/kiwidefender/internal/pipeline"
	"github.com/bradlnz/kiwidefender/internal/procfs"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("kiwidefender stopped", "error", err)
		os.Exit(1)
	}
}
func run() error {
	procRoot := flag.String("proc", "/proc", "Linux host procfs path")
	dataDir := flag.String("data-dir", "./data", "private 0700 rolling-log directory")
	listen := flag.String("listen", "127.0.0.1:4319", "loopback HTTP address; empty disables TCP")
	unixPath := flag.String("ingest-socket", "", "optional Unix HTTP socket (0660); parent must already exist")
	tokenFile := flag.String("token-file", "", "private file containing a random >=32-character token; otherwise KIWIDEFENDER_TOKEN")
	dockerSocket := flag.String("docker-socket", "/var/run/docker.sock", "Docker Unix socket; empty disables Docker")
	interval := flag.Duration("interval", 2*time.Second, "process sampling interval")
	dockerInterval := flag.Duration("docker-interval", 10*time.Second, "container stats interval")
	queueSize := flag.Int("queue-size", 4096, "bounded event queue capacity")
	maxBytes := flag.Int64("rotate-bytes", 32*1024*1024, "maximum bytes per rolling log")
	files := flag.Int("rotate-files", 5, "total rolling files retained, including active log")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("this implementation requires Linux; native macOS/Windows collectors are not implemented")
	}
	if *interval < 100*time.Millisecond || *dockerInterval < time.Second {
		return errors.New("sampling intervals are too small")
	}
	if *listen == "" && *unixPath == "" {
		return errors.New("at least one ingestion listener is required")
	}
	token := os.Getenv("KIWIDEFENDER_TOKEN")
	if *tokenFile != "" {
		info, err := os.Lstat(*tokenFile)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("token file must be a private regular file (0600 or 0400)")
		}
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if len(token) < 32 {
		return errors.New("set --token-file or KIWIDEFENDER_TOKEN to a random >=32-character value")
	}
	reader, err := procfs.New(*procRoot)
	if err != nil {
		return err
	}
	store, err := pipeline.NewRolling(*dataDir, *maxBytes, *files)
	if err != nil {
		return err
	}
	pipe, err := pipeline.New(store, *queueSize, reader.BootID)
	if err != nil {
		store.Close()
		return err
	}
	index := &procfs.Index{}
	calls, err := ingest.New(pipe, index, token)
	if err != nil {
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !pipe.Ready() {
			http.Error(w, "unhealthy", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.Handle("POST /v1/agent-calls", calls.Auth(calls))
	mux.Handle("GET /readyz", calls.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !pipe.Ready() || !procOK.Load() || (*dockerSocket != "" && (!dockerOK.Load() || !streamOK.Load())) {
			w.WriteHeader(503)
		}
		json.NewEncoder(w).Encode(map[string]any{"storage_queue_ready": pipe.Ready(), "process_collector_ready": procOK.Load(), "docker_enabled": *dockerSocket != "", "docker_snapshot_ready": dockerOK.Load(), "docker_stream_ready": streamOK.Load(), "queue": pipe.Stats()})
	})))
	mux.Handle("GET /metrics", calls.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		stats := pipe.Stats()
		for _, key := range []string{"accepted", "dropped", "written"} {
			fmt.Fprintf(w, "kiwidefender_events_%s_total %d\n", key, stats[key])
		}
		fmt.Fprintf(w, "kiwidefender_queue_depth %d\nkiwidefender_queue_capacity %d\nkiwidefender_proc_read_errors_total %d\n", stats["queue_depth"], stats["queue_capacity"], procErrors.Load())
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
		if !filepath.IsAbs(*unixPath) {
			cleanup()
			<-pipe.Done()
			return errors.New("ingestion socket path must be absolute")
		}
		// Never unlink an existing path; a second instance must not steal a socket.
		listener, err := net.Listen("unix", *unixPath)
		if err != nil {
			cleanup()
			<-pipe.Done()
			return err
		}
		listeners = append(listeners, listener)
		if err := os.Chmod(*unixPath, 0660); err != nil {
			cleanup()
			<-pipe.Done()
			return err
		}
	}
	for _, listener := range listeners {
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
			snapshot, err := reader.Snapshot()
			if err != nil {
				procOK.Store(false)
				slog.Warn("process snapshot unavailable", "error", err)
			} else {
				procOK.Store(len(snapshot.Processes) > 0)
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
	pipe.Emit("agent.started", map[string]any{"version": version, "proc_clock_ticks_per_second": reader.Hz, "recovered_partial_bytes": store.RecoveredBytes, "process_collection": "polling"})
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
