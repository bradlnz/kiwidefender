package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/appliance"
	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/scanner"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("scanner stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	root := flag.String("root", "/", "host root filesystem; empty disables host scanning")
	goDir := flag.String("go-dir", "", "optional Go module directory")
	dockerSocket := flag.String("docker-socket", "", "optional Docker Unix socket for container scanning")
	indexURL := flag.String("index-url", "", "central KiwiDefender index URL")
	tokenFile := flag.String("token-file", "", "private appliance ingestion token file")
	spoolDir := flag.String("spool-dir", "./appliance-spool", "private durable delivery directory")
	eventsDir := flag.String("events-dir", "", "optional collector JSONL directory to forward")
	caFile := flag.String("ca-file", "", "optional trusted index CA certificate")
	var tags tagFlags
	flag.Var(&tags, "tag", "search tag as key=value (repeatable, up to 32)")
	interval := flag.Duration("interval", time.Hour, "automatic scan interval")
	once := flag.Bool("once", false, "scan once and exit")
	showVersion := flag.Bool("version", false, "print version")
	var repositories []string
	flag.Func("repo-dir", "linked local repository directory (repeatable; read-only scan)", func(path string) error {
		absolute, err := filepath.Abs(path)
		if err != nil || path == "" || len(absolute) > 512 || len(repositories) >= 32 {
			return errors.New("use up to 32 repository paths, each at most 512 bytes")
		}
		for _, previous := range repositories {
			if previous == absolute {
				return errors.New("duplicate repository link")
			}
		}
		repositories = append(repositories, absolute)
		return nil
	})
	kubernetesReport := flag.String("kubernetes-report", "", "full Trivy Kubernetes JSON report to deliver (requires --once and --cluster-id)")
	clusterID := flag.String("cluster-id", "", "stable Kubernetes cluster identity")
	repositoryReport := flag.String("repository-report", "", "scan one repository and emit a JSON report to stdout; no delivery")
	codeReport := flag.String("code-report", "", "analyze source code in one folder for a job worker; JSON stdout, no network or delivery")
	flag.Parse()
	if *kubernetesReport != "" && (!*once || *clusterID == "") {
		return errors.New("kubernetes-report requires once and cluster-id")
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if *codeReport != "" {
		if *repositoryReport != "" || *kubernetesReport != "" {
			return errors.New("select one report mode")
		}
		path, err := filepath.Abs(*codeReport)
		if err != nil || len(path) > 512 {
			return errors.New("invalid code folder path")
		}
		folder, err := os.OpenRoot(path)
		if err != nil {
			return err
		}
		defer folder.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		report, scanErr := scanner.AnalyzeCode(ctx, folder, path, version)
		if report.Format != "" {
			if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
				return err
			}
		}
		return scanErr
	}
	if *repositoryReport != "" {
		path, err := filepath.Abs(*repositoryReport)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		return scanRepositories(ctx, []string{path}, func(report scanner.Report) error { return json.NewEncoder(os.Stdout).Encode(report) })
	}
	if runtime.GOOS != "linux" {
		return errors.New("host and container scanning requires Linux")
	}
	if !*once && (*interval < time.Minute || *interval > 24*time.Hour) {
		return errors.New("scan interval must be 1m..24h")
	}
	if *indexURL == "" || *tokenFile == "" {
		return errors.New("index-url and token-file are required")
	}
	if err := validIndexURL(*indexURL); err != nil {
		return err
	}
	_, err := localio.Token(*tokenFile)
	if err != nil {
		return fmt.Errorf("load appliance token: %w", err)
	}
	labels, err := tags.Map()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(b) {
			return errors.New("invalid index CA certificate")
		}
		tlsConfig.RootCAs = roots
	}
	// Allow the index to commit a bounded batch before retrying its durable spool.
	client := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	delivery, err := appliance.Open(*spoolDir, *indexURL, *tokenFile, client)
	if err != nil {
		return err
	}
	defer delivery.Close()
	var artifacts []string
	emit := func(report scanner.Report) error {
		merged := map[string]string{}
		for key, value := range labels {
			merged[key] = value
		}
		for key, value := range report.Tags {
			merged[key] = value
		}
		if len(merged) > 32 {
			return errors.New("combined scan tags exceed 32")
		}
		report.Tags = merged
		if err := delivery.Enqueue("/v1/scans", report); err != nil {
			return err
		}
		artifacts = append(artifacts, report.ArtifactType+"\x00"+report.Artifact)
		return nil
	}
	scan := func() error {
		artifacts = nil
		cycle, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		err := errors.Join(scanAll(cycle, *root, *goDir, *dockerSocket, emit), scanRepositories(cycle, repositories, emit))
		if *kubernetesReport != "" {
			input, openErr := localio.OpenPrivate(*kubernetesReport, os.O_RDONLY)
			if openErr != nil {
				return openErr
			}
			info, statErr := input.Stat()
			if statErr != nil {
				input.Close()
				return statErr
			}
			reports, parseErr := scanner.Kubernetes(input, *clusterID, info.ModTime().UTC(), version)
			input.Close()
			if parseErr != nil {
				return parseErr
			}
			for _, report := range reports {
				if emitErr := emit(report); emitErr != nil {
					return emitErr
				}
			}
		}
		if err != nil {
			return err
		}
		return delivery.Enqueue("/v1/heartbeat", map[string]any{"format": "kiwidefender.heartbeat/v1", "at": time.Now().UTC(), "tags": labels, "artifacts": artifacts, "complete": true})
	}
	// Delivery and telemetry continue while slow advisory lookups are in flight.
	var wg sync.WaitGroup
	if !*once {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			retry := time.Time{}
			heartbeat := time.Time{}
			delay := time.Second
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if time.Since(heartbeat) >= time.Minute {
						if err := delivery.Enqueue("/v1/heartbeat", map[string]any{"format": "kiwidefender.heartbeat/v1", "at": time.Now().UTC(), "tags": labels, "complete": false}); err != nil {
							slog.Error("heartbeat queue failed", "error", err)
						} else {
							heartbeat = time.Now()
						}
					}
					if *eventsDir != "" {
						if err := delivery.Forward(*eventsDir, labels); err != nil {
							slog.Error("telemetry forwarding paused", "error", err)
						}
					}
					if time.Now().Before(retry) {
						continue
					}
					if err := delivery.FlushBatch(ctx); err != nil {
						slog.Error("delivery pending", "error", err)
						retry = time.Now().Add(delay)
						delay = min(delay*2, time.Minute)
					} else {
						delay = time.Second
					}
				}
			}
		}()
		defer func() { stop(); wg.Wait() }()
	}
	if err := scan(); err != nil {
		if *once {
			return err
		}
		slog.Error("scan cycle incomplete", "error", err)
	}
	if *once {
		if *eventsDir != "" {
			if err := delivery.Forward(*eventsDir, labels); err != nil {
				return err
			}
		}
		return delivery.Flush(ctx)
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := scan(); err != nil {
				slog.Error("scan cycle incomplete", "error", err)
			}
		}
	}
}

func scanAll(ctx context.Context, root, goDir, dockerSocket string, emit func(scanner.Report) error) error {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	var failures []error
	if root != "" {
		ecosystem, packages, warnings, err := scanner.LinuxContext(ctx, root)
		if err != nil {
			failures = append(failures, fmt.Errorf("host inventory: %w", err))
		} else {
			hostname, _ := os.Hostname()
			updates := scanner.HostUpdates(ctx, root, packages)
			report := scanner.Assess(ctx, client, "host:"+hostname, "linux_host", "", version, packages, warnings)
			report.Updates = updates
			err = emit(report)
			if err != nil {
				failures = append(failures, fmt.Errorf("host %s scan: %w", ecosystem, err))
			}
		}
	}
	if goDir != "" {
		inventory, err := scanner.Command(ctx, "go", "-C", goDir, "list", "-m", "-json", "all")
		if err == nil && len(inventory) <= 8<<20 {
			var artifact string
			var packages []scanner.Package
			var warnings []string
			artifact, packages, warnings, err = scanner.ParseModules(inventory)
			if err == nil {
				report := scanner.Assess(ctx, client, artifact, "go_module", "", version, packages, warnings)
				err = emit(report)
			}
		} else if err == nil {
			err = errors.New("Go module inventory exceeds 8 MiB")
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("Go module scan: %w", err))
		}
	}
	if dockerSocket != "" {
		if err := scanContainers(ctx, client, dockerSocket, emit); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func scanContainers(ctx context.Context, osv *http.Client, socket string, emit func(scanner.Report) error) error {
	engine, err := docker.New(socket)
	if err != nil {
		return err
	}
	defer engine.Close()
	if err := engine.Negotiate(ctx); err != nil {
		return err
	}
	containers, err := engine.Containers(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, container := range containers {
		files, err := engine.Inventory(ctx, container.ID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		ecosystem, packages, warnings, err := containerPackages(ctx, files)
		if err != nil {
			failures = append(failures, fmt.Errorf("container %s inventory: %w", container.ID[:12], err))
			continue
		}
		artifact := "container:" + container.ID + " " + container.Image
		report := scanner.Assess(ctx, osv, artifact, "container_image", container.ImageID, version, packages, warnings)
		err = emit(report)
		if err != nil {
			failures = append(failures, fmt.Errorf("container %s %s scan: %w", container.ID[:12], ecosystem, err))
		}
	}
	return errors.Join(failures...)
}

func containerPackages(ctx context.Context, files map[string][]byte) (string, []scanner.Package, []string, error) {
	dir, err := os.MkdirTemp("", "kiwidefender-inventory-")
	if err != nil {
		return "", nil, nil, err
	}
	defer os.RemoveAll(dir)
	for name, b := range files {
		path := filepath.Join(dir, strings.TrimPrefix(name, "/"))
		relative, err := filepath.Rel(dir, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, "../") {
			return "", nil, nil, errors.New("invalid inventory path")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return "", nil, nil, err
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			return "", nil, nil, err
		}
	}
	return scanner.LinuxContext(ctx, dir)
}

type tagFlags []string

func (f *tagFlags) String() string         { return strings.Join(*f, ",") }
func (f *tagFlags) Set(value string) error { *f = append(*f, value); return nil }
func (f tagFlags) Map() (map[string]string, error) {
	if len(f) > 32 {
		return nil, errors.New("at most 32 tags are allowed")
	}
	out := map[string]string{}
	for _, item := range f {
		key, value, ok := strings.Cut(item, "=")
		if !ok || !validTagKey(key) || value == "" || len(value) > 128 {
			return nil, fmt.Errorf("invalid tag %q; use key=value", item)
		}
		for _, c := range value {
			if c < 32 || c == 127 {
				return nil, fmt.Errorf("invalid tag %q; values must be printable", item)
			}
		}
		out[key] = value
	}
	return out, nil
}

func validTagKey(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i, c := range value {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' || i == 0 && c >= '0' && c <= '9' {
			return false
		}
	}
	return true
}

func validIndexURL(value string) error {
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("index-url must be an HTTPS origin")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback() {
		return nil
	}
	return errors.New("index-url must use HTTPS (HTTP is allowed only for a literal loopback address)")
}

func scanRepositories(ctx context.Context, paths []string, emit func(scanner.Report) error) error {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	var failures []error
	for _, path := range paths {
		packages, audits, warnings, code, err := scanner.Repository(ctx, path)
		if err != nil {
			failures = append(failures, fmt.Errorf("repository %s: %w", path, err))
			continue
		}
		report := scanner.Assess(ctx, client, path, "repository", "", version, packages, warnings)
		report.Findings = append(report.Findings, audits...)
		report.Code = code
		if len(report.Findings) > 5000 {
			failures = append(failures, errors.New("repository findings exceed ingestion limit"))
			continue
		}
		if err := emit(report); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
