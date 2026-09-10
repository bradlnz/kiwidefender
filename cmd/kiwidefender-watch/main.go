// kiwidefender-watch polls bounded OS authentication or ingress log windows and
// forwards classified indicators through the existing durable appliance spool.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/appliance"
	"github.com/bradlnz/kiwidefender/internal/detection"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/model"
)

type logLine struct {
	ID   string
	At   time.Time
	Data []byte
}
type source struct {
	kind, namespace, selector string
	client                    *http.Client
}

func (s source) read(ctx context.Context) ([]logLine, error) {
	if s.kind == "journal" {
		cmd := exec.CommandContext(ctx, "journalctl", "--since=-30s", "--no-pager", "--quiet", "--output=json", "-n", "2000", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sudo")
		var out limitedBuffer
		cmd.Stdout = &out
		cmd.Stderr = io.Discard
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("journal read failed (requires systemd-journal membership): %w", err)
		}
		rows := []logLine{}
		scanner := bufio.NewScanner(bytes.NewReader(out.Bytes()))
		scanner.Buffer(make([]byte, 4096), 64<<10)
		for scanner.Scan() {
			var row struct {
				Cursor string `json:"__CURSOR"`
				At     string `json:"__REALTIME_TIMESTAMP"`
			}
			raw := append([]byte(nil), scanner.Bytes()...)
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			micros, err := strconv.ParseInt(row.At, 10, 64)
			if err != nil || row.Cursor == "" {
				continue
			}
			rows = append(rows, logLine{row.Cursor, time.UnixMicro(micros).UTC(), raw})
		}
		if len(rows) >= 2000 {
			return rows, errors.New("journal window reached 2000 rows; coverage may be incomplete")
		}
		return rows, scanner.Err()
	}
	base := "https://kubernetes.default.svc"
	token, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, err
	}
	get := func(path string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		res, err := s.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("Kubernetes log read HTTP %d", res.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
		if len(b) > 2<<20 {
			return nil, errors.New("Kubernetes response exceeds 2 MiB")
		}
		return b, err
	}
	prefix := "/api/v1/namespaces/" + url.PathEscape(s.namespace) + "/pods"
	b, err := get(prefix + "?" + url.Values{"labelSelector": {s.selector}, "limit": {"33"}}.Encode())
	if err != nil {
		return nil, err
	}
	var pods struct {
		Items []struct{ Metadata struct{ Name, UID string } }
	}
	if err := json.Unmarshal(b, &pods); err != nil {
		return nil, err
	}
	if len(pods.Items) == 0 {
		return nil, errors.New("no ingress pods found")
	}
	if len(pods.Items) > 32 {
		return nil, errors.New("ingress exceeds 32 pod limit")
	}
	rows := []logLine{}
	for _, pod := range pods.Items {
		b, err := get(prefix + "/" + url.PathEscape(pod.Metadata.Name) + "/log?" + url.Values{"container": {"traefik"}, "sinceSeconds": {"30"}, "timestamps": {"true"}, "tailLines": {"2000"}, "limitBytes": {"1048576"}}.Encode())
		if err != nil {
			return rows, err
		}
		scanner := bufio.NewScanner(bytes.NewReader(b))
		scanner.Buffer(make([]byte, 4096), 64<<10)
		count := 0
		for scanner.Scan() {
			count++
			stamp, raw, ok := strings.Cut(scanner.Text(), " ")
			if !ok {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(scanner.Bytes())
			rows = append(rows, logLine{pod.Metadata.UID + ":" + fmt.Sprintf("%x", sum), at, []byte(raw)})
			if len(rows) >= 2000 {
				return rows, errors.New("ingress fleet reached 2000 row limit; coverage may be incomplete")
			}
		}
		if err := scanner.Err(); err != nil {
			return rows, err
		}
		if count >= 2000 || len(b) >= 1048576 {
			return rows, errors.New("ingress window reached log limit; coverage may be incomplete")
		}
	}
	return rows, nil
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 2<<20 {
		return 0, errors.New("journal output exceeds 2 MiB")
	}
	return b.Buffer.Write(p)
}

func main() {
	kind := flag.String("source", "journal", "journal or traefik")
	endpoint := flag.String("index-url", "", "HTTPS appliance ingestion origin")
	token := flag.String("token-file", "", "private appliance token")
	ca := flag.String("ca-file", "", "trusted ingestion CA")
	spool := flag.String("spool-dir", "/var/lib/kiwidefender-watch", "private durable queue")
	namespace := flag.String("namespace", "kube-system", "ingress namespace")
	selector := flag.String("selector", "app.kubernetes.io/name=traefik", "ingress pod selector")
	threshold := flag.Int("failure-threshold", 5, "failures per source before alert (1..1000)")
	flag.Parse()
	u, err := url.Parse(*endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		log.Fatal("index-url must be an HTTPS origin")
	}
	if (*kind != "journal" && *kind != "traefik") || *threshold < 1 || *threshold > 1000 {
		log.Fatal("invalid source or failure threshold")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		log.Fatal(err)
	}
	b, err := os.ReadFile(*ca)
	if err != nil || !roots.AppendCertsFromPEM(b) {
		log.Fatal("cannot load ingestion CA")
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	if *kind == "traefik" {
		// Kubernetes projects secrets as symlinks with group-readable ownership.
		// Copy the deployment-owned token into our private spool before using the
		// existing appliance client's strict no-symlink credential reader.
		b, err := os.ReadFile(*token)
		if err != nil || len(b) > 4096 || !localio.ValidToken(strings.TrimSpace(string(b))) {
			log.Fatal("invalid projected appliance token")
		}
		if err := os.MkdirAll(*spool, 0700); err != nil {
			log.Fatal(err)
		}
		if err := localio.CheckDir(*spool, true); err != nil {
			log.Fatal(err)
		}
		*token = filepath.Join(*spool, "appliance.token")
		if err := localio.WriteAtomic(*token, b); err != nil {
			log.Fatal(err)
		}
	}
	delivery, err := appliance.Open(*spool, *endpoint, *token, client)
	if err != nil {
		log.Fatal(err)
	}
	defer delivery.Close()
	source := source{kind: *kind, namespace: *namespace, selector: *selector}
	if *kind == "traefik" {
		b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
		if err != nil {
			log.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			log.Fatal("invalid Kubernetes CA")
		}
		source.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		defer source.client.CloseIdleConnections()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	detector := detection.Detector{Threshold: *threshold}
	seen := map[string]time.Time{}
	// A persistent cursor covers restarts only through the durable spool. The
	// bounded 30-second source window is best effort; log gaps are reported.
	lastPoll := time.Now()
	healthPath := filepath.Join(*spool, "health.status")
	for ctx.Err() == nil {
		poll, cancel := context.WithTimeout(ctx, 20*time.Second)
		rows, readErr := source.read(poll)
		cancel()
		if time.Since(lastPoll) > 30*time.Second {
			log.Print("source polling gap exceeds 30 seconds; coverage is incomplete")
		}
		lastPoll = time.Now()
		for id, at := range seen {
			if time.Since(at) > time.Minute {
				delete(seen, id)
			}
		}
		events := []model.Event{}
		accepted := []logLine{}
		// Keep detector state consistent with durable queue admission on retries.
		before := map[string][]time.Time{}
		for key, values := range detector.Failures {
			before[key] = append([]time.Time(nil), values...)
		}
		var queueErr error
		for _, row := range rows {
			if _, ok := seen[row.ID]; ok {
				continue
			}
			var indicator detection.Indicator
			var ok bool
			if *kind == "journal" {
				indicator, ok = detection.Journal(row.Data)
			} else {
				indicator, ok = detection.Traefik(row.Data)
			}
			if !ok {
				continue
			}
			for _, value := range detector.Observe(row.At, indicator) {
				sum := sha256.Sum256([]byte(row.ID + ":" + value.Category))
				events = append(events, model.Event{SchemaVersion: 1, ID: fmt.Sprintf("%x", sum), ObservedAt: row.At, Kind: "security.indicator", Data: value})
			}
			accepted = append(accepted, row)
		}
		if len(events) > 0 {
			for start := 0; start < len(events); start += 256 {
				if err := delivery.Enqueue("/v1/events", map[string]any{"format": "kiwidefender.events/v1", "events": events[start:min(start+256, len(events))]}); err != nil {
					log.Printf("security queue failed: %v", err)
					queueErr = err
					break
				}
			}
			if queueErr == nil {
				for _, row := range accepted {
					seen[row.ID] = row.At
				}
			} else {
				detector.Failures = before
			}
		}
		if readErr != nil {
			log.Printf("source coverage error: %v", readErr)
		}
		flush, cancel := context.WithTimeout(ctx, 15*time.Second)
		flushErr := delivery.Flush(flush)
		cancel()
		if flushErr != nil {
			log.Printf("security delivery pending: %v", flushErr)
		}
		health, _ := json.Marshal(map[string]any{"source": *kind, "checked_at": time.Now().UTC(), "source_healthy": readErr == nil, "delivery_healthy": flushErr == nil && queueErr == nil, "window_seconds": 30, "complete_coverage": false})
		if err := localio.WriteAtomic(healthPath, health); err != nil {
			log.Printf("health write failed: %v", err)
		}
		// Health uses a non-JSON extension so it is not mistaken for a queued report.
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}
