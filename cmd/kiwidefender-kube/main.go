package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/appliance"
	"github.com/bradlnz/kiwidefender/internal/kubernetes"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/procfs"
	"github.com/bradlnz/kiwidefender/internal/scanner"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("Kubernetes producer stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	api := flag.String("api-url", "https://kubernetes.default.svc", "Kubernetes HTTPS origin")
	apiToken := flag.String("api-token-file", "/var/run/secrets/kubernetes.io/serviceaccount/token", "projected service-account token")
	apiCA := flag.String("api-ca-file", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "Kubernetes CA")
	cluster := flag.String("cluster-id", "", "stable cluster identity")
	namespaces := flag.String("namespaces", "", "comma-separated explicit namespaces")
	wide := flag.Bool("cluster-wide", false, "explicitly allow cluster-wide metadata access")
	rbac := flag.Bool("rbac-metadata", false, "explicitly collect RBAC object identities (not rules or subjects)")
	maxObjects := flag.Int("max-objects", 128, "maximum cached resources, 1..192")
	maxAge := flag.Duration("report-max-age", 24*time.Hour, "report freshness limit")
	interval := flag.Duration("interval", time.Minute, "delivery interval, 10s..1h")
	index := flag.String("index-url", "", "portal HTTPS ingestion origin")
	ca := flag.String("ca-file", "", "portal CA certificate")
	token := flag.String("token-file", "", "projected portal token; unique to this producer")
	spool := flag.String("spool-dir", "./kube-spool", "private persistent bounded delivery queue")
	stdout := flag.Bool("stdout", false, "emit sanitized reports locally instead of delivering")
	once := flag.Bool("once", false, "list once and exit; useful for validation")
	nodeProc := flag.String("node-proc", "", "optional Linux procfs mount; selects node mode without API access")
	node := flag.String("node-name", os.Getenv("NODE_NAME"), "node identity for optional node mode")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println("kiwidefender-kube", version)
		return nil
	}
	if !model.KubernetesID(*cluster, 128) || *interval < 10*time.Second || *interval > time.Hour || *maxAge < time.Minute || *maxAge > 30*24*time.Hour {
		return errors.New("cluster-id required; interval 10s..1h; report-max-age 1m..720h")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var delivery *appliance.Delivery
	if !*stdout {
		client, err := kubernetes.HTTPSClient(*index, *ca)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		client.Timeout = 90 * time.Second
		if err := os.MkdirAll(*spool, 0700); err != nil {
			return err
		}
		if err := localio.CheckDir(*spool, true); err != nil {
			return err
		}
		privateToken := filepath.Join(*spool, "producer-token")
		if err := copyToken(*token, privateToken); err != nil {
			return err
		}
		delivery, err = appliance.Open(*spool, *index, privateToken, client)
		if err != nil {
			return err
		}
		defer delivery.Close()
	}
	emit := func(route string, body any) error {
		if delivery == nil {
			return json.NewEncoder(os.Stdout).Encode(body)
		}
		return delivery.Enqueue(route, body)
	}
	flush := func() error {
		if delivery == nil {
			return nil
		}
		if err := copyToken(*token, delivery.TokenFile); err != nil {
			return err
		}
		return delivery.FlushBatch(ctx)
	}
	var reader *procfs.Reader
	var client *kubernetes.Client
	var endpoints []kubernetes.Endpoint
	if *nodeProc != "" {
		if *namespaces != "" || *wide || *rbac || !model.KubernetesID(*node, 128) {
			return errors.New("node mode requires node-name and no API scope")
		}
		var err error
		reader, err = procfs.New(*nodeProc)
		if err != nil {
			return err
		}
	} else {
		var ns []string
		if *namespaces != "" {
			ns = strings.Split(*namespaces, ",")
		}
		var err error
		endpoints, err = kubernetes.Endpoints(ns, *wide, *rbac)
		if err != nil {
			return err
		}
		client, err = kubernetes.New(*api, *apiToken, *apiCA, *cluster, *maxObjects)
		if err != nil {
			return err
		}
		defer client.HTTP.CloseIdleConnections()
		if !*once {
			go client.Run(ctx, endpoints)
		}
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		if !*once {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
		now := time.Now().UTC()
		var reports []scanner.Report
		complete := false
		if reader != nil {
			r, err := nodeSnapshot(ctx, reader, *cluster, *node, emit)
			if err != nil {
				return err
			}
			reports = []scanner.Report{r}
			complete = true
		} else {
			if *once {
				for _, e := range endpoints {
					if err := client.List(ctx, e); err != nil {
						return fmt.Errorf("%s: %w", e.Path, err)
					}
				}
			}
			var gaps []string
			reports, gaps, complete = client.Snapshot(now, *maxAge)
			status := statusReport(*cluster, "Connector", *cluster, "connector", now)
			status.Kubernetes.Fresh = len(gaps) == 0
			status.Warnings = append(status.Warnings, "Metadata and imported reports only; no implicit scanner installation or AI review")
			for _, gap := range gaps[:min(len(gaps), 30)] {
				status.Warnings = append(status.Warnings, gap)
			}
			if len(gaps) > 30 {
				status.Warnings = append(status.Warnings, "Additional API coverage gaps omitted")
			}
			reports = append(reports, status)
		}
		artifacts := []string{}
		for _, r := range reports {
			if err := emit("/v1/scans", r); err != nil {
				return err
			}
			artifacts = append(artifacts, r.ArtifactType+"\x00"+r.Artifact)
		}
		tags := map[string]string{"cluster": *cluster}
		if reader != nil {
			tags["node"] = *node
		}
		if err := emit("/v1/heartbeat", map[string]any{"format": "kiwidefender.heartbeat/v1", "at": now, "tags": tags, "artifacts": artifacts, "complete": complete}); err != nil {
			return err
		}
		if *once {
			if delivery == nil {
				return nil
			}
			return delivery.Flush(ctx)
		}
		// Drain the bounded backlog between collection cycles; never discard failures.
		for i := 0; i < 32; i++ {
			if err := flush(); err != nil {
				slog.Warn("Delivery pending; retained in durable queue")
				break
			}
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

// A projected Secret is trusted input from the pod mount, copied to the existing
// private-file delivery API on every flush so kubelet token rotation takes effect.
func copyToken(source, destination string) error {
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 258))
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(b))
	if len(b) > 257 || !localio.ValidToken(token) {
		return errors.New("invalid projected producer token")
	}
	return localio.WriteAtomic(destination, []byte(token))
}

func statusReport(cluster, kind, name, uid string, now time.Time) scanner.Report {
	k := &model.Kubernetes{Cluster: cluster, Namespace: "_cluster", Kind: kind, Name: name, UID: uid, ResourceVersion: "1", ObservedAt: now, Fresh: true}
	return scanner.Report{Format: scanner.Format, Artifact: k.Artifact(), ArtifactType: "kubernetes_resource", Source: "kiwidefender_kubernetes", ScannerVersion: version, ScannedAt: now, Kubernetes: k, Coverage: "partial", Tags: map[string]string{"cluster": cluster, "namespace": "_cluster", "kind": strings.ToLower(kind)}, Findings: []scanner.Finding{}}
}

func nodeSnapshot(ctx context.Context, reader *procfs.Reader, cluster, node string, emit func(string, any) error) (scanner.Report, error) {
	s, err := reader.SnapshotLimit(ctx, 1024)
	r := statusReport(cluster, "NodeCollector", node, reader.BootID, time.Now().UTC())
	r.Kubernetes.Node = node
	r.Warnings = []string{fmt.Sprintf("Linux procfs observations: %d readable processes, %d read failures; polling can miss short-lived processes; no runtime socket or AI call capture", len(s.Processes), s.ReadErrors)}
	if err != nil || s.ReadErrors > 0 || s.Limited {
		r.Kubernetes.Phase = "Partial"
		r.Warnings = append(r.Warnings, "Process visibility incomplete (permissions, process churn or 1024-process capacity)")
	} else {
		r.Kubernetes.Phase = "Observed"
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	var events []model.Event
	for _, p := range s.Processes {
		// Executable fingerprints and paths are outside the node metadata profile.
		p.Executable = nil
		sum := sha256.Sum256([]byte(p.Key + "/" + s.At.Format(time.RFC3339Nano)))
		events = append(events, model.Event{SchemaVersion: 1, ID: hex.EncodeToString(sum[:]), ObservedAt: s.At, BootID: reader.BootID, Kind: "process.sample", Data: p})
	}
	if len(events) > 0 {
		if err := emit("/v1/events", map[string]any{"format": "kiwidefender.events/v1", "tags": map[string]string{"cluster": cluster, "node": node}, "events": events}); err != nil {
			return r, err
		}
	}
	return r, nil
}
