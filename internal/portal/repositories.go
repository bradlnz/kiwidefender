package portal

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

type RepositoryBrowser struct {
	root   *os.Root
	store  *Store
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	job    struct {
		Status  string    `json:"status"`
		Path    string    `json:"path"`
		Error   string    `json:"error,omitempty"`
		Started time.Time `json:"started_at"`
	}
}

func (s *Server) ConfigureRepositories(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.repositories = &RepositoryBrowser{root: root, store: s.store, ctx: ctx, cancel: cancel}
	return nil
}

func (b *RepositoryBrowser) Close() {
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	b.wg.Wait()
	b.root.Close()
}

func repoPath(path string) (string, error) {
	if path == "" {
		path = "."
	}
	if len(path) > 512 || !filepath.IsLocal(path) {
		return "", errors.New("choose a directory within the configured repository root")
	}
	return filepath.Clean(path), nil
}

func (b *RepositoryBrowser) Browse(path string) (any, error) {
	path, err := repoPath(path)
	if err != nil {
		return nil, err
	}
	dir, err := b.root.OpenRoot(path)
	if err != nil {
		return nil, errors.New("repository directory is unreadable or outside the configured root")
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(501)
	if err != nil && err != io.EOF {
		return nil, err
	}
	items := []map[string]any{}
	for _, entry := range entries[:min(len(entries), 500)] {
		if !entry.IsDir() || entry.Name()[0] == '.' {
			continue
		}
		child := filepath.Join(path, entry.Name())
		repository := false
		for _, marker := range []string{".git", "go.mod", "package-lock.json", "requirements.txt"} {
			if _, err := b.root.Stat(filepath.Join(child, marker)); err == nil {
				repository = true
				break
			}
		}
		items = append(items, map[string]any{"name": entry.Name(), "path": child, "repository": repository})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["name"].(string) < items[j]["name"].(string) })
	b.mu.Lock()
	job := b.job
	b.mu.Unlock()
	return map[string]any{"path": path, "directories": items, "truncated": len(entries) > 500, "job": job}, nil
}

func (b *RepositoryBrowser) Start(path string) error {
	path, err := repoPath(path)
	if err != nil {
		return err
	}
	root, err := b.root.OpenRoot(path)
	if err != nil {
		return errors.New("repository directory is unreadable or outside the configured root")
	}
	b.mu.Lock()
	if b.job.Status == "scanning" || b.ctx.Err() != nil {
		b.mu.Unlock()
		root.Close()
		return errors.New("a repository scan is already running or the portal is stopping")
	}
	b.job.Status, b.job.Path, b.job.Error, b.job.Started = "scanning", path, "", time.Now().UTC()
	b.wg.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.wg.Done()
		defer root.Close()
		ctx, cancel := context.WithTimeout(b.ctx, 10*time.Minute)
		defer cancel()
		packages, audits, warnings, err := scanner.RepositoryRoot(ctx, root)
		if err == nil {
			client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			report := scanner.Assess(ctx, client, "local-repository:"+path, "repository", "", "portal", packages, warnings)
			client.CloseIdleConnections()
			report.Findings = append(report.Findings, audits...)
			if ctx.Err() != nil {
				err = ctx.Err()
			} else {
				encoded, encodeErr := json.Marshal(report)
				if encodeErr != nil {
					err = encodeErr
				} else {
					var scan Scan
					scan, err = ParseReport(encoded, "portal-local")
					if err == nil {
						_, err = b.store.ApplyScan(scan)
					}
				}
			}
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.job.Status = "completed"
		if err != nil {
			slog.Error("repository scan failed", "path", path, "error", err)
			b.job.Status = "failed"
			b.job.Error = "Repository scan could not complete; check directory access, input limits and storage health"
		}
	}()
	return nil
}
