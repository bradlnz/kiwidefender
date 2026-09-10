package portal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/scanner"
)

type RepositoryJob struct {
	ID       string    `json:"id"`
	Status   string    `json:"status"`
	Path     string    `json:"path"`
	Error    string    `json:"error,omitempty"`
	Queued   time.Time `json:"queued_at"`
	Started  time.Time `json:"started_at,omitzero"`
	Finished time.Time `json:"finished_at,omitzero"`
	ScanID   string    `json:"scan_id,omitempty"`
}

func (j RepositoryJob) pending() bool {
	return j.Status == "queued" || j.Status == "scanning" || j.Status == "indexing"
}

type RepositoryBrowser struct {
	root    *os.Root
	store   *Store
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	job     RepositoryJob
	jobs    []RepositoryJob
	running bool
}

func (s *Server) ConfigureRepositories(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &RepositoryBrowser{root: root, store: s.store, ctx: ctx, cancel: cancel}
	data, err := localio.ReadPrivate(filepath.Join(s.store.dir, "repository-jobs.json"), 256<<10)
	if err == nil {
		if json.Unmarshal(data, &b.jobs) != nil || len(b.jobs) > 100 {
			err = errors.New("invalid repository job journal")
		} else {
			for i := range b.jobs {
				if b.jobs[i].pending() {
					b.jobs[i].Status, b.jobs[i].Error, b.jobs[i].Finished = "failed", "Portal restarted before this job completed; queue the folder again", time.Now().UTC()
				}
			}
			err = b.saveJobs()
		}
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		cancel()
		root.Close()
		return err
	}
	if len(b.jobs) > 0 {
		b.job = b.jobs[len(b.jobs)-1]
	}
	s.repositories = b
	return nil
}

// The bounded local journal survives restarts alongside the portal's state
// directory. Interrupted jobs require an explicit retry, never a silent rescan.
func (b *RepositoryBrowser) saveJobs() error {
	data, err := json.Marshal(b.jobs)
	if err != nil {
		return err
	}
	return localio.WriteAtomic(filepath.Join(b.store.dir, "repository-jobs.json"), data)
}

func (b *RepositoryBrowser) Jobs() []RepositoryJob {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]RepositoryJob{}, b.jobs...)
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
	return map[string]any{"path": path, "directories": items, "truncated": len(entries) > 500, "job": job, "jobs": b.Jobs()}, nil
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
	root.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return errors.New("portal is stopping")
	}
	pending := 0
	for _, j := range b.jobs {
		if j.pending() {
			pending++
			if j.Path == path {
				return errors.New("this folder already has a pending scan")
			}
		}
	}
	if pending >= 16 {
		return errors.New("scan queue is full; wait for a job to finish")
	}
	id, err := randomToken()
	if err != nil {
		return err
	}
	previous := b.jobs
	b.jobs = append(append([]RepositoryJob(nil), b.jobs...), RepositoryJob{ID: id, Path: path, Status: "queued", Queued: time.Now().UTC()})
	if len(b.jobs) > 100 {
		for i, j := range b.jobs {
			if !j.pending() {
				b.jobs = append(b.jobs[:i], b.jobs[i+1:]...)
				break
			}
		}
	}
	if err := b.saveJobs(); err != nil {
		b.jobs = previous
		return err
	}
	if !b.running {
		b.running = true
		b.wg.Add(1)
		go b.runJobs()
	}
	return nil
}

func (b *RepositoryBrowser) updateJob(job RepositoryJob) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.jobs {
		if b.jobs[i].ID == job.ID {
			b.jobs[i] = job
			break
		}
	}
	b.job = job
	return b.saveJobs()
}

// ponytail: one scan worker bounds analyzer CPU/memory; add workers only when
// measured scan throughput requires them.
func (b *RepositoryBrowser) runJobs() {
	defer b.wg.Done()
	for {
		b.mu.Lock()
		var job RepositoryJob
		for _, j := range b.jobs {
			if j.Status == "queued" {
				job = j
				break
			}
		}
		if job.ID == "" || b.ctx.Err() != nil {
			b.running = false
			b.mu.Unlock()
			return
		}
		b.mu.Unlock()
		job.Status, job.Started = "scanning", time.Now().UTC()
		err := b.updateJob(job)
		if err == nil {
			err = b.scanJob(&job)
		}
		job.Finished, job.Status = time.Now().UTC(), "completed"
		if err != nil {
			slog.Error("repository scan failed", "path", job.Path, "error", err)
			job.Status, job.Error = "failed", "Scan could not complete; check analyzer availability, folder access, input limits and storage health"
		}
		if err := b.updateJob(job); err != nil {
			slog.Error("repository job journal failed", "error", err)
			b.mu.Lock()
			b.running = false
			b.mu.Unlock()
			return
		}
	}
}

func (b *RepositoryBrowser) scanJob(job *RepositoryJob) error {
	root, err := b.root.OpenRoot(job.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(b.ctx, 10*time.Minute)
	defer cancel()
	report, err := scanner.AnalyzeCode(ctx, root, "local-repository:"+job.Path, "portal")
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	scan, err := ParseReport(encoded, "portal-local")
	if err != nil {
		return err
	}
	job.Status = "indexing"
	if err := b.updateJob(*job); err != nil {
		return err
	}
	if _, err := b.store.ApplyScan(scan); err != nil {
		return err
	}
	job.ScanID = scan.ID
	return nil
}
