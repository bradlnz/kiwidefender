package portal

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPortalRepositoryBrowseScanAndConfinement(t *testing.T) {
	s := testServer(t)
	dir := t.TempDir()
	repo := filepath.Join(dir, "app")
	os.Mkdir(repo, 0700)
	os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM scratch\nUSER root\n"), 0600)
	_, engineErr := exec.LookPath("semgrep")
	if engineErr == nil {
		if err := os.WriteFile(filepath.Join(repo, "app.py"), []byte("eval(user_input)\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink(t.TempDir(), filepath.Join(dir, "escape"))
	if err := s.ConfigureRepositories(dir); err != nil {
		t.Fatal(err)
	}
	defer s.repositories.Close()
	for _, path := range []string{"../", "/etc", "escape"} {
		if _, err := s.repositories.Browse(path); err == nil {
			t.Fatal("directory escape accepted", path)
		}
		if err := s.repositories.Start(path); err == nil {
			t.Fatal("scan escaped root", path)
		}
	}
	cookie, csrf := login(t, s)
	if response := requestServer(s, "GET", "/api/repositories?path=.", nil, cookie, csrf); response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	response := requestServer(s, "POST", "/api/repositories/scan", map[string]string{"path": "app"}, cookie, csrf)
	if response.Code != 202 {
		t.Fatal(response.Code, response.Body.String())
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		s.repositories.mu.Lock()
		job := s.repositories.job
		s.repositories.mu.Unlock()
		if job.Status == "completed" {
			break
		}
		if job.Status == "failed" || time.Now().After(deadline) {
			t.Fatal("scan did not complete", job)
		}
		time.Sleep(10 * time.Millisecond)
	}
	findings, scans, _ := s.store.Findings()
	want := map[string]string{"KDF-CODE-002": "Dockerfile:2"}
	if engineErr == nil {
		want["KDF-SAST-003"] = "app.py:1"
	}
	if len(scans) != 1 || scans[0].ApplianceID != "portal-local" || len(findings) < len(want) || scans[0].Code == nil {
		t.Fatal(scans, findings)
	}
	for _, finding := range findings {
		if target, ok := want[finding.Advisory]; ok && target != finding.Target {
			t.Fatal("source finding lost during portal ingestion", finding)
		}
		delete(want, finding.Advisory)
	}
	if len(want) != 0 {
		t.Fatal("missing source findings", want)
	}
	if roleAllows("viewer", "GET", "/api/repositories") || roleAllows("viewer", "POST", "/api/repositories/scan") {
		t.Fatal("viewer can browse/scan local filesystem")
	}
	result, err := s.store.Packages(map[string][]string{"scan": {scans[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(result)
	if string(b) == "null" {
		t.Fatal("missing package response")
	}
}

func TestRepositoryQueueAndRecovery(t *testing.T) {
	s := testServer(t)
	dir := t.TempDir()
	for _, name := range []string{"one", "two"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "Dockerfile"), []byte("FROM scratch\nUSER root\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ConfigureRepositories(dir); err != nil {
		t.Fatal(err)
	}
	b := s.repositories
	// Hold the worker so duplicate rejection and queued recovery are deterministic.
	b.running = true
	if err := b.Start("one"); err != nil {
		t.Fatal(err)
	}
	if err := b.Start("one"); err == nil {
		t.Fatal("duplicate pending job accepted")
	}
	if err := b.Start("two"); err != nil {
		t.Fatal(err)
	}
	if jobs := b.Jobs(); len(jobs) != 2 || jobs[0].Status != "queued" || jobs[0].ID == jobs[1].ID {
		t.Fatal(jobs)
	}
	b.Close()
	if err := s.ConfigureRepositories(dir); err != nil {
		t.Fatal(err)
	}
	b = s.repositories
	defer b.Close()
	for _, job := range b.Jobs() {
		if job.Status != "failed" || job.Error == "" {
			t.Fatal("interrupted job not reported", job)
		}
	}
	if err := b.Start("one"); err != nil {
		t.Fatal(err)
	}
	if err := b.Start("two"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		jobs := b.Jobs()
		if len(jobs) == 4 && jobs[2].Status == "completed" && jobs[3].Status == "completed" {
			if jobs[3].Started.Before(jobs[2].Finished) || jobs[2].ScanID == "" || jobs[3].ScanID == "" {
				t.Fatal("jobs did not run serially", jobs)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("queue did not drain", jobs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if roleAllows("viewer", "GET", "/api/repositories/jobs") {
		t.Fatal("viewer can read local job paths")
	}
}
