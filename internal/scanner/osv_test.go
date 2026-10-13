package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOSVLookupsAreBoundedAndFailClosed(t *testing.T) {
	for _, broken := range []bool{false, true} {
		var active, peak atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				vulns := []map[string]string{}
				for i := 0; i < 24; i++ {
					vulns = append(vulns, map[string]string{"id": fmt.Sprint("TEST-", i)})
				}
				json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"vulns": vulns}}})
				return
			}
			n := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			if broken && id == "TEST-0" {
				id = "WRONG"
			}
			json.NewEncoder(w).Encode(map[string]string{"id": id})
		}))
		report, err := Scan(context.Background(), server.Client(), server.URL, "app", "test", []Package{{Name: "pkg", Version: "1", Ecosystem: "Go"}}, nil)
		server.Close()
		if (err != nil) != broken {
			t.Fatalf("broken=%v err=%v", broken, err)
		}
		if !broken && len(report.Findings) != 24 {
			t.Fatal(report.Findings)
		}
		if peak.Load() < 2 || peak.Load() > 8 {
			t.Fatal("unbounded or serial lookups", peak.Load())
		}
	}
}

func TestGoModuleOSVScan(t *testing.T) {
	inventory := []byte(`
{"Path":"example.test/app","Main":true}
{"Path":"example.test/dependency","Version":"v1.0.0"}
{"Path":"example.test/local","Version":"v1.0.0","Replace":{"Path":"../local","Version":""}}
`)
	artifact, modules, warnings, err := ParseModules(inventory)
	if err != nil || artifact != "example.test/app" || len(modules) != 1 || len(warnings) != 1 {
		t.Fatal(artifact, modules, warnings, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			var request struct {
				Queries []any `json:"queries"`
			}
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Queries) != 1 {
				t.Error("bad batch request")
			}
			w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-2026-001"}]}]}`))
		case "/v1/vulns/TEST-2026-001":
			w.Write([]byte(`{"id":"TEST-2026-001","summary":"synthetic test advisory","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"example.test/dependency","ecosystem":"Go"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"v1.1.0"}]}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	report, err := Scan(context.Background(), server.Client(), server.URL, artifact, "test", modules, warnings)
	if err != nil {
		t.Fatal(err)
	}
	if report.Format != Format || report.Packages != 1 || len(report.Findings) != 1 {
		t.Fatal(report)
	}
	finding := report.Findings[0]
	if finding.Advisory != "TEST-2026-001" || finding.Severity != "HIGH" || finding.Fixed != "v1.1.0" {
		t.Fatal(finding)
	}
}

func TestIncompleteOSVScanFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"results":[{"next_page_token":"more"}]}`))
	}))
	defer server.Close()
	_, err := Scan(context.Background(), server.Client(), server.URL, "example.test/app", "test", []Package{{Name: "example.test/dependency", Version: "v1.0.0", Ecosystem: "Go", Target: "go.mod"}}, nil)
	if err == nil {
		t.Fatal("paginated advisory response accepted as complete")
	}
}

func TestOSVPaginationPreservesPackages(t *testing.T) {
	pages := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/querybatch" {
			json.NewEncoder(w).Encode(map[string]string{"id": strings.TrimPrefix(r.URL.Path, "/v1/vulns/")})
			return
		}
		var input struct {
			Queries []struct {
				PageToken string `json:"page_token"`
				Package   struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		pages++
		switch pages {
		case 1:
			if len(input.Queries) != 2 {
				t.Error("missing initial queries")
			}
			w.Write([]byte(`{"results":[{"vulns":[{"id":"A"}]},{"next_page_token":"second"}]}`))
		case 2:
			if len(input.Queries) != 1 || input.Queries[0].Package.Name != "two" || input.Queries[0].PageToken != "second" {
				t.Error("wrong continuation", input)
			}
			w.Write([]byte(`{"results":[{"vulns":[{"id":"B"}],"next_page_token":"third"}]}`))
		case 3:
			if len(input.Queries) != 1 || input.Queries[0].PageToken != "third" {
				t.Error("wrong final page", input)
			}
			w.Write([]byte(`{"results":[{"vulns":[{"id":"B"},{"id":"C"}]}]}`))
		default:
			t.Error("unexpected query")
		}
	}))
	defer server.Close()
	report, err := Scan(context.Background(), server.Client(), server.URL, "app", "test", []Package{{Name: "one", Version: "1", Ecosystem: "Go"}, {Name: "two", Version: "1", Ecosystem: "Go"}}, nil)
	if err != nil || pages != 3 || len(report.Findings) != 3 {
		t.Fatalf("pages=%d report=%+v err=%v", pages, report, err)
	}
	if report.Findings[0].Package != "one" || report.Findings[1].Package != "two" || report.Findings[2].Package != "two" {
		t.Fatal(report.Findings)
	}
}

type advisoryTransport func(*http.Request) (*http.Response, error)

func (f advisoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestArchCanonicalFeedAndCoverage(t *testing.T) {
	dir := t.TempDir()
	// Fake only the native comparator's contract; production uses pacman's vercmp.
	if err := os.WriteFile(filepath.Join(dir, "vercmp"), []byte("#!/bin/sh\ncase \"$1\" in 1) echo -1;; 2) echo 0;; *) exit 1;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	client := &http.Client{Transport: advisoryTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.String() != "https://security.archlinux.org/issues/all.json" {
			t.Fatal("unexpected advisory URL", r.URL)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`[{"name":"AVG-TEST","status":"Fixed","severity":"High","affected":"1","fixed":"2","packages":["example"],"issues":["CVE-TEST"]}]`))}, nil
	})}
	for _, version := range []string{"1", "2"} {
		report := Assess(context.Background(), client, "host:test", "linux_host", "", "test", []Package{{Name: "example", Version: version, Manager: "pacman"}}, nil)
		if len(report.Inventory) != 1 || report.Coverage != "partial" || (len(report.Findings) == 1) != (version == "1") {
			t.Fatal(report)
		}
	}
}
