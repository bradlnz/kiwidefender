package scanner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
