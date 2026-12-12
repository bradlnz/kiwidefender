package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

func TestCLIHelpVersionAndUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}, {"help", "scan"}, {"help", "ingress"}, {"ingress", "--help"}, {"scan", "--help"}, {"help", "collect"}, {"collect", "--help"}, {"version"}, {"--version"}, {"collect", "--version"}} {
		var stdout, stderr bytes.Buffer
		if err := runCLI(args, &stdout, &stderr); err != nil || stdout.Len()+stderr.Len() == 0 {
			t.Fatalf("%q: stdout=%q stderr=%q err=%v", args, &stdout, &stderr, err)
		}
	}
	for _, args := range [][]string{{"scna"}, {"scan", "--unknown"}, {"scan", "one", "two"}, {"help", "unknown"}, {"version", "extra"}, {"collect", "extra"}, {"--interval=1s", "extra"}} {
		var usage *usageError
		if err := runCLI(args, io.Discard, io.Discard); !errors.As(err, &usage) {
			t.Fatalf("%q: expected usage error, got %v", args, err)
		}
	}
}

func TestCLIScanLocalReport(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	data := []byte("FROM alpine:latest\nUSER root\n")
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"scan", root, "--json"}, {"scan", "--json", root}, {"scan", root, "--json", "--code-only"}, {"scan", "--json", root, "--code-only"}, {"scan", "--json", "--code-only", "--", root}} {
		var stdout, stderr bytes.Buffer
		if err := runCLI(args, &stdout, &stderr); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		var report scanner.Report
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatalf("stdout must contain only JSON: %s: %v", &stdout, err)
		}
		if report.Format != scanner.Format || len(report.Findings) != 2 || report.Artifact != root || !strings.Contains(stderr.String(), "Scanning") {
			t.Fatalf("unexpected report: %+v stderr=%s", report, &stderr)
		}
	}
	got, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("scan changed source", err)
	}
	t.Chdir(root)
	var stdout bytes.Buffer
	if err := runCLI([]string{"scan"}, &stdout, io.Discard); err != nil || !strings.Contains(stdout.String(), "Findings: 2") || !strings.Contains(stdout.String(), "KDF-CODE-002") {
		t.Fatalf("default folder text report: %s %v", &stdout, err)
	}
}

func TestCLIScanFailuresPreserveDiagnosticReport(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("print('hello')\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, options := range [][]string{nil, {"--code-only"}} {
		var stdout bytes.Buffer
		args := append([]string{"scan", root, "--json"}, options...)
		if err := runCLI(args, &stdout, io.Discard); err == nil {
			t.Fatal("missing analyzers must fail")
		}
		var report scanner.Report
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || report.Code == nil || report.Coverage == "complete" {
			t.Fatalf("missing diagnostic report: %s %v", &stdout, err)
		}
	}
	var stdout bytes.Buffer
	if err := runCLI([]string{"scan", filepath.Join(root, "missing")}, &stdout, io.Discard); err == nil || stdout.Len() != 0 {
		t.Fatalf("missing folder must fail without a report: %s %v", &stdout, err)
	}
}

func TestReportEscapesTerminalControlsAndChecksOutputErrors(t *testing.T) {
	report := scanner.Report{
		Artifact: "folder\x1b[2J", Coverage: "partial", Warnings: []string{"warning\nforged"},
		Findings: []scanner.Finding{{Severity: "HIGH", Advisory: "CVE-test", Title: "issue\x1b]52;c;payload\a", Target: "file\rname", Package: "example", Installed: "1.0", Fixed: "1.1"}},
	}
	var stdout bytes.Buffer
	if err := writeReport(&stdout, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[HIGH] CVE-test", "Fixed: 1.1", `folder\x1b[2J`, `warning\nforged`} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q: %s", want, &stdout)
		}
	}
	if strings.ContainsAny(stdout.String(), "\x1b\r\a") {
		t.Fatal("terminal controls were not escaped")
	}
	if err := writeReport(failingWriter{}, report); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost write error: %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
