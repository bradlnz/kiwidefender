package scanner

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSASTReportBoundary(t *testing.T) {
	report := `{"results":[{"check_id":"KDF-SAST-003","path":"app.py","start":{"line":2},"extra":{"message":"private-source-secret","lines":"private-source-secret"}}],"errors":[],"paths":{"scanned":["app.py"]}}`
	sources := map[string]int{"app.py": 3}
	findings, warning, err := parseSAST([]byte(report), sources)
	if err != nil || warning != "" || len(findings) != 1 || findings[0].Target != "app.py:2" || findings[0].Severity != "MEDIUM" {
		t.Fatalf("findings=%+v warning=%s err=%v", findings, warning, err)
	}
	encoded, _ := json.Marshal(findings)
	if strings.Contains(string(encoded), "private-source-secret") {
		t.Fatal("source content leaked into findings")
	}
	for _, bad := range []string{
		`{}`, `{"results":null,"paths":{"scanned":[]}}`,
		strings.ReplaceAll(report, "app.py", "../app.py"),
		strings.ReplaceAll(report, "app.py", "/app.py"),
		strings.ReplaceAll(report, "app.py", "unknown.py"),
		strings.ReplaceAll(report, `"line":2`, `"line":0`),
		strings.ReplaceAll(report, `"line":2`, `"line":4`),
		strings.ReplaceAll(report, "KDF-SAST-003", "unknown-rule"),
	} {
		if _, _, err := parseSAST([]byte(bad), sources); err == nil {
			t.Fatal("invalid SAST report accepted", bad)
		}
	}
	incomplete := strings.ReplaceAll(report, `"errors":[]`, `"errors":[{"message":"private-source-secret"}]`)
	_, warning, err = parseSAST([]byte(incomplete), map[string]int{"app.py": 3, "other.py": 1})
	if err != nil || !strings.Contains(warning, "1 parser/analysis errors") || !strings.Contains(warning, "1 source files skipped") || strings.Contains(warning, "private-source-secret") {
		t.Fatal(warning, err)
	}
}

func TestRepositorySASTUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("eval(input())\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, warnings, _, err := Repository(context.Background(), dir)
	if err != nil || !strings.Contains(strings.Join(warnings, "\n"), "Source SAST unavailable") {
		t.Fatal(warnings, err)
	}
}

func TestRepositorySASTFailure(t *testing.T) {
	engineDir, repo := t.TempDir(), t.TempDir()
	t.Setenv("PATH", engineDir)
	if err := os.WriteFile(filepath.Join(engineDir, "semgrep"), []byte("#!/bin/sh\nexit 2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.py"), []byte("eval(input())\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := Repository(context.Background(), repo); err == nil {
		t.Fatal("failed engine produced a successful repository scan")
	}
}

// Run with `make sast-test` to require the real engine and check all bundled rules.
func TestRepositorySourceSAST(t *testing.T) {
	if _, err := exec.LookPath("semgrep"); err != nil {
		t.Skip("install Semgrep to run source analysis integration checks")
	}
	files := map[string]string{
		"app.go": `package app
import ("crypto/tls"; "os/exec")
func risky(value string) {
 _ = &tls.Config{InsecureSkipVerify: true}
 _ = exec.Command("sh", "-c", value)
 _ = &tls.Config{InsecureSkipVerify: false}
 _ = exec.Command("echo", value)
 // exec.Command("sh", "-c", value)
}
`,
		"app.py": `import subprocess, pickle, requests
# eval(user_input)
text = "eval(user_input)"
eval(user_input)
subprocess.run(
    command, shell=True,
)
pickle.loads(data)
requests.get(url, verify=False)
subprocess.run(["echo", user_input], shell=False)
requests.get(url, verify=True)
`,
		"app.ts": `import cp from "child_process";
// eval(userInput)
const text = "eval(userInput)";
eval(userInput);
cp.exec(command);
const unsafe = {rejectUnauthorized: false};
cp.execFile("echo", [userInput]);
const safe = {rejectUnauthorized: true};
`,
		"app.rb": `# eval(user_input)
text = "eval(user_input)"
eval(user_input)
Marshal.load(data)
YAML.safe_load(data)
`,
		".semgrepignore": "*\n",
		".semgrep.yml":   "invalid repository-controlled configuration\n",
	}
	dir := t.TempDir()
	for path, data := range files {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "app.py"), filepath.Join(dir, "linked.py")); err != nil {
		t.Fatal(err)
	}
	_, findings, warnings, _, err := Repository(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, warning := range warnings {
		if strings.HasPrefix(warning, "Source SAST") {
			t.Fatal(warning)
		}
	}
	want := map[string]string{
		"KDF-SAST-001": "app.go:4", "KDF-SAST-002": "app.go:5",
		"KDF-SAST-003": "app.py:4", "KDF-SAST-004": "app.py:5", "KDF-SAST-005": "app.py:8", "KDF-SAST-006": "app.py:9",
		"KDF-SAST-007": "app.ts:4", "KDF-SAST-008": "app.ts:5", "KDF-SAST-009": "app.ts:6",
		"KDF-SAST-010": "app.rb:3", "KDF-SAST-011": "app.rb:4",
	}
	for _, finding := range findings {
		if !strings.HasPrefix(finding.Advisory, "KDF-SAST-") {
			continue
		}
		if want[finding.Advisory] != finding.Target {
			t.Errorf("unexpected finding: %+v", finding)
		}
		delete(want, finding.Advisory)
	}
	if len(want) > 0 {
		t.Error("missing findings", want)
	}
	for path, before := range files {
		after, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil || string(after) != before {
			t.Fatal("scan changed source", path, err)
		}
	}
}
