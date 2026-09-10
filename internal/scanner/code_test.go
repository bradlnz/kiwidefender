package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCodeIssueBoundary(t *testing.T) {
	sources := map[string]int{"app.py": 2}
	data := []byte(`[{"code":"F821","filename":"/source/app.py","message":"Undefined name","location":{"row":1},"fix":{"edits":[{"content":"never-copy-source"}]}}]`)
	issues, err := parseCodeIssues("ruff", data, "/source", sources)
	if err != nil || len(issues) != 1 || issues[0].Category != "reliability" || issues[0].Target != "app.py:1" || issues[0].Title != "Undefined name" {
		t.Fatal(issues, err)
	}
	for _, bad := range []string{`[]`, `{}`, `[{"code":"F821","filename":"/outside/app.py","location":{"row":1}}]`, `[{"code":"F821","filename":"app.py","location":{"row":3}}]`} {
		_, err := parseCodeIssues("ruff", []byte(bad), "/source", sources)
		if bad != `[]` && err == nil {
			t.Fatal("invalid analyzer report accepted", bad)
		}
	}
	if issues, err := parseCodeIssues("revive", []byte("null"), "/source", sources); err != nil || len(issues) != 0 {
		t.Fatal("clean Revive scan", issues, err)
	}
	if ValidateCodeAnalysis(&CodeAnalysis{Files: []CodeFile{{Path: "../outside.py", Language: "Python"}}}) == nil {
		t.Fatal("escaped source inventory accepted")
	}
}

func TestCodeFolderWorker(t *testing.T) {
	if os.Getenv("KIWIDEFENDER_CODE_TEST") != "1" {
		t.Skip("make code-test requires real analyzers")
	}
	dir := t.TempDir()
	files := map[string]string{
		"nested/app.py": "def run():\n    return missing_name\n",
		"app.ts":        "export function run(value: boolean) { if (value) { return 1; } else { return 1; } let unused = 3; }\n",
		"app.rb":        "def run\n  unused = 3\n  return 1\nend\n",
		"app.go":        "package app\nfunc run(value bool) int { if value { return 1 } else { return 1 } }\n",
		// Source analysis is independent of package manifests and repository config.
		"go.mod": "invalid dependency manifest", "eslint.config.js": "throw new Error('must not execute')",
		".rubocop.yml": "require: [./execute_project.rb]", "pyproject.toml": "invalid =",
	}
	for path, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, path)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	report, err := AnalyzeCode(context.Background(), root, "fixture-folder", "test")
	if err != nil {
		t.Fatal(err, report.Code)
	}
	if report.Packages != 0 || report.Source != "kiwidefender_code" || len(report.Code.Files) != 5 {
		t.Fatal(report)
	}
	byEngine := map[string]bool{}
	for _, f := range report.Findings {
		if f.Category == "" {
			continue
		}
		byEngine[f.SeveritySource] = true
	}
	for _, name := range []string{"ruff", "eslint", "revive", "rubocop"} {
		if !byEngine[name+" static analysis"] {
			t.Errorf("no %s source findings: %+v", name, report.Findings)
		}
	}
	for _, a := range report.Code.Analyzers {
		if a.Status != "complete" {
			t.Fatal(a)
		}
	}
	for path, before := range files {
		after, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil || string(after) != before {
			t.Fatal("source changed", path, err)
		}
	}
}

func TestCodeWorkerUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("print('hello')\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	report, err := AnalyzeCode(context.Background(), root, "fixture", "test")
	if err == nil || report.Coverage != "partial" || len(report.Code.Analyzers) != 2 {
		t.Fatal("missing engines must return diagnostic report and error", report, err)
	}
	for _, analyzer := range report.Code.Analyzers {
		if analyzer.Status != "unavailable" {
			t.Fatal(analyzer)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AnalyzeCode(ctx, root, "fixture", "test"); err != context.Canceled {
		t.Fatal("cancelled worker", err)
	}
}

func TestCodeCleanGoFolder(t *testing.T) {
	if os.Getenv("KIWIDEFENDER_CODE_TEST") != "1" {
		t.Skip("make code-test requires real analyzers")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "clean.go"), []byte("// Package clean is a clean analysis fixture.\npackage clean\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	report, err := AnalyzeCode(context.Background(), root, "clean", "test")
	if err != nil || report.Coverage != "complete" || len(report.Findings) != 0 {
		t.Fatal("clean Go folder must accept Revive null output without snapshot path issues", report, err)
	}
}

func TestDotnetBuildReportInventory(t *testing.T) {
	code := &CodeAnalysis{Files: []CodeFile{{Path: "Security/Guard.cs", Language: "C#", Lines: 12}}, Analyzers: []CodeAnalyzer{{Name: "Roslyn / .NET analyzers", Status: "complete"}}}
	if err := ValidateCodeAnalysis(code); err != nil {
		t.Fatal(err)
	}
	code.Files[0].Path = "../Guard.cs"
	if ValidateCodeAnalysis(code) == nil {
		t.Fatal("escaped C# path accepted")
	}
	code.Files[0].Path = "Guard.py"
	if ValidateCodeAnalysis(code) == nil {
		t.Fatal("mismatched C# extension accepted")
	}
}
