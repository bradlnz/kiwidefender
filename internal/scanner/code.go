package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type CodeSnippet struct {
	StartLine int    `json:"start_line"`
	Text      string `json:"text"`
}

func ValidateCodeSnippet(snippet *CodeSnippet) error {
	if snippet == nil {
		return nil
	}
	if snippet.StartLine < 1 || snippet.StartLine > 4000000 || len(snippet.Text) > 8192 || strings.Count(snippet.Text, "\n") > 8 || strings.ContainsAny(snippet.Text, "\x00\x1b") {
		return errors.New("invalid code snippet")
	}
	return nil
}

type CodeFile struct {
	Path     string `json:"path"`
	Language string `json:"language"`
	Lines    int    `json:"lines"`
}
type CodeAnalyzer struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Warning string `json:"warning,omitempty"`
}
type CodeAnalysis struct {
	Files     []CodeFile     `json:"files"`
	Analyzers []CodeAnalyzer `json:"analyzers"`
}

// AnalyzeCode is the job worker entry point. It analyzes a folder without Git,
// dependency lookups or scheduling; the caller owns cancellation and delivery.
func AnalyzeCode(ctx context.Context, root *os.Root, artifact, version string) (Report, error) {
	_, issues, warnings, code, err := repositoryRoot(ctx, root, false)
	if err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	filtered := warnings[:0]
	for _, warning := range warnings {
		if !strings.HasPrefix(warning, "Dependency inventory") {
			filtered = append(filtered, warning)
		}
	}
	coverage := "complete"
	for _, warning := range filtered {
		if !strings.HasPrefix(warning, "Code audit checks") {
			coverage = "partial"
		}
	}
	for _, a := range code.Analyzers {
		if a.Status != "complete" {
			coverage = "partial"
		}
	}
	if len(code.Files) == 0 {
		coverage = "unavailable"
		filtered = append(filtered, "No supported source files found in this folder")
	}
	report := Report{Format: Format, Source: "kiwidefender_code", Artifact: artifact, ArtifactType: "repository", ScannedAt: time.Now().UTC(), ScannerVersion: version, Coverage: coverage, Findings: issues, Warnings: filtered, Inventory: []Package{}, Code: code}
	for _, a := range code.Analyzers {
		if a.Status == "unavailable" {
			return report, errors.New("code analysis requires the missing analyzers listed in the report")
		}
	}
	return report, nil
}

func codeLanguage(path string) string {
	switch filepath.Ext(path) {
	case ".cs":
		return "C#"
	case ".go":
		return "Go"
	case ".py":
		return "Python"
	case ".rb":
		return "Ruby"
	case ".ts", ".tsx":
		return "TypeScript"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	}
	return ""
}

func ValidateCodeAnalysis(code *CodeAnalysis) error {
	if len(code.Files) > 20000 || len(code.Analyzers) > 6 {
		return errors.New("source analysis exceeds limits")
	}
	seen := map[string]bool{}
	for _, f := range code.Files {
		if !filepath.IsLocal(f.Path) || filepath.Clean(f.Path) != f.Path || len(f.Path) > 512 || codeLanguage(f.Path) != f.Language || f.Language == "" || f.Lines < 0 || f.Lines > 4<<20 || seen[f.Path] {
			return errors.New("invalid source file inventory")
		}
		seen[f.Path] = true
	}
	for _, a := range code.Analyzers {
		if len(a.Name) == 0 || len(a.Name) > 64 || len(a.Warning) > 512 || (a.Status != "complete" && a.Status != "partial" && a.Status != "unavailable") {
			return errors.New("invalid source analyzer coverage")
		}
	}
	return nil
}

// Each analyzer sees only the confined source snapshot and a trusted configuration.
// No project scripts, configuration modules, plugins, builds or fixes are run.
func analyzeCode(ctx context.Context, dir string, sources map[string]int, code *CodeAnalysis) ([]Finding, error) {
	findings := []Finding{}
	languages := map[string]bool{}
	for _, f := range code.Files {
		languages[f.Language] = true
	}
	if languages["C#"] {
		code.Analyzers = append(code.Analyzers, CodeAnalyzer{Name: "Roslyn / .NET analyzers", Status: "unavailable", Warning: "C# analysis requires a build-time report from the KiwiDefender .NET SDK; the folder scanner does not execute project builds"})
	}
	for _, spec := range []struct {
		name    string
		enabled bool
	}{
		{"revive", languages["Go"]}, {"ruff", languages["Python"]},
		{"eslint", languages["JavaScript"] || languages["TypeScript"]}, {"rubocop", languages["Ruby"]},
	} {
		if !spec.enabled {
			continue
		}
		a := CodeAnalyzer{Name: spec.name, Status: "complete"}
		engine, err := exec.LookPath(spec.name)
		if err != nil {
			a.Status, a.Warning = "unavailable", spec.name+" code-quality analysis unavailable: install the analyzer on the scanning service's PATH"
			code.Analyzers = append(code.Analyzers, a)
			continue
		}
		var args []string
		var configName, config string
		switch spec.name {
		case "ruff":
			args = []string{"check", "--isolated", "--no-cache", "--no-fix", "--ignore-noqa", "--no-respect-gitignore", "--exclude=", "--output-format=json", "--select=F,E9,B,S,C4,C90,SIM,PL,RUF", "."}
		case "revive":
			// Snapshot root is named source, not the original Go package directory.
			configName, config = "revive.toml", "ignoreGeneratedHeader = false\nseverity = \"warning\"\nconfidence = 0.8\nenableAllRules = true\n[rule.package-directory-mismatch]\ndisabled = true\n"
			args = []string{"-config", "../revive.toml", "-formatter", "json", "./..."}
		case "eslint":
			resolved, err := filepath.EvalSymlinks(engine)
			if err != nil {
				return nil, err
			}
			encoded, _ := json.Marshal(resolved)
			configName = "eslint.config.mjs"
			config = `import {createRequire} from 'node:module';
const require = createRequire(` + string(encoded) + `);
const js = require('@eslint/js');
const ts = require('typescript-eslint');
const globals = require('globals');
const quality = {complexity: ['warn', 15], 'max-depth': ['warn', 4], 'max-params': ['warn', 5]};
export default [
 {files: ['**/*.{js,jsx,mjs,cjs,ts,tsx}'], languageOptions: {globals: {...globals.browser, ...globals.node}, parserOptions: {ecmaFeatures: {jsx: true}}}, rules: {...js.configs.recommended.rules, ...quality}},
 ...ts.configs.recommended.map(c => ({...c, files: ['**/*.{ts,tsx}']})),
 {files: ['**/*.cjs'], languageOptions: {sourceType: 'commonjs'}}
];`
			args = []string{"--no-config-lookup", "--no-inline-config", "--no-ignore", "--config", "../eslint.config.mjs", "--format", "json", "."}
		case "rubocop":
			configName, config = "rubocop.yml", "AllCops:\n  NewCops: enable\n  SuggestExtensions: false\n  Exclude: []\n"
			args = []string{"--config", "../rubocop.yml", "--format", "json", "--cache", "false", "--ignore-parent-exclusion", "."}
		}
		if configName != "" {
			if err := os.WriteFile(filepath.Join(dir, configName), []byte(config), 0600); err != nil {
				return nil, err
			}
		}
		output, err := codeCommand(ctx, engine, filepath.Join(dir, "source"), args...)
		if err != nil {
			return nil, fmt.Errorf("%s source analysis failed; check the analyzer installation and limits", spec.name)
		}
		issues, err := parseCodeIssues(spec.name, output, filepath.Join(dir, "source"), sources)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", spec.name, err)
		}
		findings = append(findings, issues...)
		if len(findings) > 1000 {
			return nil, errors.New("repository code analysis exceeds 1,000 issues; select a narrower folder")
		}
		code.Analyzers = append(code.Analyzers, a)
	}
	return findings, nil
}

func codeCommand(ctx context.Context, engine, dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C.UTF-8", "NO_COLOR=1", "PYTHONNOUSERSITE=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var output limitedOutput
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		return nil, err
	}
	return output.Bytes(), nil
}

func parseCodeIssues(engine string, data []byte, root string, sources map[string]int) ([]Finding, error) {
	findings := []Finding{}
	add := func(path string, line int, rule, message, category, severity string) error {
		if filepath.IsAbs(path) {
			var err error
			path, err = filepath.Rel(root, path)
			if err != nil {
				return err
			}
		}
		path = filepath.Clean(path)
		target := fmt.Sprintf("%s:%d", path, line)
		if !filepath.IsLocal(path) || sources[path] == 0 || line < 1 || line > sources[path] || len(target) > 512 || rule == "" || len(rule) > 110 || len(findings) >= 1000 {
			return errors.New("invalid or excessive source issues")
		}
		if len(message) > 512 {
			message = message[:512]
		}
		findings = append(findings, Finding{Advisory: engine + ":" + rule, Category: category, Severity: severity,
			SeveritySource: engine + " static analysis", Package: filepath.Base(path), Installed: "working-tree", Target: target, Title: message})
		return nil
	}
	switch engine {
	case "ruff":
		var issues []struct {
			Code, Filename, Message string
			Location                struct{ Row int }
		}
		if json.Unmarshal(data, &issues) != nil || issues == nil {
			return nil, errors.New("invalid Ruff report")
		}
		for _, f := range issues {
			category := "maintainability"
			if strings.HasPrefix(f.Code, "S") && !strings.HasPrefix(f.Code, "SIM") {
				category = "security"
			}
			if strings.HasPrefix(f.Code, "F") || strings.HasPrefix(f.Code, "E9") || strings.HasPrefix(f.Code, "B") || strings.HasPrefix(f.Code, "PLE") {
				category = "reliability"
			}
			if f.Code == "" {
				f.Code, category = "syntax", "reliability"
			}
			if err := add(f.Filename, f.Location.Row, f.Code, f.Message, category, "MEDIUM"); err != nil {
				return nil, err
			}
		}
	case "eslint":
		var files []struct {
			FilePath string
			Messages []struct {
				RuleID, Message string
				Line, Severity  int
			}
		}
		if json.Unmarshal(data, &files) != nil || files == nil {
			return nil, errors.New("invalid ESLint report")
		}
		for _, f := range files {
			for _, m := range f.Messages {
				category := "reliability"
				if strings.Contains(m.RuleID, "unused") || m.RuleID == "complexity" || strings.HasPrefix(m.RuleID, "max-") {
					category = "maintainability"
				}
				if m.RuleID == "" {
					m.RuleID = "syntax"
				}
				if err := add(f.FilePath, m.Line, m.RuleID, m.Message, category, "MEDIUM"); err != nil {
					return nil, err
				}
			}
		}
	case "revive":
		var issues []struct {
			Failure, RuleName string
			Position          struct {
				Start struct {
					Filename string
					Line     int
				}
			}
		}
		// Revive emits JSON null for a clean scan.
		if json.Unmarshal(data, &issues) != nil {
			return nil, errors.New("invalid Revive report")
		}
		for _, f := range issues {
			category := "maintainability"
			switch f.RuleName {
			case "unhandled-error", "identical-branches", "unreachable-code", "datarace", "atomic", "waitgroup-by-value":
				category = "reliability"
			}
			if err := add(f.Position.Start.Filename, f.Position.Start.Line, f.RuleName, f.Failure, category, "MEDIUM"); err != nil {
				return nil, err
			}
		}
	case "rubocop":
		var report struct {
			Files []struct {
				Path     string
				Offenses []struct {
					CopName  string `json:"cop_name"`
					Message  string
					Location struct {
						StartLine int `json:"start_line"`
					}
				}
			}
		}
		if json.Unmarshal(data, &report) != nil || report.Files == nil {
			return nil, errors.New("invalid RuboCop report")
		}
		for _, f := range report.Files {
			for _, m := range f.Offenses {
				category := "maintainability"
				if strings.HasPrefix(m.CopName, "Lint/") {
					category = "reliability"
				}
				if strings.HasPrefix(m.CopName, "Security/") {
					category = "security"
				}
				if err := add(f.Path, m.Location.StartLine, m.CopName, m.Message, category, "MEDIUM"); err != nil {
					return nil, err
				}
			}
		}
	default:
		return nil, errors.New("unknown code analyzer")
	}
	return findings, nil
}
