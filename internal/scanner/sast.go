package scanner

import (
	"context"
	_ "embed"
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

//go:embed sast-rules.json
var sastRules []byte

func sastSource(path string) bool {
	switch filepath.Ext(path) {
	case ".go", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rb":
		return true
	}
	return false
}

func repositorySAST(ctx context.Context, dir string, sources map[string]int) ([]Finding, string, error) {
	engine, err := exec.LookPath("semgrep")
	if err != nil {
		return nil, "Source SAST unavailable: install Semgrep on the scanning service's PATH; other available checks still ran", nil
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), sastRules, 0600); err != nil {
		return nil, "", err
	}
	// An empty trusted ignore file overrides Semgrep's default test/vendor exclusions.
	if err := os.WriteFile(filepath.Join(dir, "source", ".semgrepignore"), nil, 0600); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, "scan", "--oss-only", "--config", "../rules.json", "--json", "--quiet",
		"--metrics=off", "--disable-version-check", "--no-git-ignore", "--disable-nosem", "--no-rewrite-rule-ids",
		"--jobs=1", "--timeout=5", "--max-memory=512", "--max-target-bytes=4194304", ".")
	cmd.Dir = filepath.Join(dir, "source")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C.UTF-8", "PYTHONNOUSERSITE=1",
		"SEMGREP_SETTINGS_FILE=" + filepath.Join(dir, "settings.yml"), "SEMGREP_LOG_FILE=" + filepath.Join(dir, "semgrep.log"),
		"SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var out limitedOutput
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	if err := cmd.Run(); err != nil {
		return nil, "", errors.New("source SAST failed or timed out; check the Semgrep installation and resource limits")
	}
	return parseSAST(out.Bytes(), sources)
}

func parseSAST(data []byte, sources map[string]int) ([]Finding, string, error) {
	var result struct {
		Results []struct {
			ID    string `json:"check_id"`
			Path  string
			Start struct{ Line int }
		}
		Errors []json.RawMessage
		Paths  struct{ Scanned []string }
	}
	if len(data) > 16<<20 || json.Unmarshal(data, &result) != nil || result.Results == nil || result.Paths.Scanned == nil {
		return nil, "", errors.New("invalid source SAST report")
	}
	if len(result.Results) > 1000 {
		return nil, "", errors.New("repository audit exceeds 1,000 findings")
	}
	var config struct {
		Rules []struct{ ID, Message, Severity string }
	}
	if err := json.Unmarshal(sastRules, &config); err != nil {
		return nil, "", err
	}
	findings := []Finding{}
	for _, match := range result.Results {
		path := filepath.Clean(match.Path)
		target := fmt.Sprintf("%s:%d", path, match.Start.Line)
		if !filepath.IsLocal(path) || sources[path] == 0 || match.Start.Line < 1 || match.Start.Line > sources[path] || len(target) > 512 {
			return nil, "", errors.New("source SAST finding outside scanned files")
		}
		known := false
		for _, rule := range config.Rules {
			if match.ID != rule.ID {
				continue
			}
			known = true
			severity := map[string]string{"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}[rule.Severity]
			// Use only bundled descriptions; Semgrep messages/metavariables can contain source or secrets.
			findings = append(findings, Finding{Advisory: rule.ID, Category: "security", Severity: severity, SeveritySource: "KiwiDefender Semgrep static analysis",
				Package: filepath.Base(path), Installed: "working-tree", Title: rule.Message, Target: target})
			break
		}
		if !known {
			return nil, "", errors.New("unknown source SAST rule")
		}
	}
	scanned := map[string]bool{}
	for _, path := range result.Paths.Scanned {
		path = filepath.Clean(path)
		if !filepath.IsLocal(path) || sources[path] == 0 {
			return nil, "", errors.New("source SAST reported an unexpected file")
		}
		scanned[path] = true
	}
	var warnings []string
	if len(result.Errors) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d parser/analysis errors", len(result.Errors)))
	}
	if len(scanned) < len(sources) {
		warnings = append(warnings, fmt.Sprintf("%d source files skipped", len(sources)-len(scanned)))
	}
	if len(warnings) > 0 {
		return findings, "Source SAST incomplete: " + strings.Join(warnings, "; ") + "; findings cover only successfully analyzed code", nil
	}
	return findings, "", nil
}
