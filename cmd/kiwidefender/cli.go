package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

const cliHelp = `KiwiDefender — protect critical systems from AI-driven cyber threats

Usage: kiwidefender <command> [flags]

Commands:
  scan [folder]    Scan source code and dependencies (default folder: .)
  ingress         Inspect and proxy requests to a local service
  collect         Run the Linux process and Docker collector
  version         Show build information
  help [command]  Show help and examples

Start here:
  kiwidefender scan .
  kiwidefender scan . --code-only
  kiwidefender scan . --json > report.json
  kiwidefender help collect

Local scans need no account, token, portal or database. Source analyzers must
be installed locally; missing coverage is reported. Dependency scans query
OSV with package names and versions. Use --code-only to skip these lookups.

Application controls: SDK guards authorize covered requests and tool calls.
System visibility: collectors and log watchers provide runtime evidence.
Protection direction and current coverage: docs/ai-security.md

Existing kiwidefender --collector-flags invocations remain supported.
Fleet delivery: kiwidefender-scan --help. Web console: kiwidefender-portal --help.
`

type usageError struct{ error }

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "kiwidefender %s commit=%s built=%s go=%s\n", version, commit, buildDate, runtime.Version())
}

func runCLI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, err := io.WriteString(stdout, cliHelp)
		return err
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) == 1 {
			_, err := io.WriteString(stdout, cliHelp)
			return err
		}
		if args[0] == "help" && len(args) == 2 {
			switch args[1] {
			case "scan", "collect", "ingress":
				return runCLI([]string{args[1], "--help"}, stdout, stdout)
			case "version":
				_, err := fmt.Fprintln(stdout, "Usage: kiwidefender version")
				return err
			}
		}
		return &usageError{errors.New("use 'kiwidefender help [scan|ingress|collect|version]'")}
	case "version", "--version", "-version":
		if len(args) != 1 {
			return &usageError{errors.New("version accepts no arguments")}
		}
		printVersion(stdout)
		return nil
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "ingress":
		return runIngress(args[1:], stdout, stderr)
	case "collect":
		return runCollector(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			return runCollector(args, stdout, stderr)
		}
		return &usageError{fmt.Errorf("unknown command %q; run 'kiwidefender help'", args[0])}
	}
}

func runScan(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("kiwidefender scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "write the full scan report as JSON to stdout")
	codeOnly := fs.Bool("code-only", false, "analyze source locally without dependency advisory lookups")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kiwidefender scan [flags] [folder]\n\nScan once and exit; folder defaults to the current directory.\nFlags may also follow the folder. No portal or token required.")
		fs.PrintDefaults()
		fmt.Fprintln(fs.Output(), "\nExamples:\n  kiwidefender scan .\n  kiwidefender scan ./my-app --code-only\n  kiwidefender scan --json . > report.json\n\nDependency scans query OSV with package names and versions, not source.\nReports list coverage gaps and missing analyzers.\nExit codes: 0 = report produced (findings or partial coverage possible),\n1 = scan failed or a required source analyzer is missing, 2 = invalid usage.")
	}
	// Go flags stop at the folder; move it after flags while respecting literal -- paths.
	args = slices.Clone(args)
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			args = append(slices.Delete(args, i, i+1), arg)
			break
		}
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &usageError{err}
	}
	if fs.NArg() > 1 {
		return &usageError{errors.New("scan accepts one folder; see 'kiwidefender help scan'")}
	}
	path := "."
	if fs.NArg() == 1 {
		path = fs.Arg(0)
	}
	path, err := filepath.Abs(path)
	if err != nil || len(path) > 512 {
		return errors.New("invalid scan folder; use a path of at most 512 bytes")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	fmt.Fprintf(stderr, "Scanning %s...\n", terminalText(path))
	var report scanner.Report
	if *codeOnly {
		root, openErr := os.OpenRoot(path)
		if openErr != nil {
			return openErr
		}
		defer root.Close()
		report, err = scanner.AnalyzeCode(ctx, root, path, version)
	} else {
		client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		defer client.CloseIdleConnections()
		report, err = scanner.RepositoryReport(ctx, client, path, version)
	}
	if report.Format != "" {
		var outputErr error
		if *asJSON {
			outputErr = json.NewEncoder(stdout).Encode(report)
		} else {
			outputErr = writeReport(stdout, report)
		}
		if outputErr != nil {
			return outputErr
		}
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if report.Code != nil {
		for _, analyzer := range report.Code.Analyzers {
			if analyzer.Status == "unavailable" {
				return errors.New("install the missing analyzers listed in the report and retry; see docs/code-scanning.md")
			}
		}
	}
	return nil
}

func writeReport(w io.Writer, report scanner.Report) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Scan: %s\nCoverage: %s\nPackages: %d\n", terminalText(report.Artifact), terminalText(report.Coverage), report.Packages)
	if report.Code != nil {
		fmt.Fprintf(&out, "Source files: %d\n", len(report.Code.Files))
		for _, analyzer := range report.Code.Analyzers {
			fmt.Fprintf(&out, "Analyzer: %s (%s)\n", terminalText(analyzer.Name), terminalText(analyzer.Status))
			if analyzer.Warning != "" {
				fmt.Fprintf(&out, "  %s\n", terminalText(analyzer.Warning))
			}
		}
	}
	fmt.Fprintf(&out, "\nFindings: %d\n", len(report.Findings))
	for _, finding := range report.Findings {
		fmt.Fprintf(&out, "\n[%s] %s — %s\n  %s\n", terminalText(finding.Severity), terminalText(finding.Advisory), terminalText(finding.Title), terminalText(finding.Target))
		if finding.Installed != "" {
			fmt.Fprintf(&out, "  Package: %s %s\n", terminalText(finding.Package), terminalText(finding.Installed))
		}
		if finding.Fixed != "" {
			fmt.Fprintf(&out, "  Fixed: %s\n", terminalText(finding.Fixed))
		}
	}
	if len(report.Findings) == 0 {
		fmt.Fprintln(&out, "No findings reported within the available coverage.")
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(&out, "\nWarning: %s\n", terminalText(warning))
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// Escape controls from filenames and analyzer/advisory text before terminal output.
func terminalText(value string) string {
	quoted := strconv.Quote(value)
	return quoted[1 : len(quoted)-1]
}
