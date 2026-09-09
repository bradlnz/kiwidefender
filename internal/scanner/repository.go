package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/mod/modfile"
)

// Repository inspects a linked working tree without invoking its code, Git,
// package managers or hooks. os.Root confines reads even if symlinks change.
func Repository(ctx context.Context, path string) ([]Package, []Finding, []string, *CodeAnalysis, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer root.Close()
	return RepositoryRoot(ctx, root)
}

// RepositoryRoot scans an already confined directory supplied by the portal.
func RepositoryRoot(ctx context.Context, root *os.Root) ([]Package, []Finding, []string, *CodeAnalysis, error) {
	return repositoryRoot(ctx, root, true)
}

func repositoryRoot(ctx context.Context, root *os.Root, dependencies bool) ([]Package, []Finding, []string, *CodeAnalysis, error) {
	code := &CodeAnalysis{Files: []CodeFile{}, Analyzers: []CodeAnalyzer{}}
	packages, audits := []Package{}, []Finding{}
	warnings := []string{"Dependency inventory covers go.mod, npm package-lock v2/v3 and exactly pinned requirements.txt; other formats and runtime reachability are not assessed", "Code audit checks private-key headers and Dockerfiles; local Semgrep rules assess selected Go, Python, JavaScript/TypeScript and Ruby security patterns, without cross-file reachability or Git history analysis"}
	// Analyze only copies obtained through the confined reader, never the live tree
	// or repository-controlled Semgrep configuration, plugins or ignore files.
	sastDir, err := os.MkdirTemp("", "kiwidefender-sast-")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer os.RemoveAll(sastDir)
	sources := map[string]int{}
	files, total := 0, int64(0)
	warn := func(message string) {
		if len(warnings) < 30 {
			warnings = append(warnings, message)
		} else if len(warnings) == 30 {
			warnings = append(warnings, "Additional coverage warnings omitted; inspect a narrower repository directory")
		}
	}
	add := func(p Package) error {
		if len(packages) >= 10000 || len(p.Name) > 256 || len(p.Version) > 256 || len(p.Target) > 512 {
			return errors.New("repository inventory exceeds limits")
		}
		packages = append(packages, p)
		return nil
	}
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrPermission) {
				warn("Skipped unreadable path: " + path)
				if entry != nil && entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "obj", "target", "__pycache__", "node_modules", "vendor", ".venv", "venv", "dist", "bin", "test-results", "portal-data", "portal-secrets", "data", "appliance-spool":
				return fs.SkipDir
			}
			return nil
		}
		files++
		if files > 20000 || len(path) > 512 {
			return errors.New("repository exceeds 20,000 files or path limit")
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				warn("Skipped unreadable file: " + path)
				return nil
			}
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > 4<<20 {
			warn("Skipped file over 4 MiB: " + path)
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
		if err != nil {
			return err
		}
		total += int64(len(data))
		if len(data) > 4<<20 || total > 64<<20 {
			return errors.New("repository audit exceeds 64 MiB read limit")
		}
		name := entry.Name()
		if dependencies {
			switch name {
			case "go.mod":
				module, err := modfile.Parse(path, data, nil)
				if err != nil {
					return fmt.Errorf("invalid Go manifest: %s", path)
				}
				for _, required := range module.Require {
					p := Package{Name: required.Mod.Path, Version: required.Mod.Version, Ecosystem: "Go", Manager: "go", Target: path}
					for _, replacement := range module.Replace {
						if replacement.Old.Path == p.Name && (replacement.Old.Version == "" || replacement.Old.Version == p.Version) {
							p.Name, p.Version = replacement.New.Path, replacement.New.Version
							break
						}
					}
					if p.Version == "" {
						continue
					}
					if err := add(p); err != nil {
						return err
					}
				}
			case "package-lock.json":
				var lock struct {
					LockfileVersion int
					Packages        map[string]struct {
						Name, Version string
						Link          bool
					}
				}
				if json.Unmarshal(data, &lock) != nil {
					return fmt.Errorf("invalid npm lockfile: %s", path)
				}
				if lock.LockfileVersion != 2 && lock.LockfileVersion != 3 {
					return fmt.Errorf("npm lockfile v2/v3 required: %s", path)
				}
				for location, p := range lock.Packages {
					if location == "" || p.Link || p.Version == "" {
						continue
					}
					if p.Name == "" {
						_, p.Name, _ = strings.Cut(location, "node_modules/")
						if i := strings.LastIndex(p.Name, "node_modules/"); i >= 0 {
							p.Name = p.Name[i+len("node_modules/"):]
						}
					}
					if p.Name == "" || strings.ContainsAny(p.Version, "/ :") {
						continue
					}
					if err := add(Package{Name: p.Name, Version: p.Version, Ecosystem: "npm", Manager: "npm", Target: path}); err != nil {
						return err
					}
				}
			case "requirements.txt":
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
					if line == "" {
						continue
					}
					match := pinnedRequirement.FindStringSubmatch(line)
					if match == nil {
						continue
					}
					if err := add(Package{Name: strings.ToLower(pythonName.ReplaceAllString(match[1], "-")), Version: match[2], Ecosystem: "PyPI", Manager: "pip", Target: path}); err != nil {
						return err
					}
				}
			}
		}
		if strings.IndexByte(string(data), 0) >= 0 {
			return nil
		}
		if sastSource(path) {
			target := filepath.Join(sastDir, "source", path)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			if err := os.WriteFile(target, data, 0600); err != nil {
				return err
			}
			sources[path] = strings.Count(string(data), "\n") + 1
			lines := sources[path]
			if len(data) == 0 || data[len(data)-1] == '\n' {
				lines--
			}
			code.Files = append(code.Files, CodeFile{Path: path, Language: codeLanguage(path), Lines: lines})
		}
		for i, line := range strings.Split(string(data), "\n") {
			finding := Finding{Category: "security", Package: name, Installed: "working-tree", Target: fmt.Sprintf("%s:%d", path, i+1), SeveritySource: "KiwiDefender static audit"}
			trimmed := strings.TrimSpace(line)
			switch {
			case privateKeyHeader.MatchString(trimmed):
				finding.Advisory, finding.Severity, finding.Title = "KDF-CODE-001", "HIGH", "Private key header in working tree; verify handling and rotate if exposed (key contents withheld)"
			case name == "Dockerfile" && dockerRoot.MatchString(trimmed):
				finding.Advisory, finding.Severity, finding.Title = "KDF-CODE-002", "MEDIUM", "Container explicitly selects root; review whether elevated privileges are needed"
			case name == "Dockerfile" && strings.HasPrefix(strings.ToUpper(trimmed), "FROM "):
				fields := strings.Fields(trimmed)
				index := 1
				if len(fields) > index && strings.HasPrefix(fields[index], "--platform=") {
					index++
				}
				if len(fields) <= index || fields[index] == "scratch" || strings.Contains(fields[index], "@sha256:") {
					continue
				}
				finding.Advisory, finding.Severity, finding.Title = "KDF-CODE-003", "LOW", "Base image or stage is not digest-pinned; review external image reproducibility"
			default:
				continue
			}
			if len(audits) >= 1000 {
				return errors.New("repository audit exceeds 1,000 findings")
			}
			audits = append(audits, finding)
		}
		return nil
	})
	if err == nil && len(sources) > 0 {
		var quality []Finding
		quality, err = analyzeCode(ctx, sastDir, sources, code)
		audits = append(audits, quality...)
	}
	if err == nil && len(sources) > 0 {
		var findings []Finding
		var warning string
		findings, warning, err = repositorySAST(ctx, sastDir, sources)
		status := "complete"
		if warning != "" {
			status = "partial"
		}
		if strings.Contains(warning, "unavailable") {
			status = "unavailable"
		}
		code.Analyzers = append(code.Analyzers, CodeAnalyzer{Name: "Semgrep security", Status: status, Warning: warning})
		if warning != "" {
			// Keep engine availability visible even when per-file warnings filled the cap.
			warnings = append([]string{warning}, warnings...)
		}
		audits = append(audits, findings...)
		if len(audits) > 1000 {
			err = errors.New("repository audit exceeds 1,000 findings")
		}
	}
	for _, analyzer := range code.Analyzers {
		if analyzer.Warning != "" && analyzer.Name != "Semgrep security" {
			warn(analyzer.Warning)
		}
	}
	sort.Slice(packages, func(i, j int) bool {
		a, b := packages[i], packages[j]
		return a.Target+"\x00"+a.Name+"\x00"+a.Version < b.Target+"\x00"+b.Name+"\x00"+b.Version
	})
	return packages, audits, warnings, code, err
}

var pinnedRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?==([A-Za-z0-9][A-Za-z0-9_.+!-]*)$`)
var pythonName = regexp.MustCompile(`[-_.]+`)
var privateKeyHeader = regexp.MustCompile(`^-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----$`)
var dockerRoot = regexp.MustCompile(`(?i)^USER\s+(?:root|0)(?::\S+)?(?:\s*(?:#.*)?)$`)
