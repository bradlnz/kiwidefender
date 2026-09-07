package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func Linux(root string) (string, []Package, []string, error) {
	return LinuxContext(context.Background(), root)
}

// Detect package databases independently of distribution branding. Derivatives
// retain inventory even when no authoritative advisory ecosystem is configured.
func LinuxContext(ctx context.Context, root string) (string, []Package, []string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", nil, nil, err
	}
	release, err := readRoot(root, "/etc/os-release", 64<<10)
	if os.IsNotExist(err) {
		release, err = readRoot(root, "/usr/lib/os-release", 64<<10)
	}
	if err != nil && !os.IsNotExist(err) {
		return "", nil, nil, fmt.Errorf("read os-release: %w", err)
	}
	ecosystem, _ := linuxEcosystem(release)
	var packages []Package
	var warnings []string
	for _, db := range []struct{ path, manager string }{
		{"/var/lib/dpkg/status", "dpkg"}, {"/lib/apk/db/installed", "apk"},
		{"/usr/lib/opkg/status", "opkg"}, {"/var/lib/opkg/status", "opkg"},
	} {
		b, err := readRoot(root, db.path, 16<<20)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", nil, nil, err
		}
		eco := ""
		if db.manager == "dpkg" && (strings.HasPrefix(ecosystem, "Debian:") || strings.HasPrefix(ecosystem, "Ubuntu:")) || db.manager == "apk" && strings.HasPrefix(ecosystem, "Alpine:") {
			eco = ecosystem
		}
		items := parseDPKG(b, eco)
		if db.manager == "apk" {
			items = parseAPK(b, eco)
		}
		for i := range items {
			items[i].Manager = db.manager
			items[i].Target = db.path
		}
		if len(items) == 0 {
			warnings = append(warnings, db.manager+" database contained no installed packages")
		}
		packages = append(packages, items...)
	}
	for _, db := range []struct{ pattern, manager string }{
		{"var/lib/pacman/local/*/desc", "pacman"}, {"var/db/pkg/*/*/PF", "portage"},
		{"var/log/packages/*", "slackware"}, {"var/lib/pkgtools/packages/*", "slackware"},
		{"var/db/pkg/*/+CONTENTS", "pkgsrc"},
	} {
		paths, err := filepath.Glob(filepath.Join(root, db.pattern))
		if err != nil {
			return "", nil, nil, err
		}
		if len(paths) > 10000 {
			return "", nil, nil, errors.New("package database exceeds 10,000 entries")
		}
		for _, path := range paths {
			rel, _ := filepath.Rel(root, path)
			b, err := readRoot(root, rel, 1<<20)
			if err != nil {
				return "", nil, nil, err
			}
			var name, version, arch string
			switch db.manager {
			case "pacman":
				fields := strings.Split(string(b), "\n")
				for i := 0; i+1 < len(fields); i++ {
					switch fields[i] {
					case "%NAME%":
						name = fields[i+1]
					case "%VERSION%":
						version = fields[i+1]
					case "%ARCH%":
						arch = fields[i+1]
					}
				}
			case "portage":
				name, version = splitVersion(strings.TrimSpace(string(b)))
				name = filepath.Base(filepath.Dir(filepath.Dir(path))) + "/" + name
			case "slackware":
				parts := strings.Split(filepath.Base(path), "-")
				if len(parts) >= 4 {
					name = strings.Join(parts[:len(parts)-3], "-")
					version = parts[len(parts)-3] + "-" + parts[len(parts)-1]
					arch = parts[len(parts)-2]
				}
			case "pkgsrc":
				for _, line := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(line, "@name ") {
						name, version = splitVersion(strings.TrimPrefix(line, "@name "))
						break
					}
				}
			}
			if name == "" || version == "" {
				warnings = append(warnings, fmt.Sprintf("Invalid %s package record omitted: %s", db.manager, rel))
				continue
			}
			packages = append(packages, Package{Name: name, Version: version, Architecture: arch, Manager: db.manager, Target: "/" + rel})
		}
	}
	// Native read-only queries handle binary databases without decoding internal
	// RPM/XBPS/Nix formats or executing anything from an alternate root filesystem.
	for _, db := range []struct {
		path, manager, command string
		args                   []string
	}{
		{"/var/lib/rpm", "rpm", "rpm", []string{"--root", root, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"}},
		{"/usr/lib/sysimage/rpm", "rpm", "rpm", []string{"--root", root, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"}},
		{"/var/db/xbps", "xbps", "xbps-query", []string{"-r", root, "-l"}},
		{"/nix/var/nix/profiles/default", "nix", "nix-env", []string{"--profile", filepath.Join(root, "nix/var/nix/profiles/default"), "--query", "--installed", "--json"}},
		{"/var/guix/profiles/per-user/root/guix-profile", "guix", "guix", []string{"package", "--profile=" + filepath.Join(root, "var/guix/profiles/per-user/root/guix-profile"), "--list-installed"}},
	} {
		if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(db.path, "/"))); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return "", nil, nil, err
		}
		already := false
		for _, p := range packages {
			if p.Manager == db.manager {
				already = true
				break
			}
		}
		if already {
			continue
		}
		b, err := Command(ctx, db.command, db.args...)
		if err != nil {
			warnings = append(warnings, db.manager+" inventory unavailable: "+err.Error())
			continue
		}
		items, err := parseQuery(db.manager, b, db.path)
		if err != nil {
			return "", nil, nil, err
		}
		if db.manager == "rpm" && strings.HasPrefix(ecosystem, "Photon OS:") {
			for i := range items {
				items[i].Ecosystem = ecosystem
			}
		}
		packages = append(packages, items...)
	}
	if filepath.Clean(root) == "/" {
		for _, db := range []struct {
			manager string
			args    []string
		}{{"flatpak", []string{"list", "--columns=application,version,arch", "--system"}}, {"snap", []string{"list"}}} {
			if _, err := exec.LookPath(db.manager); err != nil {
				continue
			}
			b, err := Command(ctx, db.manager, db.args...)
			if err != nil {
				warnings = append(warnings, db.manager+" inventory query failed")
				continue
			}
			items, err := parseQuery(db.manager, b, db.manager)
			if err != nil {
				return "", nil, nil, err
			}
			packages = append(packages, items...)
		}
	}
	packages = uniquePackages(packages)
	for _, pkg := range packages {
		if pkg.Name == "" || pkg.Version == "" || len(pkg.Name) > 256 || len(pkg.Version) > 256 || len(pkg.Ecosystem) > 128 || len(pkg.SourceName) > 256 || len(pkg.SourceVersion) > 256 || len(pkg.Architecture) > 64 || len(pkg.Target) > 512 {
			return "", nil, nil, errors.New("invalid or oversized package metadata")
		}
	}
	if len(packages) > 10000 {
		return "", nil, nil, errors.New("package inventory exceeds 10,000 packages")
	}
	if len(packages) == 0 {
		warnings = append(warnings, "No installed packages discovered; custom or package-manager-free systems require an inventory adapter")
	}
	return ecosystem, packages, warnings, nil
}

func splitVersion(value string) (string, string) {
	for i := len(value) - 2; i >= 0; i-- {
		if value[i] == '-' && value[i+1] >= '0' && value[i+1] <= '9' {
			return value[:i], value[i+1:]
		}
	}
	return "", ""
}

func parseQuery(manager string, b []byte, target string) ([]Package, error) {
	out := []Package{}
	if manager == "nix" {
		var entries map[string]struct{ Name, Version string }
		if err := json.Unmarshal(b, &entries); err != nil {
			return nil, err
		}
		for _, p := range entries {
			name, version := p.Name, p.Version
			if version == "" {
				name, version = splitVersion(name)
			}
			if name == "" || version == "" {
				return nil, errors.New("Nix inventory has no package version")
			}
			out = append(out, Package{Name: name, Version: version, Manager: manager, Target: target})
		}
		return out, nil
	}
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" || manager == "snap" && i == 0 {
			continue
		}
		f := strings.Fields(line)
		if manager == "flatpak" {
			f = strings.Split(line, "\t")
		}
		if len(f) < 2 {
			return nil, fmt.Errorf("invalid %s query output", manager)
		}
		name, version, arch := f[0], f[1], ""
		if manager == "xbps" {
			if f[0] != "ii" {
				continue
			}
			name, version = splitVersion(f[1])
		}
		if (manager == "rpm" || manager == "flatpak") && len(f) > 2 {
			arch = f[2]
		}
		if name == "" {
			return nil, fmt.Errorf("invalid %s package name", manager)
		}
		if version == "" {
			version = "unknown"
		}
		out = append(out, Package{Name: name, Version: version, Architecture: arch, Manager: manager, Target: target})
	}
	return out, nil
}

// Command has bounded output/time and never invokes a shell.
func Command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s query failed: %w", name, err)
	}
	return out.Bytes(), nil
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 16<<20 {
		return 0, errors.New("inventory output exceeds 16 MiB")
	}
	return b.Buffer.Write(p)
}

func linuxEcosystem(data []byte) (string, error) {
	values := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' && value[len(value)-1] == '"' || value[0] == '\'' && value[len(value)-1] == '\'') {
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	id, release := strings.ToLower(values["ID"]), values["VERSION_ID"]
	switch id {
	case "alpine":
		parts := strings.Split(release, ".")
		if len(parts) < 2 {
			return "", errors.New("unsupported Alpine release")
		}
		return "Alpine:v" + parts[0] + "." + parts[1], nil
	case "debian":
		release, _, _ = strings.Cut(release, ".")
		if release == "" {
			return "", errors.New("unsupported Debian release")
		}
		return "Debian:" + release, nil
	case "ubuntu":
		if release == "" {
			return "", errors.New("unsupported Ubuntu release")
		}
		ecosystem := "Ubuntu:" + release
		if strings.Contains(strings.ToUpper(values["VERSION"]), "LTS") {
			ecosystem += ":LTS"
		}
		return ecosystem, nil
	case "photon":
		if release != "" {
			return "Photon OS:" + release, nil
		}
		return "", errors.New("unsupported Photon OS release")
	default:
		return "", fmt.Errorf("unsupported Linux distribution: %s", id)
	}
}

func parseDPKG(data []byte, ecosystem string) []Package {
	packages := []Package{}
	for _, stanza := range strings.Split(string(data), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(stanza, "\n") {
			key, value, ok := strings.Cut(line, ":")
			if ok {
				fields[key] = strings.TrimSpace(value)
			}
		}
		if fields["Status"] != "install ok installed" || fields["Package"] == "" || fields["Version"] == "" {
			continue
		}
		name, version := fields["Package"], fields["Version"]
		if source := fields["Source"]; source != "" {
			sourceName, sourceVersion, _ := strings.Cut(source, " ")
			name = sourceName
			if sourceVersion != "" {
				version = strings.Trim(sourceVersion, "() ")
			}
		}
		packages = append(packages, Package{Name: fields["Package"], Version: fields["Version"], SourceName: name, SourceVersion: version, Ecosystem: ecosystem, Manager: "dpkg", Architecture: fields["Architecture"], Target: "/var/lib/dpkg/status"})
	}
	return uniquePackages(packages)
}

func parseAPK(data []byte, ecosystem string) []Package {
	packages := []Package{}
	for _, stanza := range strings.Split(string(data), "\n\n") {
		fields := map[byte]string{}
		for _, line := range strings.Split(stanza, "\n") {
			if len(line) >= 2 && line[1] == ':' {
				fields[line[0]] = line[2:]
			}
		}
		name, version := fields['o'], fields['V']
		if name == "" {
			name = fields['P']
		}
		if name != "" && version != "" {
			packages = append(packages, Package{Name: fields['P'], Version: version, SourceName: name, Manager: "apk", Architecture: fields['A'], Ecosystem: ecosystem, Target: "/lib/apk/db/installed"})
		}
	}
	return uniquePackages(packages)
}

func uniquePackages(packages []Package) []Package {
	out := packages[:0]
	seen := map[string]bool{}
	for _, pkg := range packages {
		key := pkg.Manager + "\x00" + pkg.Ecosystem + "\x00" + pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.Architecture
		if !seen[key] {
			out = append(out, pkg)
			seen[key] = true
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Manager+"/"+out[i].Name+"/"+out[i].Version < out[j].Manager+"/"+out[j].Name+"/"+out[j].Version
	})
	return out
}

func readRoot(root, name string, limit int64) ([]byte, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root, strings.TrimPrefix(name, "/"))
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	abs, _ := filepath.Abs(base)
	rel, err := filepath.Rel(abs, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("inventory path escapes root")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("inventory file is not regular")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > int(limit) {
		return nil, errors.New("file exceeds scan limit")
	}
	return data, nil
}
