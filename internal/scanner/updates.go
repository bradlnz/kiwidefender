package scanner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type PackageUpdate struct {
	Name      string `json:"name"`
	Manager   string `json:"manager"`
	Installed string `json:"installed"`
	Available string `json:"available"`
}

type Updates struct {
	Status    string          `json:"status"`
	Source    string          `json:"source"`
	CheckedAt time.Time       `json:"checked_at"`
	Warning   string          `json:"warning,omitempty"`
	Packages  []PackageUpdate `json:"packages"`
}

// HostUpdates queries native package tools without installing packages or
// refreshing the live package database. Alternate roots are never executed.
func HostUpdates(ctx context.Context, root string, inventory []Package) *Updates {
	u := &Updates{Status: "unavailable", CheckedAt: time.Now().UTC(), Packages: []PackageUpdate{}}
	abs, err := filepath.Abs(root)
	if err != nil || abs != "/" {
		u.Warning = "Repository updates require scanning the running host root"
		return u
	}
	manager := ""
	for _, p := range inventory {
		if p.Manager == "pacman" || p.Manager == "dpkg" {
			manager = p.Manager
			break
		}
	}
	var b []byte
	switch manager {
	case "pacman":
		u.Source = "checkupdates (refreshed temporary repository database)"
		b, err = Command(ctx, "checkupdates", "--nocolor")
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			err = nil // checkupdates documents 2 as a successful empty result.
		}
	case "dpkg":
		u.Source = "apt (cached repository lists)"
		b, err = Command(ctx, "apt", "list", "--upgradable")
		u.Warning = "Uses the host's existing APT lists; repository freshness depends on its update schedule"
	default:
		u.Warning = "Repository update checks are not supported for this package manager"
		return u
	}
	if err == nil {
		u.Packages, err = parseUpdates(manager, b, inventory)
	}
	if err != nil {
		u.Warning = err.Error()
		u.Packages = []PackageUpdate{}
		return u
	}
	u.Status = "available"
	return u
}

func parseUpdates(manager string, b []byte, inventory []Package) ([]PackageUpdate, error) {
	installed := map[string]Package{}
	for _, p := range inventory {
		if p.Manager == manager {
			installed[p.Name+"\x00"+p.Version] = p
		}
	}
	out := []PackageUpdate{}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || manager == "dpkg" && strings.HasPrefix(line, "Listing...") {
			continue
		}
		fields := strings.Fields(line)
		var name, before, after string
		if manager == "pacman" && len(fields) == 4 && fields[2] == "->" {
			name, before, after = fields[0], fields[1], fields[3]
		} else if manager == "dpkg" && len(fields) == 6 && fields[3] == "[upgradable" && fields[4] == "from:" && strings.HasSuffix(fields[5], "]") {
			name, _, _ = strings.Cut(fields[0], "/")
			before, after = strings.TrimSuffix(fields[5], "]"), fields[1]
		} else {
			return nil, fmt.Errorf("unrecognized %s update query output", manager)
		}
		key := name + "\x00" + before
		if _, ok := installed[key]; !ok || len(after) == 0 || len(after) > 256 || len(out) >= 10000 {
			return nil, fmt.Errorf("%s updates do not match the installed inventory; retry the scan", manager)
		}
		if !seen[key] {
			out = append(out, PackageUpdate{Name: name, Manager: manager, Installed: before, Available: after})
			seen[key] = true
		}
	}
	return out, nil
}
