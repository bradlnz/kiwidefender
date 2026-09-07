package portal

import (
	"encoding/json"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

func osPackage(p scanner.Package) bool {
	switch p.Manager {
	case "dpkg", "apk", "pacman", "rpm", "xbps", "portage", "slackware", "opkg", "pkgsrc", "nix", "guix":
		return true
	}
	return false
}

func packageVersions(scan Scan) map[string]scanner.Package {
	versions := map[string]scanner.Package{}
	for _, p := range scan.Inventory {
		if !osPackage(p) {
			continue
		}
		// Database paths can contain the version (pacman, Portage, Slackware).
		key := p.Manager + "\x00" + p.Name + "\x00" + p.Architecture
		if _, duplicate := versions[key]; duplicate {
			p.Version = ""
		}
		versions[key] = p
	}
	return versions
}

func patchChanges(old, scan Scan) []Document {
	if scan.ArtifactType != "linux_host" || !scan.ScannedAt.After(old.ScannedAt) {
		return nil
	}
	before, after := packageVersions(old), packageVersions(scan)
	changes := []Document{}
	for key, p := range after {
		previous, ok := before[key]
		// Multi-version packages (e.g. parallel kernels) cannot be paired reliably.
		if !ok || previous.Version == "" || p.Version == "" || previous.Version == p.Version {
			continue
		}
		b, _ := json.Marshal(map[string]any{
			"name": p.Name, "manager": p.Manager, "architecture": p.Architecture,
			"before": previous.Version, "after": p.Version, "artifact": scan.Artifact,
			"previous_scan_at": old.ScannedAt,
		})
		changes = append(changes, Document{ID: hashID("os.package.changed", scan.ID, key), Kind: "os.package.changed", ApplianceID: scan.ApplianceID, Tags: scan.Tags, ObservedAt: scan.ScannedAt, ReceivedAt: scan.ReceivedAt, Data: b})
	}
	return changes
}
