package scanner

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Assess preserves inventory when advisory services fail. Coverage is explicit;
// an unavailable advisory service must not erase the discovered package inventory.
func Assess(ctx context.Context, client *http.Client, artifact, kind, image, version string, packages []Package, warnings []string) Report {
	report, err := ScanPackages(ctx, client, "https://api.osv.dev", artifact, kind, image, version, packages, warnings)
	if err != nil {
		report = Report{Format: Format, Artifact: artifact, ArtifactType: kind, ImageID: image, ScannedAt: time.Now().UTC(), Source: "kiwidefender_osv", ScannerVersion: version, Packages: len(packages), Inventory: packages, Coverage: "unavailable", Warnings: append(warnings, "OSV matching failed: "+err.Error()), Findings: []Finding{}}
	}
	arch := false
	for _, p := range packages {
		if p.Manager == "pacman" {
			arch = true
			break
		}
	}
	if arch {
		if err := matchArch(ctx, client, &report); err != nil {
			report.Warnings = append(report.Warnings, "Arch advisory matching failed: "+err.Error())
		}
		report.Coverage = "partial"
		report.Warnings = append(report.Warnings, "Arch tracker evidence is supplementary; feed freshness, AUR packages and derivative repository coverage are not guaranteed")
	}
	if len(report.Warnings) > 32 {
		report.Warnings = append(report.Warnings[:31], "Additional coverage warnings omitted")
	}
	for i, w := range report.Warnings {
		if len(w) > 512 {
			report.Warnings[i] = w[:512]
		}
	}
	return report
}

type archAdvisory struct {
	Name, Status, Severity, Type, Affected, Fixed string
	Packages, Issues                              []string
}

func matchArch(ctx context.Context, client *http.Client, report *Report) error {
	var advisories []archAdvisory
	if err := request(ctx, client, http.MethodGet, "https://security.archlinux.org/issues/all.json", nil, &advisories); err != nil {
		return err
	}
	byName := map[string][]archAdvisory{}
	for _, a := range advisories {
		if len(a.Name) > 128 || len(a.Fixed) > 256 || len(a.Affected) > 256 {
			return fmt.Errorf("invalid Arch advisory")
		}
		for _, name := range a.Packages {
			byName[name] = append(byName[name], a)
		}
	}
	for _, p := range report.Inventory {
		if p.Manager != "pacman" {
			continue
		}
		for _, a := range byName[p.Name] {
			if a.Status == "Not affected" || a.Affected == "" {
				continue
			}
			bound := a.Fixed
			if bound == "" {
				bound = a.Affected
			}
			result, err := Command(ctx, "vercmp", p.Version, bound)
			if err != nil {
				return err
			}
			comparison, err := strconv.Atoi(strings.TrimSpace(string(result)))
			if err != nil {
				return err
			}
			if a.Fixed != "" && comparison >= 0 || a.Fixed == "" && comparison > 0 {
				continue
			}
			report.Findings = append(report.Findings, Finding{Advisory: a.Name, Severity: strings.ToUpper(a.Severity), SeveritySource: "Arch security tracker", Package: p.Name, Installed: p.Version, Fixed: a.Fixed, Title: strings.Join(a.Issues, ", "), URL: "https://security.archlinux.org/" + a.Name, Target: p.Target})
		}
	}
	return nil
}
