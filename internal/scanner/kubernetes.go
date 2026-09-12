package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// Kubernetes converts Trivy's full cluster JSON into bounded native reports.
// Only inventory and finding fields are copied; raw manifests, env and secrets
// are deliberately absent from this input projection and the emitted report.
func Kubernetes(input io.Reader, cluster string, scannedAt time.Time, version string) ([]Report, error) {
	if cluster == "" || len(cluster) > 128 || strings.ContainsAny(cluster, "/\\\x00\n\r") {
		return nil, errors.New("cluster-id must be a nonempty label of at most 128 bytes")
	}
	b, err := io.ReadAll(io.LimitReader(input, (64<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 64<<20 {
		return nil, errors.New("Kubernetes report exceeds 64 MiB")
	}
	var raw struct {
		SchemaVersion int
		Resources     []struct {
			Namespace, Kind, Name, Error string
			Results                      []struct {
				Target, Type      string
				Packages          []struct{ Name, Version, Arch string }
				Vulnerabilities   []struct{ VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Title, Severity, PrimaryURL string }
				Misconfigurations []struct{ ID, Title, Severity, Status, PrimaryURL string }
			}
		}
	}
	if json.Unmarshal(b, &raw) != nil || raw.Resources == nil || len(raw.Resources) > 1024 {
		return nil, errors.New("expected a full Trivy Kubernetes JSON report with bounded Resources")
	}
	reports := map[string]*Report{}
	for _, resource := range raw.Resources {
		if resource.Kind == "" || resource.Name == "" || len(resource.Namespace) > 128 || len(resource.Kind) > 64 || len(resource.Name) > 253 {
			return nil, errors.New("invalid Kubernetes resource identity")
		}
		namespace := resource.Namespace
		if namespace == "" {
			namespace = "_cluster"
		}
		artifact := fmt.Sprintf("k8s://%s/%s/%s/%s", cluster, namespace, resource.Kind, resource.Name)
		if len(artifact) > 512 {
			return nil, errors.New("Kubernetes artifact identity exceeds limit")
		}
		report := reports[artifact]
		if report == nil {
			if len(reports) >= 256 {
				return nil, errors.New("Kubernetes scan exceeds 256 artifact capacity; no complete heartbeat will be sent")
			}
			report = &Report{Format: Format, Artifact: artifact, ArtifactType: "kubernetes_resource", ScannedAt: scannedAt, Source: "kiwidefender_trivy", ScannerVersion: version, Coverage: "partial", Inventory: []Package{}, Findings: []Finding{}, Tags: map[string]string{"cluster": cluster, "namespace": namespace, "kind": strings.ToLower(resource.Kind)}, Warnings: []string{"Cluster scan covers configured resource kinds across namespaces; node filesystem checks, inaccessible images and unsupported package ecosystems can be outside coverage"}}
			reports[artifact] = report
		}
		if resource.Error != "" {
			report.Coverage = "unavailable"
			report.Warnings = append(report.Warnings, "Trivy reported an incomplete resource scan; inspect the appliance job log")
		}
		for _, result := range resource.Results {
			if len(result.Target) > 512 || len(result.Type) > 32 {
				return nil, errors.New("Kubernetes result exceeds field limits")
			}
			for _, p := range result.Packages {
				if p.Name == "" || len(p.Name) > 256 || len(p.Version) > 256 || len(p.Arch) > 64 {
					return nil, errors.New("invalid Kubernetes package")
				}
				// Trivy can inventory Go main modules without an embedded version.
				if p.Version == "" {
					p.Version = "unknown"
					warning := "Trivy reported packages without versions; their installed versions are unknown"
					if !slices.Contains(report.Warnings, warning) {
						report.Warnings = append(report.Warnings, warning)
					}
				}
				report.Inventory = append(report.Inventory, Package{Name: p.Name, Version: p.Version, Architecture: p.Arch, Manager: result.Type, Target: result.Target})
			}
			for _, v := range result.Vulnerabilities {
				report.Findings = append(report.Findings, Finding{Advisory: v.VulnerabilityID, Package: v.PkgName, Installed: v.InstalledVersion, Fixed: v.FixedVersion, Severity: v.Severity, SeveritySource: "Trivy advisory database", Title: v.Title, URL: v.PrimaryURL, Target: result.Target})
			}
			for _, v := range result.Misconfigurations {
				if v.Status != "FAIL" {
					continue
				}
				report.Findings = append(report.Findings, Finding{Advisory: v.ID, Package: resource.Kind + "/" + resource.Name, Installed: "observed-configuration", Severity: v.Severity, SeveritySource: "Trivy configuration audit", Title: v.Title, URL: v.PrimaryURL, Target: result.Target})
			}
		}
		if len(report.Inventory) > 10000 || len(report.Findings) > 5000 || len(report.Warnings) > 32 {
			return nil, errors.New("Kubernetes resource report exceeds ingestion limits")
		}
		report.Packages = len(report.Inventory)
	}
	out := make([]Report, 0, len(reports))
	totalPackages, totalFindings := 0, 0
	for _, report := range reports {
		totalPackages += report.Packages
		totalFindings += len(report.Findings)
		out = append(out, *report)
	}
	if totalPackages > 100000 || totalFindings > 25000 {
		return nil, errors.New("Kubernetes report exceeds workspace inventory/finding capacity")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Artifact < out[j].Artifact })
	return out, nil
}
