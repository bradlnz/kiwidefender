// Package kubernetes implements a bounded, read-only Kubernetes connector.
package kubernetes

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/scanner"
)

// Only these fields survive decoding. Pod templates, arguments, environment,
// annotations, Secret data, event messages and scanner descriptions are omitted.
type object struct {
	Kind     string
	Metadata struct {
		Name, Namespace, UID, ResourceVersion string
		OwnerReferences                       []struct {
			Kind, Name, UID string
			Controller      bool
		}
		Labels map[string]string
	}
	Spec   struct{ NodeName string }
	Status struct {
		Phase, Reason                                                        string
		ContainerStatuses, InitContainerStatuses, EphemeralContainerStatuses []struct {
			Name, ContainerID, ImageID string
			Ready                      bool
			RestartCount               int64
		}
	}
	InvolvedObject struct{ Kind, Name, UID string }
	Reason         string
	Report         struct {
		UpdateTimestamp time.Time
		Scanner         struct{ Name, Vendor, Version string }
		Artifact        struct{ Digest string }
		Vulnerabilities []struct{ VulnerabilityID, Resource, InstalledVersion, FixedVersion, Severity, Title, PrimaryLink string }
		Checks          []struct {
			CheckID, Title, Severity string
			Success                  bool
		}
	}
}

func project(raw json.RawMessage, cluster, kind, namespace string, now time.Time) (scanner.Report, error) {
	var o object
	if len(raw) > 4<<20 || json.Unmarshal(raw, &o) != nil {
		return scanner.Report{}, errors.New("invalid or oversized Kubernetes object")
	}
	if o.Kind != "" && o.Kind != kind || namespace != "" && o.Metadata.Namespace != namespace {
		return scanner.Report{}, errors.New("Kubernetes identity outside requested scope")
	}
	m := o.Metadata
	if m.Namespace == "" {
		m.Namespace = "_cluster"
	}
	k := &model.Kubernetes{Cluster: cluster, Namespace: m.Namespace, Kind: kind, Name: m.Name, UID: m.UID, ResourceVersion: m.ResourceVersion, ObservedAt: now, Fresh: true, Node: o.Spec.NodeName, Phase: o.Status.Phase, Reason: o.Status.Reason}
	for _, owner := range m.OwnerReferences {
		if owner.Controller || len(m.OwnerReferences) == 1 {
			k.Owner = &model.KubernetesOwner{Kind: owner.Kind, Name: owner.Name, UID: owner.UID}
			break
		}
	}
	if kind == "Event" {
		k.Reason = o.Reason
		k.Owner = &model.KubernetesOwner{Kind: o.InvolvedObject.Kind, Name: o.InvolvedObject.Name, UID: o.InvolvedObject.UID}
	}
	statuses := append(o.Status.ContainerStatuses, o.Status.InitContainerStatuses...)
	statuses = append(statuses, o.Status.EphemeralContainerStatuses...)
	for _, c := range statuses {
		k.Containers = append(k.Containers, model.KubernetesContainer{Name: c.Name, RuntimeID: c.ContainerID, ImageDigest: model.ImageDigest(c.ImageID), Ready: c.Ready, Restarts: c.RestartCount})
	}
	r := scanner.Report{Format: scanner.Format, Artifact: k.Artifact(), ArtifactType: "kubernetes_resource", ScannedAt: now, Source: "kiwidefender_kubernetes", ScannerVersion: "1", Kubernetes: k, Coverage: "partial", Tags: map[string]string{"cluster": cluster, "namespace": m.Namespace, "kind": strings.ToLower(kind)}, Findings: []scanner.Finding{}}
	if kind == "VulnerabilityReport" || kind == "ConfigAuditReport" {
		p := o.Report
		k.Report = &model.KubernetesReport{Scanner: p.Scanner.Name, Version: p.Scanner.Version, Container: m.Labels["trivy-operator.container.name"], ImageDigest: model.ImageDigest(p.Artifact.Digest), UpdatedAt: p.UpdateTimestamp, ImportedAt: now, State: "unmatched"}
		if len(p.Vulnerabilities) > 5000 || len(p.Checks) > 5000 {
			return r, errors.New("Kubernetes report exceeds finding capacity")
		}
		for _, v := range p.Vulnerabilities {
			if v.VulnerabilityID == "" || len(v.VulnerabilityID) > 128 || v.Resource == "" || len(v.Resource) > 256 || len(v.InstalledVersion) > 256 || len(v.FixedVersion) > 256 {
				return r, errors.New("invalid vulnerability fields")
			}
			r.Findings = append(r.Findings, scanner.Finding{Advisory: v.VulnerabilityID, Package: v.Resource, Installed: v.InstalledVersion, Fixed: v.FixedVersion, Severity: v.Severity, SeveritySource: "Trivy Operator image vulnerability", Title: bounded(v.Title, 512), URL: bounded(v.PrimaryLink, 1024), Target: "image/" + k.Report.Container + "/" + k.Report.ImageDigest})
		}
		for _, c := range p.Checks {
			if c.Success {
				continue
			}
			if c.CheckID == "" || len(c.CheckID) > 128 {
				return r, errors.New("invalid configuration check")
			}
			r.Findings = append(r.Findings, scanner.Finding{Advisory: c.CheckID, Package: "Kubernetes configuration", Installed: "observed-configuration", Severity: c.Severity, SeveritySource: "Trivy Operator configuration audit", Title: bounded(c.Title, 512), Target: "configuration/" + k.UID})
		}
	}
	return r, k.Validate(now)
}

func bounded(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return string([]rune(s)[:min(len([]rune(s)), n/4)])
}

// Reports links only within the same cluster/namespace and immutable owner chain.
// Findings remain attached to the CRD UID, never an image tag or reused pod name.
func Reports(records []scanner.Report, now time.Time, maxAge time.Duration) []scanner.Report {
	byUID := map[string]*model.Kubernetes{}
	for _, r := range records {
		k := r.Kubernetes
		byUID[k.Namespace+"/"+k.UID] = k
	}
	for i := range records {
		r := &records[i]
		k := r.Kubernetes
		r.ScannedAt = now
		r.Warnings = nil
		if !k.Fresh {
			r.Warnings = append(r.Warnings, "Kubernetes API coverage is incomplete; retained metadata may be stale")
		}
		if p := k.Report; p != nil {
			p.State = "unmatched"
			ownerPresent := k.Owner != nil && byUID[k.Namespace+"/"+k.Owner.UID] != nil
			if k.Kind == "ConfigAuditReport" && ownerPresent {
				p.State = "current"
			}
			if k.Kind == "VulnerabilityReport" && ownerPresent && p.ImageDigest != "" {
				for _, candidate := range byUID {
					if candidate.Kind != "Pod" || candidate.Namespace != k.Namespace || !candidate.Fresh || !descendant(candidate, k.Owner.UID, byUID) {
						continue
					}
					for _, c := range candidate.Containers {
						if c.Name == p.Container && c.ImageDigest == p.ImageDigest {
							p.State = "current"
						}
					}
				}
			}
			if k.Kind == "VulnerabilityReport" && p.ImageDigest == "" {
				p.State = "missing-digest"
			}
			if p.UpdatedAt.IsZero() {
				p.State = "unknown-time"
			} else if now.Sub(p.UpdatedAt) > maxAge || !k.Fresh {
				p.State = "stale"
			}
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s evidence: %s; imported scanner findings are not runtime observations", k.Kind, p.State))
		} else {
			r.Warnings = append(r.Warnings, "Metadata only; scanner absence or zero imported findings does not mean this workload is vulnerability-free")
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Artifact < records[j].Artifact })
	return records
}

func descendant(k *model.Kubernetes, uid string, objects map[string]*model.Kubernetes) bool {
	for hops := 0; k != nil && hops < 16; hops++ {
		if k.UID == uid {
			return true
		}
		if k.Owner == nil {
			return false
		}
		k = objects[k.Namespace+"/"+k.Owner.UID]
	}
	return false
}
