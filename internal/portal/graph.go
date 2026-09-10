package portal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
)

type GraphNode struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Label    string            `json:"label"`
	Severity string            `json:"severity,omitempty"`
	Status   string            `json:"status,omitempty"`
	Detail   map[string]string `json:"detail,omitempty"`
}
type GraphEdge struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Evidence string `json:"evidence"`
}
type FindingGraph struct {
	Nodes    []GraphNode `json:"nodes"`
	Edges    []GraphEdge `json:"edges"`
	Findings int         `json:"findings"`
}

func graphID(kind string, parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return kind + ":" + hex.EncodeToString(h.Sum(nil)[:16])
}

// FindingGraph links scanner evidence only. A shared name alone is not proof that
// packages from different ecosystems, versions or unidentified managers are equal.
func (s *Store) FindingGraph(ctx context.Context) (FindingGraph, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	graph := FindingGraph{Nodes: []GraphNode{{ID: "fleet", Kind: "fleet", Label: "Your fleet"}}, Edges: []GraphEdge{}}
	nodes := map[string]bool{"fleet": true}
	edges := map[[2]string]bool{}
	add := func(n GraphNode) {
		if !nodes[n.ID] {
			nodes[n.ID] = true
			graph.Nodes = append(graph.Nodes, n)
		}
	}
	link := func(a, b, evidence string) {
		key := [2]string{a, b}
		if !edges[key] {
			edges[key] = true
			graph.Edges = append(graph.Edges, GraphEdge{a, b, evidence})
		}
	}
	for _, scan := range s.data.Scans {
		if err := ctx.Err(); err != nil {
			return FindingGraph{}, err
		}
		appliance := graphID("appliance", scan.ApplianceID)
		add(GraphNode{ID: appliance, Kind: "appliance", Label: scan.ApplianceID})
		link("fleet", appliance, "Reported appliance identity")
		artifact := graphID("artifact", scan.ApplianceID, scan.ArtifactType, scan.Artifact)
		add(GraphNode{ID: artifact, Kind: "artifact", Label: scan.Artifact, Detail: map[string]string{"Appliance": scan.ApplianceID, "Type": scan.ArtifactType, "Coverage": scan.Coverage, "Scanned": scan.ScannedAt.String()}})
		link(appliance, artifact, "Artifact reported by this appliance")
		ecosystems := map[[2]string]string{}
		for _, pkg := range scan.Inventory {
			key := [2]string{pkg.Name, pkg.Version}
			if existing, ok := ecosystems[key]; ok && existing != pkg.Ecosystem {
				ecosystems[key] = ""
			} else if !ok {
				ecosystems[key] = pkg.Ecosystem
			}
		}
		for _, f := range scan.Findings {
			graph.Findings++
			dependency := artifact
			if f.Package != "" {
				kind, scope, label := "dependency", ecosystems[[2]string{f.Package, f.Installed}], f.Package+" "+f.Installed
				if scope == "" {
					scope = artifact
				}
				if f.Installed == "working-tree" {
					kind, scope, label = "source", artifact, f.Target
				}
				dependency = graphID(kind, scope, f.Package, f.Installed)
				if kind == "source" {
					dependency = graphID(kind, scope, f.Target)
				}
				add(GraphNode{ID: dependency, Kind: kind, Label: label, Detail: map[string]string{"Package": f.Package, "Installed": f.Installed, "Ecosystem": ecosystems[[2]string{f.Package, f.Installed}]}})
				link(artifact, dependency, "Dependency or source location reported in this scan")
			}
			status := f.Status
			if triage, ok := s.data.Triage[f.ID]; ok {
				status = triage
			}
			finding := graphID("finding", scan.ID, f.ID)
			add(GraphNode{ID: finding, Kind: "finding", Label: f.Advisory, Severity: f.Severity, Status: status, Detail: map[string]string{"Finding ID": f.ID, "Title": f.Title, "Appliance": scan.ApplianceID, "Artifact": scan.Artifact, "Package": f.Package, "Installed": f.Installed, "Fix": f.Fixed, "Target": f.Target, "Category": f.Category}})
			link(dependency, finding, "Scanner-reported finding, not confirmed exploitability")
		}
	}
	sort.Slice(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].ID < graph.Nodes[j].ID })
	return graph, nil
}
