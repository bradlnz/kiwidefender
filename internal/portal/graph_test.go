package portal

import (
	"context"
	"github.com/bradlnz/kiwidefender/internal/scanner"
	"testing"
)

func TestFindingGraphEvidenceAndIdentity(t *testing.T) {
	s := testStore(t)
	for _, id := range []string{"one", "two", "unknown"} {
		ecosystem := "npm"
		if id == "unknown" {
			ecosystem = ""
		}
		s.data.Scans = append(s.data.Scans, Scan{ID: id, ApplianceID: id, Artifact: "same-project", ArtifactType: "repository", Inventory: []scanner.Package{{Name: "shared", Version: "1.0", Ecosystem: ecosystem}}, Findings: []Finding{{ID: id, Advisory: "TEST-CVE", Package: "shared", Installed: "1.0", Severity: "HIGH", Status: "open"}}})
	}
	s.data.Triage["two"] = "resolved"
	graph, err := s.FindingGraph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes := map[string]GraphNode{}
	deps, findings := 0, 0
	resolved := false
	for _, n := range graph.Nodes {
		if _, ok := nodes[n.ID]; ok {
			t.Fatal("duplicate node")
		}
		nodes[n.ID] = n
		if n.Kind == "dependency" {
			deps++
		}
		if n.Kind == "finding" {
			findings++
			resolved = resolved || n.Status == "resolved"
		}
	}
	if deps != 2 || findings != 3 || graph.Findings != 3 || !resolved {
		t.Fatalf("incorrect joins/counts/triage: %+v", graph)
	}
	parents := map[string]int{}
	for _, edge := range graph.Edges {
		if nodes[edge.Source].ID == "" || nodes[edge.Target].ID == "" || edge.Evidence == "" {
			t.Fatal("edge without nodes or evidence")
		}
		if nodes[edge.Target].Kind == "dependency" {
			parents[edge.Target]++
		}
	}
	shared := graphID("dependency", "npm", "shared", "1.0")
	if parents[shared] != 2 {
		t.Fatal("known shared dependency was not linked across appliances")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = s.FindingGraph(ctx); err == nil {
		t.Fatal("cancelled graph was built")
	}
}
