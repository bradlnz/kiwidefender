package main

import "testing"

func TestTraceTreeParentsOrphansAndCycles(t *testing.T) {
	spans := []Object{
		{"span_id": "request", "name": "GET /products"},
		{"span_id": "controller", "parent_span_id": "request"},
		{"span_id": "query", "parent_span_id": "controller", "otel_attributes": map[string]any{"db.query.text": "SELECT ?"}},
		{"span_id": "orphan", "parent_span_id": "expired"},
		{"span_id": "cycle-a", "parent_span_id": "cycle-b"},
		{"span_id": "cycle-b", "parent_span_id": "cycle-a"},
		{"span_id": "request"},
	}
	selected := ""
	roots := traceTree(spans, func(span Object) { selected = span.Text("span_id") })
	if len(roots) != 4 || !roots[0].Expanded || roots[0].Children[0].Expanded {
		t.Fatal("incorrect roots or initial expansion")
	}
	query := roots[0].Children[0].Children[0]
	query.Inspect()
	if selected != "query" || query.Span.Obj("otel_attributes").Text("db.query.text") != "SELECT ?" {
		t.Fatal("query drill-down lost details")
	}
	if roots[1].Note != "Parent span not retained" || roots[2].Note != "Invalid parent cycle" {
		t.Fatal("missing or malformed parents not marked")
	}
	for _, nav := range navigation {
		if nav.ID == "kubernetes" {
			t.Fatal("Kubernetes still in navigation")
		}
	}
}
