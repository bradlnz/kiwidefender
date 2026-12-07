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
	if len(roots) != 4 || !roots[0].Expanded || !roots[0].Children[0].Expanded {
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
}

func TestTraceWaterfallTimingLayersAndExceptions(t *testing.T) {
	spans := []Object{
		{"span_id": "db", "parent_span_id": "function", "started_at": "2026-10-13T00:00:00.05Z", "ended_at": "2026-10-13T00:00:00.075Z", "otel_attributes": map[string]any{"db.query.text": "SELECT ?"}, "exception_count": float64(1)},
		{"span_id": "browser", "started_at": "2026-10-13T00:00:00Z", "ended_at": "2026-10-13T00:00:00.1Z", "otel_attributes": map[string]any{"kiwidefender.layer": "frontend"}},
		{"span_id": "function", "parent_span_id": "server", "started_at": "2026-10-13T00:00:00.02Z", "ended_at": "2026-10-13T00:00:00.08Z"},
		{"span_id": "server", "parent_span_id": "browser", "span_kind": "server", "started_at": "2026-10-13T00:00:00.01Z", "ended_at": "2026-10-13T00:00:00.09Z"},
	}
	roots := traceTree(spans, func(Object) {})
	if len(roots) != 1 || roots[0].Layer != "Frontend" {
		t.Fatal(roots)
	}
	server := roots[0].Children[0]
	function := server.Children[0]
	db := function.Children[0]
	if server.Layer != "Backend" || function.Layer != "Function" || db.Layer != "Database" || db.Exceptions != 1 {
		t.Fatal("lost layer or exception")
	}
	if db.Offset != 500 || db.Width != 250 || db.Timing != "+50.0 ms · 25.0 ms" {
		t.Fatal(db.Offset, db.Width, db.Timing)
	}
	if roots[0].Offset != 0 || roots[0].Width != 1000 {
		t.Fatal(roots[0].Offset, roots[0].Width)
	}
}

func TestKubernetesNavigation(t *testing.T) {
	for _, nav := range navigation {
		if nav.ID == "kubernetes" && nav.Label == "Kubernetes" && !nav.Admin {
			return
		}
	}
	t.Fatal("Kubernetes view is missing from navigation")
}
