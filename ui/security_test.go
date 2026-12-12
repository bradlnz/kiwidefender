package main

import "testing"

func TestSecurityOverviewUsesReportedCounts(t *testing.T) {
	c := &Root{Data: Object{
		"summary":    map[string]any{"open": float64(10), "HIGH": float64(4), "CRITICAL": float64(2)},
		"security":   map[string]any{"total": float64(31)},
		"appliances": []any{map[string]any{"id": "fresh", "stale": false}, map[string]any{"id": "old", "stale": true}},
	}}
	c.overview()
	if c.Stats[0][1] != "6" || c.Stats[1][1] != "10" || c.Stats[2][1] != "31" || c.Stats[3][1] != "1 / 2" {
		t.Fatal("dashboard misrepresented evidence counts", c.Stats)
	}
	gauge := (&Overview{App: c}).Risk("HIGH")
	if gauge.Value != 4 || gauge.Max != 10 {
		t.Fatal("severity distribution used truncated finding list", gauge)
	}
}

func TestSecurityIndicatorRowsAndDetails(t *testing.T) {
	item := map[string]any{"kind": "security.indicator", "appliance_id": "edge-a", "data": map[string]any{"category": "http.probe", "severity": "HIGH", "rule": "path_traversal", "source": "kubernetes.ingress"}}
	c := &Root{}
	for _, compact := range []bool{false, true} {
		p := c.indicatorPanel(Object{"items": []any{item}}, compact)
		if len(p.Rows) != 1 || len(p.Rows[0]) != len(p.Headers) || p.Rows[0][0].Text != "HIGH" || p.Rows[0][len(p.Rows[0])-1].Action == nil {
			t.Fatal("indicator lost severity or investigation action", p)
		}
	}
	c.showRecord(Object(item))
	if c.Modal.Title != "http.probe" || c.Modal.Explanation == "" {
		t.Fatal("missing indicator context")
	}
	if !c.Modal.RequestTabs || c.Modal.RequestTab != "overview" || c.Modal.RequestCaptured("body") || c.Modal.RequestStatus("headers") == "" {
		t.Fatal("missing request tabs or fabricated request evidence")
	}
	found := false
	for _, field := range c.Modal.Fields {
		if field[0] == "Severity source" && field[1] == "Detection rule" {
			found = true
		}
	}
	if !found {
		t.Fatal("severity provenance missing")
	}
}
