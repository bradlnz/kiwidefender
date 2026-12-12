package main

import (
	"fmt"
	"strings"
)

func (c *Root) sqlPanel(o Object) *PanelData {
	p := panel("SQL call analysis", fmt.Sprintf("%d reported query groups; showing up to 50 by total observed duration. Uses the selected time range and appliance.", int(o.Number("sql_group_count"))), "Operation / database", "Service / appliance", "Calls", "P95", "Errors", "Review signals", "Details")
	for _, group := range o.List("sql_groups") {
		var signals []string
		for _, value := range list(group["signals"]) {
			signals = append(signals, fmt.Sprint(value))
		}
		p.Rows = append(p.Rows, []Cell{lines(fallback(group.Text("operation"), "Operation not reported"), group.Text("system")+" · "+fallback(group.Text("database"), "Database not reported")), lines(group.Text("service"), group.Text("appliance_id")), text(group["calls"]), text(metric(group, "p95_ms", " ms")), text(group["errors"]), text(fallback(strings.Join(signals, " · "), "No threshold flags")), inspect("Analyze SQL", func() { c.showSQL(group) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No supported SQL database spans in this range"
		p.Hint = "Export database client spans with db.system.name (or db.system), operation metadata and redacted query text."
	}
	return p
}

func (c *Root) showSQL(g Object) {
	m := &ModalData{Label: "SQL call analysis", Title: "SQL call analysis", Description: "Review signals from received telemetry, not proof of SQL injection, data theft or an unsafe query. Query text is not executed or sent to an AI provider."}
	m.Fields = [][2]string{{"Service", g.Text("service")}, {"Appliance", g.Text("appliance_id")}, {"Database system", g.Text("system")}, {"Database", fallback(g.Text("database"), "Not reported")}, {"Reported operation", fallback(g.Text("operation"), "Not reported")}, {"Received calls", g.Text("calls")}, {"P50", metric(g, "p50_ms", " ms")}, {"P95", metric(g, "p95_ms", " ms")}, {"Total observed duration", metric(g, "total_ms", " ms")}, {"Slow calls (≥1 s)", g.Text("slow_calls")}, {"Reported errors", g.Text("errors")}, {"Maximum returned rows", fallback(g.Text("max_rows"), "Not reported")}, {"Calls reporting row counts", g.Text("row_samples")}}
	p := panel("Review signals", "Fixed investigation thresholds, not a learned baseline. Legitimate workloads can trigger these signals.")
	for _, signal := range list(g["signals"]) {
		p.Lines = append(p.Lines, fmt.Sprint(signal))
	}
	if len(p.Lines) == 0 {
		p.Lines = []string{"No threshold flags in received evidence. This does not establish safety or complete coverage."}
	}
	p.Lines = append(p.Lines, "Repeated calls can suggest N+1 behavior but do not establish its cause. Total duration sums calls and may include overlapping work.")
	q := panel("Database query", "Grouped by exact retained query text, service, appliance, database and reported operation. Exporters must redact literals and credentials before export.")
	q.Code = g.Text("query")
	if q.Code == "" {
		q.Empty = "Query text not captured"
	} else if g.Bool("query_truncated") {
		q.Lines = []string{"Query text is truncated or at the capture limit. Distinct statements may share this prefix; repeated-query analysis is unavailable."}
	} else {
		q.Lines = []string{fmt.Sprintf("Most repeats in one received trace: %.0f. Exporter-side truncation cannot be detected.", g.Number("max_per_trace"))}
	}
	trace := panel("Trace evidence", "Open the latest received trace in this group for its SQL spans and linked exceptions.", "Trace", "Details")
	trace.Rows = [][]Cell{{text(g.Text("trace_id")), inspect("Open latest trace", func() { c.ShowTrace(Object{"trace_id": g["trace_id"], "appliance_id": g["appliance_id"]}) })}}
	m.Panels = []*PanelData{p, q, trace}
	c.Modal = m
}
