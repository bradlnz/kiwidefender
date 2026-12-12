package main

import (
	"fmt"
	"sort"
	"strings"
)

func (c *Root) overview() {
	c.Title = "Security overview"
	c.Description = "Prioritize threats, investigate evidence, and understand the systems at risk."
	open := c.Data.List("findings")
	summary := c.Data.Obj("summary")
	critical, high := int(summary.Number("CRITICAL")), int(summary.Number("HIGH"))
	t := c.Data.Obj("telemetry")
	connected := 0
	for _, appliance := range c.Data.List("appliances") {
		if !appliance.Bool("stale") {
			connected++
		}
	}
	c.Stats = [][3]string{{"PRIORITY VULNERABILITIES", fmt.Sprint(critical + high), "Critical + high · unresolved"}, {"OPEN VULNERABILITIES", fmt.Sprint(summary.Number("open")), "Open or investigating"}, {"SECURITY INDICATORS", fmt.Sprint(c.Data.Obj("security").Number("total")), "Retained evidence · not confirmed attacks"}, {"REPORTING APPLIANCES", fmt.Sprintf("%d / %d", connected, len(c.Data.List("appliances"))), "Heartbeat within five minutes"}}
	p := panel("Priority vulnerabilities", "Scanner severity · highest priority first", "Advisory / package", "Severity", "Action")
	p.Rows = c.findingRows(open[:min(5, len(open))], true)
	if len(open) == 0 {
		p.Empty = "No open findings in current scans"
		p.Hint = "This only covers the artifacts and package ecosystems listed by the scanner. It is not a whole-system all-clear."
	}
	health := panel("Collection coverage", "Collection health is separate from enforcement coverage.")
	health.Fields = [][2]string{{"Event source", labelBool(t.Bool("source_available"), "Readable", "Not available")}, {"Latest event", stamp(t.Text("last_event_at"))}, {"Indexed artifacts", fmt.Sprint(int(summary.Number("scans")))}, {"Portal storage", labelBool(c.Data.Bool("storage_healthy"), "Healthy", "Unavailable")}, {"Invalid / unreadable records", t.Text("read_errors")}, {"Recent-view limit reached", labelBool(t.Bool("truncated"), "Yes — history may be incomplete", "No")}}
	health.Lines = []string{"The portal reads collector telemetry and the central scan index; it has no Docker socket or process-execution access."}
	activity := c.indicatorPanel(c.Data.Obj("security"), true)
	activity.Title = "Latest threat indicators"
	c.Panels = []*PanelData{activity, p, health}
}
func (c *Root) findings() {
	c.Title = "Evidence before assumptions."
	c.Description = "Search vulnerabilities by appliance, tag, package, artifact, or advisory."
	if c.Result != nil {
		var a []Object
		for _, item := range c.Result.List("items") {
			a = append(a, item.Obj("data"))
		}
		p := c.findingsPanel("Indexed vulnerabilities", nil)
		p.Rows = c.findingRows(a, false)
		p.Empty = ""
		p.Description = fmt.Sprintf("%.0f matching findings · Resolved is an operator decision, not proof of remediation", c.Result.Number("total"))
		if len(a) == 0 {
			p.Empty = "No matching findings"
		}
		c.paginate(p, int(c.Result.Number("total")))
		c.Panels = append(c.Panels, p)
	}
	p := panel("Automatic scan coverage", "Latest scanner result per appliance and artifact.", "Appliance / artifact", "Scanned", "Packages", "Coverage")
	for _, s := range c.Data.List("scans") {
		p.Rows = append(p.Rows, []Cell{deviceCell(s, s.Text("artifact"), s.Text("appliance_id")), text(stamp(s.Text("scanned_at"))), text(s["packages"]), text(s.Text("coverage"))})
		for _, w := range list(s["warnings"]) {
			p.Lines = append(p.Lines, s.Text("artifact")+": "+fmt.Sprint(w))
		}
	}
	c.Panels = append(c.Panels, p)
}
func (c *Root) fleet() {
	c.Title = "Search your fleet."
	c.Description = "Packages, scan history, processes, containers and agent calls from connected appliances."
	p := panel("Appliances", "No heartbeat for five minutes means an appliance is stale.", "Appliance", "Tags", "Last received", "Status")
	for _, a := range c.Data.List("appliances") {
		status := "CONNECTED"
		if a.Bool("stale") {
			status = "STALE"
		}
		p.Rows = append(p.Rows, []Cell{deviceCell(a, a.Text("id"), ""), text(tags(a.Obj("tags"))), text(stamp(a.Text("last_seen"))), badge(status)})
	}
	if len(p.Rows) == 0 {
		p.Empty = "Waiting for appliances"
	}
	c.Panels = append(c.Panels, p)
	if c.Result == nil {
		return
	}
	p = panel("Fleet records", fmt.Sprintf("%.0f matches · runtime and history retained for seven days, within storage limits", c.Result.Number("total")), "Type", "Appliance", "Record", "Tags", "Observed", "Details")
	for _, item := range c.Result.List("items") {
		r := item.Obj("data")
		title := ""
		if pkg := r.Obj("package"); len(pkg) > 0 {
			title = pkg.Text("name") + " " + pkg.Text("version")
		}
		for _, key := range []string{"name", "artifact", "advisory", "operation", "key"} {
			if title == "" {
				title = r.Text(key)
			}
		}
		p.Rows = append(p.Rows, []Cell{text(item.Text("kind")), text(item.Text("appliance_id")), lines(fallback(title, item.Text("kind")), r.Text("target")), text(tags(item.Obj("tags"))), text(stamp(item.Text("observed_at"))), inspect("Inspect", func() { c.ShowRecord(item) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching records"
		p.Hint = "Adjust the record type, appliance, tag or search terms."
	}
	c.paginate(p, int(c.Result.Number("total")))
	c.Panels = append(c.Panels, p)
}
func (c *Root) inventory() {
	if c.View == "kubernetes" {
		c.cluster()
		return
	}
	if c.View == "code" {
		c.codeAnalysis()
		return
	}
	c.Title = "Track OS security patches."
	c.Description = "Available repository updates, installed versions and advisory-reported fixes from Linux host scans. Updates are never installed automatically."
	scans, findings := c.Data.List("scans"), c.Data.List("findings")
	title := "Host patch status"
	p := panel(title, "Coverage and scan age apply to every result.", "Resource / appliance", "Packages", "Coverage", "Last scan", "Inventory")
	start := min(c.ResourcePage*25, len(scans))
	for _, s := range scans[start:min(start+25, len(scans))] {
		p.Rows = append(p.Rows, []Cell{deviceCell(s, s.Text("artifact"), s.Text("appliance_id")), text(s["packages"]), badge(strings.ToUpper(s.Text("coverage"))), text(stamp(s.Text("scanned_at"))), inspect("Load packages", func() { c.SelectPackageScan(s) })})
		for _, w := range list(s["warnings"]) {
			p.Lines = append(p.Lines, s.Text("artifact")+": "+fmt.Sprint(w))
		}
	}
	p.Total, p.Offset, p.Limit = len(scans), start, 25
	p.Previous = func() { c.ResourcePage--; c.Rebuild() }
	p.Next = func() { c.ResourcePage++; c.Rebuild() }
	if len(scans) == 0 {
		p.Empty = "No scans received"
		p.Hint = "Connect an appliance and check its scan coverage."
	}
	c.Panels = append(c.Panels, p)
	c.Notices = append(c.Notices, "A reported fix may not be available in the host's configured repositories. Missing coverage or zero findings does not mean the OS is fully patched. Manual triage does not clear a scanner-reported patch.")
	updates := panel("Available OS package updates", "Host package-manager updates include security and non-security changes.", "Appliance / host", "Package", "Manager", "Installed", "Available", "Details")
	var rows [][]Cell
	for _, s := range scans {
		u := s.Obj("updates")
		updates.Lines = append(updates.Lines, s.Text("appliance_id")+" · "+fallback(u.Text("source"), "Update check not reported")+" · "+stamp(u.Text("checked_at"))+" "+u.Text("warning"))
		for _, pkg := range u.List("packages") {
			rows = append(rows, []Cell{deviceCell(s, s.Text("artifact"), s.Text("appliance_id")), text(pkg.Text("name")), text(pkg.Text("manager")), text(pkg.Text("installed")), text(pkg.Text("available")), inspect("Inspect package", func() {
				c.ShowPackage(s, Object{"name": pkg["name"], "version": pkg["installed"], "manager": pkg["manager"]}, true)
			})})
		}
	}
	updates.Rows = rows[min(c.Page*25, len(rows)):min((c.Page+1)*25, len(rows))]
	if len(rows) == 0 {
		updates.Empty = "No available updates reported"
		updates.Hint = "Check update-query status and coverage before treating hosts as up to date."
	}
	c.paginate(updates, len(rows))
	var fixes []Object
	for _, f := range findings {
		if f.Text("fixed") != "" {
			fixes = append(fixes, f)
		}
	}
	c.Panels = append(c.Panels, updates, c.findingsPanel("Known security fixes", fixes))
	history := panel("Observed package changes", "Latest 25 observed version changes. These may include upgrades or downgrades.", "Appliance", "Package", "Manager", "Previous", "Current", "Observed")
	for _, i := range c.Result.List("items") {
		r := i.Obj("data")
		history.Rows = append(history.Rows, []Cell{text(i.Text("appliance_id")), text(r.Text("name")), text(r.Text("manager")), text(r.Text("before")), text(r.Text("after")), text(stamp(i.Text("observed_at")))})
	}
	if len(history.Rows) == 0 {
		history.Empty = "No version changes observed yet"
	}
	c.Panels = append(c.Panels, history)
}
func (c *Root) integrations() {
	c.Title = "Connect clients and telemetry."
	c.Description = "Receive telemetry from deployed applications, SDKs and collectors. Connect investigation clients with OAuth MCP."
	endpoint := c.Data.Obj("integrations").Text("mcp_url")
	p := panel("MCP not configured", "Choose an HTTPS endpoint and configure an OAuth provider before connecting clients.")
	if endpoint != "" {
		p.Title = "MCP configured"
		p.Description = "Your endpoint: " + endpoint
	}
	p.Lines = []string{"An administrator configures the provider and maps your identity to a KiwiDefender account. See docs/mcp.md and docs/ai-integrations.md in your private checkout."}
	otel := panel("OpenTelemetry", "Receive application spans, security outcomes and exceptions from instrumentation or an OpenTelemetry Collector.")
	otel.Lines = []string{"OTLP/HTTP accepts JSON or Protobuf, with optional gzip. Configure an appliance bearer token and trust the portal CA on the exporting host.", "Incoming-call volume counts server spans. Exception details load stack traces on demand. Collector setup and collection limits: docs/opentelemetry.md."}
	otel.Code = "POST /v1/traces\nPOST /v1/logs\nAuthorization: Bearer YOUR_APPLIANCE_TOKEN"
	c.Panels = []*PanelData{otel, p}
	if endpoint != "" {
		safe := "'" + strings.ReplaceAll(endpoint, "'", "'\"'\"'") + "'"
		codex := panel("Codex", "Use your registered OAuth client ID, then complete sign-in in the client.")
		codex.Code = "codex mcp add kiwidefender --url " + safe + " --oauth-client-id YOUR_CLIENT_ID --oauth-resource " + safe + "\ncodex mcp login kiwidefender --scopes kiwidefender:read"
		claude := panel("Claude Code", "Complete OAuth sign-in through /mcp.")
		claude.Code = "claude mcp add --transport http --scope user --client-id YOUR_CLIENT_ID --callback-port 8765 kiwidefender " + safe
		c.Panels = append(c.Panels, codex, claude)
	}
	c.Notices = append(c.Notices, "MCP tools provide read-only investigation access.")
}
func (c *Root) audit() {
	c.Title = "A record of your changes."
	c.Description = "The latest 500 local administrative operations. This is not a tamper-evident security audit."
	p := panel("Recent administration", "Provider changes, scan updates, triage and outbound AI intent", "Time", "Action", "Object")
	entries := c.Data.List("audit")
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	for _, x := range c.slice(entries) {
		p.Rows = append(p.Rows, []Cell{text(stamp(x.Text("at"))), text(x.Text("action")), text(x.Text("object"))})
	}
	if len(entries) == 0 {
		p.Empty = "No administrative changes yet"
	}
	c.paginate(p, len(entries))
	c.Panels = append(c.Panels, p)
}
func (c *Root) callPanel(calls []Object) *PanelData {
	p := panel("Recent agent calls", "Explicitly instrumented activity — not intercepted prompts", "Operation / tool", "Agent / model", "Status", "Duration", "Process correlation", "Completed", "Details")
	for _, x := range calls {
		correlation := "Unmatched"
		if x.Text("matched_process") != "" {
			correlation = "Matched (self-reported)"
		}
		p.Rows = append(p.Rows, []Cell{lines(x.Text("operation"), fallback(x.Text("tool"), x.Text("name"))), lines(fallback(x.Text("agent"), x.Text("provider")), x.Text("model")), badge(x.Text("status")), text(fmt.Sprintf("%.1f ms", x.Number("duration_ns")/1e6)), text(correlation), text(stamp(x.Text("ended_at"))), inspect("Inspect", func() { c.ShowRuntime("calls", x) })})
	}
	if len(calls) == 0 {
		p.Empty = "No agent calls received"
		p.Hint = "Connect your agent application's telemetry to KiwiDefender. Process monitoring alone does not report model or tool calls."
	}
	return p
}
func (c *Root) runtime() {
	kind := c.View
	c.Title = map[string]string{"processes": "Processes", "containers": "Containers", "calls": "Instrumented calls"}[kind]
	c.Description = map[string]string{"processes": "Recently observed host processes. Entries expire after two minutes without a sample.", "containers": "Container inventory and counters from the collector. The portal has no Docker control privileges.", "calls": "Recent instrumented calls from the collector and stored fleet history. Identity is self-reported, not attested."}[kind]
	t := c.Data.Obj("telemetry")
	if !c.Fresh() {
		c.Notices = append(c.Notices, "Telemetry is unavailable or stale. Check exporter delivery, ingestion credentials and collection health.")
	}
	if t.Bool("truncated") {
		c.Notices = append(c.Notices, "This is a bounded recent view, not a complete historical inventory. Rotation, capacity limits, or startup tailing can omit earlier records.")
	}
	a := t.List(kind)
	add := func(title, description, key string, scale float64, format func(float64) string) {
		entries := append([]Object{}, a...)
		if kind == "containers" {
			entries = nil
			for _, x := range a {
				if x.Bool("stats_available") {
					entries = append(entries, x)
				}
			}
		} else {
			entries = nil
			for _, x := range a {
				if x[key] != nil {
					entries = append(entries, x)
				}
			}
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Number(key) > entries[j].Number(key) })
		entries = entries[:min(8, len(entries))]
		p := panel(title, description)
		for _, x := range entries {
			scale = max(scale, x.Number(key))
		}
		for _, x := range entries {
			name := x.Text("name")
			if kind == "processes" {
				name += " · PID " + x.Text("pid")
			}
			if kind == "calls" {
				name = fallback(x.Text("tool"), fallback(name, x.Text("operation")))
			}
			p.Gauges = append(p.Gauges, GaugeData{Label: name, Text: format(x.Number(key)), Value: x.Number(key), Max: scale, Action: func() { c.ShowRuntime(kind, x) }})
		}
		if len(entries) == 0 {
			p.Empty = "No measurements yet"
		}
		c.Panels = append(c.Panels, p)
	}
	switch kind {
	case "processes":
		add("Process CPU", "Highest observed usage · 100% represents one CPU core · select a process for details.", "cpu_percent", 100, func(n float64) string { return fmt.Sprintf("%.1f%%", n) })
		add("Process memory", "Largest resident sets in the recent window · bars share a scale.", "rss_bytes", 1, byteSize)
	case "containers":
		add("Container memory", "Observed memory consumption · select a container to inspect its memory limit.", "memory_bytes", 1, byteSize)
		add("Container processes", "Observed PID counts in the recent window.", "pids", 1, func(n float64) string { return fmt.Sprintf("%.0f PIDs", n) })
	case "calls":
		add("Agent-call latency", "Longest observed calls in the recent window.", "duration_ns", 1, func(n float64) string { return fmt.Sprintf("%.1f ms", n/1e6) })
		p := panel("Call outcomes", fmt.Sprintf("%d calls in the recent window", len(a)))
		counts := map[string]int{}
		for _, x := range a {
			counts[x.Text("status")]++
		}
		keys := make([]string, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p.Gauges = append(p.Gauges, GaugeData{Label: k, Text: fmt.Sprintf("%d / %d", counts[k], len(a)), Value: float64(counts[k]), Max: float64(len(a))})
		}
		c.Panels = append(c.Panels, p)
	}
	var p *PanelData
	switch kind {
	case "calls":
		p = c.callPanel(c.slice(a))
	case "processes":
		p = panel("Recent processes", fmt.Sprintf("%d available in this portal window", len(a)), "PID / parent", "Process", "CPU", "Resident memory", "Threads", "Container", "Details")
		for _, x := range c.slice(a) {
			cpu := "—"
			if x["cpu_percent"] != nil {
				cpu = fmt.Sprintf("%.1f%%", x.Number("cpu_percent"))
			}
			p.Rows = append(p.Rows, []Cell{lines(x.Text("pid"), "Parent "+x.Text("ppid")), lines(x.Text("name"), x.Text("state")), text(cpu), text(byteSize(x.Number("rss_bytes"))), text(x["threads"]), text(fallback(x.Text("container_id"), "Host / unknown")), inspect("Inspect", func() { c.ShowRuntime(kind, x) })})
		}
	case "containers":
		p = panel("Recent containers", fmt.Sprintf("%d available in this portal window", len(a)), "Container", "Image", "State", "Memory", "PIDs", "Network RX / TX", "Details")
		for _, x := range c.slice(a) {
			memory, pids, network := "Unavailable", "—", "—"
			if x.Bool("stats_available") {
				memory = byteSize(x.Number("memory_bytes"))
				pids = fmt.Sprint(x.Number("pids"))
				network = byteSize(x.Number("rx_bytes")) + " / " + byteSize(x.Number("tx_bytes"))
			}
			p.Rows = append(p.Rows, []Cell{lines(x.Text("name"), x.Text("container_id")), text(x.Text("image")), badge(x.Text("state")), text(memory), text(pids), text(network), inspect("Inspect", func() { c.ShowRuntime(kind, x) })})
		}
	}
	if len(a) == 0 && p.Empty == "" {
		p.Empty = "No observations yet"
		p.Hint = "Keep the collector running and verify its data directory is readable by the portal. No demo data is shown."
	}
	c.paginate(p, len(a))
	c.Panels = append(c.Panels, p)
}

func (c *Root) security() {
	c.Title = "Threat activity"
	c.Description = "Investigate suspicious activity against your systems, with severity and supporting evidence."
	if c.Result == nil {
		return
	}
	p := c.indicatorPanel(c.Result, false)
	c.paginate(p, int(c.Result.Number("total")))
	c.Panels = append(c.Panels, p)
}

func (c *Root) indicatorPanel(result Object, compact bool) *PanelData {
	p := panel("Security indicators", "Detector and automated severities are separate assessments. Indicators require investigation; they do not confirm an intrusion.", "Detector severity", "Assessed severity", "Risk category", "Action", "Activity / rule", "Appliance", "Observed", "Details")
	if !compact {
		p.Headers = []string{"Detector severity", "Assessed severity", "Risk category", "Action", "Activity / rule", "Appliance", "Source IP / account", "Observed", "Details"}
	}
	for _, item := range result.List("items") {
		x := item.Obj("data")
		row := []Cell{badge(x.Text("severity")), badge(fallback(item.Obj("assessment").Text("severity"), "Not assessed")), text(fallback(x.Text("risk_category"), "Not categorized")), badge(fallback(x.Text("outcome"), "Not reported")), lines(x.Text("category"), x.Text("rule")), text(item.Text("appliance_id"))}
		if !compact {
			row = append(row, lines(x.Text("source_ip"), x.Text("account")))
		}
		row = append(row, text(stamp(item.Text("observed_at"))), inspect("Investigate", func() { c.ShowRecord(item) }))
		p.Rows = append(p.Rows, row)
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching indicators in retained evidence"
		p.Hint = "Check collection health and filters. An empty queue does not establish that systems are safe."
	}
	return p
}
