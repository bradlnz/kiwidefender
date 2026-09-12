package main

import (
	"fmt"
	"sort"
	"strings"
)

func (c *Root) overview() {
	c.Title = "Your security, in focus."
	c.Description = "Host activity, container context, and centrally indexed scanner findings."
	var open []Object
	critical, high := 0, 0
	for _, f := range c.Data.List("findings") {
		if f.Text("status") == "resolved" || f.Text("status") == "accepted_risk" {
			continue
		}
		open = append(open, f)
		if f.Text("severity") == "CRITICAL" {
			critical++
		}
		if f.Text("severity") == "HIGH" {
			high++
		}
	}
	t := c.Data.Obj("telemetry")
	running := 0
	for _, x := range t.List("containers") {
		if x.Text("state") == "running" {
			running++
		}
	}
	c.Stats = [][3]string{{"CRITICAL / HIGH", fmt.Sprintf("%d / %d", critical, high), "Unresolved scanner findings"}, {"NEEDS REVIEW", fmt.Sprint(len(open)), "Open or investigating"}, {"OBSERVED PROCESSES", fmt.Sprint(len(t.List("processes"))), "Recent two-minute window"}, {"RUNNING CONTAINERS", fmt.Sprint(running), "Recently observed"}}
	c.Notices = append(c.Notices, fmt.Sprintf("%d indexed appliance artifacts available. Check scan timestamps and coverage warnings before making decisions.", len(c.Data.List("scans"))))
	p := panel("Findings to investigate", "Ordered by scanner-reported severity", "Advisory / package", "Severity", "Action")
	p.Rows = c.findingRows(open[:min(5, len(open))], true)
	if len(open) == 0 {
		p.Empty = "No open findings in current scans"
		p.Hint = "This only covers the artifacts and package ecosystems listed by the scanner. It is not a whole-system all-clear."
	}
	health := panel("Workspace status", "Visibility and limits, at a glance")
	health.Fields = [][2]string{{"Event source", labelBool(t.Bool("source_available"), "Readable", "Not available")}, {"Latest event", stamp(t.Text("last_event_at"))}, {"Indexed artifacts", fmt.Sprint(len(c.Data.List("scans")))}, {"Portal storage", labelBool(c.Data.Bool("storage_healthy"), "Healthy", "Unavailable")}, {"Invalid / unreadable records", t.Text("read_errors")}, {"Recent-view limit reached", labelBool(t.Bool("truncated"), "Yes — history may be incomplete", "No")}}
	health.Lines = []string{"The portal reads collector telemetry and the central scan index; it has no Docker socket or process-execution access."}
	calls := c.callPanel(t.List("calls")[:min(5, len(t.List("calls")))])
	calls.Title = "Recent agent calls"
	c.Panels = []*PanelData{p, health, calls}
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
		p.Rows = append(p.Rows, []Cell{lines(s.Text("appliance_id"), s.Text("artifact")), text(stamp(s.Text("scanned_at"))), text(s["packages"]), text(s.Text("coverage"))})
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
		p.Rows = append(p.Rows, []Cell{text(a.Text("id")), text(tags(a.Obj("tags"))), text(stamp(a.Text("last_seen"))), badge(status)})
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
		p.Rows = append(p.Rows, []Cell{text(item.Text("kind")), text(item.Text("appliance_id")), lines(fallback(title, item.Text("kind")), r.Text("target")), text(tags(item.Obj("tags"))), text(stamp(item.Text("observed_at"))), action("Inspect", func() { c.ShowRecord(item) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching records"
		p.Hint = "Adjust the record type, appliance, tag or search terms."
	}
	c.paginate(p, int(c.Result.Number("total")))
	c.Panels = append(c.Panels, p)
}
func (c *Root) inventory() {
	if c.View == "code" {
		c.codeAnalysis()
		return
	}
	kind := "linux_host"
	c.Title = "Track OS security patches."
	c.Description = "Available repository updates, installed versions and advisory-reported fixes from Linux host scans. Updates are never installed automatically."
	if c.View == "kubernetes" {
		kind = "kubernetes_resource"
		c.Title = "Explore your Kubernetes clusters."
		c.Description = "Namespaced workload, image and configuration findings from cluster appliances."
	}
	var scans, findings []Object
	for _, s := range c.Data.List("scans") {
		if s.Text("artifact_type") == kind {
			scans = append(scans, s)
		}
	}
	for _, f := range c.Data.List("findings") {
		for _, s := range scans {
			if f.Text("appliance_id") == s.Text("appliance_id") && f.Text("artifact") == s.Text("artifact") {
				findings = append(findings, f)
				break
			}
		}
	}
	c.PackageScans = scans
	title := "Host patch status"
	if c.View == "kubernetes" {
		title = "Cluster resources"
	}
	p := panel(title, "Coverage and scan age apply to every result.", "Appliance / artifact", "Packages", "Coverage", "Last scan")
	for _, s := range scans {
		p.Rows = append(p.Rows, []Cell{lines(s.Text("appliance_id"), s.Text("artifact")), text(s["packages"]), badge(strings.ToUpper(s.Text("coverage"))), text(stamp(s.Text("scanned_at")))})
		for _, w := range list(s["warnings"]) {
			p.Lines = append(p.Lines, s.Text("artifact")+": "+fmt.Sprint(w))
		}
	}
	if len(scans) == 0 {
		p.Empty = "No scans received"
		p.Hint = "Connect an appliance and check its scan coverage."
	}
	c.Panels = append(c.Panels, p)
	if c.View == "kubernetes" {
		c.Notices = append(c.Notices, "Cluster scans cover accessible resources and supported image packages. Node filesystems and runtime activity require a node appliance. Missing coverage is not an all-clear.")
		c.Panels = append(c.Panels, c.findingsPanel("Cluster findings", findings))
		return
	}
	c.Notices = append(c.Notices, "A reported fix may not be available in the host's configured repositories. Missing coverage or zero findings does not mean the OS is fully patched. Manual triage does not clear a scanner-reported patch.")
	updates := panel("Available OS package updates", "Host package-manager updates include security and non-security changes.", "Appliance / host", "Package", "Manager", "Installed", "Available", "Details")
	var rows [][]Cell
	for _, s := range scans {
		u := s.Obj("updates")
		updates.Lines = append(updates.Lines, s.Text("appliance_id")+" · "+fallback(u.Text("source"), "Update check not reported")+" · "+stamp(u.Text("checked_at"))+" "+u.Text("warning"))
		for _, pkg := range u.List("packages") {
			rows = append(rows, []Cell{lines(s.Text("appliance_id"), s.Text("artifact")), text(pkg.Text("name")), text(pkg.Text("manager")), text(pkg.Text("installed")), text(pkg.Text("available")), action("Inspect package", func() {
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
	c.Title = "Connect your AI clients."
	c.Description = "Use OAuth MCP for read-only investigation, with optional KiwiDefender skills for Codex and Claude Code."
	endpoint := c.Data.Obj("integrations").Text("mcp_url")
	p := panel("MCP not configured", "Choose an HTTPS endpoint and configure an OAuth provider before connecting clients.")
	if endpoint != "" {
		p.Title = "MCP configured"
		p.Description = "Your endpoint: " + endpoint
	}
	p.Lines = []string{"An administrator configures the provider and maps your identity to a KiwiDefender account. See docs/mcp.md and docs/ai-integrations.md in your private checkout."}
	skills := panel("Install investigation skills", "Run on the computer using the AI client. Preview first; existing custom skills are preserved.")
	skills.Code = "python3 scripts/setup_ai.py --client both --user\npython3 scripts/setup_ai.py --client both --user --apply"
	c.Panels = []*PanelData{p, skills}
	if endpoint != "" {
		safe := "'" + strings.ReplaceAll(endpoint, "'", "'\"'\"'") + "'"
		codex := panel("Codex", "Use your registered OAuth client ID, then complete sign-in in the client.")
		codex.Code = "codex mcp add kiwidefender --url " + safe + " --oauth-client-id YOUR_CLIENT_ID --oauth-resource " + safe + "\ncodex mcp login kiwidefender --scopes kiwidefender:read"
		claude := panel("Claude Code", "Complete OAuth sign-in through /mcp.")
		claude.Code = "claude mcp add --transport http --scope user --client-id YOUR_CLIENT_ID --callback-port 8765 kiwidefender " + safe
		c.Panels = append(c.Panels, codex, claude)
	}
	c.Notices = append(c.Notices, "MCP tools are read-only. Skills do not install patches, grant access or enable telemetry collection.")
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
		p.Rows = append(p.Rows, []Cell{lines(x.Text("operation"), fallback(x.Text("tool"), x.Text("name"))), lines(fallback(x.Text("agent"), x.Text("provider")), x.Text("model")), badge(x.Text("status")), text(fmt.Sprintf("%.1f ms", x.Number("duration_ns")/1e6)), text(correlation), text(stamp(x.Text("ended_at"))), action("Inspect", func() { c.ShowRuntime("calls", x) })})
	}
	if len(calls) == 0 {
		p.Empty = "No agent calls received"
		p.Hint = "Connect your agent application's telemetry to KiwiDefender. Process monitoring alone does not report model or tool calls."
	}
	return p
}
func (c *Root) runtime() {
	kind := c.View
	c.Title = map[string]string{"processes": "Processes", "containers": "Containers", "calls": "Agent calls"}[kind]
	c.Description = map[string]string{"processes": "Recently observed host processes. Entries expire after two minutes without a sample.", "containers": "Container inventory and counters from the collector. The portal has no Docker control privileges.", "calls": "Recent instrumented calls from the collector and stored fleet history. Identity is self-reported, not attested."}[kind]
	t := c.Data.Obj("telemetry")
	if !c.Fresh() {
		c.Notices = append(c.Notices, "Telemetry is unavailable or stale. Check the collector and the portal’s --events-dir permissions.")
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
			p.Rows = append(p.Rows, []Cell{lines(x.Text("pid"), "Parent "+x.Text("ppid")), lines(x.Text("name"), x.Text("state")), text(cpu), text(byteSize(x.Number("rss_bytes"))), text(x["threads"]), text(fallback(x.Text("container_id"), "Host / unknown")), action("Inspect", func() { c.ShowRuntime(kind, x) })})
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
			p.Rows = append(p.Rows, []Cell{lines(x.Text("name"), x.Text("container_id")), text(x.Text("image")), badge(x.Text("state")), text(memory), text(pids), text(network), action("Inspect", func() { c.ShowRuntime(kind, x) })})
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
	c.Title = "Security events."
	c.Description = "OS authentication and ingress log indicators. Patterns require investigation; they do not confirm an intrusion."
	p := panel("Recent indicators", "Bounded log monitoring can miss events during outages, rotation or traffic bursts. An empty result does not prove the environment is safe.", "Observed", "Appliance", "Category / rule", "Severity", "Source IP / account", "Details")
	if c.Result == nil {
		return
	}
	for _, item := range c.Result.List("items") {
		x := item.Obj("data")
		p.Rows = append(p.Rows, []Cell{text(stamp(item.Text("observed_at"))), text(item.Text("appliance_id")), lines(x.Text("category"), x.Text("rule")), badge(x.Text("severity")), lines(x.Text("source_ip"), x.Text("account")), action("Inspect", func() { c.ShowRecord(item) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching indicators in retained evidence"
	}
	c.paginate(p, int(c.Result.Number("total")))
	c.Panels = append(c.Panels, p)
}
