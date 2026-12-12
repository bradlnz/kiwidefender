package main

import (
	"fmt"
	"math"
	"net/url"
	"strings"
)

type ModalData struct {
	Request                                                                                Object
	RequestTabs                                                                            bool
	RequestTab                                                                             string
	Indicator                                                                              Object
	ExceptionIssue                                                                         Object
	SourceTree                                                                             *FileNode
	Packages                                                                               bool
	Parent                                                                                 *ModalData
	Analysis                                                                               bool
	BackAnalysis                                                                           string
	Stats                                                                                  [][3]string
	Label, Title, Description, URL, Raw, RawLabel, Evidence, Status, Provider, Explanation string
	Fields                                                                                 [][2]string
	Gauges                                                                                 []GaugeData
	Panels                                                                                 []*PanelData
	Finding                                                                                Object
	Consent, Busy, Loading                                                                 bool
}

func (c *Root) Providers() []Object {
	var p []Object
	for _, x := range c.Data.List("providers") {
		if x.Bool("configured") && x.Bool("enabled") {
			p = append(p, x)
		}
	}
	return p
}
func (c *Root) showFinding(f Object) {
	m := &ModalData{Label: "Finding details", Title: f.Text("advisory"), Description: fallback(f.Text("title"), "Scanner-reported package vulnerability"), Finding: f, Status: f.Text("status")}
	if c.Modal != nil && (c.Modal.Label == "Package details" || c.Modal.Label == "Cluster resource") {
		m.Parent = c.Modal
	}
	if c.Modal != nil && c.Modal.Analysis {
		m.BackAnalysis = c.CodeScan
	}
	if f.Text("installed") == "working-tree" {
		m.Label = "Code issue details"
		m.Fields = [][2]string{{"Folder", f.Text("artifact")}, {"File / line", f.Text("target")}, {"Category", fallback(f.Text("category"), "security")}, {"Severity", f.Text("severity")}, {"Analyzer", f.Text("severity_source")}, {"Appliance", f.Text("appliance_id")}}
		m.Evidence = pretty(Object{"rule": f["advisory"], "file_line": f["target"], "category": fallback(f.Text("category"), "security"), "message": f["title"]})
		c.Modal = m
		snippet := panel("Code snippet", "Source context at scan time. Sensitive lines may be redacted.")
		snippet.SnippetURL = "/query/snippet.html?" + url.Values{"id": {f.Text("id")}, "target": {f.Text("target")}}.Encode()
		m.Panels = []*PanelData{snippet}
		return
	}
	for _, field := range [][2]string{{"Appliance", "appliance_id"}, {"Package", "package"}, {"Installed version", "installed"}, {"Reported fixed version", "fixed"}, {"Artifact", "artifact"}, {"Target", "target"}, {"Severity", "severity"}, {"Severity source", "severity_source"}} {
		m.Fields = append(m.Fields, [2]string{field[0], fallback(f.Text(field[1]), "Not reported")})
	}
	m.Fields = append(m.Fields, [2]string{"Tags", tags(f.Obj("tags"))})
	u, e := url.Parse(f.Text("url"))
	if e == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		m.URL = u.String()
	}
	m.Evidence = pretty(Object{"advisory": f["advisory"], "package": f["package"], "installed_version": f["installed"], "fixed_version": f.Text("fixed"), "severity": f["severity"], "severity_source": f["severity_source"]})
	if p := c.Providers(); len(p) > 0 {
		m.Provider = p[0].Text("id")
	}
	c.Modal = m
}
func (c *Root) SaveTriage() {
	m := c.Modal
	if m == nil || m.Busy {
		return
	}
	m.Busy = true
	c.request("findings/triage", Object{"id": m.Finding["id"], "status": m.Status}, func(v any, e error) {
		m.Busy = false
		if c.Modal != m {
			return
		}
		if e != nil {
			c.notify(e.Error())
			return
		}
		c.CloseDetail()
		c.notify("Finding status saved; no workload changes were made")
		c.Load()
	})
}
func (c *Root) Explain() {
	m := c.Modal
	if m == nil || m.Busy {
		return
	}
	if !m.Consent {
		c.notify("Approve the data-sharing checkbox first")
		return
	}
	m.Busy = true
	m.Explanation = "Requesting an advisory explanation…"
	c.request("findings/explain", Object{"provider": m.Provider, "finding_id": m.Finding["id"], "consent": true}, func(v any, e error) {
		m.Busy = false
		m.Consent = false
		if c.Modal != m {
			return
		}
		if e != nil {
			m.Explanation = e.Error()
			return
		}
		r := object(v)
		m.Explanation = r.Text("provider") + " · " + r.Text("model") + "\n" + r.Text("text")
		if r.Bool("truncated") {
			m.Explanation += "\nOutput truncated"
		}
	})
}
func (c *Root) showRecord(item Object) {
	c.Modal = &ModalData{Label: "Fleet record details", Title: item.Text("kind"), Fields: [][2]string{{"Appliance", item.Text("appliance_id")}, {"Tags", tags(item.Obj("tags"))}, {"Observed", stamp(item.Text("observed_at"))}}, Raw: pretty(item.Obj("data")), RawLabel: "Collected metadata (JSON)"}
	if item.Text("kind") == "security.indicator" {
		x := item.Obj("data")
		if x.Text("source") == "application.http" || x.Text("source") == "kubernetes.ingress" {
			c.Modal.RequestTabs, c.Modal.RequestTab, c.Modal.Request = true, "overview", x.Obj("request")
			c.Modal.Fields = append(c.Modal.Fields, [2]string{"HTTP method", fallback(x.Text("method"), "Not supplied")}, [2]string{"HTTP status", fallback(x.Text("status"), "Not supplied")})
		}
		c.Modal.Title = x.Text("category")
		if x.Text("risk_category") != "" {
			c.Modal.Fields = append(c.Modal.Fields, [2]string{"Risk category", x.Text("risk_category")}, [2]string{"OWASP reference", x.Text("owasp")}, [2]string{"Inspection outcome", x.Text("outcome")})
		}
		c.Modal.Indicator = item
		metadata := Object{}
		for _, key := range []string{"source", "category", "severity", "method", "status", "rule", "count", "window_seconds", "risk_category", "owasp", "outcome"} {
			if value := x[key]; value != nil {
				metadata[key] = value
			}
		}
		c.Modal.Evidence = pretty(metadata)
		if a := item.Obj("assessment"); a.Text("severity") != "" {
			c.Modal.Fields = append(c.Modal.Fields, [2]string{"Assessed severity", a.Text("severity")}, [2]string{"Assessed", stamp(a.Text("assessed_at"))})
		}

		c.Modal.Fields = append(c.Modal.Fields, [2]string{"Severity", x.Text("severity")}, [2]string{"Severity source", "Detection rule"}, [2]string{"Rule", x.Text("rule")}, [2]string{"Event source", x.Text("source")}, [2]string{"Source IP", fallback(x.Text("source_ip"), "Not supplied")}, [2]string{"Account", fallback(x.Text("account"), "Not supplied")})
		c.Modal.Explanation = "This indicator records suspicious or security-relevant activity. It does not establish compromise, AI involvement, or whether a request was blocked."
		if x.Text("outcome") != "" {
			c.Modal.Explanation = "The inspection outcome records the ingress action. A known-pattern match indicates a potential threat; resource limits and coverage gaps may also be operational issues. Investigate before declaring a compromise."
		}
	}
}
func (c *Root) showPackage(scan, pkg Object, fetch bool) {
	m := &ModalData{Label: "Package details", Title: pkg.Text("name"), Loading: fetch}
	if c.Modal != nil && c.Modal.Packages {
		m.Parent = c.Modal
	}
	c.Modal = m
	fill := func() {
		m.Loading = false
		update := Object{}
		for _, u := range scan.Obj("updates").List("packages") {
			if u.Text("name") == pkg.Text("name") && u.Text("manager") == pkg.Text("manager") && u.Text("installed") == pkg.Text("version") {
				update = u
				break
			}
		}
		m.Fields = [][2]string{{"Appliance", scan.Text("appliance_id")}, {"Artifact", scan.Text("artifact")}, {"Installed version", pkg.Text("version")}, {"Available update", fallback(update.Text("available"), "No update reported")}}
		for _, f := range [][2]string{{"Package manager", "manager"}, {"Architecture", "architecture"}, {"Ecosystem", "ecosystem"}, {"Source package", "source_name"}, {"Source version", "source_version"}, {"Inventory location", "target"}} {
			m.Fields = append(m.Fields, [2]string{f[0], fallback(pkg.Text(f[1]), "Not reported")})
		}
		m.Fields = append(m.Fields, [2]string{"Last scan", stamp(scan.Text("scanned_at"))}, [2]string{"Advisory coverage", scan.Text("coverage")}, [2]string{"Update source", fallback(scan.Obj("updates").Text("source"), "Not reported")}, [2]string{"Updates checked", stamp(scan.Obj("updates").Text("checked_at"))})
		var findings []Object
		for _, f := range c.Data.List("findings") {
			if f.Text("appliance_id") == scan.Text("appliance_id") && f.Text("artifact") == scan.Text("artifact") && f.Text("package") == pkg.Text("name") && f.Text("installed") == pkg.Text("version") {
				findings = append(findings, f)
			}
		}
		p := c.findingsPanel("Matching advisories", findings)
		p.Rows = c.findingRows(findings, false)
		p.Total = 0
		m.Panels = []*PanelData{p}
		m.Raw = pretty(pkg)
		m.RawLabel = "Collected package record"
	}
	if !fetch {
		fill()
		return
	}
	c.request("packages?"+url.Values{"scan": {scan.Text("id")}, "name": {pkg.Text("name")}}.Encode(), nil, func(v any, e error) {
		if c.Modal != m {
			return
		}
		if e != nil {
			m.Loading = false
			m.Description = e.Error()
			return
		}
		var matches []Object
		for _, p := range object(v).List("items") {
			if p.Text("version") == pkg.Text("version") && p.Text("manager") == pkg.Text("manager") {
				matches = append(matches, p)
			}
		}
		if len(matches) == 1 {
			pkg = matches[0]
		} else if len(matches) > 1 {
			var arch []string
			for _, p := range matches {
				arch = append(arch, fallback(p.Text("architecture"), "Not reported"))
			}
			pkg["architecture"] = strings.Join(arch, ", ")
		}
		fill()
	})
}
func (c *Root) showRuntime(kind string, r Object) {
	title := map[string]string{"processes": "Process details", "containers": "Container details", "calls": "Agent call details"}[kind]
	if r.Text("operation") == "otel.span" {
		title = "OpenTelemetry span"
	}
	m := &ModalData{Label: title, Title: title, Description: "A bounded recent observation. Unavailable fields are not evidence of zero activity.", Raw: pretty(r), RawLabel: "Collected metadata (JSON)"}
	if c.Modal != nil && c.Modal.Label == "Trace details" {
		m.Parent = c.Modal
	}
	var fields [][2]string
	switch kind {
	case "processes":
		x := r.Obj("executable")
		for _, f := range [][2]string{{"Executable", "path"}, {"Binary SHA256", "sha256"}, {"Go runtime", "go_version"}, {"Module", "module"}, {"Build version", "version"}, {"Source revision (embedded)", "revision"}, {"Executable coverage", "coverage"}} {
			m.Fields = append(m.Fields, [2]string{f[0], display(x, f[1])})
		}
		fields = [][2]string{{"Process key", "key"}, {"Name", "name"}, {"State", "state"}, {"PID", "pid"}, {"Parent PID", "ppid"}, {"User ID", "uid"}, {"CPU ticks", "cpu_ticks"}, {"Threads", "threads"}, {"Container ID", "container_id"}}
		for _, f := range [][2]string{{"Resident memory", "rss_bytes"}, {"Virtual memory", "virtual_bytes"}, {"Disk read", "read_bytes"}, {"Disk written", "write_bytes"}} {
			value := "Not observed"
			if r[f[1]] != nil {
				value = byteSize(r.Number(f[1]))
			}
			m.Fields = append(m.Fields, [2]string{f[0], value})
		}
		g := GaugeData{Label: "CPU · 100% = one core", Text: "Not observed"}
		if r["cpu_percent"] != nil {
			g.Value = r.Number("cpu_percent")
			g.Max = max(100, math.Ceil(g.Value/100)*100)
			g.Text = fmt.Sprintf("%.1f%% / %.0f%% scale", g.Value, g.Max)
		}
		m.Gauges = append(m.Gauges, g)
	case "containers":
		fields = [][2]string{{"Container ID", "container_id"}, {"Name", "name"}, {"Image", "image"}, {"State", "state"}, {"Statistics available", "stats_available"}}
		for _, f := range [][2]string{{"PIDs", "pids"}, {"CPU usage (ns)", "cpu_usage_ns"}, {"System CPU usage (ns)", "system_cpu_usage_ns"}, {"Online CPUs", "online_cpus"}, {"Memory", "memory_bytes"}, {"Memory limit", "memory_limit_bytes"}, {"Network received", "rx_bytes"}, {"Network transmitted", "tx_bytes"}} {
			value := "Not observed"
			if r.Bool("stats_available") {
				value = fmt.Sprint(r.Number(f[1]))
				if strings.HasSuffix(f[1], "bytes") {
					value = byteSize(r.Number(f[1]))
				}
			}
			m.Fields = append(m.Fields, [2]string{f[0], value})
		}
		g := GaugeData{Label: "Memory / reported limit", Text: "Memory limit unavailable"}
		if r.Bool("stats_available") && r.Number("memory_limit_bytes") > 0 {
			g.Value = r.Number("memory_bytes")
			g.Max = r.Number("memory_limit_bytes")
			g.Text = fmt.Sprintf("%s / %s · %.1f%%", byteSize(g.Value), byteSize(g.Max), g.Value/g.Max*100)
		}
		m.Gauges = append(m.Gauges, g)
	case "calls":
		m.Description = "Correlation uses self-reported identity, not attestation. Prompts, arguments and tool outputs are not collected."
		attributes := r.Obj("otel_attributes")
		if r["request"] != nil || attributes.Text("http.request.method") != "" || attributes.Text("http.method") != "" || attributes.Text("http.route") != "" {
			m.RequestTabs, m.RequestTab, m.Request = true, "overview", r.Obj("request")
		}
		if query := attributes.Text("db.query.text"); query != "" {
			p := panel("Database query", "Exported query shape, limited to 2 KiB. Applications must redact values before export.")
			p.Code = query
			m.Panels = append(m.Panels, p)
		}
		for _, key := range []string{"kiwidefender.layer", "code.function.name", "code.function", "code.namespace", "security.action", "security.ruleset", "security.matched_rule", "security.payload_inspection", "db.system", "db.system.name", "db.name", "db.namespace", "db.operation", "db.operation.name", "db.sql.table", "db.collection.name", "db.response.returned_rows", "db.response.affected_rows", "server.address", "server.port", "net.peer.name", "net.peer.port", "http.method", "http.request.method", "http.route", "http.status_code", "http.response.status_code"} {
			if value := attributes.Text(key); value != "" {
				m.Fields = append(m.Fields, [2]string{key, value})
			}
		}
		fields = [][2]string{{"Service", "service"}, {"Service namespace", "service_namespace"}, {"Span kind", "span_kind"}, {"Operation", "operation"}, {"Name", "name"}, {"Agent", "agent"}, {"Tool", "tool"}, {"Provider", "provider"}, {"Model", "model"}, {"Status", "status"}, {"Error type", "error_type"}, {"Input tokens", "input_tokens"}, {"Output tokens", "output_tokens"}, {"Attempt", "attempt"}, {"Trace ID", "trace_id"}, {"Span ID", "span_id"}, {"Parent span ID", "parent_span_id"}, {"Call key", "call_key"}, {"Matched process", "matched_process"}, {"Matched container", "matched_container"}, {"Correlation", "correlation"}}
		m.Fields = append(m.Fields, [2]string{"Started", stamp(r.Text("started_at"))}, [2]string{"Completed", stamp(r.Text("ended_at"))}, [2]string{"Duration", fmt.Sprintf("%.1f ms", r.Number("duration_ns")/1e6)})
	}
	for _, f := range fields {
		m.Fields = append(m.Fields, [2]string{f[0], display(r, f[1])})
	}
	if kind != "containers" {
		identity := r.Obj("identity")
		if kind == "calls" {
			identity = r.Obj("process")
		}
		for _, f := range [][2]string{{"Boot ID", "boot_id"}, {"PID namespace", "pid_namespace"}, {"Namespace PID", "pid"}, {"Process start ticks", "start_ticks"}} {
			m.Fields = append(m.Fields, [2]string{f[0], display(identity, f[1])})
		}
	}
	c.Modal = m
}

func (c *Root) ClassifyIndicator() {
	m := c.Modal
	if m == nil || m.Indicator == nil || m.Busy {
		return
	}
	if !m.Consent {
		c.notify("Approve sending the displayed metadata for assessment first")
		return
	}
	m.Busy = true
	c.request("security/classify", Object{"id": m.Indicator["id"], "consent": true}, func(v any, err error) {
		m.Busy = false
		if c.Modal != m {
			return
		}
		if err != nil {
			c.notify(err.Error())
			return
		}
		m.Indicator["assessment"] = v
		c.showRecord(m.Indicator)
		c.notify("Severity assessment saved; detector evidence preserved")
		c.Load()
	})
}
