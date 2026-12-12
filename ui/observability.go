package main

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func metric(o Object, key, unit string) string {
	if o[key] == nil {
		return "—"
	}
	return fmt.Sprintf("%.1f%s", o.Number(key), unit)
}

func (c *Root) observability() {
	c.Title = "Observability"
	c.Description = "Follow frontend requests through backend functions and database queries, with correlated exceptions."
	o := c.Data.Obj("observability")
	c.Stats = [][3]string{{"Incoming calls", fmt.Sprint(int(o.Number("incoming_calls"))), "Received OpenTelemetry server spans"}, {"P95 latency", metric(o, "p95_ms", " ms"), "95% of received spans at or below"}, {"Error rate", metric(o, "error_rate", "%"), fmt.Sprintf("%d errors · %d cancelled", int(o.Number("errors")), int(o.Number("cancelled")))}, {"Exceptions", fmt.Sprint(int(o.Number("exceptions"))), "Exception events and error logs"}, {"Received spans", fmt.Sprint(int(o.Number("calls"))), "All instrumented operations"}, {"Traces", fmt.Sprint(int(o.Number("trace_count"))), "Correlated by appliance and trace ID"}}
	c.Notices = append(c.Notices, "Received telemetry · "+stamp(o.Text("from"))+" to "+stamp(o.Text("to"))+". Missing measurements are gaps, not zero utilization.")
	if o.Number("samples") == 0 {
		c.Notices = append(c.Notices, "No telemetry received in this range. Choose a wider range or connect an appliance/SDK collector.")
	}
	if o.Bool("capacity_limited") {
		c.Notices = append(c.Notices, "Event retention is at capacity; older measurements may be missing from this window.")
	}
	if o.Number("invalid_samples") > 0 {
		c.Notices = append(c.Notices, fmt.Sprintf("Skipped %d malformed retained events.", int(o.Number("invalid_samples"))))
	}
	c.Notices = append(c.Notices, "Call volume counts received server spans. Sampling and retention can reduce these counts; internal spans are shown separately.")
	buckets := o.List("buckets")
	add := func(title, description, unit string, max float64, keys, names []string) {
		data := &ChartData{Title: title, Unit: unit, Max: max}
		for _, b := range buckets {
			at, _ := time.Parse(time.RFC3339Nano, b.Text("at"))
			data.Labels = append(data.Labels, at.Local().Format("15:04"))
		}
		for i, key := range keys {
			series := ChartSeries{Label: names[i], Color: []string{"var(--chart-primary)", "var(--chart-secondary)"}[i%2]}
			for _, b := range buckets {
				var value *float64
				if b[key] != nil {
					n := b.Number(key)
					value = &n
				}
				series.Values = append(series.Values, value)
			}
			data.Series = append(data.Series, series)
		}
		p := panel(title, description)
		p.Chart = data
		c.Panels = append(c.Panels, p)
	}
	add("Call throughput", "Incoming server calls and all received spans per minute.", "/min", 0, []string{"incoming_per_min", "calls_per_min"}, []string{"Incoming calls/min", "All spans/min"})
	add("Call latency", "Percentiles of completed calls in each time bucket.", "ms", 0, []string{"p50_ms", "p95_ms"}, []string{"P50", "P95"})
	add("Call errors", "Error percentage of received spans; cancelled calls are counted separately.", "%", 100, []string{"error_rate"}, []string{"Errors"})
	add("Process CPU", "Sum of per-process sample averages. 100% is one CPU core.", "%", 100, []string{"cpu_percent"}, []string{"Observed CPU"})
	add("Process memory", "Sum of per-process RSS averages; shared pages may be counted more than once.", "MiB", 0, []string{"process_mib"}, []string{"Observed RSS"})
	add("Container memory", "Sum of per-container sample averages where statistics are available.", "MiB", 0, []string{"container_mib"}, []string{"Memory"})
	add("Exceptions", "Received exception events and error logs per minute.", "/min", 0, []string{"exceptions_per_min"}, []string{"Exceptions/min"})
	services := panel("Instrumented services", "OpenTelemetry service namespace/name, or reported agent. Showing the 50 busiest groups.", "Service / appliance", "Incoming calls", "Spans", "Exceptions", "P50", "P95", "Errors", "Details")
	for _, service := range o.List("services") {
		services.Rows = append(services.Rows, []Cell{lines(service.Text("name"), service.Text("appliance_id")), text(service["incoming_calls"]), text(service["calls"]), text(service["exceptions"]), text(metric(service, "p50_ms", " ms")), text(metric(service, "p95_ms", " ms")), text(metric(service, "error_rate", "%")), inspect("Inspect", func() { c.ShowService(service) })})
	}
	if len(services.Rows) == 0 {
		services.Empty = "No instrumented calls in this range"
		services.Hint = "Infrastructure samples alone do not report application requests or traces."
	}
	c.Panels = append(c.Panels, c.sqlPanel(o), c.exceptionIssuePanel(o), services, c.tracePanel(o.List("traces")), c.exceptionPanel(o.List("recent_exceptions"), c.ExceptionQuery))
}

func (c *Root) exceptionIssuePanel(o Object) *PanelData {
	p := panel("Exception issues", fmt.Sprintf("%d groups in this range; showing the 50 most recent. Counts and first/last seen reflect this range. Open an issue for retained history.", int(o.Number("exception_issue_count"))), "Type / message", "Service / appliance", "Occurrences", "First seen", "Last seen", "Status", "Details")
	for _, issue := range o.List("exception_issues") {
		if !strings.Contains(strings.ToLower(issue.Text("type")+" "+issue.Text("message")+" "+issue.Text("service")+" "+issue.Text("service_namespace")), strings.ToLower(c.ExceptionQuery)) {
			continue
		}
		status := issue.Text("status")
		if issue.Bool("regressed") {
			status = "open (regressed)"
		}
		service := issue.Text("service")
		if issue.Text("service_namespace") != "" {
			service = issue.Text("service_namespace") + "/" + service
		}
		p.Rows = append(p.Rows, []Cell{lines(issue.Text("type"), issue.Text("message")), lines(service, issue.Text("appliance_id")), text(issue["count"]), text(stamp(issue.Text("first_seen"))), text(stamp(issue.Text("last_seen"))), badge(status), inspect("Open issue", func() { c.ShowExceptionIssue(issue) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching exception issues"
	}
	return p
}

func (c *Root) showExceptionIssue(issue Object) {
	m := &ModalData{Label: "Exception issue", Title: issue.Text("type"), Loading: true, Parent: c.Modal}
	c.Modal = m
	c.request("observability/issue?"+url.Values{"id": {issue.Text("id")}, "appliance": {issue.Text("appliance_id")}}.Encode(), nil, func(v any, err error) {
		if c.Modal != m {
			return
		}
		m.Loading = false
		if err != nil {
			m.Description = err.Error()
			return
		}
		data := object(v)
		issue := data.Obj("issue")
		m.ExceptionIssue, m.Status = issue, issue.Text("status")
		m.Title, m.Description = issue.Text("type"), issue.Text("message")
		m.Fields = [][2]string{{"Service", issue.Text("service")}, {"Namespace", display(issue, "service_namespace")}, {"Appliance", issue.Text("appliance_id")}, {"Retained occurrences", fmt.Sprint(issue["count"])}, {"First seen", stamp(issue.Text("first_seen"))}, {"Last seen", stamp(issue.Text("last_seen"))}, {"Status", issue.Text("status")}}
		if issue.Bool("regressed") {
			m.Fields = append(m.Fields, [2]string{"Regression", "Occurred again after resolution"})
		}
		p := c.exceptionPanel(data.List("occurrences"), "")
		p.Title = "Recent occurrences"
		m.Panels = []*PanelData{p}
	})
}

func (c *Root) SaveExceptionStatus() {
	m := c.Modal
	if m == nil || m.ExceptionIssue == nil || m.Busy {
		return
	}
	m.Busy = true
	c.request("observability/issues/triage", Object{"id": m.ExceptionIssue["id"], "appliance": m.ExceptionIssue["appliance_id"], "status": m.Status}, func(v any, err error) {
		m.Busy = false
		if c.Modal != m {
			return
		}
		if err != nil {
			c.notify(err.Error())
			return
		}
		c.CloseDetail()
		c.notify("Exception issue status saved")
		c.Load()
	})
}

func (c *Root) tracePanel(traces []Object) *PanelData {
	p := panel("Recent traces", "Up to 50 recently completed traces. Duration spans first start to last finish; retained spans may be incomplete.", "Trace / operation", "Appliance", "Spans", "Duration", "Errors", "Details")
	for _, trace := range traces {
		p.Rows = append(p.Rows, []Cell{lines(trace.Text("name"), trace.Text("trace_id")), text(trace.Text("appliance_id")), text(trace["spans"]), text(metric(trace, "duration_ms", " ms")), text(trace["errors"]), inspect("Open trace", func() { c.ShowTrace(trace) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No traces received"
	}
	return p
}

func (c *Root) showService(service Object) {
	c.Modal = &ModalData{Label: "Service performance", Title: service.Text("name"), Fields: [][2]string{{"Appliance", service.Text("appliance_id")}, {"Incoming calls", fmt.Sprint(service["incoming_calls"])}, {"Received spans", fmt.Sprint(service["calls"])}, {"P50 latency", metric(service, "p50_ms", " ms")}, {"P95 latency", metric(service, "p95_ms", " ms")}, {"Error rate", metric(service, "error_rate", "%")}, {"Cancelled calls", fmt.Sprint(service["cancelled"])}}}
}

func (c *Root) showTrace(trace Object) {
	m := &ModalData{Label: "Trace details", Title: trace.Text("trace_id"), Loading: true, Parent: c.Modal}
	c.Modal = m
	c.request("observability/trace?"+url.Values{"id": {trace.Text("trace_id")}, "appliance": {trace.Text("appliance_id")}}.Encode(), nil, func(v any, err error) {
		if c.Modal != m {
			return
		}
		m.Loading = false
		if err != nil {
			m.Description = err.Error()
			return
		}
		data := object(v)
		spans := data.List("spans")
		m.Description = "Retained spans grouped by parent, with siblings ordered by start time. Missing parents indicate incomplete capture or retention."
		m.Fields = [][2]string{{"Appliance", trace.Text("appliance_id")}, {"Retained spans", fmt.Sprint(data["total"])}}
		exceptions := data.List("exceptions")
		for _, span := range spans {
			count := 0
			for _, ex := range exceptions {
				if ex.Text("span_id") == span.Text("span_id") {
					count++
				}
			}
			span["exception_count"] = float64(count)
		}
		p := panel("Trace waterfall", "Frontend → backend → functions → database. Bars share the same time scale; expand calls and select a span for its query, metadata and exceptions.")
		p.TraceRoots = traceTree(spans, func(span Object) {
			c.prepareDetail("OpenTelemetry span", func() {
				c.showRuntime("calls", span)
				linked := []Object{}
				for _, ex := range exceptions {
					if ex.Text("span_id") == span.Text("span_id") {
						linked = append(linked, ex)
					}
				}
				if len(linked) > 0 {
					c.Modal.Panels = append(c.Modal.Panels, c.exceptionPanel(linked, ""))
				}
			})
		})
		if data.Number("total") > float64(len(spans)) {
			p.Lines = []string{"Showing the first 2,000 spans of this trace; later spans are not displayed."}
		}
		if len(spans) == 0 {
			p.Empty = "No spans retained for this trace"
		}
		m.Panels = []*PanelData{p, c.exceptionPanel(data.List("exceptions"), "")}
	})
}

func (c *Root) exceptionPanel(exceptions []Object, query string) *PanelData {
	p := panel("Recent exceptions", "Latest 50 retained exception events and error logs. Open an exception to load its stack trace.", "Type / message", "Service", "Time", "Source", "Details")
	for _, ex := range exceptions {
		if !strings.Contains(strings.ToLower(ex.Text("type")+" "+ex.Text("message")+" "+ex.Text("service")), strings.ToLower(query)) {
			continue
		}
		p.Rows = append(p.Rows, []Cell{lines(ex.Text("type"), ex.Text("message")), text(ex.Text("service")), text(stamp(ex.Text("at"))), text(ex.Text("source")), inspect("Inspect exception", func() { c.ShowException(ex) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No matching exceptions received"
	}
	return p
}
func (c *Root) showException(ex Object) {
	m := &ModalData{Label: "Exception details", Title: ex.Text("type"), Loading: true, Parent: c.Modal}
	c.Modal = m
	c.request("observability/exception?"+url.Values{"id": {ex.Text("id")}, "appliance": {ex.Text("appliance_id")}}.Encode(), nil, func(v any, err error) {
		if c.Modal != m {
			return
		}
		m.Loading = false
		if err != nil {
			m.Description = err.Error()
			return
		}
		data := object(v)
		m.Title = data.Text("type")
		m.Description = data.Text("message")
		m.Fields = [][2]string{{"Service", data.Text("service")}, {"Namespace", display(data, "service_namespace")}, {"Appliance", data.Text("appliance_id")}, {"Time", stamp(data.Text("at"))}, {"Source", data.Text("source")}, {"Trace ID", display(data, "trace_id")}, {"Span ID", display(data, "span_id")}}
		stack := panel("Stack trace", "Reported by the application.")
		stack.Code = data.Text("stack_trace")
		if stack.Code == "" {
			stack.Empty = "No stack trace was exported"
		}
		if data.Bool("truncated") {
			stack.Lines = []string{"Diagnostic truncated by collection limits; the exported stack or event set may be incomplete."}
		}
		m.Panels = []*PanelData{stack}
		if data.Text("trace_id") != "" {
			p := panel("Related trace", "Open retained spans and exceptions for this trace.", "Trace", "Details")
			p.Rows = [][]Cell{{text(data.Text("trace_id")), inspect("Open trace", func() { c.ShowTrace(data) })}}
			m.Panels = append(m.Panels, p)
		}
	})
}
