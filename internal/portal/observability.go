package portal

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type CallMetrics struct {
	IncomingCalls int      `json:"incoming_calls"`
	Calls         int      `json:"calls"`
	Errors        int      `json:"errors"`
	Cancelled     int      `json:"cancelled"`
	P50MS         *float64 `json:"p50_ms"`
	P95MS         *float64 `json:"p95_ms"`
	ErrorRate     *float64 `json:"error_rate"`
	durations     []float64
}

func (m *CallMetrics) add(c model.RecordedCall) {
	m.Calls++
	if c.Operation == "otel.span" && c.SpanKind == "server" {
		m.IncomingCalls++
	}
	if c.Status == "error" {
		m.Errors++
	}
	if c.Status == "cancelled" {
		m.Cancelled++
	}
	m.durations = append(m.durations, float64(c.EndedAt.Sub(c.StartedAt))/float64(time.Millisecond))
}

func (m *CallMetrics) finish() {
	if m.Calls == 0 {
		return
	}
	sort.Float64s(m.durations)
	m.P50MS = floatPointer(m.durations[int(math.Ceil(float64(m.Calls)*.50))-1])
	m.P95MS = floatPointer(m.durations[int(math.Ceil(float64(m.Calls)*.95))-1])
	m.ErrorRate = floatPointer(100 * float64(m.Errors) / float64(m.Calls))
}

func floatPointer(v float64) *float64 { return &v }

type ObservabilityBucket struct {
	ExceptionsPerMin float64 `json:"exceptions_per_min"`
	CallMetrics
	At             time.Time `json:"at"`
	IncomingPerMin float64   `json:"incoming_per_min"`
	CallsPerMin    float64   `json:"calls_per_min"`
	CPUPercent     *float64  `json:"cpu_percent"`
	ProcessMiB     *float64  `json:"process_mib"`
	ContainerMiB   *float64  `json:"container_mib"`
}

type ObservedService struct {
	Exceptions int `json:"exceptions"`
	CallMetrics
	Name        string `json:"name"`
	ApplianceID string `json:"appliance_id"`
}

type ObservedTrace struct {
	TraceID     string    `json:"trace_id"`
	ApplianceID string    `json:"appliance_id"`
	Name        string    `json:"name"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	DurationMS  float64   `json:"duration_ms"`
	Spans       int       `json:"spans"`
	Errors      int       `json:"errors"`
}

type ObservedException struct {
	model.Exception
	ID          string `json:"id"`
	ApplianceID string `json:"appliance_id"`
}

type Observability struct {
	SQLGroups           []*SQLGroup         `json:"sql_groups"`
	SQLGroupCount       int                 `json:"sql_group_count"`
	ExceptionIssues     []ExceptionIssue    `json:"exception_issues"`
	ExceptionIssueCount int                 `json:"exception_issue_count"`
	Exceptions          int                 `json:"exceptions"`
	RecentExceptions    []ObservedException `json:"recent_exceptions"`
	CallMetrics
	From            time.Time             `json:"from"`
	To              time.Time             `json:"to"`
	LastEventAt     time.Time             `json:"last_event_at"`
	Samples         int                   `json:"samples"`
	InvalidSamples  int                   `json:"invalid_samples"`
	CapacityLimited bool                  `json:"capacity_limited"`
	ServiceCount    int                   `json:"service_count"`
	TraceCount      int                   `json:"trace_count"`
	Buckets         []ObservabilityBucket `json:"buckets"`
	Services        []*ObservedService    `json:"services"`
	Traces          []*ObservedTrace      `json:"traces"`
}

type sampleMean struct {
	sum   float64
	count int
}

func (s *sampleMean) add(value float64) { s.sum += value; s.count++ }
func sampleTotal(samples map[string]*sampleMean) *float64 {
	if len(samples) == 0 {
		return nil
	}
	total := 0.0
	for _, s := range samples {
		total += s.sum / float64(s.count)
	}
	return &total
}

func callFromDocument(d Document) (model.RecordedCall, bool) {
	var c model.RecordedCall
	if json.Unmarshal(d.Data, &c) != nil {
		return c, false
	}
	trace, te := hex.DecodeString(c.TraceID)
	span, se := hex.DecodeString(c.SpanID)
	valid := te == nil && se == nil && len(trace) == 16 && len(span) == 8 && !c.StartedAt.IsZero() && !c.EndedAt.Before(c.StartedAt) && c.EndedAt.Sub(c.StartedAt) <= 24*time.Hour && (c.Status == "ok" || c.Status == "error" || c.Status == "cancelled")
	c.DurationNS = int64(c.EndedAt.Sub(c.StartedAt))
	return c, valid
}

// Aggregation uses the retained event snapshot, never a fabricated sample for missing data.
func (s *Store) Observability(now time.Time, window time.Duration, appliance string) Observability {
	s.mu.RLock()
	records, reviews := s.data.Records, s.data.ExceptionTriage
	s.mu.RUnlock()
	out := aggregateObservability(records, now, window, appliance)
	issues := exceptionIssues(records, reviews, out.From, now, appliance)
	out.ExceptionIssueCount = len(issues)
	out.ExceptionIssues = issues[:min(len(issues), 50)]
	return out
}

func aggregateObservability(records []Document, now time.Time, window time.Duration, appliance string) Observability {
	out := Observability{From: now.Add(-window), To: now, CapacityLimited: len(records) >= 50000, Buckets: make([]ObservabilityBucket, 60), Services: []*ObservedService{}, Traces: []*ObservedTrace{}}
	step := window / 60
	cpu, memory, containers := make([]map[string]*sampleMean, 60), make([]map[string]*sampleMean, 60), make([]map[string]*sampleMean, 60)
	for i := range out.Buckets {
		out.Buckets[i].At = out.From.Add(time.Duration(i+1) * step)
		cpu[i], memory[i], containers[i] = map[string]*sampleMean{}, map[string]*sampleMean{}, map[string]*sampleMean{}
	}
	addSample := func(samples map[string]*sampleMean, key string, value *float64) {
		if value == nil || *value < 0 || math.IsNaN(*value) || math.IsInf(*value, 0) {
			return
		}
		if samples[key] == nil {
			samples[key] = &sampleMean{}
		}
		samples[key].add(*value)
	}
	exceptionCounts := map[string]int{}
	sql := sqlGroups{}
	services, traces, seen := map[string]*ObservedService{}, map[string]*ObservedTrace{}, map[string]bool{}
	for _, d := range records {
		if appliance != "" && d.ApplianceID != appliance {
			continue
		}
		if d.Kind != "exception" && d.Kind != "agent.call" && d.Kind != "process.sample" && d.Kind != "docker.sample" {
			continue
		}
		at := d.ObservedAt
		var call model.RecordedCall
		if d.Kind == "agent.call" {
			var ok bool
			call, ok = callFromDocument(d)
			if !ok {
				out.InvalidSamples++
				continue
			}
			at = call.EndedAt
		}
		if at.After(now) {
			continue
		}
		if at.After(out.LastEventAt) {
			out.LastEventAt = at
		}
		if !at.After(out.From) {
			continue
		}
		i := min(int(at.Sub(out.From)/step), 59)
		key := d.ApplianceID + "\x00"
		switch d.Kind {
		case "exception":
			var ex model.Exception
			if json.Unmarshal(d.Data, &ex) != nil || !validException(ex, now) {
				out.InvalidSamples++
				continue
			}
			if seen["exception\x00"+d.ID] {
				continue
			}
			seen["exception\x00"+d.ID] = true
			out.Exceptions++
			out.Buckets[i].ExceptionsPerMin += 1 / step.Minutes()
			ex.StackTrace = ""
			out.RecentExceptions = append(out.RecentExceptions, ObservedException{Exception: ex, ID: d.ID, ApplianceID: d.ApplianceID})
			name := ex.Service
			if ex.ServiceNamespace != "" {
				name = ex.ServiceNamespace + "/" + name
			}
			serviceKey := key + name
			if services[serviceKey] == nil {
				services[serviceKey] = &ObservedService{Name: name, ApplianceID: d.ApplianceID}
			}
			exceptionCounts[serviceKey]++
		case "process.sample":
			var p struct {
				Key string   `json:"key"`
				CPU *float64 `json:"cpu_percent"`
				RSS *float64 `json:"rss_bytes"`
			}
			if json.Unmarshal(d.Data, &p) != nil || p.Key == "" {
				out.InvalidSamples++
				continue
			}
			addSample(cpu[i], key+p.Key, p.CPU)
			if p.RSS != nil {
				addSample(memory[i], key+p.Key, floatPointer(*p.RSS/(1024*1024)))
			}
		case "docker.sample":
			var c struct {
				ID        string   `json:"container_id"`
				Available bool     `json:"stats_available"`
				Memory    *float64 `json:"memory_bytes"`
			}
			if json.Unmarshal(d.Data, &c) != nil || c.ID == "" {
				out.InvalidSamples++
				continue
			}
			if c.Available && c.Memory != nil {
				addSample(containers[i], key+c.ID, floatPointer(*c.Memory/(1024*1024)))
			}
		case "agent.call":
			spanKey := key + call.TraceID + "\x00" + call.SpanID
			if seen[spanKey] {
				continue
			}
			seen[spanKey] = true
			sql.add(d.ApplianceID, call)
			out.CallMetrics.add(call)
			out.Buckets[i].CallMetrics.add(call)
			name := call.Service
			if name != "" && call.ServiceNamespace != "" {
				name = call.ServiceNamespace + "/" + name
			}
			if name == "" {
				name = call.Agent
			}
			if name == "" {
				name = call.Provider
			}
			if name == "" {
				name = call.Operation
			}
			serviceKey := key + name
			if services[serviceKey] == nil {
				services[serviceKey] = &ObservedService{Name: name, ApplianceID: d.ApplianceID}
			}
			services[serviceKey].add(call)
			traceKey := key + call.TraceID
			if traces[traceKey] == nil {
				traces[traceKey] = &ObservedTrace{TraceID: call.TraceID, ApplianceID: d.ApplianceID, Name: call.Name, StartedAt: call.StartedAt, EndedAt: call.EndedAt}
			}
			t := traces[traceKey]
			if t.Name == "" {
				t.Name = call.Operation
			}
			if call.StartedAt.Before(t.StartedAt) {
				t.Name = call.Name
				if t.Name == "" {
					t.Name = call.Operation
				}
				t.StartedAt = call.StartedAt
			}
			if call.EndedAt.After(t.EndedAt) {
				t.EndedAt = call.EndedAt
			}
			t.Spans++
			if call.Status == "error" {
				t.Errors++
			}
		}
		out.Samples++
	}
	sort.Slice(out.RecentExceptions, func(i, j int) bool { return out.RecentExceptions[i].At.After(out.RecentExceptions[j].At) })
	out.RecentExceptions = out.RecentExceptions[:min(len(out.RecentExceptions), 50)]
	for key, count := range exceptionCounts {
		services[key].Exceptions = count
	}
	out.finish()
	for i := range out.Buckets {
		b := &out.Buckets[i]
		b.finish()
		b.CallsPerMin = float64(b.Calls) / step.Minutes()
		b.IncomingPerMin = float64(b.IncomingCalls) / step.Minutes()
		b.CPUPercent, b.ProcessMiB, b.ContainerMiB = sampleTotal(cpu[i]), sampleTotal(memory[i]), sampleTotal(containers[i])
	}
	for _, service := range services {
		service.finish()
		out.Services = append(out.Services, service)
	}
	sort.Slice(out.Services, func(i, j int) bool {
		if out.Services[i].Calls != out.Services[j].Calls {
			return out.Services[i].Calls > out.Services[j].Calls
		}
		return out.Services[i].ApplianceID+"\x00"+out.Services[i].Name < out.Services[j].ApplianceID+"\x00"+out.Services[j].Name
	})
	for _, trace := range traces {
		trace.DurationMS = float64(trace.EndedAt.Sub(trace.StartedAt)) / float64(time.Millisecond)
		out.Traces = append(out.Traces, trace)
	}
	sort.Slice(out.Traces, func(i, j int) bool {
		if !out.Traces[i].EndedAt.Equal(out.Traces[j].EndedAt) {
			return out.Traces[i].EndedAt.After(out.Traces[j].EndedAt)
		}
		return out.Traces[i].ApplianceID+out.Traces[i].TraceID < out.Traces[j].ApplianceID+out.Traces[j].TraceID
	})
	out.ServiceCount, out.TraceCount = len(out.Services), len(out.Traces)
	out.SQLGroups = sql.finish()
	out.SQLGroupCount = len(out.SQLGroups)
	out.SQLGroups = out.SQLGroups[:min(len(out.SQLGroups), 50)]
	out.Services, out.Traces = out.Services[:min(len(out.Services), 50)], out.Traces[:min(len(out.Traces), 50)]
	return out
}

func (s *Server) observabilityTrace(w http.ResponseWriter, r *http.Request) {
	id, appliance := r.URL.Query().Get("id"), r.URL.Query().Get("appliance")
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 16 || appliance == "" || len(appliance) > 128 {
		problem(w, 400, "a trace ID and appliance are required")
		return
	}
	s.store.mu.RLock()
	records := s.store.data.Records
	s.store.mu.RUnlock()
	spans, seen := []model.RecordedCall{}, map[string]bool{}
	exceptions := []ObservedException{}
	for _, d := range records {
		if d.Kind == "exception" && d.ApplianceID == appliance {
			var ex model.Exception
			if json.Unmarshal(d.Data, &ex) == nil && ex.TraceID == id {
				ex.StackTrace = ""
				exceptions = append(exceptions, ObservedException{Exception: ex, ID: d.ID, ApplianceID: appliance})
			}
		}
		if d.Kind != "agent.call" || d.ApplianceID != appliance {
			continue
		}
		c, ok := callFromDocument(d)
		if !ok || c.TraceID != id || seen[c.SpanID] {
			continue
		}
		seen[c.SpanID] = true
		spans = append(spans, c)
	}
	if len(spans) == 0 && len(exceptions) == 0 {
		problem(w, 404, "trace is no longer in retained history")
		return
	}
	sort.Slice(spans, func(i, j int) bool {
		if !spans[i].StartedAt.Equal(spans[j].StartedAt) {
			return spans[i].StartedAt.Before(spans[j].StartedAt)
		}
		return spans[i].SpanID < spans[j].SpanID
	})
	sort.Slice(exceptions, func(i, j int) bool { return exceptions[i].At.After(exceptions[j].At) })
	jsonResponse(w, 200, map[string]any{"exceptions": exceptions[:min(len(exceptions), 50)], "spans": spans[:min(len(spans), 2000)], "total": len(spans), "appliance_id": appliance})
}

func (s *Server) observabilityException(w http.ResponseWriter, r *http.Request) {
	id, appliance := r.URL.Query().Get("id"), r.URL.Query().Get("appliance")
	if len(id) != 64 || !validApplianceID(appliance) {
		problem(w, 400, "exception ID and appliance are required")
		return
	}
	s.store.mu.RLock()
	records := s.store.data.Records
	s.store.mu.RUnlock()
	for _, d := range records {
		if d.Kind == "exception" && d.ID == id && d.ApplianceID == appliance {
			var ex model.Exception
			if json.Unmarshal(d.Data, &ex) == nil {
				jsonResponse(w, 200, ObservedException{Exception: ex, ID: d.ID, ApplianceID: d.ApplianceID})
				return
			}
		}
	}
	problem(w, 404, "exception is no longer in retained history")
}
