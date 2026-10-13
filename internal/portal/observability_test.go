package portal

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func TestTraceNameUsesEarliestSpanRegardlessOfArrivalOrder(t *testing.T) {
	now := time.Now().UTC()
	var records []Document
	for i, name := range []string{"SQL query", "browser GET"} {
		start := now.Add(time.Duration(-i-1) * time.Second)
		body, err := json.Marshal(model.RecordedCall{Call: model.Call{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: []string{"1111111111111111", "2222222222222222"}[i], Name: name, Status: "ok", StartedAt: start, EndedAt: start.Add(time.Millisecond)}})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, Document{ApplianceID: "app", Kind: "agent.call", ObservedAt: start, Data: body})
	}
	result := aggregateObservability(records, now, time.Hour, "")
	if len(result.Traces) != 1 || result.Traces[0].Name != "browser GET" {
		t.Fatal(result.Traces)
	}
}

func TestObservabilityWindowsIsolationAndTraceDetails(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	var records []Document
	add := func(appliance, kind string, at time.Time, value any) {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, Document{ApplianceID: appliance, Kind: kind, ObservedAt: at, Data: b})
	}
	traceA, traceB := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	call := func(appliance, trace, span, status string, start time.Time, duration int) {
		add(appliance, "agent.call", start, model.RecordedCall{Call: model.Call{TraceID: trace, SpanID: span, Agent: "runner", Operation: "execute_tool", Status: status, StartedAt: start, EndedAt: start.Add(time.Duration(duration) * time.Millisecond)}})
	}
	start := now.Add(-3 * time.Minute)
	call("one", traceA, "1111111111111111", "error", start, 40)
	call("one", traceA, "2222222222222222", "ok", start.Add(10*time.Millisecond), 10)
	call("one", traceB, "3333333333333333", "cancelled", start, 20)
	call("two", traceA, "1111111111111111", "ok", start, 30)
	call("one", traceA, "1111111111111111", "error", start, 40) // Duplicate span must not inflate counts.
	call("one", traceB, "4444444444444444", "ok", now.Add(-2*time.Hour), 50)
	call("one", traceB, "5555555555555555", "ok", now.Add(time.Minute), 50)
	add("one", "process.sample", now.Add(-40*time.Second), map[string]any{"key": "same", "cpu_percent": 10, "rss_bytes": 2 * 1024 * 1024})
	add("one", "process.sample", now.Add(-20*time.Second), map[string]any{"key": "same", "cpu_percent": 30, "rss_bytes": 4 * 1024 * 1024})
	add("two", "process.sample", now.Add(-20*time.Second), map[string]any{"key": "same", "cpu_percent": 50, "rss_bytes": 5 * 1024 * 1024})
	add("one", "docker.sample", now.Add(-20*time.Second), map[string]any{"container_id": "unavailable", "stats_available": false, "memory_bytes": 0})
	records = append(records, Document{Kind: "process.sample", ObservedAt: now, Data: json.RawMessage(`{`)})
	out := aggregateObservability(records, now, time.Hour, "")
	if out.Calls != 4 || out.Errors != 1 || out.Cancelled != 1 || *out.P50MS != 20 || *out.P95MS != 40 || *out.ErrorRate != 25 {
		t.Fatalf("bad call aggregates: %+v", out.CallMetrics)
	}
	if out.ServiceCount != 2 || out.TraceCount != 3 || out.InvalidSamples != 1 {
		t.Fatalf("scope/counts: %+v", out)
	}
	if *out.Buckets[59].CPUPercent != 70 || *out.Buckets[59].ProcessMiB != 8 || out.Buckets[59].ContainerMiB != nil {
		t.Fatalf("sample averages/isolation: %+v", out.Buckets[59])
	}
	if out.Buckets[0].CPUPercent != nil || out.Buckets[0].P95MS != nil || out.Buckets[0].ErrorRate != nil {
		t.Fatal("missing measurements became zeros")
	}
	for _, trace := range out.Traces {
		if trace.ApplianceID == "one" && trace.TraceID == traceA && (trace.Spans != 2 || trace.DurationMS != 40) {
			t.Fatalf("overlapping spans inflated trace duration: %+v", trace)
		}
	}
	filtered := aggregateObservability(records, now, time.Hour, "one")
	if filtered.Calls != 3 || filtered.ServiceCount != 1 || *filtered.Buckets[59].CPUPercent != 20 {
		t.Fatal("appliance filter leaked another appliance")
	}
	s := testServer(t)
	s.store.data.Records = records
	w := httptest.NewRecorder()
	s.observabilityTrace(w, httptest.NewRequest("GET", "/api/observability/trace?id="+traceA+"&appliance=one", nil))
	var detail struct {
		Total int
		Spans []model.RecordedCall
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Total != 2 || len(detail.Spans) != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.observabilityTrace(w, httptest.NewRequest("GET", "/api/observability/trace?id=bad&appliance=one", nil))
	if w.Code != 400 {
		t.Fatal("invalid trace ID accepted")
	}
	cookie, csrf := login(t, s)
	if response := requestServer(s, "GET", "/api/observability/trace?id="+traceA+"&appliance=one", nil, cookie, csrf); response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	if !roleAllows("viewer", "GET", "/api/observability/trace") {
		t.Fatal("viewer cannot read traces")
	}
	if response := requestServer(s, "GET", "/api/overview?view=observability&window=0", nil, cookie, csrf); response.Code != 400 {
		t.Fatal("invalid window accepted")
	}
	if response := requestServer(s, "GET", "/api/observability/trace?id="+traceA+"&appliance=one", nil, "", ""); response.Code != 401 {
		t.Fatal("unauthenticated trace access")
	}
}
