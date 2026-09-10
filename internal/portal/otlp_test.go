package portal

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
)

func TestOTLPTracesExceptionsWireFormatsAndIsolation(t *testing.T) {
	store := testStore(t)
	token := strings.Repeat("a", 64)
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(path, []byte(`{"otel-test":"`+token+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := NewIngest(store, path)
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, media, encoding, credential string, b []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", media)
		r.Header.Set("Content-Encoding", encoding)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	now := time.Now().UTC().Add(-time.Second)
	req := ptraceotlp.NewExportRequest()
	resource := req.Traces().ResourceSpans().AppendEmpty()
	resource.Resource().Attributes().PutStr("service.name", "checkout")
	resource.Resource().Attributes().PutStr("service.namespace", "shop")
	resource.Resource().Attributes().PutStr("appliance_id", "forged")
	resource.Resource().Attributes().PutStr("private.attribute", "DO-NOT-STORE")
	spans := resource.ScopeSpans().AppendEmpty().Spans()
	server := spans.AppendEmpty()
	server.SetTraceID(pcommon.TraceID{1})
	server.SetSpanID(pcommon.SpanID{2})
	server.SetKind(ptrace.SpanKindServer)
	server.SetName("GET /checkout")
	server.SetStartTimestamp(pcommon.NewTimestampFromTime(now.Add(-100 * time.Millisecond)))
	server.SetEndTimestamp(pcommon.NewTimestampFromTime(now))
	server.Status().SetCode(ptrace.StatusCodeError)
	event := server.Events().AppendEmpty()
	event.SetName("exception")
	event.SetTimestamp(pcommon.NewTimestampFromTime(now.Add(-time.Millisecond)))
	event.Attributes().PutStr("exception.type", "ExampleError")
	event.Attributes().PutStr("exception.message", "<img src=x onerror=window.pwned=true>")
	event.Attributes().PutStr("exception.stacktrace", "ExampleError: failed\n  at checkout (app.go:42)\n  at handler (server.go:12)")
	child := spans.AppendEmpty()
	server.CopyTo(child)
	child.SetSpanID(pcommon.SpanID{3})
	child.SetParentSpanID(server.SpanID())
	child.SetKind(ptrace.SpanKindInternal)
	child.Events().RemoveIf(func(ptrace.SpanEvent) bool { return true })
	child.Status().SetCode(ptrace.StatusCodeOk)
	body, _ := req.MarshalJSON()
	if w := send("/v1/traces", "application/json", "", "wrong", body); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := send("/v1/traces", "application/json", "", token, body); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	binary, _ := req.MarshalProto()
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write(binary)
	_ = gz.Close()
	if w := send("/v1/traces", "application/x-protobuf", "gzip", token, compressed.Bytes()); w.Code != 200 || w.Header().Get("Content-Type") != "application/x-protobuf" {
		t.Fatal(w.Code, w.Body.String())
	}
	out := store.Observability(time.Now().UTC(), time.Hour, "")
	if out.Calls != 2 || out.IncomingCalls != 1 || out.Errors != 1 || out.Exceptions != 1 || out.Services[0].Name != "shop/checkout" || out.Services[0].Exceptions != 1 {
		t.Fatalf("bad aggregates: %+v", out)
	}
	if len(out.RecentExceptions) != 1 || out.RecentExceptions[0].StackTrace != "" {
		t.Fatal("stack eagerly included in overview")
	}
	data, _ := json.Marshal(store.data.Records)
	if bytes.Contains(data, []byte("DO-NOT-STORE")) || bytes.Contains(data, []byte("forged")) {
		t.Fatal("unselected resource data persisted")
	}
	for _, d := range store.data.Records {
		if d.ApplianceID != "otel-test" {
			t.Fatal("forged appliance")
		}
	}
	s := testServer(t)
	s.store = store
	ex := out.RecentExceptions[0]
	w := httptest.NewRecorder()
	s.observabilityException(w, httptest.NewRequest("GET", "/api/observability/exception?id="+ex.ID+"&appliance=otel-test", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "app.go:42") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.observabilityException(w, httptest.NewRequest("GET", "/api/observability/exception?id="+ex.ID+"&appliance=another", nil))
	if w.Code != 404 {
		t.Fatal("exception crossed appliance boundary")
	}
	if !roleAllows("viewer", "GET", "/api/observability/exception") {
		t.Fatal("viewer cannot read exceptions")
	}
	if w := requestServer(s, "GET", "/api/observability/exception?id="+ex.ID+"&appliance=otel-test", nil, "", ""); w.Code != 401 {
		t.Fatal("unauthenticated stack access")
	}
	invalid := spans.AppendEmpty()
	server.CopyTo(invalid)
	invalid.SetTraceID(pcommon.TraceID{})
	body, _ = req.MarshalJSON()
	w = send("/v1/traces", "application/json", "", token, body)
	response := ptraceotlp.NewExportResponse()
	if w.Code != 200 || response.UnmarshalJSON(w.Body.Bytes()) != nil || response.PartialSuccess().RejectedSpans() != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := send("/v1/traces", "application/json", "", token, []byte(`{"resourceSpans":`)); w.Code != 400 {
		t.Fatal("malformed JSON accepted")
	}
	empty := ptraceotlp.NewExportRequest()
	body, _ = empty.MarshalJSON()
	if w := send("/v1/traces", "application/json", "", token, body); w.Code != 200 {
		t.Fatal("empty export rejected")
	}
	compressed.Reset()
	gz = gzip.NewWriter(&compressed)
	_, _ = gz.Write(bytes.Repeat([]byte("x"), 9<<20))
	_ = gz.Close()
	if w := send("/v1/traces", "application/json", "gzip", token, compressed.Bytes()); w.Code != 413 {
		t.Fatal("gzip expansion limit", w.Code)
	}

	logs := plogotlp.NewExportRequest()
	lr := logs.Logs().ResourceLogs().AppendEmpty()
	lr.Resource().Attributes().PutStr("service.name", "checkout")
	records := lr.ScopeLogs().AppendEmpty().LogRecords()
	record := records.AppendEmpty()
	record.SetTimestamp(pcommon.NewTimestampFromTime(now))
	record.SetSeverityNumber(plog.SeverityNumberError)
	record.Body().SetStr("background job failed")
	record.Attributes().PutStr("exception.stacktrace", strings.Repeat("<frame>\n", 10000))
	ignored := records.AppendEmpty()
	ignored.SetTimestamp(pcommon.NewTimestampFromTime(now))
	ignored.SetSeverityNumber(plog.SeverityNumberInfo)
	ignored.Body().SetStr("DO-NOT-STORE")
	body, _ = logs.MarshalProto()
	w = send("/v1/logs", "application/x-protobuf", "", token, body)
	logResponse := plogotlp.NewExportResponse()
	if w.Code != 200 || logResponse.UnmarshalProto(w.Body.Bytes()) != nil || logResponse.PartialSuccess().RejectedLogRecords() != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	body, _ = logs.MarshalJSON()
	if w := send("/v1/logs", "application/json", "", token, body); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	out = store.Observability(time.Now().UTC(), time.Hour, "")
	if out.Exceptions != 2 || out.Calls != 2 {
		t.Fatalf("log retry/volume counts: %+v", out)
	}
	for _, d := range store.data.Records {
		if d.Kind == "exception" {
			var ex model.Exception
			_ = json.Unmarshal(d.Data, &ex)
			if ex.Source == "log" && (!ex.Truncated || !strings.Contains(ex.StackTrace, "<frame>\n")) {
				t.Fatal("stack truncation lost structure or flag")
			}
		}
	}
}
