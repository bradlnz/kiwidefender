package portal

import (
	"bytes"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/detection"
	"github.com/bradlnz/kiwidefender/internal/model"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
)

func TestOTLPRequestEvidenceOptInAndRetention(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	req := ptraceotlp.NewExportRequest()
	resource := req.Traces().ResourceSpans().AppendEmpty()
	resource.Resource().Attributes().PutStr("service.name", "request-fixture")
	span := resource.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("POST /search")
	span.SetKind(ptrace.SpanKindServer)
	span.SetTraceID(pcommon.TraceID{1})
	span.SetSpanID(pcommon.SpanID{2})
	span.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
	span.SetEndTimestamp(pcommon.NewTimestampFromTime(now))
	attrs := span.Attributes()
	attrs.PutStr("security.action", "blocked")
	attrs.PutStr("security.matched_rule", "sql_syntax")
	attrs.PutStr("kiwidefender.request.headers", `{"Content-Type":["application/json"],"Authorization":["private-token"]}`)
	attrs.PutStr("kiwidefender.request.body", `{"query":"UNION SELECT example","password":"private-password"}`)
	for _, enabled := range []bool{false, true} {
		attrs.PutBool("kiwidefender.request.capture", enabled)
		body, _ := req.MarshalJSON()
		events, rejected, err := decodeTraces(body, "application/json", now)
		if err != nil || rejected != 0 || len(events) != 2 {
			t.Fatal("trace rejected", err, rejected)
		}
		call := events[0].Data.(model.RecordedCall)
		indicator := events[1].Data.(detection.Indicator)
		if (call.Request != nil) != enabled || (indicator.Request != nil) != enabled {
			t.Fatal("request capture did not follow opt-in")
		}
		b, _ := json.Marshal(events)
		if bytes.Contains(b, []byte("private-")) {
			t.Fatal("raw credentials survived decoding")
		}
		if !enabled {
			continue
		}
		s := testServer(t)
		// Direct SDK batches receive the same sanitization as OTLP.
		indicator.Request.Body = json.RawMessage(`{"query":"fixture","password":"private-direct-event"}`)
		events[1].Data = indicator
		batch, _ := json.Marshal(map[string]any{"format": "kiwidefender.events/v1", "events": events})
		if err := s.store.ApplyEvents(batch, "request-fixture"); err != nil {
			t.Fatal(err)
		}
		result, err := s.store.Search(url.Values{"kind": {"security.indicator"}})
		if err != nil || len(result.Items) != 1 {
			t.Fatal("missing request alert", err)
		}
		if bytes.Contains(result.Items[0].Data, []byte("private-")) || !bytes.Contains(result.Items[0].Data, []byte("[REDACTED]")) {
			t.Fatal("unsafe request evidence persisted")
		}
		evidence, err := jevEvidence(result.Items[0])
		if err != nil || evidence.Request != nil {
			t.Fatal("request content included in assessment")
		}
	}
}
