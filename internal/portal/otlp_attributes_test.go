package portal

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
)

func TestOTLPDatabaseQueryDetails(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	req := ptraceotlp.NewExportRequest()
	resource := req.Traces().ResourceSpans().AppendEmpty()
	resource.Resource().Attributes().PutStr("service.name", "ctrlsignal")
	span := resource.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("SELECT products")
	span.SetKind(ptrace.SpanKindClient)
	span.SetTraceID(pcommon.TraceID{1})
	span.SetSpanID(pcommon.SpanID{2})
	span.SetParentSpanID(pcommon.SpanID{3})
	span.SetStartTimestamp(pcommon.NewTimestampFromTime(now.Add(-time.Millisecond)))
	span.SetEndTimestamp(pcommon.NewTimestampFromTime(now))
	attrs := span.Attributes()
	attrs.PutStr("db.system", "postgresql")
	attrs.PutStr("tenant.id", "customer-a")
	attrs.PutStr("tenant.name", "Customer A")
	attrs.PutStr("kiwidefender.layer", "frontend")
	attrs.PutStr("code.function.name", "Orders#create")
	attrs.PutStr("db.statement", "SELECT * FROM products WHERE id = ?")
	attrs.PutInt("db.response.returned_rows", 1)
	attrs.PutStr("db.query.parameter.1", "DO-NOT-STORE")
	attrs.PutStr("http.request.header.authorization", "DO-NOT-STORE")
	for _, binary := range []bool{false, true} {
		body, _ := req.MarshalJSON()
		media := "application/json"
		if binary {
			body, _ = req.MarshalProto()
			media = "application/x-protobuf"
		}
		events, rejected, err := decodeTraces(body, media, now)
		if err != nil || rejected != 0 || len(events) != 1 {
			t.Fatal(err, rejected, len(events))
		}
		data, _ := json.Marshal(events[0].Data)
		var call model.RecordedCall
		if err := json.Unmarshal(data, &call); err != nil {
			t.Fatal(err)
		}
		if call.OTelAttributes["db.query.text"] != "SELECT * FROM products WHERE id = ?" || call.OTelAttributes["db.response.returned_rows"] != "1" || call.ParentSpanID != span.ParentSpanID().String() || call.DurationNS != 1000000 {
			t.Fatalf("Lost query details: %+v", call)
		}
		if call.OTelAttributes["kiwidefender.layer"] != "frontend" || call.OTelAttributes["code.function.name"] != "Orders#create" {
			t.Fatal("lost trace layer/function")
		}
		if call.OTelAttributes["tenant.id"] != "customer-a" || call.OTelAttributes["tenant.name"] != "Customer A" {
			t.Fatal("lost tenant identity")
		}
		if strings.Contains(string(data), "DO-NOT-STORE") {
			t.Fatal("unselected secret persisted")
		}
	}
	attrs.PutStr("db.query.text", strings.Repeat("<", 10000))
	selected := otelSpanAttributes(attrs)
	if selected["kiwidefender.db.query_truncated"] != "true" || len(selected["db.query.text"]) > 2048 || !strings.HasPrefix(selected["db.query.text"], "<") {
		t.Fatal("query bounds or current convention precedence failed")
	}
}

func TestOTLPRequestSecurityOutcomes(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	req := ptraceotlp.NewExportRequest()
	resource := req.Traces().ResourceSpans().AppendEmpty()
	resource.Resource().Attributes().PutStr("service.name", "ctrlsignal")
	span := resource.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("POST /signin")
	span.SetKind(ptrace.SpanKindServer)
	span.SetTraceID(pcommon.TraceID{1})
	span.SetSpanID(pcommon.SpanID{2})
	span.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
	span.SetEndTimestamp(pcommon.NewTimestampFromTime(now))
	span.Attributes().PutStr("security.action", "blocked")
	span.Attributes().PutStr("security.matched_rule", "logins/ip")
	span.Attributes().PutInt("http.response.status_code", 429)
	body, _ := req.MarshalJSON()
	events, rejected, err := decodeTraces(body, "application/json", now)
	if err != nil || rejected != 0 || len(events) != 2 || events[1].Kind != "security.indicator" {
		t.Fatal(err, rejected, events)
	}
	span.Attributes().PutStr("security.action", "passed_configured_rules")
	span.Attributes().PutInt("http.response.status_code", 200)
	body, _ = req.MarshalJSON()
	events, rejected, err = decodeTraces(body, "application/json", now)
	if err != nil || rejected != 0 || len(events) != 1 {
		t.Fatal("allowed request must remain indexed without a false alert")
	}
}
