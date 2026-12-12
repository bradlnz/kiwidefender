package portal

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bradlnz/kiwidefender/internal/detection"
	"github.com/bradlnz/kiwidefender/internal/ingest"
	"github.com/bradlnz/kiwidefender/internal/model"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func otlpProblem(w http.ResponseWriter, r *http.Request, code int, message string) {
	rpcCode := int32(3)
	switch code {
	case 401:
		rpcCode = 16
	case 429, 413:
		rpcCode = 8
	case 503:
		rpcCode = 14
	}
	result := &status.Status{Code: rpcCode, Message: message}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var b []byte
	if media == "application/x-protobuf" {
		b, _ = proto.Marshal(result)
	} else {
		media = "application/json"
		b, _ = protojson.Marshal(result)
	}
	w.Header().Set("Content-Type", media)
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// OTLP shares appliance authentication, durable event storage and bounded retention.
// Use the official decoder for both wire encodings; retain selected metadata only.
func (h *Ingest) serveOTLP(w http.ResponseWriter, r *http.Request, appliance string) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (media != "application/json" && media != "application/x-protobuf") {
		otlpProblem(w, r, 415, "use application/json or application/x-protobuf")
		return
	}
	defer r.Body.Close()
	var reader io.Reader = http.MaxBytesReader(w, r.Body, 8<<20)
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(reader)
		if err != nil {
			otlpProblem(w, r, 400, "invalid gzip payload")
			return
		}
		defer gz.Close()
		reader = gz
	default:
		otlpProblem(w, r, 415, "unsupported content encoding")
		return
	}
	b, err := io.ReadAll(io.LimitReader(reader, (8<<20)+1))
	var oversized *http.MaxBytesError
	if len(b) > 8<<20 || errors.As(err, &oversized) {
		otlpProblem(w, r, 413, "OTLP payload exceeds 8 MiB")
		return
	}
	if err != nil {
		otlpProblem(w, r, 400, "cannot read OTLP payload")
		return
	}
	var events []model.Event
	var rejected int64
	if r.URL.Path == "/v1/logs" {
		events, rejected, err = decodeExceptionLogs(b, media, time.Now().UTC())
	} else {
		events, rejected, err = decodeTraces(b, media, time.Now().UTC())
	}
	if err != nil {
		otlpProblem(w, r, 400, err.Error())
		return
	}
	if len(events) > 0 {
		h.store.mu.RLock()
		tags := h.store.data.Appliances[appliance].Tags
		h.store.mu.RUnlock()
		batch, _ := json.Marshal(map[string]any{"format": "kiwidefender.events/v1", "tags": tags, "events": events})
		if err = h.store.ApplyEvents(batch, appliance); err != nil {
			w.Header().Set("Retry-After", "5")
			otlpProblem(w, r, 503, "telemetry storage unavailable; retry export")
			return
		}
	}
	if r.URL.Path == "/v1/logs" {
		response := plogotlp.NewExportResponse()
		if rejected > 0 {
			response.PartialSuccess().SetRejectedLogRecords(rejected)
			response.PartialSuccess().SetErrorMessage("Only exception events and error/fatal logs with valid timestamps are stored")
		}
		if media == "application/json" {
			b, err = response.MarshalJSON()
		} else {
			b, err = response.MarshalProto()
		}
	} else {
		response := ptraceotlp.NewExportResponse()
		if rejected > 0 {
			response.PartialSuccess().SetRejectedSpans(rejected)
			response.PartialSuccess().SetErrorMessage("Invalid span identity, kind, name or timestamps; retention accepts the last seven days")
		}
		if media == "application/json" {
			b, err = response.MarshalJSON()
		} else {
			b, err = response.MarshalProto()
		}
	}
	if err != nil {
		otlpProblem(w, r, 503, "cannot encode export response")
		return
	}
	w.Header().Set("Content-Type", media)
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

func otelLabel(attrs pcommon.Map, key string) string {
	value, ok := attrs.Get(key)
	if !ok || value.Type() != pcommon.ValueTypeStr {
		return ""
	}
	return label(value.Str(), 128)
}

func decodeTraces(b []byte, media string, now time.Time) ([]model.Event, int64, error) {
	var err error
	request := ptraceotlp.NewExportRequest()
	if media == "application/json" {
		err = request.UnmarshalJSON(b)
	} else {
		err = request.UnmarshalProto(b)
	}
	if err != nil {
		return nil, 0, errors.New("invalid OTLP trace payload")
	}
	if request.Traces().SpanCount() > 1024 {
		return nil, 0, errors.New("OTLP batch exceeds 1024 spans")
	}
	events := []model.Event{}
	rejected := int64(0)
	resources := request.Traces().ResourceSpans()
	for i := 0; i < resources.Len(); i++ {
		resource := resources.At(i)
		service := otelLabel(resource.Resource().Attributes(), "service.name")
		if service == "" {
			service = "unknown_service"
		}
		namespace := otelLabel(resource.Resource().Attributes(), "service.namespace")
		scopes := resource.ScopeSpans()
		for j := 0; j < scopes.Len(); j++ {
			spans := scopes.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				span := spans.At(k)
				call := model.Call{Operation: "otel.span", Service: service, ServiceNamespace: namespace, SpanKind: span.Kind().String(), Name: label(span.Name(), 128), TraceID: span.TraceID().String(), SpanID: span.SpanID().String(), StartedAt: span.StartTimestamp().AsTime(), EndedAt: span.EndTimestamp().AsTime(), Status: "ok"}
				// pdata kind strings are title case; use stable lower-case stored labels.
				call.SpanKind = map[ptrace.SpanKind]string{ptrace.SpanKindUnspecified: "unspecified", ptrace.SpanKindInternal: "internal", ptrace.SpanKindServer: "server", ptrace.SpanKindClient: "client", ptrace.SpanKindProducer: "producer", ptrace.SpanKindConsumer: "consumer"}[span.Kind()]
				if !span.ParentSpanID().IsEmpty() {
					call.ParentSpanID = span.ParentSpanID().String()
				}
				if span.Status().Code() == ptrace.StatusCodeError {
					call.Status = "error"
				}
				call.ErrorType = otelLabel(span.Attributes(), "error.type")
				if call.Name == "" || call.EndedAt.Before(now.Add(-7*24*time.Hour)) || ingest.Validate(call, now) != nil {
					rejected++
					continue
				}
				key := hashID("otel", call.TraceID, call.SpanID)
				recorded := model.RecordedCall{Call: call, CallKey: key, DurationNS: call.EndedAt.Sub(call.StartedAt).Nanoseconds(), Correlation: "OpenTelemetry resource metadata; not process attestation"}
				recorded.OTelAttributes = otelSpanAttributes(span.Attributes())
				recorded.Request = otelRequest(span.Attributes())
				events = append(events, model.Event{SchemaVersion: 1, ID: key, ObservedAt: call.EndedAt, Kind: "agent.call", Data: recorded})
				if call.SpanKind == "server" {
					attrs := recorded.OTelAttributes
					status, _ := strconv.Atoi(attrs["http.response.status_code"])
					if status == 0 {
						status, _ = strconv.Atoi(attrs["http.status_code"])
					}
					indicator := detection.Indicator{Source: "application.http", Severity: "LOW", Status: status, Method: attrs["http.request.method"], Request: recorded.Request}
					if indicator.Method == "" {
						indicator.Method = attrs["http.method"]
					}
					switch {
					case attrs["security.action"] == "blocked":
						indicator.Category, indicator.Rule = "http.request_blocked", attrs["security.matched_rule"]
					case status == 401 || status == 403:
						indicator.Category, indicator.Rule = "http.auth_failed", "http.access_denied"
					case status >= 500:
						indicator.Category, indicator.Rule, indicator.Severity = "http.server_error", "http.server_error", "INFO"
					}
					if indicator.Category != "" && detection.Valid(indicator) {
						events = append(events, model.Event{SchemaVersion: 1, ID: hashID("http-security", call.TraceID, call.SpanID), ObservedAt: call.EndedAt, Kind: "security.indicator", Data: indicator})
					}
				}
				spanEvents := span.Events()
				count := 0
				for n := 0; n < spanEvents.Len(); n++ {
					event := spanEvents.At(n)
					if event.Name() != "exception" && otelLabel(event.Attributes(), "exception.type") == "" && otelLabel(event.Attributes(), "exception.stacktrace") == "" {
						continue
					}
					if count >= 3 {
						break
					}
					ex := otelException(event.Attributes(), event.Timestamp().AsTime(), service, namespace, call.TraceID, call.SpanID, "span event")
					if !validException(ex, now) {
						continue
					}
					if spanEvents.Len() > 3 || span.DroppedEventsCount() > 0 {
						ex.Truncated = true
					}
					events = append(events, exceptionEvent(ex))
					count++
				}

			}
		}
	}
	return events, rejected, nil
}

func decodeExceptionLogs(b []byte, media string, now time.Time) ([]model.Event, int64, error) {
	request := plogotlp.NewExportRequest()
	var err error
	if media == "application/json" {
		err = request.UnmarshalJSON(b)
	} else {
		err = request.UnmarshalProto(b)
	}
	if err != nil {
		return nil, 0, errors.New("invalid OTLP log payload")
	}
	if request.Logs().LogRecordCount() > model.MaxEventBatch {
		return nil, 0, errors.New("OTLP batch exceeds 4096 log records")
	}
	events := []model.Event{}
	rejected := int64(0)
	resources := request.Logs().ResourceLogs()
	for i := 0; i < resources.Len(); i++ {
		resource := resources.At(i)
		service := otelLabel(resource.Resource().Attributes(), "service.name")
		if service == "" {
			service = "unknown_service"
		}
		namespace := otelLabel(resource.Resource().Attributes(), "service.namespace")
		scopes := resource.ScopeLogs()
		for j := 0; j < scopes.Len(); j++ {
			logs := scopes.At(j).LogRecords()
			for k := 0; k < logs.Len(); k++ {
				log := logs.At(k)
				if log.EventName() != "exception" && log.SeverityNumber() < plog.SeverityNumberError && otelLabel(log.Attributes(), "exception.type") == "" && otelLabel(log.Attributes(), "exception.stacktrace") == "" {
					rejected++
					continue
				}
				at := log.Timestamp()
				if at == 0 {
					at = log.ObservedTimestamp()
				}
				trace, span := "", ""
				if !log.TraceID().IsEmpty() {
					trace = log.TraceID().String()
				}
				if !log.SpanID().IsEmpty() {
					span = log.SpanID().String()
				}
				ex := otelException(log.Attributes(), at.AsTime(), service, namespace, trace, span, "log")
				if ex.Message == "" && log.Body().Type() == pcommon.ValueTypeStr {
					ex.Message = diagnosticText(log.Body().Str(), 1024)
					if len(log.Body().Str()) > len(ex.Message) {
						ex.Truncated = true
					}
				}
				boundException(&ex)
				if !validException(ex, now) {
					rejected++
					continue
				}
				events = append(events, exceptionEvent(ex))
			}
		}
	}
	return events, rejected, nil
}

// Only bounded diagnostic fields are retained; query parameters and headers are never selected.
func otelSpanAttributes(attrs pcommon.Map) map[string]string {
	out := map[string]string{}
	for _, key := range []string{"tenant.id", "tenant.name", "kiwidefender.layer", "code.function.name", "code.function", "code.namespace", "security.action", "security.ruleset", "security.matched_rule", "security.payload_inspection", "db.system", "db.system.name", "db.name", "db.namespace", "db.operation", "db.operation.name", "db.sql.table", "db.collection.name", "db.response.returned_rows", "db.response.affected_rows", "server.address", "server.port", "net.peer.name", "net.peer.port", "http.method", "http.request.method", "http.route", "http.status_code", "http.response.status_code"} {
		if value, ok := attrs.Get(key); ok && (value.Type() == pcommon.ValueTypeStr || value.Type() == pcommon.ValueTypeInt) {
			out[key] = diagnosticText(value.AsString(), 128)
		}
	}
	// Accept the current convention and the older name used by Ruby's PG instrumentation.
	for _, key := range []string{"db.query.text", "db.statement"} {
		if value, ok := attrs.Get(key); ok && value.Type() == pcommon.ValueTypeStr {
			out["db.query.text"] = diagnosticText(value.Str(), 2048)
			if len(value.Str()) > 2048 {
				out["kiwidefender.db.query_truncated"] = "true"
			}
			break
		}
	}
	return out
}

func otelException(attrs pcommon.Map, at time.Time, service, namespace, trace, span, source string) model.Exception {
	ex := model.Exception{At: at, Service: service, ServiceNamespace: namespace, TraceID: trace, SpanID: span, Source: source, Type: otelLabel(attrs, "exception.type")}
	if ex.Type == "" {
		ex.Type = "Error"
	}
	for key, dest := range map[string]*string{"exception.message": &ex.Message, "exception.stacktrace": &ex.StackTrace} {
		if value, ok := attrs.Get(key); ok && value.Type() == pcommon.ValueTypeStr {
			limit := 1024
			if key == "exception.stacktrace" {
				limit = 16384
			}
			*dest = diagnosticText(value.Str(), limit)
			if len(value.Str()) > len(*dest) {
				ex.Truncated = true
			}
		}
	}
	boundException(&ex)
	return ex
}

func boundException(ex *model.Exception) {
	// ponytail: bounded diagnostics reuse the 32 KiB event store; use blob storage if full oversized stacks are needed.
	for {
		b, _ := json.Marshal(ex)
		if len(b) <= 28<<10 {
			return
		}
		ex.StackTrace = diagnosticText(ex.StackTrace, len(ex.StackTrace)/2)
		ex.Truncated = true
	}
}

func diagnosticText(s string, limit int) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsControl(c) && c != '\n' && c != '\r' && c != '\t' {
			c = ' '
		}
		if b.Len()+utf8.RuneLen(c) > limit {
			break
		}
		b.WriteRune(c)
	}
	return b.String()
}

func validException(e model.Exception, now time.Time) bool {
	if e.At.IsZero() || e.At.Before(now.Add(-7*24*time.Hour)) || e.At.After(now.Add(5*time.Minute)) || e.Service == "" || e.Type == "" {
		return false
	}
	if e.Source != "log" && e.Source != "span event" {
		return false
	}
	for _, s := range []string{e.Service, e.ServiceNamespace, e.Type} {
		if len(s) > 128 || label(s, 128) != s {
			return false
		}
	}
	if len(e.Message) > 1024 || len(e.StackTrace) > 16384 || diagnosticText(e.Message, 1024) != e.Message || diagnosticText(e.StackTrace, 16384) != e.StackTrace {
		return false
	}
	for id, n := range map[string]int{e.TraceID: 32, e.SpanID: 16} {
		if id == "" {
			continue
		}
		if len(id) != n || strings.Trim(id, "0") == "" {
			return false
		}
		for _, c := range id {
			if !strings.ContainsRune("0123456789abcdef", c) {
				return false
			}
		}
	}
	return e.SpanID == "" || e.TraceID != ""
}

func exceptionEvent(ex model.Exception) model.Event {
	key := hashID("exception", ex.Service, ex.ServiceNamespace, ex.TraceID, ex.SpanID, strconv.FormatInt(ex.At.UnixNano(), 10), ex.Type, ex.Message, ex.StackTrace)
	return model.Event{SchemaVersion: 1, ID: key, ObservedAt: ex.At, Kind: "exception", Data: ex}
}
