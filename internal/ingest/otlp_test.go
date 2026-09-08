package ingest

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func TestCodexOTLPAuthPrivacyAndDurability(t *testing.T) {
	q := &mockQueue{}
	token := strings.Repeat("s", 32)
	h, _ := New(q, nil, token)
	attrs := []any{}
	for key, value := range map[string]string{"event.name": "codex.tool_result", "conversation.id": "conversation", "call_id": "call", "tool_name": "exec", "tool_namespace": "functions", "model": "test-model", "duration_ms": "12", "success": "true", "arguments": "secret-arguments", "output": "secret-output", "user.email": "secret-email"} {
		attrs = append(attrs, map[string]any{"key": key, "value": map[string]string{"stringValue": value}})
	}
	log := map[string]any{"timeUnixNano": strconv.FormatInt(time.Now().UnixNano(), 10), "attributes": attrs, "body": map[string]string{"stringValue": "secret-body"}}
	b, _ := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{"scopeLogs": []any{map[string]any{"logRecords": []any{log}}}}}})
	send := func(auth bool, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/logs", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.Auth(h).ServeHTTP(w, r)
		return w
	}
	if w := send(false, b); w.Code != 401 || len(q.events) != 0 {
		t.Fatal(w.Code)
	}
	for i := 0; i < 2; i++ {
		if w := send(true, b); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "{}" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	first, second := q.events[0].Data.(model.RecordedCall), q.events[1].Data.(model.RecordedCall)
	if first.CallKey != second.CallKey || first.Tool != "functions.exec" || first.DurationNS != 12000000 || first.Agent != "codex" || first.MatchedProcess != "" {
		t.Fatal(first, second)
	}
	stored, _ := json.Marshal(q.events)
	if bytes.Contains(stored, []byte("secret-")) {
		t.Fatal("private payload persisted")
	}
	q.reject = true
	if w := send(true, b); w.Code != 503 {
		t.Fatal("acknowledged failed persistence", w.Code)
	}
	if w := send(true, append(b, []byte(" {}")...)); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := send(true, bytes.ReplaceAll(b, []byte(`"duration_ms","value":{"stringValue":"12"}`), []byte(`"duration_ms","value":{"stringValue":"-1"}`))); w.Code != 400 {
		t.Fatal("invalid duration accepted", w.Code)
	}
}
