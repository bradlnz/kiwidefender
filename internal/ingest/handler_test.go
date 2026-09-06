package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/pipeline"
	"github.com/bradlnz/kiwidefender/internal/procfs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockQueue struct {
	events []model.Event
	reject bool
}

func (q *mockQueue) Event(k string, d any) model.Event { return model.Event{Kind: k, Data: d} }
func (q *mockQueue) Submit(_ context.Context, e []model.Event) error {
	if q.reject {
		return pipeline.ErrUnavailable
	}
	q.events = append(q.events, e...)
	return nil
}
func validCall() model.Call {
	return model.Call{TraceID: strings.Repeat("a", 32), SpanID: strings.Repeat("b", 16), Operation: "execute_tool", Tool: "search", StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now(), Status: "ok"}
}
func request(t *testing.T, q *mockQueue, index *procfs.Index, body []byte, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	token := strings.Repeat("s", 32)
	h, err := New(q, index, token)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/agent-calls", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if auth {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.Auth(h).ServeHTTP(w, r)
	return w
}
func payload(calls ...model.Call) []byte {
	b, _ := json.Marshal(map[string]any{"calls": calls})
	return b
}
func TestAuthAndCorrelation(t *testing.T) {
	q := &mockQueue{}
	call := validCall()
	call.Process = model.Identity{BootID: "boot", PIDNamespace: "pid:[42]", PID: 1, StartTicks: 123}
	index := &procfs.Index{}
	index.Replace(map[int]model.Process{90: {Key: "process-key", Identity: call.Process, ContainerID: "container"}})
	if w := request(t, q, index, payload(call), false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(t, q, index, payload(call), true); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	record := q.events[0].Data.(model.RecordedCall)
	if record.MatchedProcess != "process-key" || record.MatchedContainer != "container" || record.DurationNS <= 0 {
		t.Fatal(record)
	}
	call.Process.StartTicks++
	request(t, q, index, payload(call), true)
	if q.events[1].Data.(model.RecordedCall).Correlation != "unmatched_self_reported_identity" {
		t.Fatal("reused PID matched")
	}
}
func TestRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	base := string(payload(validCall()))
	for _, body := range []string{strings.Replace(base, `"calls":`, `"prompt":"secret","calls":`, 1), base + ` {}`, `{"calls":[]}`} {
		q := &mockQueue{}
		w := request(t, q, nil, []byte(body), true)
		if w.Code != 400 || len(q.events) != 0 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
func TestRejectsOversizedAndFullQueue(t *testing.T) {
	q := &mockQueue{}
	c := validCall()
	c.Name = strings.Repeat("x", 300000)
	if w := request(t, q, nil, payload(c), true); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatal(w.Code)
	}
	q.reject = true
	if w := request(t, q, nil, payload(validCall()), true); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code)
	}
}
func TestInvalidBatchIsAtomic(t *testing.T) {
	q := &mockQueue{}
	bad := validCall()
	bad.TraceID = "invalid"
	if w := request(t, q, nil, payload(validCall(), bad), true); w.Code != 400 || len(q.events) != 0 {
		t.Fatal("partial invalid batch accepted")
	}
}
func TestValidation(t *testing.T) {
	negative := int64(-1)
	mutations := []func(*model.Call){func(c *model.Call) { c.TraceID = strings.Repeat("0", 32) }, func(c *model.Call) { c.ParentSpanID = c.SpanID }, func(c *model.Call) { c.InputTokens = &negative }, func(c *model.Call) { c.Name = "name\nsecret" }, func(c *model.Call) { c.EndedAt = c.StartedAt.Add(-time.Second) }, func(c *model.Call) { c.Operation = "shell" }, func(c *model.Call) { c.EndedAt = time.Now().Add(time.Hour) }}
	for i, mutate := range mutations {
		c := validCall()
		mutate(&c)
		if Validate(c, time.Now()) == nil {
			t.Fatal(i)
		}
	}
}

func TestTokenRotationAndRateLimit(t *testing.T) {
	q := &mockQueue{}
	token := strings.Repeat("s", 32)
	h, err := New(q, nil, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetRate(1, 64); err != nil {
		t.Fatal(err)
	}
	if !h.allow(64) || h.allow(1) {
		t.Fatal("rate cap not enforced")
	}
	if err := h.RotateToken("short"); err == nil {
		t.Fatal("unsafe rotation accepted")
	}
	send := func(token string) int {
		r := httptest.NewRequest("POST", "/v1/agent-calls", bytes.NewReader(payload(validCall())))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.Auth(h).ServeHTTP(w, r)
		return w.Code
	}
	if send(token) != 429 {
		t.Fatal("valid old token should hit rate limit, not auth failure")
	}
	newer := strings.Repeat("n", 32)
	if err := h.RotateToken(newer); err != nil {
		t.Fatal(err)
	}
	if send(token) != 401 || send(newer) != 429 {
		t.Fatal("rotation failed")
	}
	if len(q.events) != 0 {
		t.Fatal("rate-limited records persisted")
	}
}

type uncertainQueue struct{ mockQueue }

func (q *uncertainQueue) Submit(context.Context, []model.Event) error { return pipeline.ErrUncertain }
func TestUncertainPersistenceNotReportedAsRejection(t *testing.T) {
	h, _ := New(&uncertainQueue{}, nil, strings.Repeat("s", 32))
	r := httptest.NewRequest("POST", "/v1/agent-calls", bytes.NewReader(payload(validCall())))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 504 || w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), "unknown") {
		t.Fatal(w.Code, w.Body)
	}
}
func TestFsyncResponseAndCanonicalCallKey(t *testing.T) {
	q := &mockQueue{}
	c := validCall()
	c.TraceID = strings.ToUpper(c.TraceID)
	w := request(t, q, nil, payload(c), true)
	if !strings.Contains(w.Body.String(), "local_fsync") {
		t.Fatal(w.Body.String())
	}
	recorded := q.events[0].Data.(model.RecordedCall)
	if recorded.CallKey != strings.ToLower(c.TraceID)+":"+c.SpanID {
		t.Fatal(recorded.CallKey)
	}
}
