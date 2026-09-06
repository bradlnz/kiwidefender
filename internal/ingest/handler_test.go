package ingest

import (
	"bytes"
	"encoding/json"
	"github.com/bradlnz/kiwidefender/internal/model"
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
func (q *mockQueue) Batch(e []model.Event) bool {
	if q.reject {
		return false
	}
	q.events = append(q.events, e...)
	return true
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
