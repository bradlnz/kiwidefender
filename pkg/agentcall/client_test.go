package agentcall

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTraceContextAndSend(t *testing.T) {
	token := strings.Repeat("s", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/agent-calls" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("bad request")
		}
		var body struct {
			Calls []Call `json:"calls"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if len(body.Calls) != 2 || body.Calls[0].Process.PID <= 0 || body.Calls[0].TraceID != body.Calls[1].TraceID || body.Calls[1].ParentSpanID != body.Calls[0].SpanID {
			t.Error("bad trace or process identity")
		}
		w.WriteHeader(202)
	}))
	defer server.Close()
	c, err := New(server.URL, token, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, parent, err := Begin(context.Background(), "invoke_agent", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, child, err := Begin(ctx, "execute_tool", "search")
	if err != nil {
		t.Fatal(err)
	}
	Finish(&child, "ok")
	Finish(&parent, "ok")
	if err := c.Send(ctx, parent, child); err != nil {
		t.Fatal(err)
	}
	if parent.Process.PID != 0 {
		t.Fatal("Send mutated caller's input")
	}
}
func TestClientRejectsUnsafeEndpoints(t *testing.T) {
	for _, endpoint := range []string{"https://127.0.0.1:4319", "http://example.com", "http://127.0.0.1:4319/path", "http://user:pass@127.0.0.1:4319", "http://127.0.0.1:4319?token=x"} {
		if c, err := New(endpoint, strings.Repeat("x", 32), ""); err == nil {
			c.Close()
			t.Fatal(endpoint)
		}
	}
}
func TestClientNoRedirectAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://127.0.0.1:1", 302) }))
	defer server.Close()
	c, err := New(server.URL, strings.Repeat("x", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, call, err := Begin(context.Background(), "chat", "test")
	if err != nil {
		t.Fatal(err)
	}
	Finish(&call, "ok")
	if err := c.Send(ctx, call); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatal("redirect followed", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.Send(cancelled, call); err == nil {
		t.Fatal("ignored cancellation")
	}
}
