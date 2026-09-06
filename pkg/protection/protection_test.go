package protection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureTime int64 = 1700000000

func policy() Policy {
	return Policy{Version: 1, Application: "test-app", Generation: 1, NotBefore: fixtureTime - 1, ExpiresAt: fixtureTime + 3600, Mode: "enforce", Blocked: []Block{{"tenant-a", "agent", "revoked-agent"}}, Rules: []Rule{
		{ID: "read", Effect: "allow", Operation: "http.request", Action: "GET", Resource: "reports.read", Scope: "reports:read"},
		{ID: "tool", Effect: "allow", Operation: "tool.call", Action: "invoke", Resource: "workspace.search", Scope: "tools:search"},
	}, Rate: Rate{100, 60, 100}}
}
func input() Input {
	return Input{Principal: Principal{ExpiresAt: fixtureTime + 3600, Tenant: "tenant-a", Subject: "alice", Agent: "good-agent", Credential: "session-1", Scopes: []string{"reports:read", "tools:search"}}, TargetTenant: "tenant-a", Operation: "http.request", Action: "GET", Resource: "reports.read"}
}
func encoded(p Policy) []byte { b, _ := json.Marshal(p); return b }
func engine(t *testing.T, p Policy) *Engine {
	t.Helper()
	e, err := New("test-app")
	if err != nil {
		t.Fatal(err)
	}
	e.now = func() time.Time { return time.Unix(fixtureTime, 0) }
	if err = e.Activate(encoded(p)); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSharedConformance(t *testing.T) {
	data, err := os.ReadFile("../../testdata/protection/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Policy Policy `json:"policy"`
		Cases  []struct {
			Name   string `json:"name"`
			Input  Input  `json:"input"`
			Status int    `json:"status"`
			Reason string `json:"reason"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			e := engine(t, f.Policy)
			d := e.Decide(tc.Input)
			if d.Status != tc.Status || d.Reason != tc.Reason || d.Allowed != (tc.Status == 200) {
				t.Fatalf("%+v", d)
			}
		})
	}
}
func TestInlineDenialNeverCallsHandlerOrTool(t *testing.T) {
	e := engine(t, policy())
	in := input()
	in.Principal.Agent = "revoked-agent"
	var calls atomic.Int64
	h := e.Middleware(func(r *http.Request) (Input, error) { return in, nil }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) }))
	server := httptest.NewServer(h)
	defer server.Close()
	res, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 || calls.Load() != 0 {
		t.Fatal("denied request reached handler")
	}
	path := filepath.Join(t.TempDir(), "sentinel")
	in.Resource = "workspace.search"
	err = e.Guard(context.Background(), in, func(context.Context) error { return os.WriteFile(path, []byte("allowed"), 0600) })
	var denied *DeniedError
	if !errors.As(err, &denied) {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("denied tool ran")
	}
	in.Principal.Agent = "good-agent"
	if err = e.Guard(context.Background(), in, func(context.Context) error { return os.WriteFile(path, []byte("allowed"), 0600) }); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("allowed tool did not run")
	}
}
func TestMiddlewareUsesActualMethod(t *testing.T) {
	e := engine(t, policy())
	h := e.Middleware(func(*http.Request) (Input, error) { return input(), nil }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("POST bypassed GET rule") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestMissingIdentityAndAuthFailure(t *testing.T) {
	e := engine(t, policy())
	h := e.Middleware(func(*http.Request) (Input, error) { return Input{}, errors.New("secret auth diagnostic") }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("auth error reached handler") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 401 || strings.Contains(w.Body.String(), "secret") {
		t.Fatal(w)
	}
}
func TestImmediateRevocationAndFailedUpdate(t *testing.T) {
	p := policy()
	e := engine(t, p)
	if !e.Decide(input()).Allowed {
		t.Fatal("baseline")
	}
	p.Generation++
	p.Blocked = append(p.Blocked, Block{"tenant-a", "credential", "session-1"})
	if err := e.Activate(encoded(p)); err != nil {
		t.Fatal(err)
	}
	if d := e.Decide(input()); d.Allowed || d.Generation != 2 || d.Reason != "identity_blocked" {
		t.Fatal(d)
	}
	p.Generation++
	p.Blocked = nil
	p.Rules[0].Effect = "broken"
	if err := e.Activate(encoded(p)); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if d := e.Decide(input()); d.Allowed || d.Generation != 2 {
		t.Fatal("failed update replaced policy", d)
	}
	if err := e.Activate(encoded(policy())); err == nil {
		t.Fatal("replay accepted")
	}
}
func TestUnavailableAndObserveSemantics(t *testing.T) {
	e, _ := New("test-app")
	if e.Decide(input()).Status != 503 {
		t.Fatal("no policy failed open")
	}
	p := policy()
	p.Mode = "observe"
	e = engine(t, p)
	in := input()
	in.Principal.Agent = "revoked-agent"
	if d := e.Decide(in); !d.Allowed || d.Outcome != "would_block" {
		t.Fatal(d)
	}
	in.Principal.Subject = ""
	if e.Decide(in).Status != 401 {
		t.Fatal("observe bypassed malformed identity")
	}
	e.now = func() time.Time { return time.Unix(p.ExpiresAt, 0) }
	if e.Decide(input()).Status != 503 {
		t.Fatal("expired policy failed open")
	}
}
func TestConcurrentRateLimitAndWindowRecovery(t *testing.T) {
	p := policy()
	p.Rate = Rate{50, 60, 1}
	e := engine(t, p)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for n := 0; n < 256; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.Decide(input()).Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 50 {
		t.Fatal(allowed.Load())
	}
	if d := e.Decide(input()); d.Status != 429 || d.RetryAfter != 60 {
		t.Fatal(d)
	}
	p.Generation++
	p.Blocked = nil
	if err := e.Activate(encoded(p)); err != nil {
		t.Fatal(err)
	}
	if e.Decide(input()).Status != 429 {
		t.Fatal("rule update refilled quota")
	}
	another := input()
	another.Principal.Subject = "bob"
	if e.Decide(another).Reason != "limiter_capacity" {
		t.Fatal("active bucket evicted")
	}
	e.now = func() time.Time { return time.Unix(fixtureTime+60, 0) }
	if !e.Decide(another).Allowed {
		t.Fatal("expired bucket not reclaimed")
	}
}
func TestConcurrentActivation(t *testing.T) {
	e := engine(t, policy())
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				e.Decide(input())
			}
		}()
	}
	for n := int64(2); n < 15; n++ {
		p := policy()
		p.Generation = n
		p.Blocked = append(p.Blocked, Block{"tenant-a", "subject", "alice"})
		if err := e.Activate(encoded(p)); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if e.Decide(input()).Reason != "identity_blocked" {
		t.Fatal("revocation missing")
	}
}
func TestEvidenceQueueCannotChangeDeny(t *testing.T) {
	e := engine(t, policy())
	in := input()
	in.Principal.Agent = "revoked-agent"
	for i := 0; i < 1100; i++ {
		if e.Decide(in).Allowed {
			t.Fatal("full queue failed open")
		}
	}
	if e.DroppedEvents() != 76 {
		t.Fatal(e.DroppedEvents())
	}
	b, _ := json.Marshal(<-e.Events())
	if strings.Contains(string(b), "alice") || strings.Contains(string(b), "session-1") {
		t.Fatal("identity leaked into minimal evidence")
	}
}
func TestInvalidConfiguration(t *testing.T) {
	for _, mutate := range []func(*Policy){
		func(p *Policy) { p.Application = "another-app" }, func(p *Policy) { p.ExpiresAt = fixtureTime }, func(p *Policy) { p.Mode = "typo" }, func(p *Policy) { p.Rate.MaxSubjects = 10001 },
		func(p *Policy) { p.Rules = append(p.Rules, p.Rules[0]) }, func(p *Policy) { p.Rules[0].Scope = "" }, func(p *Policy) { p.Rules[0].Resource = "*" }, func(p *Policy) { p.Generation = maxInteger + 1 },
	} {
		p := policy()
		mutate(&p)
		e, _ := New("test-app")
		e.now = func() time.Time { return time.Unix(fixtureTime, 0) }
		if e.Activate(encoded(p)) == nil {
			t.Fatal(p)
		}
	}
	e := engine(t, policy())
	for _, raw := range []string{`{}`, `{"unknown":true}`, string(encoded(policy())) + ` {}`, strings.Repeat("x", MaxPolicyBytes+1)} {
		if e.Activate([]byte(raw)) == nil {
			t.Fatal("bad config accepted")
		}
	}
}
func TestCancelledGuard(t *testing.T) {
	e := engine(t, policy())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(e.Guard(ctx, input(), func(context.Context) error { t.Fatal("cancelled action ran"); return nil }), context.Canceled) {
		t.Fatal("no cancellation")
	}
}
func BenchmarkBlockedDecision(b *testing.B) {
	e, _ := New("test-app")
	e.now = func() time.Time { return time.Unix(fixtureTime, 0) }
	if err := e.Activate(encoded(policy())); err != nil {
		b.Fatal(err)
	}
	in := input()
	in.Principal.Agent = "revoked-agent"
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		e.Decide(in)
	}
}
