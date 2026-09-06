// Package protection provides cooperative, in-process request/action admission.
// It is not authentication, a malicious-agent classifier, or an OS sandbox.
package protection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const MaxPolicyBytes = 256 * 1024
const maxInteger = 9007199254740991 // Cross-language JSON integer bound.

// Principal MUST come from the host's validated authentication/delegation layer,
// never directly from client headers, User-Agent, request bodies or model output.
// Scopes must already be narrowed by the delegating user's permissions.
type Principal struct {
	Tenant     string   `json:"tenant"`
	Subject    string   `json:"subject"`
	Agent      string   `json:"agent,omitempty"`
	Credential string   `json:"credential,omitempty"`
	Scopes     []string `json:"scopes"`
	ExpiresAt  int64    `json:"expires_at"`
}

type Input struct {
	Principal    Principal `json:"principal"`
	TargetTenant string    `json:"target_tenant"`
	Operation    string    `json:"operation"` // http.request or tool.call
	Action       string    `json:"action"`    // e.g. POST or invoke
	Resource     string    `json:"resource"`  // Trusted route/tool ID, not a raw URL.
}

type Block struct {
	Tenant string `json:"tenant"`
	Kind   string `json:"kind"` // subject, agent, credential
	ID     string `json:"id"`
}

type Rule struct {
	ID        string `json:"id"`
	Effect    string `json:"effect"`
	Operation string `json:"operation"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Scope     string `json:"scope,omitempty"` // Required on allows; forbidden on denies.
}

type Rate struct {
	Limit         int   `json:"limit"`
	WindowSeconds int64 `json:"window_seconds"`
	MaxSubjects   int   `json:"max_subjects"`
}

// Policy is installed through trusted application configuration. No signature
// verification, remote distribution or persistent generation floor is implied.
type Policy struct {
	Version     int     `json:"version"`
	Application string  `json:"application"`
	Generation  int64   `json:"generation"`
	NotBefore   int64   `json:"not_before"`
	ExpiresAt   int64   `json:"expires_at"`
	Mode        string  `json:"mode"`
	Blocked     []Block `json:"blocked"`
	Rules       []Rule  `json:"rules"`
	Rate        Rate    `json:"rate"`
}

type Decision struct {
	Allowed    bool   `json:"allowed"`
	Status     int    `json:"status"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
	RuleID     string `json:"rule_id,omitempty"`
	Generation int64  `json:"generation"`
	RetryAfter int64  `json:"retry_after,omitempty"`
}

type key struct{ tenant, kind, id string }
type subjectKey struct{ tenant, subject string }
type route struct{ operation, action, resource string }
type bucket struct {
	start int64
	count int
}
type snapshot struct {
	Policy
	blocked map[key]bool
	rules   map[route][]Rule
}

// Engine is safe for concurrent requests and trusted policy updates. Each
// process has its own limiter; it is NOT a fleet-wide quota or revocation store.
type Engine struct {
	mu          sync.Mutex
	application string
	active      *snapshot
	buckets     map[subjectKey]bucket
	now         func() time.Time
	events      chan Decision
	dropped     uint64
}

func label(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == ':' || c == '/' || c == '@') {
			return false
		}
	}
	return true
}
func operation(s string) bool { return s == "http.request" || s == "tool.call" }

func New(application string) (*Engine, error) {
	if !label(application) {
		return nil, errors.New("invalid application ID")
	}
	return &Engine{application: application, now: time.Now, buckets: make(map[subjectKey]bucket), events: make(chan Decision, 1024)}, nil
}

// Activate validates and builds a snapshot before replacing the current policy.
// A failed update preserves the existing snapshot. Updates must strictly increase
// generation in this process. Restart-safe replay protection is not implemented.
func (e *Engine) Activate(data []byte) error {
	if len(data) > MaxPolicyBytes {
		return errors.New("policy too large")
	}
	var p Policy
	if !validPolicyJSON(data) || !policyShape(data) {
		return errors.New("invalid policy fields")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return errors.New("invalid policy JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing policy data")
	}
	if p.Version != 1 || p.Application != e.application || p.Generation < 1 || p.Generation > maxInteger || p.NotBefore < 1 || p.ExpiresAt > maxInteger || p.ExpiresAt <= p.NotBefore || (p.Mode != "enforce" && p.Mode != "observe") {
		return errors.New("invalid policy envelope")
	}
	if len(p.Rules) > 1024 || len(p.Blocked) > 4096 || p.Rate.Limit < 1 || p.Rate.Limit > 1000000 || p.Rate.WindowSeconds < 1 || p.Rate.WindowSeconds > 3600 || p.Rate.MaxSubjects < 1 || p.Rate.MaxSubjects > 10000 {
		return errors.New("invalid policy limits")
	}
	s := &snapshot{Policy: p, blocked: make(map[key]bool), rules: make(map[route][]Rule)}
	for _, b := range p.Blocked {
		if !label(b.Tenant) || !label(b.ID) || (b.Kind != "subject" && b.Kind != "agent" && b.Kind != "credential") {
			return errors.New("invalid blocked identity")
		}
		k := key{b.Tenant, b.Kind, b.ID}
		if s.blocked[k] {
			return errors.New("duplicate blocked identity")
		}
		s.blocked[k] = true
	}
	ids := map[string]bool{}
	for _, r := range p.Rules {
		if !label(r.ID) || ids[r.ID] || !operation(r.Operation) || !label(r.Action) || !label(r.Resource) || (r.Effect != "allow" && r.Effect != "deny") || (r.Effect == "allow" && !label(r.Scope)) || (r.Effect == "deny" && r.Scope != "") {
			return errors.New("invalid rule")
		}
		ids[r.ID] = true
		k := route{r.Operation, r.Action, r.Resource}
		s.rules[k] = append(s.rules[k], r)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().Unix()
	if now < p.NotBefore || now >= p.ExpiresAt {
		return errors.New("policy outside validity window")
	}
	if e.active != nil && p.Generation <= e.active.Generation {
		return errors.New("policy generation must increase")
	}
	// Revocation/rule-only changes cannot replenish an attacker's rate budget.
	if e.active != nil && e.active.Rate != p.Rate {
		e.buckets = make(map[subjectKey]bucket)
	}
	e.active = s
	return nil
}

// Events is a bounded metadata-only observation queue. Consumers must not close
// it. A full queue drops evidence, never changes the enforcement decision.
func (e *Engine) Events() <-chan Decision { return e.events }
func (e *Engine) DroppedEvents() uint64   { e.mu.Lock(); defer e.mu.Unlock(); return e.dropped }

// Decide is the admission linearization point. An installed revocation affects
// the next decision; it does not cancel a handler already admitted. Invoke again
// immediately before EACH protected tool/action in long-running agent workflows.
func (e *Engine) Decide(in Input) (d Decision) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		select {
		case e.events <- d:
		default:
			e.dropped++
		}
	}()
	d = Decision{Status: 503, Outcome: "unavailable", Reason: "policy_unavailable"}
	s := e.active
	if s == nil {
		return
	}
	d.Generation = s.Generation
	now := e.now().Unix()
	if now < s.NotBefore || now >= s.ExpiresAt {
		return
	}
	p := in.Principal
	if !label(p.Tenant) || !label(p.Subject) || (p.Agent != "" && !label(p.Agent)) || (p.Credential != "" && !label(p.Credential)) || len(p.Scopes) > 64 {
		d.Status, d.Outcome, d.Reason = 401, "blocked", "identity_required"
		return
	}
	if p.ExpiresAt < 1 || p.ExpiresAt > maxInteger || now >= p.ExpiresAt {
		d.Status, d.Outcome, d.Reason = 401, "blocked", "identity_expired"
		return
	}
	for _, scope := range p.Scopes {
		if !label(scope) {
			d.Status, d.Outcome, d.Reason = 401, "blocked", "identity_required"
			return
		}
	}
	if !operation(in.Operation) || !label(in.Action) || !label(in.Resource) || !label(in.TargetTenant) {
		d.Status, d.Outcome, d.Reason = 403, "blocked", "invalid_operation"
		return
	}
	deny := func(reason, rule string, status int, retry int64) Decision {
		v := Decision{Status: status, Outcome: "blocked", Reason: reason, RuleID: rule, Generation: s.Generation, RetryAfter: retry}
		if s.Mode == "observe" {
			v.Allowed, v.Status, v.Outcome = true, 200, "would_block"
			v.RetryAfter = 0
		}
		return v
	}
	if in.TargetTenant != p.Tenant {
		return deny("tenant_mismatch", "", 403, 0)
	}
	for _, b := range []key{{p.Tenant, "subject", p.Subject}, {p.Tenant, "agent", p.Agent}, {p.Tenant, "credential", p.Credential}} {
		if s.blocked[b] {
			return deny("identity_blocked", "", 403, 0)
		}
	}
	allow := ""
	for _, r := range s.rules[route{in.Operation, in.Action, in.Resource}] {
		if r.Effect == "deny" {
			return deny("rule_denied", r.ID, 403, 0)
		}
		for _, scope := range p.Scopes {
			if scope == r.Scope && allow == "" {
				allow = r.ID
			}
		}
	}
	if allow == "" {
		return deny("no_matching_allow", "", 403, 0)
	}
	k := subjectKey{p.Tenant, p.Subject}
	b, exists := e.buckets[k]
	if !exists && len(e.buckets) >= s.Rate.MaxSubjects {
		// At capacity, evict only expired windows; never evict active attackers to
		// give them a fresh quota. This scan has a configured, bounded upper limit.
		for old, v := range e.buckets {
			if now >= v.start+s.Rate.WindowSeconds {
				delete(e.buckets, old)
			}
		}
		if len(e.buckets) >= s.Rate.MaxSubjects {
			d.Reason = "limiter_capacity"
			return
		}
	}
	if !exists || now >= b.start+s.Rate.WindowSeconds {
		b = bucket{start: now}
	}
	if now < b.start {
		d.Reason = "clock_regressed"
		return
	}
	if b.count >= s.Rate.Limit {
		return deny("rate_limited", "", 429, b.start+s.Rate.WindowSeconds-now)
	}
	b.count++
	e.buckets[k] = b
	return Decision{Allowed: true, Status: 200, Outcome: "allowed", Reason: "rule_allowed", RuleID: allow, Generation: s.Generation}
}

type DeniedError struct{ Decision Decision }

func (d *DeniedError) Error() string { return "KiwiDefender denied protected operation" }

// Guard re-evaluates policy at this call site. It does not inspect what fn does,
// sandbox it, constrain process arguments or undo prior effects. The application
// must bind the trusted resource ID to the actual operation and arguments.
func (e *Engine) Guard(ctx context.Context, in Input, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	in.Operation, in.Action = "tool.call", "invoke"
	d := e.Decide(in)
	if !d.Allowed {
		return &DeniedError{d}
	}
	if fn == nil {
		return errors.New("missing protected operation")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(ctx)
}

// Middleware is installed after authentication and before application effects.
// resolve must synchronously return validated identity and server-derived route /
// tenant context. It must not perform the protected operation itself. Every
// protected route must be covered, including non-HTTP actions through Guard.
func (e *Engine) Middleware(resolve func(*http.Request) (Input, error), next http.Handler) http.Handler {
	if resolve == nil || next == nil {
		panic("protection: resolver and handler required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Err() != nil {
			return
		}
		in, err := resolve(r)
		if err != nil {
			reject(w, 401, 0)
			return
		}
		in.Operation, in.Action = "http.request", r.Method
		d := e.Decide(in)
		if !d.Allowed {
			reject(w, d.Status, d.RetryAfter)
			return
		}
		if r.Context().Err() == nil {
			next.ServeHTTP(w, r)
		}
	})
}
func reject(w http.ResponseWriter, status int, retry int64) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if retry > 0 {
		w.Header().Set("Retry-After", formatSeconds(retry))
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte("{\"error\":\"request_not_permitted\"}\n"))
}
func formatSeconds(n int64) string {
	// Retry values are bounded to 3600 by policy validation.
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

// encoding/json otherwise permits case-insensitive field names. Require the
// published spelling, matching the Node SDK and avoiding accidental config drift.
func exactFields(data []byte, names ...string) bool {
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil || raw == nil {
		return false
	}
	for k := range raw {
		found := false
		for _, name := range names {
			if k == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func policyShape(data []byte) bool {
	if !exactFields(data, "version", "application", "generation", "not_before", "expires_at", "mode", "blocked", "rules", "rate") {
		return false
	}
	var raw struct {
		Rate    json.RawMessage   `json:"rate"`
		Rules   []json.RawMessage `json:"rules"`
		Blocked []json.RawMessage `json:"blocked"`
	}
	if json.Unmarshal(data, &raw) != nil || !exactFields(raw.Rate, "limit", "window_seconds", "max_subjects") {
		return false
	}
	for _, r := range raw.Rules {
		if !exactFields(r, "id", "effect", "operation", "action", "resource", "scope") {
			return false
		}
	}
	for _, b := range raw.Blocked {
		if !exactFields(b, "tenant", "kind", "id") {
			return false
		}
	}
	return true
}
