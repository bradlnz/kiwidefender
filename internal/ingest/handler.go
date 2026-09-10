package ingest

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/pipeline"
	"github.com/bradlnz/kiwidefender/internal/procfs"
)

type Queue interface {
	Event(string, any) model.Event
	Submit(context.Context, []model.Event) error
}

type Handler struct {
	queue                                       Queue
	index                                       *procfs.Index
	token                                       atomic.Pointer[[32]byte]
	rateMu                                      sync.Mutex
	rate, burst, tokens                         float64
	replenished                                 time.Time
	unauthorized, limited, persisted, uncertain atomic.Uint64
	slots                                       chan struct{}
}

func New(queue Queue, index *procfs.Index, token string) (*Handler, error) {
	h := &Handler{queue: queue, index: index, slots: make(chan struct{}, 8)}
	if err := h.RotateToken(token); err != nil {
		return nil, err
	}
	if err := h.SetRate(1000, 2000); err != nil {
		return nil, err
	}
	return h, nil
}

// RotateToken swaps the credential atomically; invalid replacements retain the
// old token. Provision the new credential to trusted producers separately.
func (h *Handler) RotateToken(token string) error {
	if !localio.ValidToken(token) {
		return errors.New("token must be 32..256 printable non-space ASCII characters")
	}
	sum := sha256.Sum256([]byte(token))
	h.token.Store(&sum)
	return nil
}
func (h *Handler) SetRate(rate, burst int) error {
	if rate < 1 || rate > 1000000 || burst < 64 || burst > 65536 {
		return errors.New("ingest rate must be 1..1000000 and burst 64..65536")
	}
	h.rateMu.Lock()
	defer h.rateMu.Unlock()
	h.rate, h.burst, h.tokens, h.replenished = float64(rate), float64(burst), float64(burst), time.Now()
	return nil
}
func (h *Handler) allow(n int) bool {
	h.rateMu.Lock()
	defer h.rateMu.Unlock()
	now := time.Now()
	h.tokens += now.Sub(h.replenished).Seconds() * h.rate
	if h.tokens > h.burst {
		h.tokens = h.burst
	}
	h.replenished = now
	if float64(n) > h.tokens {
		h.limited.Add(uint64(n))
		return false
	}
	h.tokens -= float64(n)
	return true
}
func (h *Handler) Stats() map[string]uint64 {
	return map[string]uint64{"unauthorized_requests": h.unauthorized.Load(), "rate_limited_calls": h.limited.Load(),
		"persisted_calls": h.persisted.Load(), "uncertain_batches": h.uncertain.Load()}
}

func (h *Handler) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		header := r.Header.Get("Authorization")
		got := sha256.Sum256([]byte(strings.TrimPrefix(header, "Bearer ")))
		if !strings.HasPrefix(header, "Bearer ") || subtle.ConstantTimeCompare(got[:], h.token.Load()[:]) != 1 {
			h.unauthorized.Add(1)
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "use uncompressed application/json", 415)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "busy", 503)
		return
	}
	otlp := r.URL.Path == "/v1/logs"
	bodyLimit := int64(256 * 1024)
	if otlp {
		bodyLimit = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	defer r.Body.Close()
	var batch struct {
		Calls []model.Call `json:"calls"`
	}
	dec := json.NewDecoder(r.Body)
	count := 0
	if otlp {
		batch.Calls, count, err = otlpCalls(dec)
	} else {
		dec.DisallowUnknownFields()
		err = dec.Decode(&batch)
		count = len(batch.Calls)
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", 413)
		} else {
			http.Error(w, "invalid call batch", 400)
		}
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "trailing JSON data", 400)
		return
	}
	if !otlp && (len(batch.Calls) < 1 || len(batch.Calls) > 64) {
		http.Error(w, "batch must contain 1..64 calls", 400)
		return
	}
	events := make([]model.Event, 0, len(batch.Calls))
	for _, call := range batch.Calls {
		if err := Validate(call, time.Now()); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		call.TraceID, call.SpanID, call.ParentSpanID = strings.ToLower(call.TraceID), strings.ToLower(call.SpanID), strings.ToLower(call.ParentSpanID)
		record := model.RecordedCall{Call: call, CallKey: call.TraceID + ":" + call.SpanID, DurationNS: call.EndedAt.Sub(call.StartedAt).Nanoseconds(), Correlation: "unmatched_self_reported_identity"}
		if h.index != nil {
			if p, ok := h.index.Match(call.Process); ok {
				record.MatchedProcess, record.MatchedContainer = p.Key, p.ContainerID
				record.Correlation = "matched_self_reported_identity"
			}
		}
		events = append(events, h.queue.Event("agent.call", record))
	}
	if !h.allow(max(count, 1)) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "call rate limit exceeded; no calls admitted", http.StatusTooManyRequests)
		return
	}
	if otlp && len(events) == 0 {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.queue.Submit(ctx, events); err != nil {
		if errors.Is(err, pipeline.ErrUnavailable) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "queue unavailable; no calls admitted", 503)
		} else {
			h.uncertain.Add(1)
			// Some writes might have succeeded. Do not advertise Retry-After
			// or claim zero acceptance when the disk outcome is ambiguous.
			http.Error(w, "persistence outcome unknown; reconcile call_key before retrying", 504)
		}
		return
	}
	h.persisted.Add(uint64(len(events)))
	w.Header().Set("Content-Type", "application/json")
	if otlp {
		io.WriteString(w, "{}")
		return
	}
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{"accepted": len(events), "durability": "local_fsync"})
}
func validID(id string, bytes int) bool {
	if len(id) != bytes*2 {
		return false
	}
	decoded, err := hex.DecodeString(id)
	if err != nil {
		return false
	}
	for _, b := range decoded {
		if b != 0 {
			return true
		}
	}
	return false
}
func safeLabel(s string) bool {
	if len(s) > 128 {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func Validate(c model.Call, now time.Time) error {
	if !validID(c.TraceID, 16) || !validID(c.SpanID, 8) || (c.ParentSpanID != "" && !validID(c.ParentSpanID, 8)) {
		return errors.New("invalid trace or span ID")
	}
	if strings.EqualFold(c.ParentSpanID, c.SpanID) {
		return errors.New("span cannot parent itself")
	}
	switch c.Operation {
	case "invoke_agent", "chat", "execute_tool", "mcp.request", "otel.span":
	default:
		return errors.New("unsupported operation")
	}
	if c.Operation == "otel.span" {
		switch c.SpanKind {
		case "unspecified", "internal", "server", "client", "producer", "consumer":
		default:
			return errors.New("invalid OpenTelemetry span kind")
		}
		if c.Service == "" {
			return errors.New("missing OpenTelemetry service")
		}
	}
	switch c.Status {
	case "ok", "error", "cancelled":
	default:
		return errors.New("unsupported status")
	}
	for _, s := range []string{c.Service, c.ServiceNamespace, c.SpanKind, c.Name, c.Agent, c.Provider, c.Model, c.Tool, c.ErrorType, c.Process.BootID, c.Process.PIDNamespace} {
		if !safeLabel(s) {
			return errors.New("invalid metadata label")
		}
	}
	if c.StartedAt.IsZero() || c.EndedAt.IsZero() || c.EndedAt.Before(c.StartedAt) || c.EndedAt.Sub(c.StartedAt) > 24*time.Hour || c.EndedAt.After(now.Add(5*time.Minute)) {
		return errors.New("invalid call timestamps")
	}
	for _, n := range []*int64{c.InputTokens, c.OutputTokens} {
		if n != nil && *n < 0 {
			return errors.New("token counts cannot be negative")
		}
	}
	if c.Attempt < 0 || c.Attempt > 100000 || c.Process.PID < 0 {
		return errors.New("invalid attempt or PID")
	}
	return nil
}
