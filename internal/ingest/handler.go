package ingest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/procfs"
)

type Queue interface {
	Event(string, any) model.Event
	Batch([]model.Event) bool
}

type Handler struct {
	queue Queue
	index *procfs.Index
	token [32]byte
	slots chan struct{}
}

func New(queue Queue, index *procfs.Index, token string) (*Handler, error) {
	if len(token) < 32 || strings.TrimSpace(token) != token {
		return nil, errors.New("ingestion token must contain at least 32 characters without surrounding whitespace")
	}
	return &Handler{queue: queue, index: index, token: sha256.Sum256([]byte(token)), slots: make(chan struct{}, 8)}, nil
}
func (h *Handler) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		got := sha256.Sum256([]byte(strings.TrimPrefix(header, "Bearer ")))
		if !strings.HasPrefix(header, "Bearer ") || subtle.ConstantTimeCompare(got[:], h.token[:]) != 1 {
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
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	defer r.Body.Close()
	var batch struct {
		Calls []model.Call `json:"calls"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil {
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
	if len(batch.Calls) < 1 || len(batch.Calls) > 64 {
		http.Error(w, "batch must contain 1..64 calls", 400)
		return
	}
	events := make([]model.Event, 0, len(batch.Calls))
	for _, call := range batch.Calls {
		if err := Validate(call, time.Now()); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		record := model.RecordedCall{Call: call, DurationNS: call.EndedAt.Sub(call.StartedAt).Nanoseconds(), Correlation: "unmatched_self_reported_identity"}
		if h.index != nil {
			if p, ok := h.index.Match(call.Process); ok {
				record.MatchedProcess, record.MatchedContainer = p.Key, p.ContainerID
				record.Correlation = "matched_self_reported_identity"
			}
		}
		events = append(events, h.queue.Event("agent.call", record))
	}
	if !h.queue.Batch(events) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "queue unavailable; no calls accepted", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{"accepted": len(events), "durability": "memory_queue"})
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
	case "invoke_agent", "chat", "execute_tool", "mcp.request":
	default:
		return errors.New("unsupported operation")
	}
	switch c.Status {
	case "ok", "error", "cancelled":
	default:
		return errors.New("unsupported status")
	}
	for _, s := range []string{c.Name, c.Agent, c.Provider, c.Model, c.Tool, c.ErrorType, c.Process.BootID, c.Process.PIDNamespace} {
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
