package portal

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

type Ingest struct {
	store     *Store
	tokens    map[[32]byte]string
	rate      rate
	slots     chan struct{}
	mu        sync.RWMutex
	tokenFile string
}

// NewIngest reads {"appliance-id":"random bearer token"}. The authenticated
// token, never the submitted report, selects the appliance identity.
func NewIngest(store *Store, tokenFile string) (*Ingest, error) {
	h := &Ingest{store: store, slots: make(chan struct{}, 16), tokenFile: tokenFile}
	if err := h.Reload(); err != nil {
		return nil, err
	}
	return h, nil
}

// Reload swaps a validated token set atomically. A failed reload retains the
// last valid credentials; appliances reload their own token before every retry.
func (h *Ingest) Reload() error {
	tokenFile := h.tokenFile
	b, err := readPrivate(tokenFile, 64<<10)
	if err != nil {
		return err
	}
	var configured map[string]string
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&configured) != nil || d.Decode(&struct{}{}) != io.EOF || len(configured) == 0 || len(configured) > 1024 {
		return errors.New("appliance token file must be a JSON object with 1..1024 entries")
	}
	tokens := make(map[[32]byte]string, len(configured))
	for id, token := range configured {
		if !validApplianceID(id) || !localio.ValidToken(token) {
			return errors.New("invalid appliance identity or token")
		}
		hash := sha256.Sum256([]byte(token))
		if _, exists := tokens[hash]; exists {
			return errors.New("appliance tokens must be unique")
		}
		tokens[hash] = id
	}
	h.mu.Lock()
	h.tokens = tokens
	h.mu.Unlock()
	return nil
}

func validApplianceID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func (h *Ingest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fail := problem
	if r.URL.Path == "/v1/traces" || r.URL.Path == "/v1/logs" {
		fail = func(w http.ResponseWriter, status int, message string) { otlpProblem(w, r, status, message) }
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost || (r.URL.Path != "/v1/scans" && r.URL.Path != "/v1/events" && r.URL.Path != "/v1/heartbeat" && r.URL.Path != "/v1/traces" && r.URL.Path != "/v1/logs") {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		fail(w, http.StatusServiceUnavailable, "index busy")
		return
	}
	if !h.rate.allow(600, time.Minute) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "ingestion rate exceeded")
		return
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") || strings.Contains(header[7:], " ") {
		fail(w, http.StatusUnauthorized, "invalid appliance credential")
		return
	}
	h.mu.RLock()
	id, ok := h.tokens[sha256.Sum256([]byte(header[7:]))]
	h.mu.RUnlock()
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid appliance credential")
		return
	}
	if r.URL.Path == "/v1/traces" || r.URL.Path == "/v1/logs" {
		h.serveOTLP(w, r, id)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		fail(w, http.StatusUnsupportedMediaType, "use uncompressed application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			fail(w, http.StatusRequestEntityTooLarge, "report exceeds limit")
		} else {
			fail(w, http.StatusBadRequest, "cannot read report")
		}
		return
	}
	if r.URL.Path != "/v1/scans" {
		if r.URL.Path == "/v1/events" {
			err = h.store.ApplyEvents(b, id)
		} else {
			err = h.store.Heartbeat(b, id)
		}
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		jsonResponse(w, 200, map[string]bool{"accepted": true})
		return
	}
	scan, err := ParseReport(b, id)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	changed, err := h.store.ApplyScan(scan)
	if errors.Is(err, ErrOlderScan) {
		jsonResponse(w, 200, map[string]any{"accepted": true, "changed": false, "superseded": true})
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"accepted": true, "changed": changed})
}
