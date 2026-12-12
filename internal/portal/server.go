package portal

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/assets"
	"github.com/bradlnz/kiwidefender/internal/localio"
)

//go:embed web/*
var webFiles embed.FS

type session struct {
	csrf    string
	expires time.Time
	user    User
	version uint64
}
type rate struct {
	mu    sync.Mutex
	start time.Time
	count int
}

func (r *rate) allow(limit int, window time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.start) >= window {
		r.start = time.Now()
		r.count = 0
	}
	if r.count >= limit {
		return false
	}
	r.count++
	return true
}

type Server struct {
	jev                          *Jev
	sso                          *portalSSO
	store                        *Store
	repositories                 *RepositoryBrowser
	MCPResource                  string
	events                       *Events
	ai                           *AI
	origin, host                 string
	secure                       bool
	authMode                     string
	token                        [32]byte
	mu                           sync.Mutex
	sessions                     map[[32]byte]session
	loginRate, writeRate, aiRate rate
	aiSlots, requestSlots        chan struct{}
	queryMu                      sync.Mutex
}

func NewServer(store *Store, events *Events, token, origin string) (*Server, error) {
	return NewServerWithAuth(store, events, token, origin, "token")
}

func NewServerWithAuth(store *Store, events *Events, token, origin, mode string) (*Server, error) {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid portal origin")
	}
	ip := net.ParseIP(u.Hostname())
	dns, _ := regexp.MatchString(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`, u.Hostname())
	if (ip == nil && (!dns || len(u.Hostname()) > 253)) || (ip != nil && (ip.IsUnspecified() || ip.IsMulticast())) {
		return nil, errors.New("portal origin must be a concrete IP or DNS hostname")
	}
	if (ip == nil || !ip.IsLoopback()) && (u.Scheme != "https" || mode != "users") {
		return nil, errors.New("LAN origins require HTTPS and users authentication")
	}
	if mode != "local" && mode != "users" && mode != "token" {
		return nil, errors.New("auth-mode must be local, users or token")
	}
	if mode == "token" && !localio.ValidToken(token) {
		return nil, errors.New("invalid portal administrator token")
	}
	u.Host = canonicalPortalHost(u.Host, u.Scheme == "https")
	origin = u.String()
	return &Server{store: store, events: events, ai: NewAI(), origin: origin, host: u.Host, secure: u.Scheme == "https", authMode: mode, token: sha256.Sum256([]byte(token)), sessions: map[[32]byte]session{}, aiSlots: make(chan struct{}, 2), requestSlots: make(chan struct{}, 16)}, nil
}

func canonicalPortalHost(host string, secure bool) string {
	if secure {
		return strings.TrimSuffix(host, ":443")
	}
	return strings.TrimSuffix(host, ":80")
}
func (s *Server) setupRequired() bool {
	return s.authMode != "token" && len(s.store.Users()) == 0
}
func (s *Server) Close() {
	if s.jev != nil {
		s.jev.client.CloseIdleConnections()
	}
	s.ai.Close()
	if s.repositories != nil {
		s.repositories.Close()
	}
}
func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func jsonResponse(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func problem(w http.ResponseWriter, status int, msg string) {
	jsonResponse(w, status, map[string]string{"error": msg})
}
func decode(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		problem(w, 415, "use uncompressed application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			problem(w, 413, "request exceeds limit")
		} else {
			problem(w, 400, "invalid JSON request")
		}
		return false
	}
	if d.Decode(&struct{}{}) != io.EOF {
		problem(w, 400, "unexpected trailing data")
		return false
	}
	return true
}
func (s *Server) Handler() http.Handler {
	webRoot, _ := fs.Sub(webFiles, "web")
	static := http.FileServer(http.FS(webRoot))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if canonicalPortalHost(r.Host, s.secure) != s.host {
			problem(w, 403, "unexpected Host header")
			return
		}
		if r.Header.Get("Origin") != "" && r.Header.Get("Origin") != s.origin {
			problem(w, 403, "cross-origin access denied")
			return
		}
		if s.sso != nil && r.URL.Path == "/auth/callback" && r.Method == "GET" {
			s.ssoCallback(w, r)
			return
		}
		// The IdP redirect remains cross-site until the public home document loads.
		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" && !(s.sso != nil && r.Method == "GET" && r.URL.Path == "/" && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document") {
			problem(w, 403, "cross-site access denied")
			return
		}
		if s.authMode == "local" {
			peer, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil || !net.ParseIP(peer).IsLoopback() {
				problem(w, 403, "local mode requires a loopback connection")
				return
			}
		}
		if s.sso != nil && r.URL.Path == "/auth/login" && r.Method == "GET" {
			s.ssoLogin(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != "GET" && r.Method != "HEAD" {
				problem(w, 405, "method not allowed")
				return
			}
			switch r.URL.Path {
			case "/logo.webp":
				w.Header().Set("Content-Type", "image/webp")
				if r.Method != "HEAD" {
					_, _ = w.Write(assets.Logo)
				}
			case "/portal.wasm":
				w.Header().Set("Content-Type", "application/wasm")
				w.Header().Set("Vary", "Accept-Encoding")
				for _, encoding := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
					if strings.TrimSpace(encoding) == "gzip" {
						w.Header().Set("Content-Encoding", "gzip")
						r = r.Clone(r.Context())
						r.URL.Path = "/portal.wasm.gz"
						break
					}
				}
				static.ServeHTTP(w, r)
			case "/", "/theme.js", "/app.js", "/app.css", "/wasm_exec.js", "/vugu-renderer.js":
				static.ServeHTTP(w, r)
			default:
				if strings.HasPrefix(r.URL.Path, "/graph/") {
					w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'")
					w.Header().Set("X-Frame-Options", "SAMEORIGIN")
					static.ServeHTTP(w, r)
				} else if strings.HasPrefix(r.URL.Path, "/query/") {
					// Monaco inserts styles dynamically. Keep this permission confined
					// to its same-origin frame; the main console still blocks inline CSS.
					w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'")
					w.Header().Set("X-Frame-Options", "SAMEORIGIN")
					static.ServeHTTP(w, r)
				} else {
					http.NotFound(w, r)
				}
			}
			return
		}
		select {
		case s.requestSlots <- struct{}{}:
			defer func() { <-s.requestSlots }()
		default:
			problem(w, 503, "portal busy")
			return
		}
		if r.Method != "GET" {
			if r.Header.Get("Origin") != s.origin {
				problem(w, 403, "same-origin request required")
				return
			}
		}
		if r.URL.Path == "/api/auth" && r.Method == "GET" {
			jsonResponse(w, 200, map[string]any{"mode": s.authMode, "setup_required": s.setupRequired(), "sso": s.sso != nil})
			return
		}
		if r.URL.Path == "/api/setup" && r.Method == "POST" {
			peer, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil || !net.ParseIP(peer).IsLoopback() || s.authMode == "token" {
				problem(w, 403, "initial setup requires a local connection in local or users mode")
				return
			}
			if !s.writeRate.allow(10, time.Minute) {
				problem(w, 429, "too many setup attempts")
				return
			}
			var input struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if !decode(w, r, &input, 1024) {
				return
			}
			if err := s.store.SetupUser(input.Username, input.Password); err != nil {
				problem(w, 409, err.Error())
				return
			}
			jsonResponse(w, 200, map[string]bool{"created": true})
			return
		}
		if r.URL.Path == "/api/login" && r.Method == "POST" {
			if s.setupRequired() {
				problem(w, 409, "create your administrator account first")
				return
			}
			s.login(w, r)
			return
		}
		cookie, err := r.Cookie("kiwidefender_session")
		if err != nil || len(cookie.Value) != 64 {
			problem(w, 401, "sign in required")
			return
		}
		key := sha256.Sum256([]byte(cookie.Value))
		s.mu.Lock()
		sess, ok := s.sessions[key]
		if ok && time.Now().After(sess.expires) {
			delete(s.sessions, key)
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			problem(w, 401, "session expired; sign in again")
			return
		}
		if s.authMode == "users" {
			a, exists := s.store.Account(sess.user.Username)
			if !exists || a.Disabled || a.Version != sess.version {
				s.mu.Lock()
				delete(s.sessions, key)
				s.mu.Unlock()
				problem(w, 401, "account changed; sign in again")
				return
			}
		}
		if r.Method != "GET" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Kiwi-CSRF")), []byte(sess.csrf)) != 1 {
				problem(w, 403, "invalid CSRF token")
				return
			}
			if !s.writeRate.allow(120, time.Minute) {
				w.Header().Set("Retry-After", "60")
				problem(w, 429, "too many changes; try again later")
				return
			}
		}
		if !roleAllows(sess.user.Role, r.Method, r.URL.Path) {
			problem(w, 403, "your role does not permit this action")
			return
		}
		if r.Method != "GET" && r.URL.Path != "/api/logout" {
			if err := s.store.Record("request.authorized", sess.user.Username+" "+r.Method+" "+r.URL.Path); err != nil {
				problem(w, 503, "could not record administrative request")
				return
			}
		}
		s.route(w, r, key, sess)
	})
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.loginRate.allow(10, time.Minute) {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, "too many sign-in attempts; try again later")
		return
	}
	var input struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &input, 1024) {
		return
	}
	user := User{Username: "local-development", Role: "admin"}
	var version uint64
	switch s.authMode {
	case "token":
		got := sha256.Sum256([]byte(input.Token))
		if subtle.ConstantTimeCompare(s.token[:], got[:]) != 1 {
			problem(w, 401, "invalid administrator token")
			return
		}
		user.Username = "legacy-admin"
	case "users":
		if len(input.Username) > 64 || len(input.Password) > 128 {
			problem(w, 401, "invalid username or password")
			return
		}
		a, ok := s.store.Authenticate(input.Username, input.Password)
		if !ok {
			problem(w, 401, "invalid username or password")
			return
		}
		user, version = a.User, a.Version
	}
	s.createSession(w, r, user, version, false)
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request, user User, version uint64, redirect bool) {
	token, err := randomToken()
	if err != nil {
		problem(w, 500, "session creation failed")
		return
	}
	csrf, err := randomToken()
	if err != nil {
		problem(w, 500, "session creation failed")
		return
	}
	now := time.Now()
	sess := session{csrf: csrf, expires: now.Add(30 * time.Minute), user: user, version: version}
	s.mu.Lock()
	for id, value := range s.sessions {
		if now.After(value.expires) {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) >= 32 {
		s.mu.Unlock()
		problem(w, 429, "too many active sessions")
		return
	}
	s.sessions[sha256.Sum256([]byte(token))] = sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "kiwidefender_session", Value: token, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: 1800})
	if redirect {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	jsonResponse(w, 200, map[string]any{"csrf": csrf, "expires_at": sess.expires, "user": sess.user, "mode": s.authMode})
}
func (s *Server) route(w http.ResponseWriter, r *http.Request, key [32]byte, sess session) {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/session":
		jsonResponse(w, 200, map[string]any{"csrf": sess.csrf, "expires_at": sess.expires, "user": sess.user, "mode": s.authMode})
	case "POST /api/logout":
		s.mu.Lock()
		delete(s.sessions, key)
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "kiwidefender_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
		jsonResponse(w, 200, map[string]bool{"signed_out": true})
	case "GET /api/overview":
		view := r.URL.Query().Get("view")
		switch view {
		case "", "overview", "findings", "index", "security", "code", "kubernetes", "patches", "processes", "containers", "calls", "integrations", "users", "audit", "graph", "observability":
		default:
			problem(w, 400, "unknown view")
			return
		}
		var observability *Observability
		if view == "observability" {
			period := r.URL.Query().Get("window")
			if period == "" {
				period = "1h"
			}
			window := map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour}[period]
			appliance := r.URL.Query().Get("appliance")
			if window == 0 || len(appliance) > 128 {
				problem(w, 400, "invalid observability window or appliance")
				return
			}
			v := s.store.Observability(time.Now().UTC(), window, appliance)
			observability = &v
		}
		f, scans, audit := s.store.viewFindings(view)
		var security *SearchResult
		if view == "overview" {
			result, err := s.store.Search(url.Values{"kind": {"security.indicator"}, "limit": {"5"}})
			if err != nil {
				problem(w, 500, "security evidence unavailable")
				return
			}
			security = &result
		}
		summary := map[string]int{"scans": len(scans)}
		if view == "overview" {
			open := []Finding{}
			for _, finding := range f {
				if finding.Status == "resolved" || finding.Status == "accepted_risk" {
					continue
				}
				summary["open"]++
				summary[finding.Severity]++
				if len(open) < 5 {
					open = append(open, finding)
				}
			}
			f, scans = open, nil
		}
		if sess.user.Role != "admin" {
			audit = []Audit{}
		}
		var telemetry *Telemetry
		if view == "" || view == "overview" || view == "processes" || view == "containers" || view == "calls" {
			t := s.store.OverviewTelemetry(s.events.Snapshot())
			if view == "overview" {
				summary["processes"] = len(t.Processes)
				for _, container := range t.Containers {
					if container.State == "running" {
						summary["running_containers"]++
					}
				}
				t.Calls = t.Calls[:min(5, len(t.Calls))]
			}
			if view != "" && view != "processes" {
				t.Processes = nil
			}
			if view != "" && view != "containers" {
				t.Containers = nil
			}
			if view != "" && view != "overview" && view != "calls" {
				t.Calls = nil
			}
			telemetry = &t
		}
		jsonResponse(w, 200, map[string]any{"integrations": map[string]any{"mcp_url": s.MCPResource, "repositories_enabled": s.repositories != nil, "jev_enabled": s.jev != nil}, "storage_healthy": s.store.Healthy(), "summary": summary, "security": security, "findings": f, "scans": scans, "audit": audit, "providers": s.providers(), "telemetry": telemetry, "observability": observability, "appliances": s.store.Appliances()})
	case "GET /api/observability/exception":
		s.observabilityException(w, r)
	case "GET /api/observability/issue":
		s.observabilityIssue(w, r)
	case "POST /api/observability/issues/triage":
		var input struct {
			ID        string `json:"id"`
			Appliance string `json:"appliance"`
			Status    string `json:"status"`
		}
		if !decode(w, r, &input, 2048) {
			return
		}
		if err := s.store.TriageException(input.ID, input.Appliance, input.Status, sess.user.Username); err != nil {
			problem(w, 409, "exception status could not be saved; refresh the issue and check the status")
			return
		}
		jsonResponse(w, 200, map[string]bool{"saved": true})
	case "GET /api/observability/trace":
		s.observabilityTrace(w, r)
	case "GET /api/code/snippet":
		snippet, ok := s.store.CodeSnippet(r.URL.Query().Get("id"))
		if !ok {
			problem(w, 404, "Finding no longer available; refresh the scan")
			return
		}
		jsonResponse(w, 200, map[string]any{"snippet": snippet})
	case "GET /api/graph":
		graph, err := s.store.FindingGraph(r.Context())
		if err != nil {
			problem(w, 408, "graph request cancelled")
			return
		}
		jsonResponse(w, 200, graph)
	case "GET /api/search":
		result, err := s.store.Search(r.URL.Query())
		if err != nil {
			problem(w, 400, err.Error())
			return
		}
		jsonResponse(w, 200, result)
	case "POST /api/query":
		s.query(w, r)
	case "GET /api/repositories", "GET /api/repositories/jobs", "POST /api/repositories/scan":
		if s.repositories == nil {
			problem(w, 503, "Repository browsing is not configured; set repositories-root on the portal")
			return
		}
		if r.URL.Path == "/api/repositories/jobs" {
			jsonResponse(w, 200, map[string]any{"jobs": s.repositories.Jobs()})
			return
		}
		if r.Method == "GET" {
			result, err := s.repositories.Browse(r.URL.Query().Get("path"))
			if err != nil {
				problem(w, 400, err.Error())
				return
			}
			jsonResponse(w, 200, result)
			return
		}
		var input struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &input, 1024) {
			return
		}
		if err := s.repositories.Start(input.Path); err != nil {
			problem(w, 409, err.Error())
			return
		}
		jsonResponse(w, 202, map[string]string{"status": "queued"})
	case "GET /api/users":
		jsonResponse(w, 200, s.store.Users())
	case "GET /api/packages":
		result, err := s.store.Packages(r.URL.Query())
		if err != nil {
			problem(w, 400, err.Error())
			return
		}
		jsonResponse(w, 200, result)
	case "POST /api/users":
		var input struct {
			User
			Password string `json:"password"`
		}
		if !decode(w, r, &input, 2048) {
			return
		}
		if err := s.store.SaveUser(input.User, input.Password); err != nil {
			problem(w, 409, err.Error())
			return
		}
		jsonResponse(w, 200, s.store.Users())
	case "POST /api/findings/triage":
		var input struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}
		if !decode(w, r, &input, 2048) {
			return
		}
		if err := s.store.Triage(input.ID, input.Status); err != nil {
			problem(w, 409, "finding status could not be saved")
			return
		}
		jsonResponse(w, 200, map[string]bool{"saved": true})
	case "POST /api/providers":
		var input struct {
			ID      string `json:"id"`
			Key     string `json:"key"`
			Model   string `json:"model"`
			Enabled bool   `json:"enabled"`
			Remove  bool   `json:"remove"`
		}
		if !decode(w, r, &input, 8192) {
			return
		}
		if err := s.store.SaveProvider(input.ID, input.Key, input.Model, input.Enabled, input.Remove); err != nil {
			problem(w, 409, "provider settings could not be saved; check key/model format and storage")
			return
		}
		jsonResponse(w, 200, s.providers())
	case "POST /api/security/classify":
		s.classifyIndicator(w, r)
	case "POST /api/providers/test", "POST /api/findings/explain":
		s.aiRequest(w, r)
	default:
		problem(w, 404, "endpoint not found")
	}
}
func (s *Server) aiRequest(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Provider  string `json:"provider"`
		FindingID string `json:"finding_id"`
		Consent   bool   `json:"consent"`
	}
	if !decode(w, r, &input, 2048) {
		return
	}
	if !input.Consent {
		problem(w, 400, "explicit consent to this provider request is required")
		return
	}
	c, err := s.store.Credential(input.Provider)
	if s.ai.local[input.Provider] != "" {
		c, err = credential{Model: "CLI default", Enabled: true}, nil
	}
	if err != nil {
		problem(w, 409, err.Error())
		return
	}
	if !s.aiRate.allow(5, time.Minute) {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, "AI request limit reached; try again later")
		return
	}
	select {
	case s.aiSlots <- struct{}{}:
		defer func() { <-s.aiSlots }()
	default:
		problem(w, 429, "AI provider is busy")
		return
	}
	action := "provider.test_requested"
	object := input.Provider
	var finding Finding
	if r.URL.Path == "/api/findings/explain" {
		var ok bool
		finding, ok = s.store.Finding(input.FindingID)
		if !ok {
			problem(w, 404, "finding not found")
			return
		}
		action = "finding.explanation_requested"
		object = input.FindingID
	}
	// Fail closed if the local operation journal cannot record the outbound intent.
	if err := s.store.Record(action, object); err != nil {
		problem(w, 503, "operation journal unavailable")
		return
	}
	if r.URL.Path == "/api/providers/test" {
		if err := s.ai.Test(r.Context(), input.Provider, c); err != nil {
			problem(w, 502, err.Error())
			return
		}
		jsonResponse(w, 200, map[string]string{"status": "model_access_verified"})
		return
	}
	explanation, err := s.ai.Explain(r.Context(), input.Provider, c, finding)
	if err != nil {
		problem(w, 502, err.Error())
		return
	}
	// Generated text is not saved, not rendered as HTML, and never changes evidence.
	jsonResponse(w, 200, explanation)
}
