package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// All advisory IDs and package data here are synthetic test fixtures, not claims
// about a real package or deployed workload.
func report(artifact string) []byte {
	b, _ := json.Marshal(map[string]any{"format": "kiwidefender.scan/v1", "artifact": artifact, "artifact_type": "container_image", "image_id": "sha256:test", "scanned_at": time.Now().UTC().Truncate(time.Second), "source": "kiwidefender_osv", "scanner_version": "test", "packages": 1, "findings": []any{map[string]string{"advisory": "TEST-ADVISORY-001", "severity": "HIGH", "severity_source": "OSV", "package": "example-package", "installed": "1.0", "fixed": "1.1", "title": "<script>window.pwned=true</script>", "url": "javascript:alert(1)", "target": "test-os"}}})
	return b
}

func nativeReport(artifact string) []byte {
	b, _ := json.Marshal(map[string]any{"format": "kiwidefender.scan/v1", "artifact": artifact, "artifact_type": "go_module", "scanned_at": time.Now().UTC().Truncate(time.Second), "source": "kiwidefender_osv", "scanner_version": "test", "packages": 1, "findings": []any{map[string]string{"advisory": "TEST-ADVISORY-002", "severity": "HIGH", "severity_source": "OSV", "package": "example.test/dependency", "installed": "v1.0.0", "fixed": "v1.1.0", "title": "synthetic native finding", "url": "https://osv.dev/vulnerability/TEST-ADVISORY-002", "target": "go.mod"}}})
	return b
}
func TestVaultEncryptionPersistenceAndRedaction(t *testing.T) {
	s := testStore(t)
	key := strings.Repeat("private-key-", 4)
	if err := s.SaveProvider("openai", key, "test-model", true, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveProvider("openai", "", "new-model", false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Credential("openai"); err == nil {
		t.Fatal("disabled credential allowed")
	}
	cipherBytes, err := os.ReadFile(filepath.Join(s.dir, "providers.enc"))
	if err != nil || bytes.Contains(cipherBytes, []byte(key)) {
		t.Fatal("plaintext key persisted", err)
	}
	serialized, _ := json.Marshal(s.Providers())
	if bytes.Contains(serialized, []byte(key)) || bytes.Contains(serialized, []byte(`"key"`)) {
		t.Fatal("credential returned")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if wrong, err := OpenStore(s.dir, bytes.Repeat([]byte{2}, 32)); err == nil {
		wrong.Close()
		t.Fatal("wrong master key accepted")
	}
	re, err := OpenStore(s.dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if re.credentials["openai"].Key != key || re.credentials["openai"].Model != "new-model" {
		t.Fatal("vault persistence failed")
	}
	if err := re.SaveProvider("openai", "", "", false, true); err != nil {
		t.Fatal(err)
	}
	if re.Providers()[0].Configured {
		t.Fatal("key not deleted")
	}
}
func TestVaultUnsafeStateAndInput(t *testing.T) {
	s := testStore(t)
	if other, err := OpenStore(s.dir, bytes.Repeat([]byte{1}, 32)); err == nil {
		other.Close()
		t.Fatal("second portal writer accepted")
	}
	for _, tc := range []struct{ id, key, model string }{{"custom", strings.Repeat("x", 32), "m"}, {"openai", "short", "m"}, {"openai", strings.Repeat("x", 32) + "\n", "m"}, {"openai", strings.Repeat("x", 32), "../../models"}} {
		if s.SaveProvider(tc.id, tc.key, tc.model, true, false) == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("unchanged"), 0600)
	if err := os.Symlink(target, filepath.Join(s.dir, "providers.enc")); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveProvider("openai", strings.Repeat("x", 32), "m", true, false); err == nil {
		t.Fatal("symlink target overwritten")
	}
	b, _ := os.ReadFile(target)
	if string(b) != "unchanged" {
		t.Fatal("modified unrelated file")
	}
}
func TestFindingsUpdateTriageAndPersistence(t *testing.T) {
	s := testStore(t)
	b := report("fixture:v1")
	scan, err := ParseReport(b, "appliance-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 1 || scan.Findings[0].URL != "" {
		t.Fatal("bad scan")
	}
	if changed, err := s.ApplyScan(scan); err != nil || !changed {
		t.Fatal(err)
	}
	if err := s.Triage(scan.Findings[0].ID, "investigating"); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.ApplyScan(scan); err != nil || changed {
		t.Fatal("duplicate report changed state")
	}
	f, ok := s.Finding(scan.Findings[0].ID)
	if !ok || f.Status != "investigating" {
		t.Fatal("triage lost")
	}
	if err := s.Triage(f.ID, "fixed_by_ai"); err == nil {
		t.Fatal("invalid status")
	}
	s.Close()
	re, err := OpenStore(s.dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	got, ok := re.Finding(f.ID)
	if !ok || got.Status != "investigating" {
		t.Fatal("triage not persisted")
	}
}

func TestNativeScanReport(t *testing.T) {
	scan, err := ParseReport(nativeReport("example.test/app"), "appliance-test")
	if err != nil {
		t.Fatal(err)
	}
	if scan.Source != "kiwidefender_osv" || scan.Packages != 1 || len(scan.Findings) != 1 || scan.Findings[0].Status != "open" || scan.Findings[0].URL == "" {
		t.Fatal(scan)
	}
	var unsafe map[string]any
	json.Unmarshal(nativeReport("example.test/app"), &unsafe)
	unsafe["id"] = "forged"
	b, _ := json.Marshal(unsafe)
	if _, err := ParseReport(b, "appliance-test"); err == nil {
		t.Fatal("scanner-controlled report id accepted")
	}
}
func TestAuthenticatedApplianceIngestionAndTags(t *testing.T) {
	store := testStore(t)
	token := strings.Repeat("a", 64)
	path := filepath.Join(t.TempDir(), "appliances.json")
	b, _ := json.Marshal(map[string]string{"edge-01": token})
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := NewIngest(store, path)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	_ = json.Unmarshal(nativeReport("example.test/app"), &payload)
	payload["tags"] = map[string]string{"environment": "production", "region": "brisbane"}
	b, _ = json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/scans", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	findings, scans, _ := store.Findings()
	if len(findings) != 1 || len(scans) != 1 || findings[0].ApplianceID != "edge-01" || findings[0].Tags["environment"] != "production" || scans[0].ApplianceID != "edge-01" {
		t.Fatal("authenticated identity or tags were not indexed")
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/scans", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("b", 64))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("invalid appliance token accepted")
	}
}
func TestReportValidationAndOlderScans(t *testing.T) {
	for _, b := range [][]byte{[]byte(`{}`), []byte(`{"format":"kiwidefender.scan/v2"}`), []byte(`null`), []byte(`{invalid`), bytes.Repeat([]byte{' '}, (8<<20)+1)} {
		if _, err := ParseReport(b, "appliance-test"); err == nil {
			t.Fatal("invalid report accepted")
		}
	}
	s := testStore(t)
	scan, _ := ParseReport(report("test"), "appliance-test")
	if _, err := s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	scan.ID = "other"
	scan.ScannedAt = scan.ScannedAt.Add(-time.Hour)
	if _, err := s.ApplyScan(scan); err == nil {
		t.Fatal("older scan replaced current evidence")
	}
	if advisoryURL("https://nvd.nist.gov/vuln/detail/TEST") == "" || advisoryURL("https://evil.invalid/CVE-foo") != "" || advisoryURL("https://user:pass@nvd.nist.gov/") != "" {
		t.Fatal("unsafe advisory link")
	}
}
func TestScanCapacityAndSameArtifactReplacement(t *testing.T) {
	s := testStore(t)
	for i := 0; i < maxScans; i++ {
		scan, _ := ParseReport(report(fmt.Sprint("fixture", i)), "appliance-test")
		if _, err := s.ApplyScan(scan); err != nil {
			t.Fatal(err)
		}
	}
	extra, _ := ParseReport(report("extra"), "appliance-test")
	if _, err := s.ApplyScan(extra); err == nil {
		t.Fatal("unbounded scans")
	}
	old := s.data.Scans[0]
	old.ID = "replacement"
	old.ScannedAt = old.ScannedAt.Add(time.Minute)
	old.Findings = nil
	if _, err := s.ApplyScan(old); err != nil {
		t.Fatal(err)
	}
	fs, scans, _ := s.Findings()
	if len(scans) != maxScans || len(fs) != maxScans-1 {
		t.Fatal("bad replacement")
	}
}
func testServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(testStore(t), NewEvents(t.TempDir()), strings.Repeat("t", 64), "http://127.0.0.1:4320")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}
func requestServer(s *Server, method, path string, body any, cookie, csrf string) *httptest.ResponseRecorder {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:4320"+path, bytes.NewReader(b))
	r.Header.Set("Origin", s.origin)
	r.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "kiwidefender_session", Value: cookie})
	}
	if csrf != "" {
		r.Header.Set("X-Kiwi-CSRF", csrf)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func login(t *testing.T, s *Server) (string, string) {
	t.Helper()
	w := requestServer(s, "POST", "/api/login", map[string]string{"token": strings.Repeat("t", 64)}, "", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var result struct {
		CSRF string `json:"csrf"`
	}
	json.Unmarshal(w.Body.Bytes(), &result)
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("weak session cookie")
	}
	return c.Value, result.CSRF
}
func TestSessionAuthCSRFAndLogout(t *testing.T) {
	s := testServer(t)
	if w := requestServer(s, "GET", "/api/overview", nil, "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	cookie, csrf := login(t, s)
	if w := requestServer(s, "GET", "/api/overview", nil, cookie, ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := requestServer(s, "POST", "/api/providers", map[string]string{"id": "openai"}, cookie, ""); w.Code != 403 {
		t.Fatal("CSRF missing accepted", w.Code)
	}
	if w := requestServer(s, "POST", "/api/logout", nil, cookie, csrf); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := requestServer(s, "GET", "/api/overview", nil, cookie, ""); w.Code != 401 {
		t.Fatal("logout did not revoke")
	}
}
func TestHostOriginHeadersAndExpiry(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	for _, tc := range []struct{ header, value string }{{"Host", "attacker.invalid:4320"}, {"Origin", "https://attacker.invalid"}, {"Sec-Fetch-Site", "cross-site"}} {
		r := httptest.NewRequest("GET", s.origin+"/api/overview", nil)
		r.AddCookie(&http.Cookie{Name: "kiwidefender_session", Value: cookie})
		if tc.header == "Host" {
			r.Host = tc.value
		} else {
			r.Header.Set(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(tc, w.Code)
		}
	}
	w := requestServer(s, "GET", "/app.js", nil, "", "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing browser protections")
	}
	s.mu.Lock()
	for k, v := range s.sessions {
		v.expires = time.Now().Add(-time.Minute)
		s.sessions[k] = v
	}
	s.mu.Unlock()
	if requestServer(s, "GET", "/api/session", nil, cookie, "").Code != 401 {
		t.Fatal("expired session accepted")
	}
	if _, err := NewServer(s.store, s.events, strings.Repeat("t", 64), "http://0.0.0.0:4320"); err == nil {
		t.Fatal("public origin accepted")
	}
}
func TestLoginRateLimitAndStrictJSON(t *testing.T) {
	s := testServer(t)
	if w := requestServer(s, "POST", "/api/login", map[string]string{"token": strings.Repeat("t", 64), "unexpected": "field"}, "", ""); w.Code != 400 {
		t.Fatal("unknown field accepted")
	}
	for i := 0; i < 9; i++ {
		requestServer(s, "POST", "/api/login", map[string]string{"token": "bad"}, "", "")
	}
	if w := requestServer(s, "POST", "/api/login", map[string]string{"token": "bad"}, "", ""); w.Code != 429 {
		t.Fatal("login not rate limited", w.Code)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAIConsentEvidenceAndCredentialRedaction(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	secret := strings.Repeat("secret-key", 4)
	requests := 0
	s.ai.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.Host != "api.openai.com" || r.Header.Get("Authorization") != "Bearer "+secret {
			t.Fatal("bad provider request")
		}
		b, _ := io.ReadAll(r.Body)
		var payload map[string]any
		json.Unmarshal(b, &payload)
		if payload["store"] != false || payload["max_output_tokens"] != float64(1200) || bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte("private-artifact")) || bytes.Contains(b, []byte("window.pwned")) {
			t.Fatal("unsafe AI payload", string(b))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"completed","output":[{"content":[{"type":"output_text","text":"Review the vendor advisory."}]}]}`))}, nil
	})
	if w := requestServer(s, "POST", "/api/providers", map[string]any{"id": "openai", "key": secret, "model": "test-model", "enabled": true}, cookie, csrf); w.Code != 200 || strings.Contains(w.Body.String(), secret) {
		t.Fatal("key save failed or disclosed key", w.Code)
	}
	if requests != 0 {
		t.Fatal("saving key caused network call")
	}
	scan, _ := ParseReport(report("private-artifact"), "appliance-test")
	s.store.ApplyScan(scan)
	input := map[string]any{"provider": "openai", "finding_id": scan.Findings[0].ID, "consent": false}
	if requestServer(s, "POST", "/api/findings/explain", input, cookie, csrf).Code != 400 || requests != 0 {
		t.Fatal("AI without consent")
	}
	input["consent"] = true
	w := requestServer(s, "POST", "/api/findings/explain", input, cookie, csrf)
	if w.Code != 200 || requests != 1 || !strings.Contains(w.Body.String(), "advisory_only") {
		t.Fatal(w.Code, w.Body.String())
	}
	overview := requestServer(s, "GET", "/api/overview", nil, cookie, "")
	if strings.Contains(overview.Body.String(), secret) || strings.Contains(overview.Body.String(), "Review the vendor advisory") {
		t.Fatal("secret or AI response retained")
	}
}
func TestProviderErrorsAndAnthropic(t *testing.T) {
	ai := NewAI()
	defer ai.Close()
	c := credential{Key: strings.Repeat("k", 40), Model: "test-model", Enabled: true}
	ai.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.anthropic.com" || r.Header.Get("x-api-key") != c.Key || r.Header.Get("anthropic-version") == "" {
			t.Fatal("bad Anthropic headers")
		}
		if r.Method == "GET" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"test-model"}`))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"content":[{"type":"text","text":"Check the scanner evidence."}],"stop_reason":"max_tokens"}`))}, nil
	})
	if err := ai.Test(context.Background(), "anthropic", c); err != nil {
		t.Fatal(err)
	}
	result, err := ai.Explain(context.Background(), "anthropic", c, Finding{Advisory: "TEST"})
	if err != nil || !result.Truncated {
		t.Fatal(err)
	}
	ai.client.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader(c.Key))}, nil
	})
	if err := ai.Test(context.Background(), "openai", c); err == nil || strings.Contains(err.Error(), c.Key) {
		t.Fatal("provider error leaked credential")
	}
	if ai.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirects not blocked")
	}
}
func TestConcurrentStoreAccess(t *testing.T) {
	s := testStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				s.Providers()
				s.Findings()
				s.Record("test", "")
			}
		}()
	}
	wg.Wait()
	_, _, audit := s.Findings()
	if len(audit) != 80 {
		t.Fatal("lost state writes")
	}
}
func eventLine(kind string, data any) []byte {
	b, _ := json.Marshal(model.Event{SchemaVersion: 1, ObservedAt: time.Now().UTC(), Kind: kind, Data: data})
	return append(b, '\n')
}
func TestEventTailPartialRotationAndDisappearance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	line := eventLine("process.observed", model.Process{Key: "p1", PID: 42, Name: "fixture"})
	os.WriteFile(path, line[:20], 0600)
	events := NewEvents(dir)
	defer func() {
		if events.file != nil {
			events.file.Close()
		}
	}()
	events.Poll()
	if len(events.Snapshot().Processes) != 0 {
		t.Fatal("partial record parsed")
	}
	appendData := func(b []byte) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(b)
		f.Close()
	}
	appendData(line[20:])
	events.Poll()
	if len(events.Snapshot().Processes) != 1 {
		t.Fatal("record missing")
	}
	appendData(eventLine("process.disappeared", map[string]string{"key": "p1"}))
	events.Poll()
	if len(events.Snapshot().Processes) != 0 {
		t.Fatal("stale process")
	}
	os.Rename(path, path+".1")
	os.WriteFile(path, eventLine("process.sample", model.Process{Key: "p2", PID: 43}), 0600)
	events.Poll()
	events.Poll()
	snapshot := events.Snapshot()
	if len(snapshot.Processes) != 1 || snapshot.Processes[0].PID != 43 || !snapshot.Truncated {
		t.Fatal("rotation not handled")
	}
}
func TestTailRejectsSymlinkAndBoundsBadLines(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(target, []byte("private"), 0600)
	path := filepath.Join(dir, "events.jsonl")
	os.Symlink(target, path)
	events := NewEvents(dir)
	events.Poll()
	if events.Snapshot().SourceAvailable {
		t.Fatal("symlink followed")
	}
	os.Remove(path)
	os.WriteFile(path, append(bytes.Repeat([]byte{'x'}, 300<<10), '\n'), 0600)
	events.Poll()
	defer events.file.Close()
	if events.state.ReadErrors == 0 || len(events.pending) != 0 {
		t.Fatal("bad record not bounded")
	}
}
func FuzzNativeReport(f *testing.F) {
	f.Add(nativeReport("fixture"))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			t.Skip()
		}
		scan, err := ParseReport(b, "appliance-test")
		if err == nil && (scan.ID == "" || len(scan.Findings) > maxScanFindings) {
			t.Fatal("invalid successful parse")
		}
	})
}

func TestLargeHostScanFindingLimit(t *testing.T) {
	var input map[string]any
	if err := json.Unmarshal(nativeReport("host:large"), &input); err != nil {
		t.Fatal(err)
	}
	input["artifact_type"] = "linux_host"
	for _, count := range []int{6120, maxScanFindings, maxScanFindings + 1} {
		findings := make([]map[string]any, count)
		for i := range findings {
			findings[i] = map[string]any{"advisory": fmt.Sprintf("CVE-TEST-%d", i), "package": "pkg", "installed": "1", "severity": "HIGH", "title": "test advisory"}
		}
		input["findings"] = findings
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		scan, err := ParseReport(body, "host")
		if count <= maxScanFindings && (err != nil || len(scan.Findings) != count) {
			t.Fatalf("count=%d err=%v", count, err)
		}
		if count > maxScanFindings && err == nil {
			t.Fatal("oversized finding set accepted")
		}
	}
}

func TestHTTPSDefaultPortOrigin(t *testing.T) {
	store := testStore(t)
	for _, origin := range []string{"https://portal.example", "https://portal.example:443"} {
		s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", origin, "users")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.origin != "https://portal.example" {
			t.Fatal(s.origin)
		}
		for _, host := range []string{"portal.example", "portal.example:443", "portal.example:444", "attacker.example"} {
			r := httptest.NewRequest("GET", "https://portal.example/", nil)
			r.Host = host
			r.Header.Set("Origin", "https://portal.example")
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			allowed := host == "portal.example" || host == "portal.example:443"
			if (w.Code == 200) != allowed {
				t.Fatal(host, w.Code, w.Body.String())
			}
		}
		r := httptest.NewRequest("GET", "https://portal.example/", nil)
		r.Header.Set("Origin", "https://attacker.example")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("cross-origin request accepted")
		}
	}
}
