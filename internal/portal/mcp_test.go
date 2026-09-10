package portal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMCPOAuthAndReadOnlyTools(t *testing.T) {
	s := testStore(t)
	if err := s.SaveUser(User{Username: "owner", Role: "admin"}, "mcp-owner-test-password"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveUser(User{Username: "reader", Role: "viewer"}, "mcp-reader-test-password"); err != nil {
		t.Fatal(err)
	}
	scan, _ := ParseReport(nativeReport("mcp-test"), "node-a")
	if _, err := s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	issuer := "https://issuer.example"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "resource" || password != "test-secret" {
			w.WriteHeader(401)
			return
		}
		if r.Method != "POST" || r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		token := r.Form.Get("token")
		claims := map[string]any{"active": true, "sub": "subject-reader", "iss": issuer, "aud": []string{"https://security.example/mcp"}, "exp": time.Now().Add(time.Hour).Unix(), "scope": mcpScope}
		switch token {
		case "writer":
			claims["sub"] = "subject-owner"
			claims["scope"] = mcpScope + " " + mcpWriteScope
		case "owner-read":
			claims["sub"] = "subject-owner"
		case "viewer-write":
			claims["scope"] = mcpScope + " " + mcpWriteScope
		case "expired":
			claims["exp"] = 1
		case "wrong-audience":
			claims["aud"] = "another-service"
		case "wrong-issuer":
			claims["iss"] = "https://evil.example"
		case "no-scope":
			claims["scope"] = ""
		case "unmapped":
			claims["sub"] = "owner"
		case "revoked":
			claims["active"] = false
		case "outage":
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(claims)
	}))
	defer provider.Close()
	path := filepath.Join(t.TempDir(), "mcp.json")
	config := map[string]any{"resource": "https://security.example/mcp", "issuer": issuer, "introspection_endpoint": provider.URL, "client_id": "resource", "client_secret": "test-secret", "subjects": map[string]string{"subject-reader": "reader", "subject-owner": "owner"}}
	b, _ := json.Marshal(config)
	os.WriteFile(path, b, 0600)
	m, err := NewMCP(s, path)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.client = provider.Client()
	call := func(token, path, body, origin string) *httptest.ResponseRecorder {
		method := "POST"
		if body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "https://security.example"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		return w
	}
	request := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_fleet","arguments":{"kind":"finding","appliance":"node-a"}}}`
	if w := call("", "/.well-known/oauth-protected-resource/mcp", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), issuer) {
		t.Fatal(w.Code, w.Body.String())
	}
	for token, status := range map[string]int{"": 401, "expired": 401, "wrong-audience": 401, "wrong-issuer": 401, "no-scope": 403, "unmapped": 403, "revoked": 401, "outage": 503} {
		if w := call(token, "/mcp", request, ""); w.Code != status {
			t.Errorf("%s: got %d want %d", token, w.Code, status)
		}
	}
	if w := call("valid", "/mcp", request, "https://evil.example"); w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	if w := call("valid", "/mcp?access_token=valid", request, ""); w.Code != 400 {
		t.Fatal("query token accepted")
	}
	if w := call("valid", "/mcp", request, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "TEST-ADVISORY") || strings.Contains(w.Body.String(), "test-secret") {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, method := range []string{"tools/list", "ping", "initialize"} {
		body := `{"jsonrpc":"2.0","id":2,"method":"` + method + `","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
		if w := call("valid", "/mcp", body, ""); w.Code != 200 || strings.Contains(w.Body.String(), `"error"`) {
			t.Fatal(method, w.Body.String())
		}
	}
	if w := call("valid", "/mcp", strings.Replace(request, "search_fleet", "triage", 1), ""); !strings.Contains(w.Body.String(), "unknown tool") {
		t.Fatal("write tool exposed")
	}
	if w := call("valid", "/mcp", strings.Replace(request, `"kind":"finding"`, `"limit":101`, 1), ""); !strings.Contains(w.Body.String(), `"isError":true`) {
		t.Fatal("unbounded page accepted")
	}
	findings, _, _ := s.Findings()
	writeRequest := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"triage_finding","arguments":{"id":"` + findings[0].ID + `","status":"investigating"}}}`
	for _, token := range []string{"valid", "owner-read", "viewer-write"} {
		if w := call(token, "/mcp", writeRequest, ""); !strings.Contains(w.Body.String(), `"isError":true`) {
			t.Fatal("unauthorized write", token, w.Body.String())
		}
	}
	if w := call("writer", "/mcp", writeRequest, ""); strings.Contains(w.Body.String(), `"isError":true`) || !strings.Contains(w.Body.String(), `"saved":true`) {
		t.Fatal(w.Body.String())
	}
	findings, _, audit := s.Findings()
	if findings[0].Status != "investigating" || audit[len(audit)-1].Actor != "owner" {
		t.Fatal("write/audit missing")
	}
	if w := call("valid", "/mcp", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"running_code","arguments":{"limit":101}}}`, ""); !strings.Contains(w.Body.String(), `"isError":true`) {
		t.Fatal("unbounded runtime query")
	}
	if err := s.SaveUser(User{Username: "reader", Role: "viewer", Disabled: true}, ""); err != nil {
		t.Fatal(err)
	}
	if w := call("valid", "/mcp", request, ""); w.Code != 403 {
		t.Fatal("disabled account retained access")
	}
}
