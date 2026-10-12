package portal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestLANLoginRequiresTLSAndPreservesOriginChecks(t *testing.T) {
	store := testStore(t)
	if err := store.SetupUser("admin", "secure-test-password"); err != nil {
		t.Fatal(err)
	}
	for _, config := range [][2]string{{"http://192.168.1.2:4320", "users"}, {"https://192.168.1.2:4320", "local"}, {"https://192.168.1.2:4320", "token"}} {
		if s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), strings.Repeat("t", 64), config[0], config[1]); err == nil {
			s.Close()
			t.Fatal("unsafe LAN configuration accepted", config)
		}
	}
	s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", "https://192.168.1.2:4320", "users")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, origin := range []string{"https://evil.invalid", s.origin} {
		r := httptest.NewRequest("POST", s.origin+"/api/login", strings.NewReader(`{"username":"admin","password":"secure-test-password"}`))
		r.RemoteAddr = "192.168.1.100:12345"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if origin != s.origin {
			if w.Code != 403 {
				t.Fatal("cross-origin login accepted", w.Code)
			}
			continue
		}
		if w.Code != 200 || len(w.Result().Cookies()) != 1 || !w.Result().Cookies()[0].Secure || !w.Result().Cookies()[0].HttpOnly {
			t.Fatal("secure LAN login failed", w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("GET", s.origin+"/api/overview", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("unauthenticated LAN access accepted", w.Code)
	}
	r.Host = "evil.invalid:4320"
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("unexpected Host accepted", w.Code)
	}
}

func TestFirstUserSetupIsLocalAndOneTime(t *testing.T) {
	store := testStore(t)
	s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", "http://127.0.0.1:4320", "users")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, remote := range []bool{true, false} {
		r := httptest.NewRequest("POST", s.origin+"/api/setup", strings.NewReader(`{"username":"admin","password":"secure-test-password"}`))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.origin)
		if remote {
			r.RemoteAddr = "192.0.2.1:12345"
		} else {
			r.Header.Set("Origin", "http://evil.invalid")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 403 || len(store.Users()) != 0 {
			t.Fatal("unsafe setup accepted", w.Code)
		}
	}
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, username := range []string{"first", "second"} {
		wg.Add(1)
		go func(name string) { defer wg.Done(); errors <- store.SetupUser(name, "secure-test-password") }(username)
	}
	wg.Wait()
	close(errors)
	created := 0
	for err := range errors {
		if err == nil {
			created++
		}
	}
	if created != 1 || len(store.Users()) != 1 || s.setupRequired() {
		t.Fatal("concurrent setup created multiple accounts")
	}
}

func TestLocalLoginAndRoleEnforcement(t *testing.T) {
	store := testStore(t)
	s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", "http://127.0.0.1:4320", "local")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := func(method, path, body, cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, s.origin+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.origin)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "kiwidefender_session", Value: cookie})
		}
		r.Header.Set("X-Kiwi-CSRF", csrf)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if w := requestServer(s, "POST", "/api/login", map[string]string{}, "", ""); w.Code != 403 {
		t.Fatal("remote local-mode login accepted", w.Code)
	}
	if w := local("GET", "/api/overview", "", "", ""); w.Code != 401 {
		t.Fatal("session bypass", w.Code)
	}
	if w := local("POST", "/api/login", "{}", "", ""); w.Code != 409 {
		t.Fatal("first launch skipped setup", w.Code)
	}
	if w := local("POST", "/api/setup", `{"username":"admin","password":"secure-test-password"}`, "", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := local("POST", "/api/setup", `{"username":"second","password":"secure-test-password"}`, "", ""); w.Code != 409 {
		t.Fatal("setup could be repeated", w.Code)
	}
	w := local("POST", "/api/login", "{}", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0].Value
	var identity struct {
		CSRF string `json:"csrf"`
		User User   `json:"user"`
	}
	json.Unmarshal(w.Body.Bytes(), &identity)
	if identity.User.Role != "admin" {
		t.Fatal(identity)
	}
	if w := local("POST", "/api/users", `{"username":"admin","password":"secure-test-password","role":"admin"}`, cookie, ""); w.Code != 403 {
		t.Fatal("local CSRF bypass", w.Code)
	}
	if w := local("POST", "/api/users", `{"username":"admin","password":"secure-test-password","role":"admin"}`, cookie, identity.CSRF); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, role := range []string{"operator", "viewer"} {
		if err := store.SaveUser(User{Username: role, Role: role}, "secure-test-password"); err != nil {
			t.Fatal(err)
		}
	}
	u, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", s.origin, "users")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for _, role := range []string{"admin", "operator", "viewer"} {
		w := requestServer(u, "POST", "/api/login", map[string]string{"username": role, "password": "secure-test-password"}, "", "")
		if w.Code != 200 {
			t.Fatal(role, w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &identity)
		cookie := w.Result().Cookies()[0].Value
		for _, route := range []struct {
			method, path string
			allowed      bool
		}{
			{"GET", "/api/overview", true}, {"GET", "/api/graph", true},
			{"GET", "/api/code/snippet", true}, {"GET", "/api/users", role == "admin"},
			{"POST", "/api/users", role == "admin"}, {"POST", "/api/providers", role == "admin"},
			{"POST", "/api/providers/test", role == "admin"}, {"POST", "/api/findings/explain", role != "viewer"},
			{"POST", "/api/findings/triage", role != "viewer"},
			{"GET", "/api/observability/issue", true},
			{"POST", "/api/observability/issues/triage", role != "viewer"},
		} {
			got := requestServer(u, route.method, route.path, map[string]string{}, cookie, identity.CSRF)
			if (got.Code != 403) != route.allowed {
				t.Fatalf("%s %s: %d", role, route.path, got.Code)
			}
			if route.path == "/api/users" && route.method == "GET" && strings.Contains(got.Body.String(), `"hash"`) {
				t.Fatal("password hash exposed")
			}
		}
		if role == "viewer" {
			if err := store.SaveUser(User{Username: role, Role: role, Disabled: true}, ""); err != nil {
				t.Fatal(err)
			}
			if got := requestServer(u, "GET", "/api/overview", nil, cookie, ""); got.Code != 401 {
				t.Fatal("disabled session survived", got.Code)
			}
		}
	}
	if err := store.SaveUser(User{Username: "admin", Role: "viewer"}, ""); err == nil {
		t.Fatal("last administrator removed")
	}
	if _, ok := store.Authenticate("admin", "wrong-password"); ok {
		t.Fatal("wrong password accepted")
	}
	if _, ok := store.Authenticate("viewer", "secure-test-password"); ok {
		t.Fatal("disabled login accepted")
	}
	if err := store.SaveUser(User{Username: "operator", Role: "viewer"}, "replacement-password"); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Authenticate("operator", "secure-test-password"); ok {
		t.Fatal("old password accepted")
	}
	store.Close()
	reopened, err := OpenStore(store.dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if account, ok := reopened.Authenticate("operator", "replacement-password"); !ok || account.Role != "viewer" {
		t.Fatal("account did not survive restart")
	}
}
