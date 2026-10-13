package portal

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestSSOFlowAndDNSOrigin(t *testing.T) {
	store := testStore(t)
	if err := store.SetupUser("admin", "secure-test-password"); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"http://kiwidefender.lan:4320", "https://*.lan:4320", "https://:4320", "https://-bad.lan:4320", "https://kiwidefender.lan:4320/path"} {
		if s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", origin, "users"); err == nil {
			s.Close()
			t.Fatal("unsafe origin accepted", origin)
		}
	}
	s, err := NewServerWithAuth(store, NewEvents(t.TempDir()), "", "https://kiwidefender.lan:4320", "users")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, nonce, challenge, scenario string
	tokenCalls := 0
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			jsonResponse(w, 200, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			jsonResponse(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}}})
		case "/token":
			tokenCalls++
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(hash[:]) != challenge || r.Form.Get("redirect_uri") != s.origin+"/auth/callback" || r.Form.Get("code") != "test-code" {
				t.Error("missing PKCE or incorrect redirect/code")
				w.WriteHeader(400)
				return
			}
			claims := map[string]any{"iss": issuer, "aud": "kiwi-test", "sub": "allowed-subject", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": nonce}
			switch scenario {
			case "nonce":
				claims["nonce"] = "wrong"
			case "subject":
				claims["sub"] = "unmapped"
			case "audience":
				claims["aud"] = "other-client"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Minute).Unix()
			}
			raw, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Error(err)
			}
			jsonResponse(w, 200, map[string]any{"access_token": "test-access", "token_type": "Bearer", "expires_in": 60, "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	config, _ := json.Marshal(map[string]any{"issuer": issuer, "client_id": "kiwi-test", "client_secret": "test-secret", "ca_file": ca, "subjects": map[string]string{"allowed-subject": "admin"}})
	path := filepath.Join(dir, "sso.json")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureSSO(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	defer s.sso.client.CloseIdleConnections()
	for _, tc := range []struct {
		path, mode, dest string
		status           int
	}{{"/", "navigate", "document", 200}, {"/", "cors", "empty", 403}, {"/api/session", "navigate", "document", 403}} {
		r := httptest.NewRequest("GET", s.origin+tc.path, nil)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Mode", tc.mode)
		r.Header.Set("Sec-Fetch-Dest", tc.dest)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal("cross-site navigation policy", tc, w.Code)
		}
	}
	for _, tc := range []struct {
		name   string
		status int
	}{{"valid", 303}, {"nonce", 401}, {"subject", 403}, {"audience", 401}, {"expired", 401}, {"state", 400}, {"storage", 503}, {"valid", 303}} {
		t.Run(tc.name, func(t *testing.T) {
			scenario = tc.name
			store.failed = scenario == "storage"
			defer func() { store.failed = false }()
			start := httptest.NewRecorder()
			s.Handler().ServeHTTP(start, httptest.NewRequest("GET", s.origin+"/auth/login", nil))
			if start.Code != 302 {
				t.Fatal(start.Code, start.Body.String())
			}
			location, err := url.Parse(start.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			q := location.Query()
			nonce = q.Get("nonce")
			challenge = q.Get("code_challenge")
			if nonce == "" || challenge == "" || q.Get("code_challenge_method") != "S256" {
				t.Fatal("missing nonce/PKCE")
			}
			cookies := start.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("unsafe state cookie")
			}
			state := q.Get("state")
			if scenario == "state" {
				state = strings.Repeat("0", 64)
			}
			callback := httptest.NewRequest("GET", s.origin+"/auth/callback?code=test-code&state="+state, nil)
			callback.Header.Set("Sec-Fetch-Site", "cross-site")
			callback.AddCookie(cookies[0])
			result := httptest.NewRecorder()
			s.Handler().ServeHTTP(result, callback)
			if result.Code != tc.status {
				t.Fatal(result.Code, result.Body.String())
			}
			if scenario == "valid" {
				var sessionCookie *http.Cookie
				for _, c := range result.Result().Cookies() {
					if c.Name == "kiwidefender_session" {
						sessionCookie = c
					}
				}
				if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly {
					t.Fatal("missing secure session")
				}
				r := httptest.NewRequest("GET", s.origin+"/api/session", nil)
				r.AddCookie(sessionCookie)
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, r)
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"username":"admin"`) {
					t.Fatal("SSO session failed", w.Body.String())
				}
				r.Host = "evil.lan:4320"
				w = httptest.NewRecorder()
				s.Handler().ServeHTTP(w, r)
				if w.Code != 403 {
					t.Fatal("Host bypass")
				}
				replay := httptest.NewRecorder()
				s.Handler().ServeHTTP(replay, callback)
				if replay.Code != 400 {
					t.Fatal("callback replay accepted")
				}
			} else {
				for _, c := range result.Result().Cookies() {
					if c.Name == "kiwidefender_session" {
						t.Fatal("invalid identity got session")
					}
				}
			}
		})
	}
	if tokenCalls != 7 {
		t.Fatal("state validation must precede token exchange", tokenCalls)
	}
}
