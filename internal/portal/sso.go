package portal

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type ssoAttempt struct {
	verifier, nonce string
	expires         time.Time
}
type portalSSO struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	subjects map[string]string
	mu       sync.Mutex
	pending  map[string]ssoAttempt
}

// ConfigureSSO maps stable issuer subjects to existing accounts, retaining local RBAC.
func (s *Server) ConfigureSSO(ctx context.Context, path string) error {
	if s.authMode != "users" || !s.secure {
		return errors.New("SSO requires HTTPS and users authentication")
	}
	b, err := readPrivate(path, 64<<10)
	if err != nil {
		return err
	}
	var c struct {
		Issuer       string            `json:"issuer"`
		ClientID     string            `json:"client_id"`
		ClientSecret string            `json:"client_secret"`
		CAFile       string            `json:"ca_file"`
		Subjects     map[string]string `json:"subjects"`
	}
	if strictJSON(b, &c) != nil {
		return errors.New("invalid SSO configuration")
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || c.ClientID == "" || c.ClientSecret == "" || len(c.Subjects) == 0 || len(c.Subjects) > 128 {
		return errors.New("SSO requires an HTTPS issuer, client credentials and explicit subject mappings")
	}
	for sub, name := range c.Subjects {
		if sub == "" || len(sub) > 512 || !usernamePattern.MatchString(name) {
			return errors.New("invalid SSO account mapping")
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return err
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("invalid SSO CA certificate")
		}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), c.Issuer)
	if err != nil {
		client.CloseIdleConnections()
		return err
	}
	for _, endpoint := range []string{provider.Endpoint().AuthURL, provider.Endpoint().TokenURL} {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("SSO endpoints must use HTTPS")
		}
	}
	s.sso = &portalSSO{oauth: oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: s.origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID}}, verifier: provider.Verifier(&oidc.Config{ClientID: c.ClientID}), client: client, subjects: c.Subjects, pending: map[string]ssoAttempt{}}
	return nil
}

func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	if !s.loginRate.allow(10, time.Minute) {
		problem(w, 429, "too many sign-in attempts")
		return
	}
	state, err := randomToken()
	if err != nil {
		problem(w, 500, "sign-in unavailable")
		return
	}
	nonce, err := randomToken()
	if err != nil {
		problem(w, 500, "sign-in unavailable")
		return
	}
	attempt := ssoAttempt{verifier: oauth2.GenerateVerifier(), nonce: nonce, expires: time.Now().Add(5 * time.Minute)}
	s.sso.mu.Lock()
	for key, value := range s.sso.pending {
		if time.Now().After(value.expires) {
			delete(s.sso.pending, key)
		}
	}
	if len(s.sso.pending) >= 32 {
		s.sso.mu.Unlock()
		problem(w, 429, "too many pending sign-ins")
		return
	}
	s.sso.pending[state] = attempt
	s.sso.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "kiwi_sso_state", Value: state, Path: "/auth/callback", MaxAge: 300, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, s.sso.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(attempt.verifier)), http.StatusFound)
}

func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie("kiwi_sso_state")
	if err != nil || len(state) != 64 || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		problem(w, 400, "invalid sign-in state; start sign-in again")
		return
	}
	s.sso.mu.Lock()
	attempt, ok := s.sso.pending[state]
	delete(s.sso.pending, state)
	s.sso.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "kiwi_sso_state", Path: "/auth/callback", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if !ok || time.Now().After(attempt.expires) || r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		problem(w, 400, "sign-in expired or cancelled; start sign-in again")
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), s.sso.client), 15*time.Second)
	defer cancel()
	token, err := s.sso.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(attempt.verifier))
	if err != nil {
		problem(w, 401, "Keycloak sign-in could not be completed")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := s.sso.verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != attempt.nonce {
		problem(w, 401, "invalid identity response")
		return
	}
	name, ok := s.sso.subjects[id.Subject]
	if !ok {
		problem(w, 403, "this Keycloak account has not been granted portal access")
		return
	}
	a, ok := s.store.Account(name)
	if !ok || a.Disabled {
		problem(w, 403, "portal account is unavailable")
		return
	}
	if err := s.store.Record("sso.login", a.Username); err != nil {
		problem(w, 503, "could not record sign-in")
		return
	}
	// Rotate an existing browser session on successful reauthentication.
	if cookie, err := r.Cookie("kiwidefender_session"); err == nil {
		s.mu.Lock()
		delete(s.sessions, sha256.Sum256([]byte(cookie.Value)))
		s.mu.Unlock()
	}
	s.createSession(w, r, a.User, a.Version, true)
}
