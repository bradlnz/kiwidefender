package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIngressLocalBoundary(t *testing.T) {
	for _, raw := range []string{"", "https://example.com", "http://example.com:80", "http://127.0.0.1:80/path", "http://user@127.0.0.1:80", "http://127.0.0.1:80?q=secret", "http://0.0.0.0:80"} {
		if _, err := ingressTarget(raw); err == nil {
			t.Fatalf("invalid upstream accepted: %s", raw)
		}
	}
	for _, args := range [][]string{{"ingress"}, {"ingress", "--upstream=http://127.0.0.1:8080"}, {"ingress", "--upstream=http://127.0.0.1:8780", "--listen=0.0.0.0:8080"}, {"ingress", "--upstream=http://127.0.0.1:8780", "--mode=unknown"}} {
		if err := runCLI(args, io.Discard, io.Discard); err == nil {
			t.Fatal("invalid ingress configuration accepted")
		}
	}
}

func TestIngressBlocksBeforeUpstreamAndPreservesSignedBytes(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "CF-Connecting-IP"} {
			if r.Header.Get(key) != "" {
				t.Errorf("spoofed forwarding header reached upstream: %s", key)
			}
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method == "POST" && (string(body) != "{\"event\": \"synthetic\"}\n" || r.Header.Get("Stripe-Signature") != "synthetic-signature") {
			t.Error("signed request changed")
		}
		w.WriteHeader(204)
	}))
	defer upstream.Close()
	target, _ := ingressTarget(upstream.URL)
	handler, _, transport, err := ingressHandler(target, "enforce")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	server := httptest.NewServer(handler)
	defer server.Close()
	for _, tc := range []struct {
		method, path, body, media string
		status                    int
	}{
		{"GET", "/healthz", "", "", 204},
		{"GET", "/start?q=UNION+SELECT+password", "", "", 403},
		{"GET", "/start?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "", "", 403},
		{"GET", "/files/../private", "", "", 403},
		{"POST", "/webhooks/stripe", "{\"event\": \"synthetic\"}\n", "application/json", 204},
		{"POST", "/start", `{"a":1,"a":2}`, "application/json", 400},
		{"POST", "/start", strings.Repeat("a", (256<<10)+1), "text/plain", 413},
		{"POST", "/start", "x", "application/xml", 415},
		{"TRACE", "/start", "", "", 405},
	} {
		before := calls.Load()
		req, _ := http.NewRequest(tc.method, server.URL+tc.path, strings.NewReader(tc.body))
		if tc.media != "" {
			req.Header.Set("Content-Type", tc.media)
		}
		req.Header.Set("Stripe-Signature", "synthetic-signature")
		req.Header.Set("X-Forwarded-For", "192.0.2.99")
		req.Header.Set("Forwarded", "for=192.0.2.99")
		req.Header.Set("X-Real-IP", "192.0.2.99")
		response, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != tc.status {
			t.Errorf("%s: status=%d want=%d", tc.path, response.StatusCode, tc.status)
		}
		if tc.status != 204 && calls.Load() != before {
			t.Error("denied request reached upstream")
		}
	}
}

func TestIngressObserveIsNotEnforcement(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	target, _ := ingressTarget(upstream.URL)
	handler, inspector, transport, err := ingressHandler(target, "observe")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	server := httptest.NewServer(handler)
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/start?q=UNION+SELECT+password")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("observe request was blocked")
	}
	report := <-inspector.Events()
	if !report.Allowed || report.Outcome != "would_block" {
		t.Fatal("observe report misrepresents enforcement", report)
	}
}
