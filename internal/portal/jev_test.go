package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/detection"
)

const jevResult = `{"model":"jev-1.14.0","answers":{"severity":{"type":"choice","choice":"MEDIUM","confidence":0.8}}}`

func TestJevConsentRedactionAndPersistence(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	d := Document{ID: "synthetic-indicator", Kind: "security.indicator", ObservedAt: time.Now(), Data: json.RawMessage(`{"source":"kubernetes.ingress","category":"http.probe","rule":"path_traversal","severity":"HIGH","source_ip":"192.0.2.10","account":"private-account","status":403}`)}
	s.store.data.Records = []Document{d}
	requests := 0
	s.jev = &Jev{key: "private-provider-key", model: "jev-1.14.0", client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		body, _ := io.ReadAll(r.Body)
		if r.URL.String() != "https://api.typesafe.ai/v1/systemone" || r.Header.Get("Authorization") != "Bearer private-provider-key" {
			t.Fatal("wrong provider request")
		}
		for _, private := range []string{"192.0.2.10", "private-account", "private-provider-key", "synthetic-indicator"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("private field exported")
			}
		}
		if !bytes.Contains(body, []byte("path_traversal")) {
			t.Fatal("missing classification evidence")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(jevResult))}, nil
	})}}
	input := map[string]any{"id": d.ID, "consent": false}
	if requestServer(s, "POST", "/api/security/classify", input, cookie, csrf).Code != 400 || requests != 0 {
		t.Fatal("request without consent")
	}
	input["consent"] = true
	if requestServer(s, "POST", "/api/security/classify", input, cookie, "").Code != 403 || requests != 0 {
		t.Fatal("request without CSRF")
	}
	w := requestServer(s, "POST", "/api/security/classify", input, cookie, csrf)
	if w.Code != 200 || requests != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	updated, _ := s.store.indicator(d.ID)
	if updated.Assessment == nil || updated.Assessment.Severity != "MEDIUM" || !bytes.Equal(updated.Data, d.Data) {
		t.Fatal("detector evidence changed or assessment lost")
	}
	if requestServer(s, "POST", "/api/security/classify", input, cookie, csrf).Code != 429 || requests != 1 {
		t.Fatal("request limit bypassed")
	}
	if retained([]Document{updated, d}, time.Now())[0].Assessment == nil {
		t.Fatal("replayed event erased classification")
	}
	if roleAllows("viewer", "POST", "/api/security/classify") || !roleAllows("operator", "POST", "/api/security/classify") {
		t.Fatal("classification role boundary")
	}
	dir := s.store.dir
	s.store.Close()
	reopened, err := OpenStore(dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	persisted, ok := reopened.indicator(d.ID)
	if !ok || persisted.Assessment == nil || persisted.Assessment.Model != "jev-1.14.0" {
		t.Fatal("assessment did not persist")
	}
}

func TestJevRejectsInvalidOrLeakingResponses(t *testing.T) {
	for _, body := range []string{`{}`, strings.Replace(jevResult, "MEDIUM", "EXECUTE", 1), strings.Replace(jevResult, "0.8", "2", 1), strings.Replace(jevResult, "0.8", "null", 1), strings.Replace(jevResult, "jev-1.14.0", "unknown", 1), jevResult + `{}`} {
		j := &Jev{model: "jev-1.14.0", client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		if _, err := j.classify(context.Background(), detection.Indicator{}); err == nil {
			t.Fatal("invalid provider classification accepted")
		}
	}
	j := &Jev{client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader("private-provider-key"))}, nil
	})}}
	if _, err := j.classify(context.Background(), detection.Indicator{}); err == nil || strings.Contains(err.Error(), "private-provider-key") {
		t.Fatal("provider error disclosed content")
	}
}
