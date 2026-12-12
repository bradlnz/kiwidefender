package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRequestEvidenceRedactionAndBounds(t *testing.T) {
	if SanitizeRequest(nil) != nil {
		t.Fatal("capture enabled implicitly")
	}
	r := SanitizeRequest(&RequestEvidence{
		Headers: map[string][]string{"Authorization": {"private-bearer"}, "Cookie": {"private-session"}, "X-Custom": {"private-custom"}, "Content-Type": {"application/json"}, "Accept": {"application/json", "text/plain"}},
		Body:    json.RawMessage(`{"search":"<script>alert(1)</script>","nested":[{"API_key":"private-key","password":"private-password","email":"private-email"}],"number":9007199254740993}`),
	})
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("private-")) || r.Headers["content-type"][0] != "application/json" || len(r.Headers["accept"]) != 2 || !bytes.Contains(r.Body, []byte("9007199254740993")) || r.BodyStatus != "captured" {
		t.Fatal("redaction, repeated headers or JSON number preservation failed")
	}
	again, _ := json.Marshal(SanitizeRequest(r))
	if !bytes.Equal(b, again) {
		t.Fatal("normalization changed retained evidence on retry")
	}
	for _, tc := range []struct{ body, status string }{
		{"not JSON", "invalid_json"},
		{`{"x":` + strings.Repeat("1", 8192) + `}`, "size_limit"},
		{strings.Repeat("[", 20) + "0" + strings.Repeat("]", 20), "depth_limit"},
	} {
		got := SanitizeRequest(&RequestEvidence{Body: json.RawMessage(tc.body)})
		if len(got.Body) != 0 || got.BodyStatus != tc.status || SanitizeRequest(got).BodyStatus != tc.status {
			t.Fatal("omitted evidence lost its reason", got.BodyStatus, tc.status)
		}
	}
	partial := SanitizeRequest(&RequestEvidence{Headers: map[string][]string{"User-Agent": {"one\r\ntwo"}, "bad name": {"value"}}})
	if len(partial.Headers) != 0 || partial.HeadersStatus != "partial" {
		t.Fatal("invalid header accepted")
	}
}
