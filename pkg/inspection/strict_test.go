package inspection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserveDoesNotSkipMandatoryValidationOrScanner(t *testing.T) {
	p := profile()
	p.Mode = "observe"
	sum := sha256.Sum256([]byte(`{"broken":`))
	p.DenySHA256 = []string{hex.EncodeToString(sum[:])}
	i := inspector(t, p)
	if r := i.Check(context.Background(), []byte(`{"broken":`), "application/json"); r.Allowed || r.Status != 400 {
		t.Fatal("digest signal bypassed malformed JSON", r)
	}
	p.MediaTypes = []string{"application/octet-stream"}
	p.ScanBinary = true
	p.ClamdSocket = filepath.Join(t.TempDir(), "absent.sock")
	i = inspector(t, p)
	if r := i.Check(context.Background(), []byte("MZfixture"), "application/octet-stream"); r.Allowed || r.Scanner != "unknown" {
		t.Fatal("header signal bypassed required scanner", r)
	}
}

func TestDuplicateContentTypeRejected(t *testing.T) {
	i := inspector(t, profile())
	server := httptest.NewServer(i.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("ambiguous content type reached handler") })))
	defer server.Close()
	req, _ := http.NewRequest("POST", server.URL, strings.NewReader(`{}`))
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "text/plain")
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal(res.StatusCode)
	}
}

func TestTextLabelCannotSkipRequiredScanner(t *testing.T) {
	socket, _ := mockClamd(t, "stream: Test FOUND\x00", false)
	p := profile()
	p.ScanBinary = true
	p.ClamdSocket = socket
	p.MediaTypes = []string{"application/octet-stream", "text/plain"}
	i := inspector(t, p)
	if r := i.Check(context.Background(), []byte("harmless scanner fixture"), "text/plain"); r.Allowed || r.Reason != "scanner_detection" {
		t.Fatal("text MIME bypassed required scan", r)
	}
}
