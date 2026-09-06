package inspection

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFormParameterSources(t *testing.T) {
	cases := []struct {
		name, query, body string
		status            int
	}{
		{"same name", "role=reader", "role=writer", 400},
		{"same value still ambiguous", "role=reader", "role=reader", 400},
		{"encoded body name", "role=reader", "%72ole=writer", 400},
		{"encoded query name", "%72ole=reader", "role=writer", 400},
		{"space encodings", "first+name=reader", "first%20name=writer", 400},
		{"empty name", "=one", "=two", 400},
		{"bare repeated name", "flag", "flag", 400},
		{"disjoint", "page=1", "role=reader&message=original+bytes%21", 204},
		{"case-sensitive names", "role=reader", "Role=writer", 204},
		{"query only", "page=1", "", 204},
		{"body only", "", "role=reader", 204},
		{"empty separators", "page=1", "&role=reader&&", 204},
	}
	for _, mode := range []string{"enforce", "observe"} {
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				p := profile()
				p.Mode = mode
				p.Signals = nil
				i := inspector(t, p)
				var calls atomic.Int32
				original := make(chan string, 1)
				server := httptest.NewServer(i.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					data, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					original <- string(data)
					w.WriteHeader(204)
				})))
				defer server.Close()
				res, err := server.Client().Post(server.URL+"?"+tc.query, "application/x-www-form-urlencoded", strings.NewReader(tc.body))
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != tc.status {
					t.Fatalf("status=%d want=%d", res.StatusCode, tc.status)
				}
				if tc.status == 400 {
					if calls.Load() != 0 {
						t.Fatal("ambiguous form reached handler")
					}
				} else {
					if calls.Load() != 1 || <-original != tc.body {
						t.Fatal("allowed original body not preserved")
					}
				}
				select {
				case event := <-i.Events():
					if tc.status == 400 && (event.Allowed || event.Reason != "ambiguous_parameters") {
						t.Fatalf("incorrect event: %+v", event)
					}
				case <-time.After(time.Second):
					t.Fatal("missing inspection report")
				}
			})
		}
	}
}

func TestObserveQueryScannerEvidence(t *testing.T) {
	for _, found := range []bool{false, true} {
		name, reply := "no-match", "stream: OK\x00"
		if found {
			name, reply = "found", "stream: Fixture FOUND\x00"
		}
		t.Run(name, func(t *testing.T) {
			socket, captured := mockClamd(t, reply, false)
			p := profile()
			p.Mode = "observe"
			p.ScanBinary = true
			p.ClamdSocket = socket
			i := inspector(t, p)
			server := httptest.NewServer(i.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
			defer server.Close()
			body := "ordinary harmless fixture"
			res, err := server.Client().Post(server.URL+"?q=%3Cscript%3E", "text/plain", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 204 {
				t.Fatal(res.StatusCode)
			}
			if string(<-captured) != body {
				t.Fatal("scanner did not receive exact bytes")
			}
			select {
			case event := <-i.Events():
				sum := sha256.Sum256([]byte(body))
				if !event.Allowed || event.Outcome != "would_block" || event.SHA256 != hex.EncodeToString(sum[:]) {
					t.Fatalf("lost evidence: %+v", event)
				}
				if found && (event.Scanner != "signature_found" || event.Reason != "scanner_detection") {
					t.Fatalf("query hid scanner detection: %+v", event)
				}
				if !found && (event.Scanner != "no_match" || event.Signal != "xss_syntax") {
					t.Fatalf("lost completed scan: %+v", event)
				}
			case <-time.After(time.Second):
				t.Fatal("missing inspection report")
			}
		})
	}
}
