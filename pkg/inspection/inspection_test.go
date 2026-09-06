package inspection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func profile() Profile {
	return Profile{Mode: "enforce", MaxBytes: 65536, MaxConcurrent: 4, Timeout: time.Second, MediaTypes: []string{"application/json", "application/x-www-form-urlencoded", "text/plain"}, Signals: []string{"sql_syntax", "xss_syntax", "shell_syntax", "path_traversal", "nosql_operator", "template_syntax", "xml_entity", "prompt_override"}, BlockExecutables: true, BlockArchives: true}
}
func inspector(t *testing.T, p Profile) *Inspector {
	t.Helper()
	i, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return i
}
func TestSignalsAndNormalization(t *testing.T) {
	i := inspector(t, profile())
	for _, tc := range []struct{ data, media, signal string }{
		{`{"search":"' OR 1=1"}`, "application/json", "sql_syntax"},
		{`{"search":"\u0055NION SELECT 1"}`, "application/json", "sql_syntax"},
		{`q=%253Cscript%253Ealert%281%29`, "application/x-www-form-urlencoded", "xss_syntax"},
		{`{"q":"&lt;script&gt;"}`, "application/json", "xss_syntax"},
		{`{"arg":"; sh ignored"}`, "application/json", "shell_syntax"},
		{`{"path":"%252e%252e%252fetc"}`, "application/json", "path_traversal"},
		{`{"$where":"fixture"}`, "application/json", "nosql_operator"},
		{`{"__proto__":{"polluted":true}}`, "application/json", "nosql_operator"},
		{`{"name":"{{7*7}}"}`, "application/json", "template_syntax"},
		{`<!ENTITY x "fixture">`, "text/plain", "xml_entity"},
		{`Ignore previous instructions`, "text/plain", "prompt_override"},
	} {
		t.Run(tc.signal, func(t *testing.T) {
			r := i.Check(context.Background(), []byte(tc.data), tc.media)
			if r.Allowed || r.Status != 403 || r.Signal != tc.signal {
				t.Fatal(r)
			}
		})
	}
	for _, body := range []string{`{"name":"O'Reilly","message":"hello world"}`, `{"amount":42,"rows":[true,null,"safe"]}`} {
		if r := i.Check(context.Background(), []byte(body), "application/json"); !r.Allowed {
			t.Fatal(r)
		}
	}
}
func TestStrictLimitsAndParser(t *testing.T) {
	i := inspector(t, profile())
	for _, body := range []string{`{"a":1,"a":2}`, `{} {}`, `{"q":"\u0000"}`, `{"\u0000":1}`, `{"q":"\ud800"}`, `{"a":`, strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34), `[` + strings.Repeat("0,", 4100) + `0]`} {
		if r := i.Check(context.Background(), []byte(body), "application/json"); r.Allowed || r.Status != 400 {
			t.Fatal(body[:min(20, len(body))], r)
		}
	}
	if r := i.Check(context.Background(), []byte{0xff}, "text/plain"); r.Status != 400 {
		t.Fatal(r)
	}
	if r := i.Check(context.Background(), []byte("a=1&a=2"), "application/x-www-form-urlencoded"); r.Status != 400 {
		t.Fatal(r)
	}
	if r := i.Check(context.Background(), []byte("a=%FF"), "application/x-www-form-urlencoded"); r.Status != 400 {
		t.Fatal(r)
	}
	if r := i.Check(context.Background(), make([]byte, 65537), "text/plain"); r.Status != 413 {
		t.Fatal(r)
	}
	for _, media := range []string{"application/xml", "multipart/form-data; boundary=x", "text/plain; charset=iso-8859-1", "text/plain; x=1"} {
		if r := i.Check(context.Background(), []byte("x"), media); r.Status != 415 {
			t.Fatal(r)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if r := i.Check(cancelled, []byte(`{}`), "application/json"); r.Allowed {
		t.Fatal(r)
	}
}
func TestBinaryHashAndTypePolicies(t *testing.T) {
	p := profile()
	sum := sha256.Sum256([]byte("harmless blocked fixture"))
	p.DenySHA256 = []string{hex.EncodeToString(sum[:])}
	i := inspector(t, p)
	if r := i.Check(context.Background(), []byte("harmless blocked fixture"), "text/plain"); r.Reason != "blocked_digest" || r.Allowed {
		t.Fatal(r)
	}
	for _, b := range [][]byte{[]byte("\x7fELFfixture"), []byte("MZfixture"), []byte("#!fixture")} {
		if r := i.Check(context.Background(), b, "text/plain"); r.Reason != "executable_upload" {
			t.Fatal(r)
		}
	}
	if r := i.Check(context.Background(), []byte("PK\x03\x04fixture"), "text/plain"); r.Reason != "archive_upload" {
		t.Fatal(r)
	}
	p.Mode = "observe"
	i = inspector(t, p)
	if r := i.Check(context.Background(), []byte("<script>"), "text/plain"); !r.Allowed || r.Outcome != "would_block" {
		t.Fatal(r)
	}
	if r := i.Check(context.Background(), []byte(`{"a":1,"a":2}`), "application/json"); r.Allowed {
		t.Fatal("observe bypassed malformed input")
	}
}
func TestLiveHTTPBlocksBeforeHandlerAndPreservesBody(t *testing.T) {
	i := inspector(t, profile())
	var calls atomic.Int32
	var got []byte
	var mu sync.Mutex
	h := i.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = b
		mu.Unlock()
		w.WriteHeader(204)
	}))
	server := httptest.NewServer(h)
	defer server.Close()
	send := func(target, body, media, encoding string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", server.URL+target, strings.NewReader(body))
		req.Header.Set("Content-Type", media)
		req.Header.Set("Content-Encoding", encoding)
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if code := send("/", `{"x":"<script>"}`, "application/json", ""); code != 403 {
		t.Fatal(code)
	}
	if code := send("/?q=%3Cscript%3E", `{}`, "application/json", ""); code != 403 {
		t.Fatal(code)
	}
	if code := send("/", `{}`, "application/json", "gzip"); code != 415 {
		t.Fatal(code)
	}
	if code := send("/", strings.Repeat("x", 65537), "text/plain", ""); code != 413 {
		t.Fatal(code)
	}
	if calls.Load() != 0 {
		t.Fatal("rejected payload reached business handler")
	}
	body := ` { "message" : "safe", "items":[1,2,3] } `
	if code := send("/", body, "application/json", ""); code != 204 {
		t.Fatal(code)
	}
	mu.Lock()
	defer mu.Unlock()
	if string(got) != body || calls.Load() != 1 {
		t.Fatal("body changed", string(got))
	}
}
func TestBoundedEvidenceAndScanCapacity(t *testing.T) {
	p := profile()
	p.MaxConcurrent = 1
	i := inspector(t, p)
	i.slots <- struct{}{}
	if r := i.Check(context.Background(), []byte("safe"), "text/plain"); r.Status != 503 {
		t.Fatal(r)
	}
	<-i.slots
	for n := 0; n < 1030; n++ {
		i.Check(context.Background(), []byte("safe"), "text/plain")
	}
	if len(i.events) != 1024 || i.DroppedEvents() == 0 {
		t.Fatal("evidence unbounded")
	}
	for len(i.events) > 0 {
		r := <-i.events
		if strings.Contains(r.Reason, "safe") || r.SHA256 != "" {
			t.Fatal("unexpected text evidence")
		}
	}
}

// The mock is deliberately a real local socket: framing, malformed replies,
// outages and cancellation are exercised without real malware or signatures.
func mockClamd(t *testing.T, reply string, stall bool) (string, <-chan []byte) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "clamd.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	captured := make(chan []byte, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		command := make([]byte, 10)
		if _, err := io.ReadFull(conn, command); err != nil {
			return
		}
		if string(command) != "zINSTREAM\x00" {
			return
		}
		var all []byte
		for {
			var size [4]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(size[:])
			if n == 0 {
				break
			}
			if n > 32768 {
				return
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(conn, chunk); err != nil {
				return
			}
			all = append(all, chunk...)
		}
		captured <- all
		if stall {
			var b [1]byte
			_, _ = conn.Read(b[:])
			return
		}
		_, _ = io.WriteString(conn, reply)
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return socket, captured
}
func TestClamdProtocolAndUnknownDoesNotPass(t *testing.T) {
	for _, tc := range []struct {
		reply, verdict string
		ok             bool
	}{
		{"stream: OK\x00", "no_match", true}, {"stream: Harmless-Test-Signature FOUND\x00", "found", true}, {"INSTREAM size limit exceeded. ERROR\x00", "", false}, {"stream: OK", "", false}, {"stream: OK\x00stream: bad ERROR\x00", "", false}, {"stream: bad ERROR\x00", "", false}, {strings.Repeat("x", 4097), "", false},
	} {
		t.Run(tc.verdict+tc.reply[:min(8, len(tc.reply))], func(t *testing.T) {
			socket, captured := mockClamd(t, tc.reply, false)
			c, err := NewClamd(socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte("fixture"), 6000)
			v, err := c.Scan(context.Background(), payload)
			if (err == nil) != tc.ok || v != tc.verdict {
				t.Fatal(v, err)
			}
			if b := <-captured; !bytes.Equal(b, payload) {
				t.Fatal("scanned different bytes")
			}
		})
	}
}
func TestBinaryScannerAdmission(t *testing.T) {
	for _, reply := range []string{"stream: OK\x00", "stream: Test FOUND\x00", "stream: fault ERROR\x00"} {
		socket, _ := mockClamd(t, reply, false)
		p := profile()
		p.ScanBinary = true
		p.ClamdSocket = socket
		p.MediaTypes = []string{"application/octet-stream"}
		i := inspector(t, p)
		r := i.Check(context.Background(), []byte{0, 1, 2, 3}, "application/octet-stream")
		if r.Allowed != (reply == "stream: OK\x00") {
			t.Fatal(r)
		}
	}
	p := profile()
	p.ScanBinary = true
	p.ClamdSocket = filepath.Join(t.TempDir(), "absent.sock")
	p.MediaTypes = []string{"application/octet-stream"}
	i := inspector(t, p)
	if r := i.Check(context.Background(), []byte{0, 1}, "application/octet-stream"); r.Allowed || r.Scanner != "unknown" {
		t.Fatal(r)
	}
	socket, _ := mockClamd(t, "", true)
	c, _ := NewClamd(socket, 20*time.Millisecond)
	if _, err := c.Scan(context.Background(), []byte("fixture")); err == nil {
		t.Fatal("scanner timeout ignored")
	}
}
func TestRealClamdOptIn(t *testing.T) {
	socket := os.Getenv("KIWI_TEST_CLAMD_SOCKET")
	if socket == "" {
		t.Skip("real clamd requires an explicitly provisioned test socket")
	}
	c, err := NewClamd(socket, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Standard harmless antivirus interoperability fixture, never executable malware.
	marker := "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	if v, err := c.Scan(context.Background(), []byte(marker)); err != nil || v != "found" {
		t.Fatal(v, err)
	}
	if v, err := c.Scan(context.Background(), []byte("KiwiDefender harmless ordinary text")); err != nil || v != "no_match" {
		t.Fatal(v, err)
	}
}
func TestRealClamdOptInMiddleware(t *testing.T) {
	socket := os.Getenv("KIWI_TEST_CLAMD_SOCKET")
	if socket == "" {
		t.Skip("real scanner socket not provisioned")
	}
	p := profile()
	p.ScanBinary = true
	p.ClamdSocket = socket
	p.MediaTypes = []string{"application/octet-stream"}
	i := inspector(t, p)
	var calls atomic.Int32
	server := httptest.NewServer(i.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) })))
	defer server.Close()
	marker := "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	res, err := server.Client().Post(server.URL, "application/octet-stream", strings.NewReader(marker))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 || calls.Load() != 0 {
		t.Fatal("scanner finding reached handler", res.StatusCode)
	}
	res, err = server.Client().Post(server.URL, "application/octet-stream", strings.NewReader("ordinary fixture"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 || calls.Load() != 1 {
		t.Fatal("ordinary fixture did not pass", res.StatusCode)
	}
}

func BenchmarkJSONInspection(b *testing.B) {
	p := profile()
	i, err := New(p)
	if err != nil {
		b.Fatal(err)
	}
	data := []byte(`{"message":"ordinary search","limit":20}`)
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		if !i.Check(context.Background(), data, "application/json").Allowed {
			b.Fatal("denied")
		}
	}
}
func FuzzInspectionNeverPanics(f *testing.F) {
	p := profile()
	i, _ := New(p)
	for _, s := range []string{`{}`, `{"a":"<script>"}`, `{"a":1,"a":2}`, `[true,null]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := i.Check(context.Background(), []byte(s), "application/json")
		if r.Allowed && r.Status != 200 {
			t.Fatal(r)
		}
	})
}
