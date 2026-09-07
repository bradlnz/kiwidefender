package appliance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDurableRetryTokenRotationAndCursor(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	token := filepath.Join(root, "token")
	os.WriteFile(token, []byte(strings.Repeat("a", 64)), 0600)
	reject := true
	accepted := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject {
			http.Error(w, "unavailable", 503)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("b", 64) {
			t.Error("credential was not reloaded")
		}
		var data map[string]any
		if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
			t.Error(err)
		}
		accepted++
		w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	spool := filepath.Join(root, "spool")
	d, err := Open(spool, server.URL, token, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Enqueue("/v1/scans", map[string]string{"test": "report"}); err != nil {
		t.Fatal(err)
	}
	if err = d.Flush(context.Background()); err == nil {
		t.Fatal("failed submission acknowledged")
	}
	d.Close()
	os.WriteFile(token, []byte(strings.Repeat("b", 64)), 0600)
	d, err = Open(spool, server.URL, token, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	reject = false
	if err = d.Flush(context.Background()); err != nil || accepted != 1 {
		t.Fatal(err, accepted)
	}
	events := filepath.Join(root, "events")
	os.Mkdir(events, 0700)
	os.WriteFile(filepath.Join(events, "events.jsonl"), []byte("{\"id\":\"test\"}\n"), 0600)
	if err = d.Forward(events, map[string]string{"env": "test"}); err != nil {
		t.Fatal(err)
	}
	if err = d.Forward(events, map[string]string{"env": "test"}); err != nil {
		t.Fatal(err)
	}
	if err = d.Flush(context.Background()); err != nil || accepted != 2 {
		t.Fatal("cursor repeated data", err, accepted)
	}
}
