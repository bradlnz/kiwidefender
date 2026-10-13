package appliance

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/bradlnz/kiwidefender/internal/model"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSlowDeliveryDoesNotBlockEnqueue(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	root := t.TempDir()
	os.Chmod(root, 0700)
	token := filepath.Join(root, "token")
	os.WriteFile(token, []byte(strings.Repeat("a", 64)), 0600)
	d, err := Open(filepath.Join(root, "spool"), server.URL, token, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Enqueue("/v1/events", "old"); err != nil {
		t.Fatal(err)
	}
	flushed := make(chan error, 1)
	go func() { flushed <- d.Flush(context.Background()) }()
	defer func() {
		close(release)
		if err := <-flushed; err != nil {
			t.Error(err)
		}
	}()
	<-started
	queued := make(chan error, 1)
	go func() { queued <- d.Enqueue("/v1/scans", "new") }()
	select {
	case err := <-queued:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("upload blocked new scan")
	}
}

func TestDeliveryBatchPrioritizesScanAndRetainsBacklog(t *testing.T) {
	var routes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routes = append(routes, r.URL.Path)
		w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	root := t.TempDir()
	os.Chmod(root, 0700)
	token := filepath.Join(root, "token")
	os.WriteFile(token, []byte(strings.Repeat("a", 64)), 0600)
	d, err := Open(filepath.Join(root, "spool"), server.URL, token, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 12; i++ {
		if err := d.Enqueue("/v1/events", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Enqueue("/v1/scans", "fresh"); err != nil {
		t.Fatal(err)
	}
	if err := d.FlushBatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 10 || routes[0] != "/v1/scans" {
		t.Fatal(routes)
	}
	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 13 {
		t.Fatal("lost backlog", routes)
	}
}

func TestTelemetryCapacityReservesSpaceForSecurityScans(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := Open(filepath.Join(root, "spool"), "http://127.0.0.1", "unused", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := os.Create(filepath.Join(d.Dir, "old.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(240 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := d.Enqueue("/v1/events", "another event"); err == nil {
		t.Fatal("telemetry consumed reserved capacity")
	}
	if err := d.Enqueue("/v1/scans", "fresh scan"); err != nil {
		t.Fatal(err)
	}
	if err := d.Enqueue("/v1/heartbeat", "fresh heartbeat"); err != nil {
		t.Fatal(err)
	}
}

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

func TestForwardBatchesCatchUpAndKeepCursor(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	token := filepath.Join(root, "token")
	os.WriteFile(token, []byte(strings.Repeat("a", 64)), 0600)
	d, err := Open(filepath.Join(root, "spool"), "http://127.0.0.1", token, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	events := filepath.Join(root, "events")
	os.Mkdir(events, 0700)
	var content strings.Builder
	for i := 0; i < model.MaxEventBatch+1; i++ {
		content.WriteString(fmt.Sprintf(`{"id":"%d","kind":"process.sample"}`+"\n", i))
	}
	os.WriteFile(filepath.Join(events, "events.jsonl"), []byte(content.String()), 0600)
	for i := 0; i < 10; i++ {
		if err := d.Forward(events, nil); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(d.Dir)
	counts := []int{}
	seen := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || e.Name() == "cursor.json" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(d.Dir, e.Name()))
		var item struct {
			Body struct {
				Events []json.RawMessage `json:"events"`
			} `json:"body"`
		}
		if err := json.Unmarshal(b, &item); err != nil {
			t.Fatal(err)
		}
		counts = append(counts, len(item.Body.Events))
		for _, raw := range item.Body.Events {
			var event struct{ ID string }
			if json.Unmarshal(raw, &event) != nil {
				t.Fatal("invalid event")
			}
			seen[event.ID] = true
		}
	}
	if len(seen) != model.MaxEventBatch+1 || !strings.HasPrefix(entries[1].Name(), "00000000000000000000-") {
		t.Fatal(counts)
	}
}

func TestForwardReplacedInodeAndLegacyCursor(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := Open(filepath.Join(root, "spool"), "http://127.0.0.1", "", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	events := filepath.Join(root, "events")
	os.Mkdir(events, 0700)
	path := filepath.Join(events, "events.jsonl")
	old := []byte("{\"id\":\"old-longer-event\"}\n")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Forward(events, nil); err != nil {
		t.Fatal(err)
	}
	// Truncate in place to deterministically simulate inode reuse after rotation.
	if err := os.WriteFile(path, []byte("{\"id\":\"new\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Forward(events, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.Forward(events, nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(d.Dir)
	count := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "cursor.json" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("want both generations once, got %d batches", count)
	}
	// Old inode-only keys must not poison the new file or be trusted blindly.
	if err := os.WriteFile(filepath.Join(d.Dir, "cursor.json"), []byte(`{"1:2":999999}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Forward(events, nil); err != nil {
		t.Fatal(err)
	}
	// Actual malformed input must still fail closed.
	if err := os.WriteFile(path, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Forward(events, nil); err == nil {
		t.Fatal("corrupt log accepted")
	}
}
