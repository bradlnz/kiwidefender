package portal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCouchDBMigrationPersistenceAndConflict(t *testing.T) {
	base, credentials := os.Getenv("KIWIDEFENDER_TEST_COUCHDB_URL"), os.Getenv("KIWIDEFENDER_TEST_COUCHDB_CREDENTIALS")
	if base == "" || credentials == "" {
		t.Skip("set CouchDB test URL and credentials to run the live database check")
	}
	b, err := os.ReadFile(credentials)
	if err != nil {
		t.Fatal(err)
	}
	var auth struct{ Username, Password string }
	if json.Unmarshal(b, &auth) != nil {
		t.Fatal("invalid test credentials")
	}
	id, _ := randomToken()
	endpoint := strings.TrimRight(base, "/") + "/kiwidefender-test-" + id[:16]
	request := func(method string) int {
		r, err := http.NewRequest(method, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.SetBasicAuth(auth.Username, auth.Password)
		response, err := (&http.Client{Timeout: 10 * time.Second}).Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if status := request("PUT"); status != 201 {
		t.Fatal("create test database", status)
	}
	defer func() {
		if status := request("DELETE"); status != 200 {
			t.Errorf("delete test database: %d", status)
		}
	}()
	local := testStore(t)
	scan, err := ParseReport(nativeReport("couch-test"), "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = local.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	if err = local.SaveUser(User{Username: "admin", Role: "admin"}, "couch-test-password"); err != nil {
		t.Fatal(err)
	}
	if err = local.SaveProvider("openai", "synthetic-couch-provider-key", "test-model", false, false); err != nil {
		t.Fatal(err)
	}
	for batch := 0; batch < 2; batch++ {
		events := []any{}
		for i := 0; i < 600; i++ {
			events = append(events, map[string]any{"schema_version": 1, "id": hashID("test", string(rune(batch*600+i))), "boot_id": "test", "observed_at": time.Now().UTC(), "kind": "process.sample", "data": map[string]any{"key": hashID("process", string(rune(batch*600+i))), "pid": i + 1, "name": "validation"}})
		}
		payload, _ := json.Marshal(map[string]any{"format": "kiwidefender.events/v1", "events": events})
		if err = local.ApplyEvents(payload, "edge-test"); err != nil {
			t.Fatal(err)
		}
	}
	local.Close()
	if s, err := OpenCouchStore(local.dir, bytes.Repeat([]byte{1}, 32), endpoint, credentials, false); err == nil {
		s.Close()
		t.Fatal("silently ignored existing local state")
	}
	s, err := OpenCouchStore(local.dir, bytes.Repeat([]byte{1}, 32), endpoint, credentials, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.data.Records) != 1200 || len(s.data.Scans) != 1 {
		t.Fatal("migration omitted data")
	}
	revisions := map[string]string{}
	for id, known := range s.db.known {
		if strings.HasPrefix(id, "event-") {
			revisions[id] = known.rev
		}
	}
	if err = s.Record("test", "metadata-only"); err != nil {
		t.Fatal(err)
	}
	for id, rev := range revisions {
		if s.db.known[id].rev != rev {
			t.Fatal("unchanged event rewritten")
		}
	}
	// Retention followed by replay must handle CouchDB tombstones.
	old := s.data.Records[0]
	next := s.data
	next.Records = append([]Document(nil), next.Records[1:]...)
	s.writeMu.Lock()
	s.mu.Lock()
	err = s.commitFleet(next)
	s.mu.Unlock()
	s.writeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	next = s.data
	next.Records = append(append([]Document(nil), next.Records...), old)
	s.writeMu.Lock()
	s.mu.Lock()
	err = s.commitFleet(next)
	s.mu.Unlock()
	s.writeMu.Unlock()
	if err != nil {
		t.Fatal("replay after retention", err)
	}
	s.Close()
	if err = os.Rename(filepath.Join(local.dir, "state.json"), filepath.Join(local.dir, "state.backup")); err != nil {
		t.Fatal(err)
	}
	s, err = OpenCouchStore(local.dir, bytes.Repeat([]byte{1}, 32), endpoint, credentials, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.data.Records) != 1200 || len(s.data.Scans) != 1 {
		t.Fatal("CouchDB restart lost data")
	}
	if _, ok := s.Authenticate("admin", "couch-test-password"); !ok {
		t.Fatal("user missing after restart")
	}
	if s.credentials["openai"].Key != "synthetic-couch-provider-key" {
		t.Fatal("encrypted provider missing")
	}
	// Reproduce an interrupted older writer at the actual 50,000-record boundary.
	next = s.data
	next.Records = nil
	now := time.Now().UTC()
	for i := 0; i < 50000; i++ {
		next.Records = append(next.Records, Document{ID: fmt.Sprintf("capacity-%05d", i), Kind: "process.sample", ObservedAt: now.Add(time.Duration(i)), Data: json.RawMessage(`{"key":"capacity-test"}`)})
	}
	next.Records[0].Kind = "agent.call"
	next.Records[0].ObservedAt = now.Add(-time.Hour)
	s.writeMu.Lock()
	s.mu.Lock()
	err = s.commitFleet(next)
	s.mu.Unlock()
	s.writeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	orphan, _ := json.Marshal(Document{ID: "capacity-interrupted", Kind: "process.sample", ObservedAt: now.Add(time.Second), Data: json.RawMessage(`{"key":"interrupted"}`)})
	if err = s.db.bulk([]couchDocument{{ID: "event-capacity-interrupted", Data: orphan}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenCouchStore(local.dir, bytes.Repeat([]byte{1}, 32), endpoint, credentials, false)
	if err != nil {
		t.Fatal("capacity recovery", err)
	}
	defer s.Close()
	if len(s.data.Records) != 50000 {
		t.Fatal("recovery failed to enforce retention")
	}
	if _, exists := s.db.known["event-capacity-00001"]; exists {
		t.Fatal("overflow was not reconciled in CouchDB")
	}
	if _, exists := s.db.known["event-capacity-00000"]; !exists {
		t.Fatal("recovery evicted reserved call history")
	}
	var meta couchDocument
	if err = s.db.request("GET", "/meta", nil, &meta); err != nil {
		t.Fatal(err)
	}
	if err = s.db.request("PUT", "/meta", meta, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.Record("test", "stale-write"); err == nil || s.Healthy() {
		t.Fatal("revision conflict did not fail closed")
	}
}

func TestCouchDBDeletesBeforeAddingReplacementRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			Docs []couchDocument `json:"docs"`
		}
		if r.URL.Path != "/_bulk_docs" || json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Error("unexpected database request")
			w.WriteHeader(400)
			return
		}
		if len(batch.Docs) != 3 || !batch.Docs[0].Deleted || batch.Docs[2].ID != "meta" {
			t.Error("replacement must delete first and commit metadata last")
		}
		var result []map[string]string
		for _, d := range batch.Docs {
			result = append(result, map[string]string{"id": d.ID, "rev": "2-test"})
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()
	db := &couchDB{url: server.URL, client: server.Client(), known: map[string]couchVersion{"event-z-old": {rev: "1-test"}}}
	if err := db.saveState(state{Version: 1, Records: []Document{{ID: "a-new", Kind: "process.sample", ObservedAt: time.Now(), Data: json.RawMessage(`{}`)}}}); err != nil {
		t.Fatal(err)
	}
}

// A stuck database must not stall login, searches or the overview, nor publish
// uncommitted triage. Concurrent writers still serialize and fail closed.
func TestReadsDuringCouchDBWrite(t *testing.T) {
	s := testStore(t)
	scan, _ := ParseReport(nativeReport("read-latency"), "edge")
	if _, err := s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(500)
	}))
	defer server.Close()
	defer close(release)
	s.db = &couchDB{url: server.URL, client: server.Client(), known: map[string]couchVersion{}}
	done := make(chan error, 1)
	go func() { done <- s.Triage(scan.Findings[0].ID, "resolved") }()
	<-entered
	reads := make(chan bool, 1)
	go func() {
		s.Users()
		s.Account("viewer")
		s.RuntimeTelemetry()
		f, _ := s.Finding(scan.Findings[0].ID)
		result, _ := s.Search(nil)
		reads <- f.Status == "open" && result.Total > 0 && s.Healthy()
	}()
	select {
	case ok := <-reads:
		if !ok {
			t.Fatal("uncommitted data exposed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reads blocked behind database I/O")
	}
	// Unblock explicitly and replace the deferred close target.
	release <- struct{}{}
	if err := <-done; err == nil || s.Healthy() {
		t.Fatal("failed write did not fail closed")
	}
	f, _ := s.Finding(scan.Findings[0].ID)
	if f.Status != "open" {
		t.Fatal("failed triage became visible")
	}
}

func TestCouchDBRetiredGhidraVaultSurvivesLoadAndSave(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" {
			fmt.Fprint(w, `{"rows":[{"id":"blob-ghidra.enc","doc":{"_id":"blob-ghidra.enc","_rev":"1-old","data":"c2VhbGVk"}}]}`)
			return
		}
		var body struct {
			Docs []couchDocument `json:"docs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		results := []map[string]string{}
		for _, doc := range body.Docs {
			if doc.ID == "blob-ghidra.enc" {
				t.Error("retired vault was modified")
			}
			results = append(results, map[string]string{"id": doc.ID, "rev": "1-new"})
		}
		json.NewEncoder(w).Encode(results)
	}))
	defer server.Close()
	db := &couchDB{url: server.URL, client: server.Client(), known: map[string]couchVersion{}, initial: map[string][]byte{}}
	if err := db.load(); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.initial["ghidra.enc"]; ok {
		t.Fatal("retired vault was activated")
	}
	if err := db.saveState(state{Version: 1}); err != nil {
		t.Fatal(err)
	}
	if db.known["blob-ghidra.enc"].rev != "1-old" {
		t.Fatal("retired vault was lost")
	}
}
