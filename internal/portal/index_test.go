package portal

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTelemetryRetentionBoundsBytesAndPreservesExceptions(t *testing.T) {
	now := time.Now().UTC()
	payload, _ := json.Marshal(map[string]string{"message": strings.Repeat("x", 30000)})
	records := []Document{{ID: "exception", Kind: "exception", ObservedAt: now.Add(-time.Hour), Data: json.RawMessage(`{"message":"keep me"}`)}}
	for i := 0; i < 1500; i++ {
		records = append(records, Document{ID: strconv.Itoa(i), Kind: "agent.call", ObservedAt: now.Add(time.Duration(i-1500) * time.Millisecond), Data: payload})
	}
	got := retained(records, now)
	encoded, err := json.Marshal(got)
	if err != nil || len(encoded) > maxTelemetryBytes+2 || len(got) >= len(records) {
		t.Fatalf("retention did not bound bytes: count=%d bytes=%d error=%v", len(got), len(encoded), err)
	}
	if got[0].ID != "exception" || got[len(got)-1].ID != "1499" {
		t.Fatal("lost sparse exception or newest telemetry")
	}
}

func TestSecurityIndicatorSeverityAndApplianceFilters(t *testing.T) {
	s := testStore(t)
	for _, appliance := range []string{"edge-a", "edge-b"} {
		for _, severity := range []string{"HIGH", "INFO"} {
			payload, err := json.Marshal(map[string]any{"format": "kiwidefender.events/v1", "events": []any{map[string]any{
				"schema_version": 1, "id": "indicator-" + severity, "boot_id": "test", "observed_at": time.Now().UTC(), "kind": "security.indicator",
				"data": map[string]any{"source": "kubernetes.ingress", "category": "http.probe", "severity": severity, "rule": "synthetic-test"},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.ApplyEvents(payload, appliance); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, severity := range []string{"HIGH", "INFO"} {
		result, err := s.Search(url.Values{"kind": {"security.indicator"}, "severity": {severity}, "appliance": {"edge-a"}})
		if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Items[0].ApplianceID != "edge-a" || !bytes.Contains(result.Items[0].Data, []byte(severity)) {
			t.Fatalf("incorrect indicator filtering: %+v %v", result, err)
		}
	}
	result, err := s.Search(url.Values{"kind": {"security.indicator"}, "severity": {"CRITICAL"}})
	if err != nil || result.Total != 0 {
		t.Fatal("invented a critical indicator", result, err)
	}
}

func TestFleetIndexIsolationPersistenceAndRemoval(t *testing.T) {
	s := testStore(t)
	for _, id := range []string{"edge-a", "edge-b"} {
		var payload map[string]any
		json.Unmarshal(nativeReport("same-artifact"), &payload)
		payload["tags"] = map[string]string{"environment": "production", "region": id}
		payload["inventory"] = []any{map[string]string{"name": "libtest", "version": "1.2", "manager": "rpm", "target": "rpm"}}
		b, _ := json.Marshal(payload)
		scan, err := ParseReport(b, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.ApplyScan(scan); err != nil {
			t.Fatal(err)
		}
	}
	q := url.Values{"kind": {"package"}, "tag": {"environment=production"}, "limit": {"1"}}
	first, err := s.Search(q)
	if err != nil || first.Total != 2 || len(first.Items) != 1 {
		t.Fatal(first, err)
	}
	q.Set("offset", "1")
	second, _ := s.Search(q)
	if second.Items[0].ID == first.Items[0].ID {
		t.Fatal("pagination repeated a record")
	}
	q.Set("tag", "environment=prod")
	none, _ := s.Search(q)
	if none.Total != 0 {
		t.Fatal("tag filter was not exact")
	}
	s.Close()
	s, err = OpenStore(s.dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	result, _ := s.Search(url.Values{"kind": {"package"}, "appliance": {"edge-a"}, "q": {"libtest"}})
	if result.Total != 1 {
		t.Fatal("index failed restart or identity isolation", result)
	}
	b, _ := json.Marshal(map[string]any{"format": "kiwidefender.heartbeat/v1", "at": time.Now().UTC().Add(time.Second), "complete": true, "artifacts": []string{}, "tags": map[string]string{"environment": "production"}})
	if err = s.Heartbeat(b, "edge-a"); err != nil {
		t.Fatal(err)
	}
	result, _ = s.Search(url.Values{"kind": {"package"}})
	if result.Total != 1 || result.Items[0].ApplianceID != "edge-b" {
		t.Fatal("removal affected another appliance", result)
	}
	history, _ := s.Search(url.Values{"kind": {"scan.removed"}})
	if history.Total != 1 {
		t.Fatal("removed scan history missing")
	}
}

func TestRuntimeDedupValidationRetentionAndCredentialReload(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	payload := map[string]any{"format": "kiwidefender.events/v1", "tags": map[string]string{"env": "test"}, "events": []any{map[string]any{"schema_version": 1, "id": "run:1", "boot_id": "boot", "observed_at": now, "kind": "process.sample", "data": map[string]any{"key": "p1", "pid": 1, "name": "agent"}}}}
	b, _ := json.Marshal(payload)
	for _, id := range []string{"edge-a", "edge-a", "edge-b"} {
		if err := s.ApplyEvents(b, id); err != nil {
			t.Fatal(err)
		}
	}
	result, _ := s.Search(url.Values{"kind": {"process.sample"}, "q": {"agent"}})
	if result.Total != 2 {
		t.Fatal("event dedup was not appliance-scoped", result)
	}
	telemetry := s.RuntimeTelemetry()
	if !telemetry.SourceAvailable || len(telemetry.Processes) == 0 || telemetry.Processes[0].Name != "agent" {
		t.Fatal("forwarded processes missing from runtime view", telemetry)
	}
	if _, err := s.Search(url.Values{"limit": {"101"}}); err == nil {
		t.Fatal("public search pagination limit was bypassed")
	}
	malicious := bytes.Replace(b, []byte(`"name":"agent"`), []byte(`"name":"agent","command":"secret"`), 1)
	if err := s.ApplyEvents(malicious, "edge-a"); err == nil {
		t.Fatal("unexpected telemetry metadata accepted")
	}
	s.mu.Lock()
	for i := range s.data.Records {
		s.data.Records[i].ObservedAt = now.Add(-8 * 24 * time.Hour)
	}
	s.mu.Unlock()
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	result, _ = s.Search(url.Values{})
	if result.Total != 0 {
		t.Fatal("expired runtime records retained")
	}
	path := filepath.Join(t.TempDir(), "tokens.json")
	tokens, _ := json.Marshal(map[string]string{"edge-a": strings.Repeat("a", 64)})
	os.WriteFile(path, tokens, 0600)
	handler, err := NewIngest(s, path)
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ = json.Marshal(map[string]string{"edge-a": strings.Repeat("b", 64)})
	os.WriteFile(path, tokens, 0600)
	if err = handler.Reload(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(`{}`), 0600)
	if err = handler.Reload(); err == nil {
		t.Fatal("invalid credential reload accepted")
	}
	if len(handler.tokens) != 1 {
		t.Fatal("failed reload destroyed credentials")
	}
}

func TestFilteredIndexCacheAndInvalidation(t *testing.T) {
	s := testStore(t)
	scan, err := ParseReport(nativeReport("cache-test"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	first := s.searchIndex("finding")
	if first != s.index || len(first.docs) == 0 {
		t.Fatal("ingestion did not prepare index")
	}
	if s.searchIndex("finding") != first {
		t.Fatal("filtered index rebuilt")
	}
	fs, _, _ := s.Findings()
	if err := s.Triage(fs[0].ID, "resolved"); err != nil {
		t.Fatal(err)
	}
	result, err := s.Search(url.Values{"kind": {"finding"}, "status": {"resolved"}})
	if err != nil || result.Total != 1 {
		t.Fatal("stale triage cache", result, err)
	}
	if s.searchIndex("finding") == first {
		t.Fatal("mutation did not invalidate cache")
	}
	if result, err := s.Search(url.Values{"kind": {"scan"}}); err != nil || result.Total != 1 {
		t.Fatal("wrong kind cached", result, err)
	}
	all := s.searchIndex("")
	if s.searchIndex("finding") != all {
		t.Fatal("full index was not reused")
	}
}

func BenchmarkFilteredSearch(b *testing.B) {
	s := &Store{}
	for i := 0; i < 10000; i++ {
		s.data.Records = append(s.data.Records, Document{ID: strconv.Itoa(i), Kind: "process.sample", ApplianceID: "node-a", ObservedAt: time.Now(), Data: json.RawMessage(`{"name":"worker","pid":42}`)})
	}
	s.index = buildIndex(s.data, "")
	q := url.Values{"kind": {"process.sample"}, "appliance": {"node-a"}, "limit": {"25"}}
	for _, cached := range []bool{false, true} {
		b.Run(strconv.FormatBool(cached), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !cached {
					s.index = buildIndex(s.data, "")
				}
				if _, err := s.Search(q); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
