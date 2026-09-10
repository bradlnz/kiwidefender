package portal

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRunningCodeUsesFreshLatestScopedEvidence(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	add := func(id, kind, node string, at time.Time, data string) {
		s.data.Records = append(s.data.Records, Document{ID: id, Kind: kind, ApplianceID: node, ObservedAt: at, Data: json.RawMessage(data)})
	}
	add("old", "process.observed", "node-a", now.Add(-3*time.Minute), `{"key":"old"}`)
	add("seen", "process.observed", "node-a", now.Add(-time.Second), `{"key":"p","name":"old-image"}`)
	add("sample", "process.sample", "node-a", now, `{"key":"p","name":"new-image"}`)
	add("other", "process.sample", "node-b", now, `{"key":"p"}`)
	got := s.RunningCode("node-a", 25)
	items := got["items"].([]Document)
	if len(items) != 1 || items[0].ID != "sample" {
		t.Fatal(got)
	}
	add("gone", "process.disappeared", "node-a", now, `{"key":"p"}`)
	if s.RunningCode("node-a", 25)["total"].(int) != 0 {
		t.Fatal("exited process reported live")
	}
	if s.RunningCode("node-b", 25)["total"].(int) != 1 {
		t.Fatal("other appliance hidden")
	}
}
