package portal

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func TestOverviewKeepsStoredCallsWithFreshLocalEvents(t *testing.T) {
	s := testServer(t)
	now := time.Now().UTC()
	call := model.RecordedCall{Call: model.Call{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Operation: "execute_tool", Tool: "retained.tool", Status: "ok", StartedAt: now.Add(-time.Second), EndedAt: now}, CallKey: "stored-call"}
	b, _ := json.Marshal(call)
	s.store.data.Records = []Document{{ID: "stored-call", Kind: "agent.call", ObservedAt: now, Data: b}}
	s.events.state.SourceAvailable = true
	s.events.state.LastEventAt = now
	s.events.processes["p"] = timedProcess{p: model.Process{Key: "p", PID: 42}, at: now}
	cookie, csrf := login(t, s)
	for _, local := range [][]model.RecordedCall{nil, {call}} {
		s.events.state.Calls = local
		response := requestServer(s, "GET", "/api/overview", nil, cookie, csrf)
		var result struct {
			Telemetry Telemetry `json:"telemetry"`
		}
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &result) != nil || len(result.Telemetry.Calls) != 1 || len(result.Telemetry.Processes) != 1 {
			t.Fatal(response.Code, response.Body.String())
		}
	}
}

func TestRetentionReservesCallsAndPatchHistory(t *testing.T) {
	now := time.Now().UTC()
	records := []Document{{ID: "call", Kind: "agent.call", ObservedAt: now.Add(-time.Hour)}, {ID: "patch", Kind: "os.package.changed", ObservedAt: now.Add(-time.Hour)}, {ID: "expired", Kind: "agent.call", ObservedAt: now.Add(-8 * 24 * time.Hour)}}
	for i := 0; i < 50001; i++ {
		records = append(records, Document{ID: fmt.Sprint(i), Kind: "process.sample", ObservedAt: now})
	}
	got := retained(records, now)
	if len(got) != 50000 {
		t.Fatal(len(got))
	}
	seen := map[string]bool{}
	for _, d := range got {
		seen[d.ID] = true
	}
	if !seen["call"] || !seen["patch"] || seen["expired"] {
		t.Fatal("sparse history lost or retention bypassed")
	}
}

func TestRuntimeUsesLatestSampleAndExpiresOldProcesses(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	s.data.Records = []Document{
		{ID: "observed", Kind: "process.observed", ObservedAt: now.Add(-time.Minute), Data: json.RawMessage(`{"key":"live","pid":42,"name":"old-executable"}`)},
		{ID: "sample", Kind: "process.sample", ObservedAt: now, Data: json.RawMessage(`{"key":"live","pid":42,"name":"new-executable"}`)},
		{ID: "stale", Kind: "process.sample", ObservedAt: now.Add(-time.Hour), Data: json.RawMessage(`{"key":"stale","pid":43}`)},
	}
	got := s.RuntimeTelemetry()
	if len(got.Processes) != 1 || got.Processes[0].Name != "new-executable" {
		t.Fatalf("stale runtime evidence: %+v", got.Processes)
	}
}
