package portal

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

func TestLazyViewSnapshots(t *testing.T) {
	store := testStore(t)
	// Same artifact on different appliances must not mix inventory types.
	for i, kind := range []string{"kubernetes_resource", "linux_host", "repository"} {
		scan := Scan{ID: fmt.Sprint(i), Artifact: "shared", ApplianceID: fmt.Sprint(i), ArtifactType: kind, Code: &scanner.CodeAnalysis{}, Updates: &scanner.Updates{}}
		for j := range 40 {
			scan.Findings = append(scan.Findings, Finding{ID: fmt.Sprintf("%d-%d", i, j), Severity: "HIGH", Status: "open"})
		}
		store.data.Scans = append(store.data.Scans, scan)
	}
	store.data.Triage["0-0"] = "resolved"
	store.data.Audit = []Audit{{Action: "test"}}
	server := &Server{store: store, events: NewEvents(t.TempDir()), ai: &AI{}}
	get := func(view, role string) map[string]json.RawMessage {
		t.Helper()
		w := httptest.NewRecorder()
		server.route(w, httptest.NewRequest("GET", "/api/overview"+view, nil), [32]byte{}, session{user: User{Role: role}})
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", view, w.Code, w.Body.String())
		}
		var data map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	for view, kind := range map[string]string{"kubernetes": "kubernetes_resource", "patches": "linux_host", "code": "repository"} {
		data := get("?view="+view, "admin")
		var scans []Scan
		var findings []Finding
		json.Unmarshal(data["scans"], &scans)
		json.Unmarshal(data["findings"], &findings)
		if len(scans) != 1 || scans[0].ArtifactType != kind || len(findings) != 40 {
			t.Fatalf("%s: unrelated data", view)
		}
		if view != "code" && scans[0].Code != nil || view != "patches" && scans[0].Updates != nil {
			t.Fatal("eager scan details")
		}
		if string(data["telemetry"]) != "null" || string(data["audit"]) != "null" {
			t.Fatal("eager runtime/audit")
		}
		if view == "kubernetes" && findings[0].Status != "resolved" {
			t.Fatal("triage lost")
		}
	}
	data := get("?view=overview", "admin")
	var summary map[string]int
	var findings []Finding
	json.Unmarshal(data["summary"], &summary)
	json.Unmarshal(data["findings"], &findings)
	if summary["open"] != 119 || summary["HIGH"] != 119 || summary["scans"] != 3 || len(findings) != 5 || string(data["scans"]) != "null" {
		t.Fatalf("bad summary: %s", data)
	}
	for _, view := range []string{"index", "security", "users", "integrations", "audit"} {
		data := get("?view="+view, "viewer")
		if string(data["findings"]) != "[]" || string(data["scans"]) != "[]" || string(data["audit"]) != "[]" {
			t.Fatalf("%s: eager or privileged data", view)
		}
	}
	data = get("", "admin")
	var scans []Scan
	json.Unmarshal(data["scans"], &scans)
	if len(scans) != 3 || scans[0].Code == nil || scans[0].Updates == nil {
		t.Fatal("legacy overview changed")
	}
	w := httptest.NewRecorder()
	server.route(w, httptest.NewRequest("GET", "/api/overview?view=invalid", nil), [32]byte{}, session{})
	if w.Code != 400 {
		t.Fatal("unknown view accepted")
	}
}
