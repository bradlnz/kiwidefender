package portal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func issueException(at time.Time, message string) model.Exception {
	return model.Exception{At: at, Service: "checkout", Type: "PaymentError", Message: message, StackTrace: "PaymentError: " + message + "\n  at charge (checkout.js:42)", Source: "span event"}
}

func addIssueException(t *testing.T, store *Store, appliance string, ex model.Exception) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"format": "kiwidefender.events/v1", "events": []model.Event{exceptionEvent(ex)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyEvents(b, appliance); err != nil {
		t.Fatal(err)
	}
}

func TestExceptionIssueGroupingWindowsAndIsolation(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	one := issueException(now.Add(-2*time.Hour), "order 123 failed")
	two := issueException(now.Add(-time.Minute), "order 456 failed")
	addIssueException(t, s, "one", one)
	addIssueException(t, s, "one", two)
	addIssueException(t, s, "one", two) // Exporter retry.
	addIssueException(t, s, "two", two)
	out := s.Observability(now, 24*time.Hour, "one")
	if out.ExceptionIssueCount != 1 || out.ExceptionIssues[0].Count != 2 || out.ExceptionIssues[0].FirstSeen != one.At || out.ExceptionIssues[0].LastSeen != two.At || out.ExceptionIssues[0].Message != two.Message {
		t.Fatalf("bad grouping: %+v", out.ExceptionIssues)
	}
	if got := s.Observability(now, time.Hour, "one"); got.ExceptionIssues[0].Count != 1 {
		t.Fatal("window ignored")
	}
	if got := s.Observability(now, 24*time.Hour, ""); got.ExceptionIssueCount != 2 {
		t.Fatal("appliances merged")
	}
	id := exceptionIssueID("one", two)
	for _, change := range []func(*model.Exception){
		func(ex *model.Exception) { ex.Service = "worker" },
		func(ex *model.Exception) { ex.ServiceNamespace = "other" },
		func(ex *model.Exception) { ex.Type = "OtherError" },
		func(ex *model.Exception) { ex.StackTrace += "\n  at different (worker.js:12)" },
	} {
		ex := two
		change(&ex)
		if exceptionIssueID("one", ex) == id {
			t.Fatal("unrelated exception merged")
		}
	}
	one.StackTrace, two.StackTrace = "", ""
	if exceptionIssueID("one", one) == exceptionIssueID("one", two) {
		t.Fatal("different messages without stacks merged")
	}
	body, _ := json.Marshal(out)
	if bytes.Contains(body, []byte("stack_trace")) {
		t.Fatal("overview leaks stacks")
	}
}

func TestExceptionIssueTriagePersistenceAndRegression(t *testing.T) {
	s := testStore(t)
	ex := issueException(time.Now().UTC().Add(-time.Minute), "failed")
	addIssueException(t, s, "edge", ex)
	id := exceptionIssueID("edge", ex)
	for _, tc := range []struct{ id, appliance, status string }{
		{id, "wrong", "resolved"}, {id, "edge", "invalid"}, {strings.Repeat("f", 64), "edge", "resolved"},
	} {
		if s.TriageException(tc.id, tc.appliance, tc.status, "operator") == nil {
			t.Fatal("invalid change accepted")
		}
	}
	if err := s.TriageException(id, "edge", "resolved", "operator"); err != nil {
		t.Fatal(err)
	}
	review := s.data.ExceptionTriage[id]
	if audit := s.data.Audit[len(s.data.Audit)-1]; audit.Actor != "operator" || audit.Action != "exception.resolved" {
		t.Fatal("missing audit", audit)
	}
	s.Close()
	reopened, err := OpenStore(s.dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.data.ExceptionTriage[id] != review {
		t.Fatal("status not persisted")
	}
	addIssueException(t, reopened, "edge", ex)
	ex.At = review.At.Add(-time.Second)
	addIssueException(t, reopened, "edge", ex)
	got := reopened.Observability(time.Now().UTC(), time.Hour, "edge").ExceptionIssues[0]
	if got.Status != "resolved" || got.Regressed {
		t.Fatal("replay or delayed event reopened issue", got)
	}
	ex.At = time.Now().UTC()
	addIssueException(t, reopened, "edge", ex)
	got = reopened.Observability(time.Now().UTC(), time.Hour, "edge").ExceptionIssues[0]
	if got.Status != "open" || !got.Regressed || got.Count != 3 {
		t.Fatal("missing regression", got)
	}
	if err := reopened.TriageException(id, "edge", "ignored", "operator"); err != nil {
		t.Fatal(err)
	}
	ex.At = time.Now().UTC()
	addIssueException(t, reopened, "edge", ex)
	got = reopened.Observability(time.Now().UTC(), time.Hour, "edge").ExceptionIssues[0]
	if got.Status != "ignored" || got.Regressed {
		t.Fatal("ignored issue reopened", got)
	}
	if err := reopened.TriageException(id, "edge", "open", "operator"); err != nil {
		t.Fatal(err)
	}
	got = reopened.Observability(time.Now().UTC(), time.Hour, "edge").ExceptionIssues[0]
	if got.Status != "open" || got.Regressed {
		t.Fatal("manual reopen failed", got)
	}
}

func TestExceptionIssueDetailAndTriageAPI(t *testing.T) {
	s := testServer(t)
	ex := issueException(time.Now().UTC().Add(-time.Minute), "failed")
	for i := 0; i < 55; i++ {
		ex.At = ex.At.Add(time.Millisecond)
		addIssueException(t, s.store, "edge", ex)
	}
	id := exceptionIssueID("edge", ex)
	path := "/api/observability/issue?id=" + id + "&appliance=edge"
	if w := requestServer(s, "GET", path, nil, "", ""); w.Code != 401 {
		t.Fatal("unauthenticated issue read")
	}
	cookie, csrf := login(t, s)
	w := requestServer(s, "GET", path, nil, cookie, csrf)
	var detail struct {
		Issue       ExceptionIssue
		Occurrences []ObservedException
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Issue.Count != 55 || len(detail.Occurrences) != 50 {
		t.Fatal(w.Code, w.Body.String())
	}
	if detail.Occurrences[0].At != ex.At || strings.Contains(w.Body.String(), "stack_trace") {
		t.Fatal("bad occurrence summaries")
	}
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/observability/issue?id=" + id + "&appliance=other", 404},
		{"/api/observability/issue?id=bad&appliance=edge", 400},
	} {
		if w := requestServer(s, "GET", tc.path, nil, cookie, csrf); w.Code != tc.code {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	input := map[string]string{"id": id, "appliance": "edge", "status": "resolved"}
	if w := requestServer(s, "POST", "/api/observability/issues/triage", input, cookie, ""); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	if w := requestServer(s, "POST", "/api/observability/issues/triage", input, cookie, csrf); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if s.store.data.ExceptionTriage[id].Status != "resolved" {
		t.Fatal("triage not applied")
	}
}

func TestExceptionIssueTriageStorageFailureAndPruning(t *testing.T) {
	s := testStore(t)
	ex := issueException(time.Now().UTC().Add(-time.Minute), "failed")
	addIssueException(t, s, "edge", ex)
	id := exceptionIssueID("edge", ex)
	s.data.ExceptionTriage = map[string]ExceptionReview{"expired": {Status: "ignored", At: time.Now()}}
	if err := s.TriageException(id, "edge", "resolved", "operator"); err != nil {
		t.Fatal(err)
	}
	if len(s.data.ExceptionTriage) != 1 {
		t.Fatal("expired statuses retained")
	}
	if err := os.Rename(filepath.Join(s.dir, "state.json"), filepath.Join(s.dir, "state.backup")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.dir, "state.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.TriageException(id, "edge", "ignored", "operator"); err == nil {
		t.Fatal("storage failure hidden")
	}
	if s.data.ExceptionTriage[id].Status != "resolved" {
		t.Fatal("failed status became visible")
	}
	// A failed CouchDB commit must also leave the published state unchanged.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer fake.Close()
	s.db = &couchDB{url: fake.URL, client: fake.Client(), known: map[string]couchVersion{}}
	if err := s.TriageException(id, "edge", "ignored", "operator"); err == nil {
		t.Fatal("database failure hidden")
	}
	if s.data.ExceptionTriage[id].Status != "resolved" {
		t.Fatal("failed database status became visible")
	}
}

func TestExceptionIssueCouchDBPersistence(t *testing.T) {
	docs := map[string]couchDocument{}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_bulk_docs":
			var batch struct {
				Docs []couchDocument `json:"docs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			result := []map[string]string{}
			for _, d := range batch.Docs {
				d.Rev = "1-test"
				docs[d.ID] = d
				result = append(result, map[string]string{"id": d.ID, "rev": d.Rev})
			}
			_ = json.NewEncoder(w).Encode(result)
		case "/_all_docs":
			rows := []map[string]any{}
			for id, d := range docs {
				rows = append(rows, map[string]any{"id": id, "doc": d})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
		default:
			w.WriteHeader(404)
		}
	}))
	defer fake.Close()
	s := testStore(t)
	ex := issueException(time.Now().UTC().Add(-time.Minute), "failed")
	addIssueException(t, s, "edge", ex)
	id := exceptionIssueID("edge", ex)
	s.db = &couchDB{url: fake.URL, client: fake.Client(), known: map[string]couchVersion{}}
	if err := s.TriageException(id, "edge", "resolved", "operator"); err != nil {
		t.Fatal(err)
	}
	db := &couchDB{url: fake.URL, client: fake.Client(), known: map[string]couchVersion{}, initial: map[string][]byte{}}
	if err := db.load(); err != nil {
		t.Fatal(err)
	}
	var restored state
	if err := json.Unmarshal(db.initial["state.json"], &restored); err != nil {
		t.Fatal(err)
	}
	issues := exceptionIssues(restored.Records, restored.ExceptionTriage, time.Time{}, time.Now().UTC(), "edge")
	if len(issues) != 1 || issues[0].Status != "resolved" || issues[0].Count != 1 {
		t.Fatal("CouchDB lost issue state", issues)
	}
}
