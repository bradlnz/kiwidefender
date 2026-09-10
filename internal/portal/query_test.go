package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestFleetSQL(t *testing.T) {
	s := testStore(t)
	scan, err := ParseReport(nativeReport("sql-test"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	query := `WITH findings AS (SELECT * FROM fleet WHERE kind = 'finding')
		SELECT appliance_id, json_extract(data, '$.severity'), COUNT(*) FROM findings GROUP BY appliance_id; -- comment`
	r, err := s.QuerySQL(context.Background(), query)
	if err != nil || len(r.Rows) != 1 || fmt.Sprint(r.Rows[0]) != "[node-a HIGH 1]" {
		t.Fatal(r, err)
	}
	fs, _, _ := s.Findings()
	if err := s.Triage(fs[0].ID, "resolved"); err != nil {
		t.Fatal(err)
	}
	r, err = s.QuerySQL(context.Background(), `SELECT json_extract(data, '$.status') FROM fleet WHERE kind = 'finding'`)
	if err != nil || fmt.Sprint(r.Rows) != "[[resolved]]" {
		t.Fatal("SQL snapshot is stale", r, err)
	}
	for _, sql := range []string{
		"", "-- comment", strings.Repeat("x", 16385), "SELECT 1\x00; DROP TABLE fleet",
		"DELETE FROM fleet", "UPDATE fleet SET kind='other'", "DROP TABLE fleet",
		"CREATE TABLE other(x)", "PRAGMA query_only=OFF", "ATTACH ':memory:' AS other",
		"SELECT * FROM sqlite_master", "SELECT COUNT(*) FROM sqlite_master", "SELECT * FROM users", "SELECT load_extension('anything')",
		"SELECT 1; SELECT 2", "SELECT 1; DROP TABLE fleet", "SELECT randomblob(2000000)",
	} {
		if _, err := s.QuerySQL(context.Background(), sql); err == nil {
			t.Errorf("unsafe/invalid SQL accepted: %q", sql)
		}
	}
	r, err = s.QuerySQL(context.Background(), "SELECT id FROM fleet WHERE 0")
	if err != nil || len(r.Columns) != 1 || len(r.Rows) != 0 {
		t.Fatal("empty results lost columns", r, err)
	}
	r, err = s.QuerySQL(context.Background(), "SELECT NULL, 9223372036854775807, 'a;b'")
	if err != nil || len(r.Rows) != 1 || r.Rows[0][0] != nil || r.Rows[0][1] != "9223372036854775807" {
		t.Fatal("values corrupted", r, err)
	}
	r, err = s.QuerySQL(context.Background(), `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<501) SELECT x FROM n`)
	if err != nil || !r.Truncated || len(r.Rows) != 500 {
		t.Fatal("missing row limit", len(r.Rows), r.Truncated, err)
	}
	r, err = s.QuerySQL(context.Background(), `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<50) SELECT printf('%100000s', 'x') FROM n`)
	if err != nil || !r.Truncated || len(r.Rows) >= 50 {
		t.Fatal("missing response size limit", len(r.Rows), r.Truncated, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = s.QuerySQL(ctx, `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n) SELECT SUM(x) FROM n`)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatal("query cancellation failed", err)
	}
}

func TestFleetSQLAccess(t *testing.T) {
	s := testServer(t)
	body := map[string]string{"sql": "SELECT COUNT(*) FROM fleet"}
	if w := requestServer(s, "POST", "/api/query", body, "", ""); w.Code != 401 {
		t.Fatal("unauthenticated query accepted", w.Code)
	}
	cookie, csrf := login(t, s)
	if w := requestServer(s, "POST", "/api/query", body, cookie, ""); w.Code != 403 {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	for key, sess := range s.sessions {
		sess.user.Role = "viewer"
		s.sessions[key] = sess
	}
	w := requestServer(s, "POST", "/api/query", body, cookie, csrf)
	var result QueryResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Rows) != 1 {
		t.Fatal("viewer cannot query", w.Code, w.Body.String())
	}
	s.queryMu.Lock()
	w = requestServer(s, "POST", "/api/query", body, cookie, csrf)
	s.queryMu.Unlock()
	if w.Code != 429 {
		t.Fatal("concurrent SQL accepted", w.Code)
	}
	w = requestServer(s, "GET", "/query/", nil, "", "")
	if w.Code != 200 || w.Header().Get("X-Frame-Options") != "SAMEORIGIN" || strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self' 'unsafe-eval'") {
		t.Fatal("editor frame unavailable or unsafe", w.Code)
	}
}

func TestSQLSnapshotReuse(t *testing.T) {
	s := testStore(t)
	query := "SELECT COUNT(*) FROM fleet"
	if _, err := s.QuerySQL(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	first := s.sql
	if _, err := s.QuerySQL(context.Background(), "DROP TABLE fleet"); err == nil {
		t.Fatal("write accepted")
	}
	if _, err := s.QuerySQL(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if s.sql != first {
		t.Fatal("unchanged SQL snapshot rebuilt")
	}
	if err := s.Record("test", "audit"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QuerySQL(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if s.sql != first {
		t.Fatal("audit invalidated SQL snapshot")
	}
	scan, err := ParseReport(nativeReport("new"), "node")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyScan(scan); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QuerySQL(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if s.sql == first {
		t.Fatal("SQL snapshot was not replaced after ingestion")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = s.QuerySQL(ctx, query)
	if _, err := s.QuerySQL(context.Background(), query); err != nil {
		t.Fatal("cancelled query poisoned reused connection", err)
	}
}
