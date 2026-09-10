package portal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"
)

type QueryResult struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
}

func (s *Server) query(w http.ResponseWriter, r *http.Request) {
	var input struct {
		SQL string `json:"sql"`
	}
	if !decode(w, r, &input, 128<<10) {
		return
	}
	if !s.queryMu.TryLock() {
		problem(w, 429, "another SQL query is running; try again shortly")
		return
	}
	defer s.queryMu.Unlock()
	result, err := s.store.QuerySQL(r.Context(), input.SQL)
	if err != nil {
		if errors.Is(err, sqlite3.INTERRUPT) || errors.Is(err, context.DeadlineExceeded) {
			problem(w, 408, "query exceeded the 10-second time limit")
		} else {
			problem(w, 400, err.Error())
		}
		return
	}
	jsonResponse(w, 200, result)
}

type sqlSnapshot struct {
	index *SearchIndex
	db    *sqlite3.Conn
}

// QuerySQL reuses a read-only SQLite snapshot until the prepared index changes.
// ponytail: one connection serializes SQL readers; use a pool if contention matters.
func (s *Store) QuerySQL(ctx context.Context, query string) (QueryResult, error) {
	out := QueryResult{Columns: []string{}, Rows: [][]any{}}
	if strings.TrimSpace(query) == "" || len(query) > 16384 || strings.ContainsRune(query, 0) {
		return out, errors.New("enter one SQL query, up to 16 KiB")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.sqlMu.Lock()
	defer s.sqlMu.Unlock()
	index := s.searchIndex("")
	if s.sql == nil || s.sql.index != index {
		db, err := prepareSQL(ctx, index)
		if err != nil {
			return out, err
		}
		if s.sql != nil {
			s.sql.db.Close()
		}
		s.sql = &sqlSnapshot{index: index, db: db}
	}
	db := s.sql.db
	db.SetInterrupt(ctx)
	defer db.SetInterrupt(context.Background())
	stmt, tail, err := db.Prepare(query)
	if err != nil {
		return out, err
	}
	if stmt == nil {
		return out, errors.New("enter one read-only SQL query")
	}
	defer stmt.Close()
	extra, _, err := db.Prepare(tail)
	if extra != nil {
		extra.Close()
	}
	if err != nil || extra != nil || !stmt.ReadOnly() || stmt.ColumnCount() == 0 {
		return out, errors.New("only one read-only SQL query is allowed")
	}
	for i := 0; i < stmt.ColumnCount(); i++ {
		out.Columns = append(out.Columns, stmt.ColumnName(i))
	}
	size := 0
	for stmt.Step() {
		if len(out.Rows) == 500 {
			out.Truncated = true
			break
		}
		row := make([]any, stmt.ColumnCount())
		for i := range row {
			// Return numeric values as text to preserve 64-bit integer precision in JS.
			if stmt.ColumnType(i) != sqlite3.NULL {
				row[i] = stmt.ColumnText(i)
			}
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			return out, err
		}
		size += len(encoded)
		if size > 4<<20 {
			out.Truncated = true
			break
		}
		out.Rows = append(out.Rows, row)
	}
	return out, stmt.Err()
}

func prepareSQL(ctx context.Context, index *SearchIndex) (*sqlite3.Conn, error) {
	db, err := sqlite3.Open(":memory:")
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			db.Close()
		}
	}()
	db.SetInterrupt(ctx)
	db.HardHeapLimit(128 << 20)
	if err = db.Exec(`PRAGMA temp_store=MEMORY;
		CREATE TABLE fleet (id TEXT PRIMARY KEY, kind TEXT, appliance_id TEXT,
		 tags TEXT, observed_at TEXT, received_at TEXT, data TEXT); BEGIN`); err != nil {
		return nil, err
	}
	insert, _, err := db.Prepare("INSERT INTO fleet VALUES (?, ?, ?, ?, ?, ?, ?)")
	if err != nil {
		return nil, err
	}
	defer insert.Close()
	for _, d := range index.docs {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		tags, _ := json.Marshal(d.Tags)
		for i, value := range []string{d.ID, d.Kind, d.ApplianceID, string(tags), d.ObservedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"), d.ReceivedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"), string(d.Data)} {
			if err = insert.BindText(i+1, value); err != nil {
				return nil, err
			}
		}
		if err = insert.Exec(); err != nil {
			return nil, err
		}
		if err = insert.Reset(); err != nil {
			return nil, err
		}
	}
	if err = db.Exec("COMMIT; PRAGMA query_only=ON"); err != nil {
		return nil, err
	}
	db.Limit(sqlite3.LIMIT_SQL_LENGTH, 16384)
	db.Limit(sqlite3.LIMIT_LENGTH, 1<<20)
	db.Limit(sqlite3.LIMIT_COLUMN, 64)
	db.Limit(sqlite3.LIMIT_EXPR_DEPTH, 100)
	db.Limit(sqlite3.LIMIT_COMPOUND_SELECT, 20)
	if err = db.SetAuthorizer(func(action sqlite3.AuthorizerActionCode, table, name, schema, inner string) sqlite3.AuthorizerReturnCode {
		switch action {
		case sqlite3.AUTH_SELECT, sqlite3.AUTH_RECURSIVE:
			return sqlite3.AUTH_OK
		case sqlite3.AUTH_READ:
			// Column-free reads (including CTEs) have an empty column and schema.
			if table == "fleet" && schema == "main" || schema == "" && name == "" && !strings.HasPrefix(table, "sqlite_") {
				return sqlite3.AUTH_OK
			}
		case sqlite3.AUTH_FUNCTION:
			if name != "load_extension" {
				return sqlite3.AUTH_OK
			}
		}
		return sqlite3.AUTH_DENY
	}); err != nil {
		return nil, err
	}
	success = true
	return db, nil
}
