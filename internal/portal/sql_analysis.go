package portal

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type SQLGroup struct {
	CallMetrics
	ApplianceID    string   `json:"appliance_id"`
	Service        string   `json:"service"`
	System         string   `json:"system"`
	Database       string   `json:"database"`
	Operation      string   `json:"operation"`
	Query          string   `json:"query"`
	QueryTruncated bool     `json:"query_truncated"`
	TotalMS        float64  `json:"total_ms"`
	SlowCalls      int      `json:"slow_calls"`
	MaxRows        string   `json:"max_rows"`
	RowSamples     int      `json:"row_samples"`
	MaxPerTrace    int      `json:"max_per_trace"`
	TraceID        string   `json:"trace_id"`
	Signals        []string `json:"signals"`
	last           time.Time
	traces         map[string]int
}

type sqlGroups map[[8]string]*SQLGroup

func (groups sqlGroups) add(appliance string, c model.RecordedCall) {
	a := c.OTelAttributes
	get := func(current, legacy string) string {
		value := a[current]
		if value == "" {
			value = a[legacy]
		}
		return diagnosticText(value, 128)
	}
	system := get("db.system.name", "db.system")
	switch system {
	case "postgresql", "mysql", "mariadb", "sqlite", "mssql", "microsoft.sql_server", "oracle", "oracle.db", "other_sql":
	default:
		return
	}
	query := diagnosticText(a["db.query.text"], 2048)
	// Older records lack a truncation flag; UTF-8 clipping may end up to 3 bytes below the cap.
	truncated := a["kiwidefender.db.query_truncated"] == "true" || len(a["db.query.text"]) >= 2045
	database, operation := get("db.namespace", "db.name"), get("db.operation.name", "db.operation")
	service := c.Service
	if c.ServiceNamespace != "" {
		service = c.ServiceNamespace + "/" + service
	}
	key := [8]string{appliance, c.ServiceNamespace, c.Service, system, database, operation, query, strconv.FormatBool(truncated)}
	g := groups[key]
	if g == nil {
		g = &SQLGroup{ApplianceID: appliance, Service: service, System: system, Database: database, Operation: operation, Query: query, QueryTruncated: truncated, Signals: []string{}, traces: map[string]int{}}
		groups[key] = g
	}
	g.add(c)
	duration := c.EndedAt.Sub(c.StartedAt)
	g.TotalMS += float64(duration) / float64(time.Millisecond)
	if duration >= time.Second {
		g.SlowCalls++
	}
	if rows, err := strconv.ParseInt(a["db.response.returned_rows"], 10, 64); err == nil && rows >= 0 {
		g.RowSamples++
		maximum, _ := strconv.ParseInt(g.MaxRows, 10, 64)
		if g.MaxRows == "" || rows > maximum {
			g.MaxRows = strconv.FormatInt(rows, 10)
		}
	}
	// Missing/truncated text cannot establish that calls repeat the same query.
	if query != "" && !truncated && c.TraceID != "" {
		g.traces[c.TraceID]++
		g.MaxPerTrace = max(g.MaxPerTrace, g.traces[c.TraceID])
	}
	if c.EndedAt.After(g.last) {
		g.last, g.TraceID = c.EndedAt, c.TraceID
	}
}

func (groups sqlGroups) finish() []*SQLGroup {
	out := make([]*SQLGroup, 0, len(groups))
	for _, g := range groups {
		g.CallMetrics.finish()
		if g.SlowCalls > 0 {
			g.Signals = append(g.Signals, "Slow calls (≥1 s)")
		}
		if g.Errors > 0 {
			g.Signals = append(g.Signals, "Reported errors")
		}
		if g.MaxPerTrace >= 10 {
			g.Signals = append(g.Signals, "Repeated query (≥10 per trace)")
		}
		if rows, _ := strconv.ParseInt(g.MaxRows, 10, 64); rows >= 10000 {
			g.Signals = append(g.Signals, "Large result (≥10,000 rows)")
		}
		switch strings.ToUpper(strings.TrimSpace(g.Operation)) {
		case "DROP", "TRUNCATE", "ALTER", "BATCH DROP", "BATCH TRUNCATE", "BATCH ALTER":
			g.Signals = append(g.Signals, "Schema/destructive operation reported")
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalMS != out[j].TotalMS {
			return out[i].TotalMS > out[j].TotalMS
		}
		a, b := out[i], out[j]
		return strings.Join([]string{a.ApplianceID, a.Service, a.System, a.Database, a.Operation, a.Query}, "\x00") < strings.Join([]string{b.ApplianceID, b.Service, b.System, b.Database, b.Operation, b.Query}, "\x00")
	})
	return out
}
