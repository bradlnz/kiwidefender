package portal

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func TestSQLAnalysisScopeDedupAndSignals(t *testing.T) {
	now := time.Now().UTC()
	c := model.RecordedCall{Call: model.Call{TraceID: strings.Repeat("a", 32), Status: "error", StartedAt: now.Add(-2 * time.Second), EndedAt: now.Add(-time.Second)}}
	c.Service, c.ServiceNamespace = "orders", "demo"
	c.OTelAttributes = map[string]string{"db.system.name": "postgresql", "db.namespace": "orders", "db.operation.name": "SELECT", "db.query.text": "SELECT 'DROP' FROM orders WHERE id = ?", "db.response.returned_rows": "9223372036854775807"}
	var records []Document
	add := func(appliance string) {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, Document{ApplianceID: appliance, Kind: "agent.call", ObservedAt: c.StartedAt, Data: b})
	}
	for i := 1; i <= 10; i++ {
		c.SpanID = fmt.Sprintf("%016x", i)
		add("one")
	}
	add("one") // Duplicate export must not inflate query counts.
	add("two")
	c.SpanID = "bbbbbbbbbbbbbbbb"
	c.ServiceNamespace = "other"
	add("one")
	c.OTelAttributes["db.namespace"] = "different"
	c.SpanID = "cccccccccccccccc"
	add("one")
	c.StartedAt = now.Add(-2 * time.Hour)
	c.EndedAt = c.StartedAt.Add(time.Second)
	c.SpanID = "dddddddddddddddd"
	add("one")
	o := aggregateObservability(records, now, time.Hour, "one")
	if o.SQLGroupCount != 3 {
		t.Fatalf("scope: %+v", o.SQLGroups)
	}
	g := o.SQLGroups[0]
	if g.Calls != 10 || g.SlowCalls != 10 || g.Errors != 10 || *g.P95MS != 1000 || g.MaxPerTrace != 10 || g.TotalMS != 10000 || g.MaxRows != "9223372036854775807" || g.RowSamples != 10 {
		t.Fatalf("metrics: %+v", g)
	}
	if len(g.Signals) != 4 || slices.Contains(g.Signals, "Schema/destructive operation reported") {
		t.Fatal(g.Signals)
	}
}

func TestSQLAnalysisUnknownRowsAndIncompleteQueries(t *testing.T) {
	for _, rows := range []string{"", "-1", "oops", "9223372036854775808", "0", "9999", "10000"} {
		for _, query := range []string{"", "SELECT ?", strings.Repeat("x", 2045)} {
			groups := sqlGroups{}
			c := model.RecordedCall{Call: model.Call{TraceID: "trace", StartedAt: time.Unix(0, 0), EndedAt: time.Unix(0, int64(time.Second-time.Nanosecond))}}
			c.OTelAttributes = map[string]string{"db.system": "mysql", "db.operation": "DROP", "db.query.text": query, "db.response.returned_rows": rows}
			for range 10 {
				groups.add("a", c)
			}
			g := groups.finish()[0]
			if g.SlowCalls != 0 || !slices.Contains(g.Signals, "Schema/destructive operation reported") {
				t.Fatal(g)
			}
			valid := rows == "0" || rows == "9999" || rows == "10000"
			if (g.MaxRows != "") != valid || (g.RowSamples == 10) != valid {
				t.Fatalf("rows %q: %+v", rows, g)
			}
			if slices.Contains(g.Signals, "Large result (≥10,000 rows)") != (rows == "10000") {
				t.Fatal(g.Signals)
			}
			if (g.MaxPerTrace == 10) != (query == "SELECT ?") {
				t.Fatalf("incomplete query repeated: %+v", g)
			}
		}
	}
	for _, system := range []string{"redis", "mongodb", "", "unknown"} {
		groups := sqlGroups{}
		c := model.RecordedCall{OTelAttributes: map[string]string{"db.system.name": system, "db.query.text": "DROP TABLE x"}}
		groups.add("a", c)
		if len(groups) != 0 {
			t.Fatal("non-SQL span included", system)
		}
	}
}
