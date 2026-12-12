package portal

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var ErrOlderScan = errors.New("report is older than the stored scan for this artifact")

const retention = 7 * 24 * time.Hour

// Leave room for scans and configuration in the bounded 64 MiB workspace.
const maxTelemetryBytes = 32 << 20

type Document struct {
	Assessment  *SeverityAssessment `json:"assessment,omitempty"`
	ID          string              `json:"id"`
	Kind        string              `json:"kind"`
	ApplianceID string              `json:"appliance_id"`
	Tags        map[string]string   `json:"tags,omitempty"`
	ObservedAt  time.Time           `json:"observed_at"`
	ReceivedAt  time.Time           `json:"received_at"`
	Data        json.RawMessage     `json:"data"`
}
type Appliance struct {
	ID        string            `json:"id"`
	Tags      map[string]string `json:"tags,omitempty"`
	LastSeen  time.Time         `json:"last_seen"`
	LastCycle time.Time         `json:"last_cycle"`
	Stale     bool              `json:"stale"`
}

// Inverted postings implement server-side term and exact field/tag lookup. The
// durable snapshot is the source of truth; the index is rebuilt after restart.
type SearchIndex struct {
	docs     map[string]Document
	postings map[string]map[string]bool
}

func newSearchIndex() *SearchIndex {
	return &SearchIndex{map[string]Document{}, map[string]map[string]bool{}}
}
func terms(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' && r != '.' && r != '/'
	})
}
func (x *SearchIndex) add(d Document) {
	x.docs[d.ID] = d
	fields := []string{"kind:" + d.Kind, "appliance:" + d.ApplianceID}
	for k, v := range d.Tags {
		fields = append(fields, "tag:"+k+"="+v)
	}
	var data any
	_ = json.Unmarshal(d.Data, &data)
	var collect func(any)
	collect = func(v any) {
		switch v := v.(type) {
		case string:
			for _, t := range terms(v) {
				fields = append(fields, "term:"+t)
			}
		case map[string]any:
			for _, v := range v {
				collect(v)
			}
		case []any:
			for _, v := range v {
				collect(v)
			}
		}
	}
	collect(data)
	for _, t := range terms(d.ApplianceID) {
		fields = append(fields, "term:"+t)
	}
	for k, v := range d.Tags {
		for _, t := range terms(k + " " + v) {
			fields = append(fields, "term:"+t)
		}
	}
	if d.Kind == "finding" {
		var f Finding
		_ = json.Unmarshal(d.Data, &f)
		fields = append(fields, "severity:"+f.Severity, "status:"+f.Status)
	}
	if d.Kind == "security.indicator" {
		var indicator struct{ Severity string }
		_ = json.Unmarshal(d.Data, &indicator)
		fields = append(fields, "severity:"+indicator.Severity)
	}
	for _, f := range fields {
		if x.postings[f] == nil {
			x.postings[f] = map[string]bool{}
		}
		x.postings[f][d.ID] = true
	}
}

func buildIndex(snapshot state, kind string) *SearchIndex {
	x := newSearchIndex()
	for _, d := range snapshot.Records {
		if kind == "" || d.Kind == kind {
			x.add(d)
		}
	}
	for _, scan := range snapshot.Scans {
		summary := scan
		summary.Inventory = nil
		summary.Findings = nil
		b, _ := json.Marshal(summary)
		if kind == "" || kind == "scan" {
			x.add(Document{nil, scan.ID, "scan", scan.ApplianceID, scan.Tags, scan.ScannedAt, scan.ReceivedAt, b})
		}
		if kind == "" || kind == "package" {
			for _, p := range scan.Inventory {
				b, _ := json.Marshal(struct {
					Artifact string `json:"artifact"`
					Package  any    `json:"package"`
				}{scan.Artifact, p})
				x.add(Document{nil, hashID(scan.ID, p.Manager, p.Name, p.Version, p.Architecture, p.Target), "package", scan.ApplianceID, scan.Tags, scan.ScannedAt, scan.ReceivedAt, b})
			}
		}
		if kind == "" || kind == "finding" {
			for _, f := range scan.Findings {
				if status, ok := snapshot.Triage[f.ID]; ok {
					f.Status = status
				}
				f.Snippet = nil // Source context belongs to the on-demand detail endpoint.
				b, _ := json.Marshal(f)
				x.add(Document{nil, f.ID, "finding", scan.ApplianceID, scan.Tags, scan.ScannedAt, scan.ReceivedAt, b})
			}
		}
	}
	return x
}

// Readers only consume a prepared immutable index. Store startup and ingestion
// prepare replacements before publishing them alongside the corresponding state.
func (s *Store) searchIndex(_ string) *SearchIndex {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.index
}

// Caller holds writeMu and mu. Keep the last completed results readable while
// the scan/ingestion job prepares its replacement; publish both atomically.
func (s *Store) publishState(next state) {
	s.mu.Unlock()
	x := buildIndex(next, "")
	s.mu.Lock()
	s.data, s.index = next, x
}

type SearchResult struct {
	Total  int                       `json:"total"`
	Offset int                       `json:"offset"`
	Limit  int                       `json:"limit"`
	Items  []Document                `json:"items"`
	Facets map[string]map[string]int `json:"facets"`
}

func (s *Store) Search(q url.Values) (SearchResult, error) {
	return s.search(q, 100)
}

func (s *Store) search(q url.Values, maxLimit int) (SearchResult, error) {
	out := SearchResult{Limit: 25, Items: []Document{}, Facets: map[string]map[string]int{"kind": {}, "appliance": {}, "tag": {}}}
	if len(q.Encode()) > 4096 {
		return out, errors.New("query exceeds limit")
	}
	for key := range q {
		switch key {
		case "q", "kind", "appliance", "tag", "severity", "status", "offset", "limit", "from", "to":
		default:
			return out, errors.New("unknown query parameter")
		}
	}
	for key, dst := range map[string]*int{"offset": &out.Offset, "limit": &out.Limit} {
		if value := q.Get(key); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil {
				return out, errors.New("invalid pagination")
			}
			*dst = n
		}
	}
	if out.Offset < 0 || out.Offset > 1000000 || out.Limit < 1 || out.Limit > maxLimit {
		return out, errors.New("pagination outside limits")
	}
	bounds := map[string]time.Time{}
	for _, key := range []string{"from", "to"} {
		if value := q.Get(key); value != "" {
			at, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return out, errors.New("invalid timestamp")
			}
			bounds[key] = at
		}
	}
	filters := []string{}
	for _, key := range []string{"kind", "appliance", "tag", "severity", "status"} {
		for _, value := range q[key] {
			filters = append(filters, key+":"+value)
		}
	}
	for _, t := range strings.Fields(q.Get("q")) {
		if strings.Contains(t, "=") {
			filters = append(filters, "tag:"+t)
		} else {
			for _, word := range terms(t) {
				filters = append(filters, "term:"+word)
			}
		}
	}
	x := s.searchIndex(q.Get("kind"))
	var candidates map[string]bool
	for _, filter := range filters {
		set := x.postings[filter]
		if len(set) == 0 {
			return out, nil
		}
		if candidates == nil || len(set) < len(candidates) {
			candidates = set
		}
	}
	ids := []string{}
	matches := func(id string, d Document) {
		if !bounds["from"].IsZero() && d.ObservedAt.Before(bounds["from"]) || !bounds["to"].IsZero() && d.ObservedAt.After(bounds["to"]) {
			return
		}
		for _, filter := range filters {
			if !x.postings[filter][id] {
				return
			}
		}
		ids = append(ids, id)
		out.Facets["kind"][d.Kind]++
		out.Facets["appliance"][d.ApplianceID]++
		for k, v := range d.Tags {
			out.Facets["tag"][k+"="+v]++
		}
	}
	if candidates == nil {
		for id, d := range x.docs {
			matches(id, d)
		}
	} else {
		for id := range candidates {
			matches(id, x.docs[id])
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := x.docs[ids[i]], x.docs[ids[j]]
		if a.ObservedAt.Equal(b.ObservedAt) {
			return a.ID < b.ID
		}
		return a.ObservedAt.After(b.ObservedAt)
	})
	out.Total = len(ids)
	for i := out.Offset; i < min(out.Offset+out.Limit, len(ids)); i++ {
		out.Items = append(out.Items, x.docs[ids[i]])
	}
	return out, nil
}

func retained(records []Document, now time.Time) []Document {
	out := make([]Document, 0, len(records))
	seen := map[string]bool{}
	for _, d := range records {
		if d.ObservedAt.Before(now.Add(-retention)) || seen[d.ID] {
			continue
		}
		out = append(out, d)
		seen[d.ID] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObservedAt.Before(out[j].ObservedAt) })
	sizes := make([]int, len(out))
	totalBytes := 0
	for i, d := range out {
		encoded, _ := json.Marshal(d)
		sizes[i] = len(encoded) + 1
		totalBytes += sizes[i]
	}
	if len(out) > 50000 || totalBytes > maxTelemetryBytes {
		// Reserve space for sparse calls and patch history so frequent process
		// samples cannot evict them within minutes. Total storage stays bounded.
		keep := map[string]bool{}
		counts := map[string]int{}
		reserved := map[string]int{}
		keptBytes := 0
		for i := len(out) - 1; i >= 0; i-- {
			d := out[i]
			if (d.Kind == "agent.call" || d.Kind == "exception" || d.Kind == "os.package.changed" || d.Kind == "security.indicator") && counts[d.Kind] < 1000 && reserved[d.Kind]+sizes[i] <= maxTelemetryBytes/4 {
				keep[d.ID] = true
				counts[d.Kind]++
				reserved[d.Kind] += sizes[i]
				keptBytes += sizes[i]
			}
		}
		for i := len(out) - 1; i >= 0 && len(keep) < 50000; i-- {
			if !keep[out[i].ID] && keptBytes+sizes[i] <= maxTelemetryBytes {
				keep[out[i].ID] = true
				keptBytes += sizes[i]
			}
		}
		kept := out[:0]
		for _, d := range out {
			if keep[d.ID] {
				kept = append(kept, d)
			}
		}
		out = kept
	}
	return out
}
func (s *Store) Prune() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	now := time.Now()
	next.Records = retained(next.Records, now)
	next.Scans = nil
	keep := map[string]bool{}
	for _, scan := range s.data.Scans {
		if !scan.ScannedAt.Before(now.Add(-retention)) {
			next.Scans = append(next.Scans, scan)
			for _, f := range scan.Findings {
				keep[f.ID] = true
			}
		}
	}
	next.Triage = map[string]string{}
	next.Appliances = copyAppliances(s.data.Appliances)
	for id, appliance := range next.Appliances {
		if appliance.LastSeen.Before(now.Add(-retention)) {
			delete(next.Appliances, id)
		}
	}
	for id, status := range s.data.Triage {
		if keep[id] {
			next.Triage[id] = status
		}
	}
	if len(next.Records) == len(s.data.Records) && len(next.Scans) == len(s.data.Scans) && len(next.Appliances) == len(s.data.Appliances) {
		return nil
	}
	return s.commitFleet(next)
}
func (s *Store) commitFleet(next state) error {
	if len(next.Appliances) > 1024 {
		return errors.New("appliance capacity exceeded")
	}
	if err := s.saveState(next); err != nil {
		return err
	}
	s.publishState(next)
	return nil
}
func (s *Store) Appliances() []Appliance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Appliance{}
	for _, a := range s.data.Appliances {
		a.Stale = time.Since(a.LastSeen) > 5*time.Minute
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
