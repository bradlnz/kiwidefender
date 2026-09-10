package portal

import (
	"encoding/json"
	"sort"
	"time"
)

// RunningCode returns the latest retained observation per process, never stale
// history as live activity. A disappeared process wins over an equal-time sample.
func (s *Store) RunningCode(appliance string, limit int) map[string]any {
	s.mu.RLock()
	records := s.data.Records
	s.mu.RUnlock()
	latest := map[string]Document{}
	cutoff := time.Now().Add(-2 * time.Minute)
	for _, d := range records {
		if (appliance != "" && d.ApplianceID != appliance) || d.ObservedAt.Before(cutoff) {
			continue
		}
		if d.Kind != "process.observed" && d.Kind != "process.sample" && d.Kind != "process.disappeared" {
			continue
		}
		var p struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(d.Data, &p) != nil || p.Key == "" {
			continue
		}
		key := d.ApplianceID + ":" + p.Key
		old, ok := latest[key]
		if !ok || d.ObservedAt.After(old.ObservedAt) || (d.ObservedAt.Equal(old.ObservedAt) && d.Kind == "process.disappeared") {
			latest[key] = d
		}
	}
	items := []Document{}
	for _, d := range latest {
		if d.Kind != "process.disappeared" {
			items = append(items, d)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ObservedAt.Equal(items[j].ObservedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].ObservedAt.After(items[j].ObservedAt)
	})
	return map[string]any{"items": items[:min(limit, len(items))], "total": len(items), "truncated": len(items) > limit, "freshness_seconds": 120, "complete_inventory": false, "coverage": "Polling can miss short-lived processes. Executable fingerprints and embedded build metadata do not prove source provenance or reveal interpreted application code."}
}
