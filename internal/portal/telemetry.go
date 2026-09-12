package portal

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/model"
)

const (
	runtimeProcessLimit   = 5000
	runtimeContainerLimit = 2000
	runtimeCallLimit      = 1000
)

func (s *Store) RuntimeTelemetry() Telemetry {
	out := Telemetry{
		UpdatedAt: time.Now().UTC(),
		Calls:     []model.RecordedCall{},
	}

	mergeTruncate := func(result SearchResult, current bool) bool {
		return current || result.Total > len(result.Items)
	}

	disappeared := map[string]time.Time{}
	disappearedDocs := s.searchKind("process.disappeared", runtimeProcessLimit)
	out.Truncated = mergeTruncate(disappearedDocs, out.Truncated)
	out.SourceAvailable = out.SourceAvailable || len(disappearedDocs.Items) > 0
	for _, item := range disappearedDocs.Items {
		var record struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(item.Data, &record) != nil || record.Key == "" {
			continue
		}
		if item.ObservedAt.After(disappeared[record.Key]) {
			disappeared[record.Key] = item.ObservedAt
		}
	}

	processes := map[string]model.Process{}
	processTimes := map[string]time.Time{}
	cutoff := time.Now().Add(-2 * time.Minute)
	for _, kind := range []string{"process.observed", "process.sample"} {
		result := s.searchKind(kind, runtimeProcessLimit)
		out.Truncated = mergeTruncate(result, out.Truncated)
		out.SourceAvailable = out.SourceAvailable || len(result.Items) > 0
		for _, item := range result.Items {
			var process model.Process
			if item.ObservedAt.After(out.LastEventAt) {
				out.LastEventAt = item.ObservedAt
			}
			if item.ObservedAt.Before(cutoff) {
				continue
			}
			if json.Unmarshal(item.Data, &process) != nil || process.Key == "" {
				continue
			}
			if disappearedAt, removed := disappeared[process.Key]; removed && !item.ObservedAt.After(disappearedAt) {
				continue
			}
			if at, ok := processTimes[process.Key]; ok && !item.ObservedAt.After(at) {
				continue
			}
			processes[process.Key] = process
			processTimes[process.Key] = item.ObservedAt
		}
	}
	out.Processes = make([]model.Process, 0, len(processes))
	for _, process := range processes {
		out.Processes = append(out.Processes, process)
	}
	sort.Slice(out.Processes, func(i, j int) bool { return out.Processes[i].PID < out.Processes[j].PID })

	containers := map[string]docker.Sample{}
	result := s.searchKind("docker.sample", runtimeContainerLimit)
	out.Truncated = mergeTruncate(result, out.Truncated)
	out.SourceAvailable = out.SourceAvailable || len(result.Items) > 0
	for _, item := range result.Items {
		var sample docker.Sample
		if item.ObservedAt.After(out.LastEventAt) {
			out.LastEventAt = item.ObservedAt
		}
		if item.ObservedAt.Before(cutoff) {
			continue
		}
		if json.Unmarshal(item.Data, &sample) != nil || sample.ID == "" {
			continue
		}
		if _, ok := containers[sample.ID]; ok {
			continue
		}
		containers[sample.ID] = sample
	}
	out.Containers = make([]docker.Sample, 0, len(containers))
	for _, sample := range containers {
		out.Containers = append(out.Containers, sample)
	}
	sort.Slice(out.Containers, func(i, j int) bool { return out.Containers[i].Name < out.Containers[j].Name })

	result = s.searchKind("agent.call", runtimeCallLimit)
	out.Truncated = mergeTruncate(result, out.Truncated)
	out.SourceAvailable = out.SourceAvailable || len(result.Items) > 0
	for _, item := range result.Items {
		var call model.RecordedCall
		if item.ObservedAt.After(out.LastEventAt) {
			out.LastEventAt = item.ObservedAt
		}
		if json.Unmarshal(item.Data, &call) != nil {
			continue
		}
		out.Calls = append(out.Calls, call)
	}
	sort.Slice(out.Calls, func(i, j int) bool { return out.Calls[i].EndedAt.After(out.Calls[j].EndedAt) })
	return out
}

// Runtime views need only recent events, not a full-text index of every package.
func (s *Store) searchKind(kind string, limit int) SearchResult {
	s.mu.RLock()
	records := s.data.Records
	s.mu.RUnlock()
	items := []Document{}
	for _, d := range records {
		if d.Kind == kind {
			items = append(items, d)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ObservedAt.Equal(items[j].ObservedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].ObservedAt.After(items[j].ObservedAt)
	})
	return SearchResult{Total: len(items), Limit: limit, Items: items[:min(limit, len(items))]}
}

// OverviewTelemetry keeps live local process counters and merges durable calls.
// A readable local log must not hide calls already forwarded to the database.
func (s *Store) OverviewTelemetry(local Telemetry) Telemetry {
	if !local.SourceAvailable || local.LastEventAt.Before(time.Now().Add(-2*time.Minute)) || (len(local.Processes) == 0 && len(local.Containers) == 0 && len(local.Calls) == 0) {
		if runtime := s.RuntimeTelemetry(); runtime.SourceAvailable {
			local = runtime
		}
	}
	result := s.searchKind("agent.call", runtimeCallLimit)
	seen := map[string]bool{}
	calls := []model.RecordedCall{}
	add := func(call model.RecordedCall) {
		key := call.CallKey
		if key == "" {
			b, _ := json.Marshal(call.Call)
			key = hashID(string(b))
		}
		if !seen[key] {
			calls = append(calls, call)
			seen[key] = true
		}
	}
	for _, call := range local.Calls {
		add(call)
	}
	for _, item := range result.Items {
		var call model.RecordedCall
		if json.Unmarshal(item.Data, &call) == nil {
			add(call)
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].EndedAt.After(calls[j].EndedAt) })
	local.Truncated = local.Truncated || result.Total > len(result.Items) || len(calls) > runtimeCallLimit
	local.Calls = calls[:min(len(calls), runtimeCallLimit)]
	return local
}
