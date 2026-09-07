package portal

import (
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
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
	for _, kind := range []string{"process.observed", "process.sample"} {
		result := s.searchKind(kind, runtimeProcessLimit)
		out.Truncated = mergeTruncate(result, out.Truncated)
		out.SourceAvailable = out.SourceAvailable || len(result.Items) > 0
		for _, item := range result.Items {
			var process model.Process
			if item.ObservedAt.After(out.LastEventAt) {
				out.LastEventAt = item.ObservedAt
			}
			if json.Unmarshal(item.Data, &process) != nil || process.Key == "" {
				continue
			}
			if disappearedAt, removed := disappeared[process.Key]; removed && !item.ObservedAt.After(disappearedAt) {
				continue
			}
			if _, ok := processes[process.Key]; ok {
				continue
			}
			processes[process.Key] = process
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

func (s *Store) searchKind(kind string, limit int) SearchResult {
	result, err := s.Search(url.Values{"kind": []string{kind}, "limit": []string{strconv.Itoa(limit)}})
	if err != nil {
		return SearchResult{}
	}
	return result
}
