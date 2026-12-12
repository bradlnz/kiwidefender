package portal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/detection"
	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/ingest"
	"github.com/bradlnz/kiwidefender/internal/model"
)

func strictJSON(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func validTags(tags map[string]string) bool {
	if len(tags) > 32 {
		return false
	}
	for k, v := range tags {
		if !validTagKey(k) || v == "" || len(v) > 128 || label(v, 128) != v {
			return false
		}
	}
	return true
}

func (s *Store) ApplyEvents(b []byte, appliance string) error {
	var batch struct {
		Format string            `json:"format"`
		Tags   map[string]string `json:"tags"`
		Events []struct {
			SchemaVersion int             `json:"schema_version"`
			ID            string          `json:"id"`
			ObservedAt    time.Time       `json:"observed_at"`
			BootID        string          `json:"boot_id"`
			Kind          string          `json:"kind"`
			Data          json.RawMessage `json:"data"`
		} `json:"events"`
	}
	if strictJSON(b, &batch) != nil || batch.Format != "kiwidefender.events/v1" || !validTags(batch.Tags) || len(batch.Events) == 0 || len(batch.Events) > model.MaxEventBatch {
		return errors.New("invalid telemetry batch")
	}
	now := time.Now().UTC()
	records := []Document{}
	for _, e := range batch.Events {
		if e.SchemaVersion != 1 || e.ID == "" || len(e.ID) > 128 || len(e.BootID) > 128 || e.ObservedAt.IsZero() || e.ObservedAt.After(now.Add(5*time.Minute)) || len(e.Data) > 32<<10 {
			return errors.New("invalid event envelope")
		}
		var value any
		switch e.Kind {
		case "security.indicator":
			var indicator detection.Indicator
			if strictJSON(e.Data, &indicator) != nil || !detection.Valid(indicator) {
				return errors.New("invalid security indicator")
			}
			indicator.Request = model.SanitizeRequest(indicator.Request)
			value = indicator
		case "process.observed", "process.sample":
			var p model.Process
			if strictJSON(e.Data, &p) != nil || p.Key == "" || len(p.Key) > 128 || len(p.Name) > 256 || p.PID < 0 || p.PPID < 0 || len(p.ContainerID) > 128 || len(p.PodUID) > 128 || len(p.ContainerRuntime) > 32 {
				return errors.New("invalid process")
			}
			if x := p.Executable; x != nil {
				_, hashErr := hex.DecodeString(x.SHA256)
				if len(x.Path) > 4096 || len(x.GoVersion) > 512 || len(x.Module) > 512 || len(x.Version) > 512 || len(x.Revision) > 512 || (x.SHA256 != "" && (len(x.SHA256) != 64 || hashErr != nil)) {
					return errors.New("invalid executable metadata")
				}
				switch x.Coverage {
				case "unavailable", "size_limit", "binary_only", "go_build_metadata", "changed_during_read":
				default:
					return errors.New("invalid executable coverage")
				}
			}
			value = p
		case "process.disappeared":
			var p struct {
				Key    string `json:"key"`
				PID    int    `json:"pid"`
				Reason string `json:"reason"`
			}
			if strictJSON(e.Data, &p) != nil || p.Key == "" || len(p.Key) > 128 || len(p.Reason) > 128 {
				return errors.New("invalid process disappearance")
			}
			value = p
		case "docker.sample":
			var p docker.Sample
			if strictJSON(e.Data, &p) != nil || p.ID == "" || len(p.ID) > 128 || len(p.Name) > 256 || len(p.Image) > 512 || len(p.State) > 32 {
				return errors.New("invalid container")
			}
			value = p
		case "docker.event":
			var p docker.DockerEvent
			if strictJSON(e.Data, &p) != nil || len(p.ContainerID) > 128 || len(p.Action) > 128 || strings.Contains(p.Action, ":") {
				return errors.New("invalid container event")
			}
			value = p
		case "exception":
			var p model.Exception
			if strictJSON(e.Data, &p) != nil || !validException(p, now) {
				return errors.New("invalid exception")
			}
			value = p
		case "agent.call":
			var p model.RecordedCall
			if strictJSON(e.Data, &p) != nil || ingest.Validate(p.Call, now) != nil || len(p.CallKey) > 128 || len(p.MatchedProcess) > 128 || len(p.MatchedContainer) > 128 || len(p.Correlation) > 256 {
				return errors.New("invalid agent call")
			}
			p.Request = model.SanitizeRequest(p.Request)
			value = p
		case "agent.started":
			var p struct {
				Version    string  `json:"version"`
				Commit     string  `json:"commit"`
				Hz         float64 `json:"proc_clock_ticks_per_second"`
				Recovered  int64   `json:"recovered_partial_bytes"`
				Collection string  `json:"process_collection"`
			}
			if strictJSON(e.Data, &p) != nil || len(p.Version) > 128 || len(p.Commit) > 128 || len(p.Collection) > 64 {
				return errors.New("invalid startup event")
			}
			value = p
		case "docker.stream_gap":
			var p struct {
				Replay string `json:"replay"`
				Since  int64  `json:"since_unix_seconds"`
			}
			if strictJSON(e.Data, &p) != nil || len(p.Replay) > 64 {
				return errors.New("invalid stream gap")
			}
			value = p
		default:
			return errors.New("unsupported event kind")
		}
		data, _ := json.Marshal(value)
		records = append(records, Document{nil, hashID(appliance, e.ID), e.Kind, appliance, batch.Tags, e.ObservedAt, now, data})
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.Records = retained(append(append([]Document(nil), s.data.Records...), records...), now)
	next.Appliances = copyAppliances(s.data.Appliances)
	a := next.Appliances[appliance]
	a.ID = appliance
	a.LastSeen = now
	a.Tags = batch.Tags
	next.Appliances[appliance] = a
	return s.commitFleet(next)
}

func copyAppliances(values map[string]Appliance) map[string]Appliance {
	out := map[string]Appliance{}
	for k, v := range values {
		out[k] = v
	}
	return out
}
func (s *Store) Heartbeat(b []byte, id string) error {
	var input struct {
		Format    string            `json:"format"`
		At        time.Time         `json:"at"`
		Tags      map[string]string `json:"tags"`
		Artifacts []string          `json:"artifacts"`
		Complete  bool              `json:"complete"`
	}
	now := time.Now().UTC()
	if strictJSON(b, &input) != nil || input.Format != "kiwidefender.heartbeat/v1" || !validTags(input.Tags) || input.At.IsZero() || input.At.After(now.Add(5*time.Minute)) || len(input.Artifacts) > 256 {
		return errors.New("invalid heartbeat")
	}
	keep := map[string]bool{}
	for _, key := range input.Artifacts {
		if len(key) > 600 || !strings.Contains(key, "\x00") {
			return errors.New("invalid artifact manifest")
		}
		keep[key] = true
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.Appliances = copyAppliances(s.data.Appliances)
	a := next.Appliances[id]
	a.ID = id
	a.LastSeen = now
	a.Tags = input.Tags
	if input.Complete && input.At.After(a.LastCycle) {
		next.Scans = nil
		next.Records = append([]Document(nil), s.data.Records...)
		for _, scan := range s.data.Scans {
			if scan.ApplianceID != id || scan.ScannedAt.After(input.At) || keep[scan.ArtifactType+"\x00"+scan.Artifact] {
				next.Scans = append(next.Scans, scan)
				continue
			}
			scan.Inventory = nil
			scan.Findings = nil
			data, _ := json.Marshal(scan)
			next.Records = append(next.Records, Document{nil, scan.ID, "scan.removed", id, scan.Tags, input.At, now, data})
		}
		next.Records = retained(next.Records, now)
		a.LastCycle = input.At
		next.Triage = map[string]string{}
		for _, scan := range next.Scans {
			for _, f := range scan.Findings {
				if status, ok := s.data.Triage[f.ID]; ok {
					next.Triage[f.ID] = status
				}
			}
		}
	}
	next.Appliances[id] = a
	return s.commitFleet(next)
}
