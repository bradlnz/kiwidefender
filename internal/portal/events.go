package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/model"
)

// The console intentionally reads only a bounded recent window, not the entire
// rolling history. Rapid rotations can skip segments; the UI exposes this limit.
type Telemetry struct {
	UpdatedAt       time.Time            `json:"updated_at"`
	LastEventAt     time.Time            `json:"last_event_at"`
	SourceAvailable bool                 `json:"source_available"`
	Truncated       bool                 `json:"truncated"`
	ReadErrors      uint64               `json:"read_errors"`
	Processes       []model.Process      `json:"processes"`
	Containers      []docker.Sample      `json:"containers"`
	Calls           []model.RecordedCall `json:"calls"`
}
type timedProcess struct {
	p  model.Process
	at time.Time
}
type timedContainer struct {
	p  docker.Sample
	at time.Time
}
type Events struct {
	mu         sync.RWMutex
	path       string
	file       *os.File
	pending    []byte
	skipping   bool
	state      Telemetry
	processes  map[string]timedProcess
	containers map[string]timedContainer
}

func NewEvents(dir string) *Events {
	return &Events{path: filepath.Join(dir, "events.jsonl"), processes: map[string]timedProcess{}, containers: map[string]timedContainer{}, state: Telemetry{Calls: []model.RecordedCall{}}}
}
func (e *Events) Run(ctx context.Context) {
	defer func() {
		if e.file != nil {
			e.file.Close()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		e.Poll()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (e *Events) Poll() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.UpdatedAt = time.Now().UTC()
	// Every poll expires recent observations, including failed opens after log
	// rotation/removal. Otherwise an unavailable source can retain counts forever.
	defer func() { e.expire(time.Now().Add(-2 * time.Minute)) }()
	if e.file == nil {
		f, err := os.OpenFile(e.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			e.state.SourceAvailable = false
			if !os.IsNotExist(err) {
				e.state.ReadErrors++
			}
			return
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			f.Close()
			e.state.SourceAvailable = false
			e.state.ReadErrors++
			return
		}
		e.file = f
		e.pending = nil
		e.skipping = false
		if st.Size() > 8<<20 {
			f.Seek(st.Size()-(8<<20), io.SeekStart)
			e.skipping = true
			e.state.Truncated = true
		}
	}
	e.state.SourceAvailable = true
	buffer := make([]byte, 64<<10)
	for read := 0; read < 8<<20; {
		n, err := e.file.Read(buffer)
		read += n
		if n > 0 {
			e.consume(buffer[:n])
		}
		if err != nil {
			if err != io.EOF {
				e.state.ReadErrors++
				e.state.SourceAvailable = false
			}
			break
		}
	}
	old, err := e.file.Stat()
	current, cerr := os.Lstat(e.path)
	if err == nil && cerr == nil {
		offset, _ := e.file.Seek(0, io.SeekCurrent)
		if !os.SameFile(old, current) || current.Size() < offset {
			e.file.Close()
			e.file = nil
			e.pending = nil
			e.state.Truncated = true
		}
	} else if cerr != nil {
		e.state.SourceAvailable = false
	}
}

// expire is called with e.mu held.
func (e *Events) expire(cutoff time.Time) {
	for id, p := range e.processes {
		if p.at.Before(cutoff) {
			delete(e.processes, id)
		}
	}
	for id, p := range e.containers {
		if p.at.Before(cutoff) {
			delete(e.containers, id)
		}
	}
}
func (e *Events) consume(b []byte) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		part := b
		if i >= 0 {
			part = b[:i]
		}
		if !e.skipping {
			if len(e.pending)+len(part) > 32<<10 {
				e.pending = nil
				e.skipping = true
				e.state.ReadErrors++
			} else {
				e.pending = append(e.pending, part...)
			}
		}
		if i < 0 {
			return
		}
		if !e.skipping {
			e.apply(e.pending)
		}
		e.pending = nil
		e.skipping = false
		b = b[i+1:]
	}
}
func (e *Events) apply(line []byte) {
	var envelope struct {
		SchemaVersion int             `json:"schema_version"`
		ObservedAt    time.Time       `json:"observed_at"`
		Kind          string          `json:"kind"`
		Data          json.RawMessage `json:"data"`
	}
	if json.Unmarshal(line, &envelope) != nil || envelope.SchemaVersion != 1 {
		e.state.ReadErrors++
		return
	}
	if envelope.ObservedAt.IsZero() || envelope.ObservedAt.After(time.Now().Add(5*time.Minute)) {
		return
	}
	if envelope.ObservedAt.After(e.state.LastEventAt) {
		e.state.LastEventAt = envelope.ObservedAt
	}
	switch envelope.Kind {
	case "process.observed", "process.sample":
		var p model.Process
		if json.Unmarshal(envelope.Data, &p) != nil || p.Key == "" || len(p.Key) > 128 || len(p.Name) > 256 {
			return
		}
		if _, ok := e.processes[p.Key]; !ok && len(e.processes) >= 5000 {
			e.state.Truncated = true
			return
		}
		e.processes[p.Key] = timedProcess{p, envelope.ObservedAt}
	case "process.disappeared":
		var p struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(envelope.Data, &p) == nil {
			delete(e.processes, p.Key)
		}
	case "docker.sample":
		var p docker.Sample
		if json.Unmarshal(envelope.Data, &p) != nil || p.ID == "" || len(p.ID) > 128 || len(p.Name) > 256 || len(p.Image) > 512 {
			return
		}
		if _, ok := e.containers[p.ID]; !ok && len(e.containers) >= 2000 {
			e.state.Truncated = true
			return
		}
		e.containers[p.ID] = timedContainer{p, envelope.ObservedAt}
	case "agent.call":
		var p model.RecordedCall
		if json.Unmarshal(envelope.Data, &p) != nil {
			return
		}
		p.Request = model.SanitizeRequest(p.Request)
		e.state.Calls = append(e.state.Calls, p)
		if len(e.state.Calls) > 1000 {
			copy(e.state.Calls, e.state.Calls[len(e.state.Calls)-1000:])
			e.state.Calls = e.state.Calls[:1000]
			e.state.Truncated = true
		}
	}
}
func (e *Events) Snapshot() Telemetry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.state
	s.Processes = []model.Process{}
	s.Containers = []docker.Sample{}
	s.Calls = append([]model.RecordedCall{}, s.Calls...)
	for _, p := range e.processes {
		s.Processes = append(s.Processes, p.p)
	}
	for _, p := range e.containers {
		s.Containers = append(s.Containers, p.p)
	}
	sort.Slice(s.Processes, func(i, j int) bool { return s.Processes[i].PID < s.Processes[j].PID })
	sort.Slice(s.Containers, func(i, j int) bool { return s.Containers[i].Name < s.Containers[j].Name })
	sort.Slice(s.Calls, func(i, j int) bool { return s.Calls[i].EndedAt.After(s.Calls[j].EndedAt) })
	return s
}
