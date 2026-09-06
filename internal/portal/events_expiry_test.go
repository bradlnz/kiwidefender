package portal

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/docker"
	"github.com/bradlnz/kiwidefender/internal/model"
)

func TestExpireTelemetryOnOpenFailure(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "events.jsonl")
			switch kind {
			case "symlink":
				target := filepath.Join(t.TempDir(), "target")
				if err := os.WriteFile(target, []byte("private"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			e := NewEvents(dir)
			old := time.Now().Add(-3 * time.Minute)
			fresh := time.Now()
			e.processes["old"] = timedProcess{model.Process{Key: "old", PID: 42}, old}
			e.containers["old"] = timedContainer{docker.Sample{ID: "old", State: "running"}, old}
			e.processes["fresh"] = timedProcess{model.Process{Key: "fresh", PID: 43}, fresh}
			e.containers["fresh"] = timedContainer{docker.Sample{ID: "fresh", State: "running"}, fresh}
			e.Poll()
			s := e.Snapshot()
			if s.SourceAvailable || len(s.Processes) != 1 || s.Processes[0].Key != "fresh" || len(s.Containers) != 1 || s.Containers[0].ID != "fresh" {
				t.Fatalf("bad unavailable-source expiry: %+v", s)
			}
			if kind != "missing" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, eventLine("process.observed", model.Process{Key: "recovered", PID: 44}), 0600); err != nil {
				t.Fatal(err)
			}
			e.Poll()
			if e.file != nil {
				defer e.file.Close()
			}
			if s = e.Snapshot(); !s.SourceAvailable || len(s.Processes) != 2 {
				t.Fatalf("did not recover: %+v", s)
			}
		})
	}
}
