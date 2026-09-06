package pipeline

import (
	"errors"
	"github.com/bradlnz/kiwidefender/internal/model"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	events []model.Event
	fail   bool
}

func (s *sink) WriteEvent(e model.Event) error {
	if s.fail {
		return errors.New("disk failure")
	}
	s.events = append(s.events, e)
	return nil
}
func (s *sink) Flush() error { return nil }
func (s *sink) Close() error { return nil }
func TestAtomicBoundedBatch(t *testing.T) {
	p := &Pipeline{queue: make(chan model.Event, 2)}
	if !p.Batch([]model.Event{{}, {}}) || p.Batch([]model.Event{{}}) {
		t.Fatal("queue capacity not enforced")
	}
	if p.Stats()["dropped"] != 1 || len(p.queue) != 2 {
		t.Fatal(p.Stats())
	}
	p.Close()
	if p.Batch([]model.Event{{}}) || p.Ready() {
		t.Fatal("closed queue accepted work")
	}
}
func TestConcurrentDrain(t *testing.T) {
	s := &sink{}
	p, err := New(s, 2048, "boot")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				p.Emit("test", nil)
			}
		}()
	}
	wg.Wait()
	p.Close()
	if err := <-p.Done(); err != nil {
		t.Fatal(err)
	}
	if len(s.events) != 800 || p.Stats()["dropped"] != 0 {
		t.Fatal(p.Stats())
	}
	ids := map[string]bool{}
	for _, e := range s.events {
		if ids[e.ID] {
			t.Fatal("duplicate event ID")
		}
		ids[e.ID] = true
	}
}
func TestSinkFailure(t *testing.T) {
	p, err := New(&sink{fail: true}, 8, "boot")
	if err != nil {
		t.Fatal(err)
	}
	p.Emit("test", nil)
	select {
	case err := <-p.Done():
		if err == nil {
			t.Fatal("expected storage failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("failure not propagated")
	}
	if p.Ready() || p.Batch([]model.Event{{}}) {
		t.Fatal("failed sink accepted work")
	}
	p.Close()
}
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func TestRollingRotationAndLock(t *testing.T) {
	dir := privateDir(t)
	r, err := NewRolling(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := NewRolling(dir, 1<<20, 2); err == nil {
		other.Close()
		t.Fatal("second writer allowed")
	}
	for i := 0; i < 4; i++ {
		if err := r.WriteEvent(model.Event{Kind: "test", Data: strings.Repeat("x", 600000)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"events.jsonl", "events.jsonl.1"} {
		st, err := os.Stat(filepath.Join(dir, file))
		if err != nil || st.Size() > 1<<20 || st.Mode().Perm() != 0600 {
			t.Fatal(file, st, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl.2")); !os.IsNotExist(err) {
		t.Fatal("too many rotated files")
	}
	r, err = NewRolling(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.WriteEvent(model.Event{Data: strings.Repeat("x", 1<<20)}); err == nil {
		t.Fatal("oversized event accepted")
	}
}
func TestRollingTailRepair(t *testing.T) {
	dir := privateDir(t)
	file := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(file, []byte("{\"ok\":true}\n{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRolling(dir, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	if r.RecoveredBytes != 7 {
		t.Fatal(r.RecoveredBytes)
	}
	r.Close()
	data, _ := os.ReadFile(file)
	if string(data) != "{\"ok\":true}\n" {
		t.Fatal(string(data))
	}
}
func TestRollingRejectsUnsafePaths(t *testing.T) {
	dir := privateDir(t)
	os.Chmod(dir, 0755)
	if r, err := NewRolling(dir, 1<<20, 2); err == nil {
		r.Close()
		t.Fatal("public data directory accepted")
	}
	os.Chmod(dir, 0700)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("do not change"), 0600)
	if err := os.Symlink(target, filepath.Join(dir, "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	if r, err := NewRolling(dir, 1<<20, 2); err == nil {
		r.Close()
		t.Fatal("symlink accepted")
	}
	data, _ := os.ReadFile(target)
	if string(data) != "do not change" {
		t.Fatal("target modified")
	}
}
