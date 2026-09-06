package procfs

import (
	"fmt"
	"github.com/bradlnz/kiwidefender/internal/model"
	"os"
	"strings"
	"testing"
	"time"
)

func statFixture() string {
	f := strings.Fields("R 1 0 0 0 0 0 0 0 0 0 120 30 0 0 0 0 4 0 500 8192 3")
	return "42 (worker (name) here) " + strings.Join(f, " ")
}
func TestParseStat(t *testing.T) {
	p, err := ParseStat(statFixture(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	if p.PID != 42 || p.PPID != 1 || p.Name != "worker (name) here" || p.CPUTicks != 150 || p.Identity.StartTicks != 500 || p.RSSBytes != 12288 || p.Threads != 4 {
		t.Fatalf("bad stat: %+v", p)
	}
	for _, bad := range []string{"", "42 x", "42 (x) R 0", "-1 (x) " + strings.SplitN(statFixture(), ") ", 2)[1]} {
		if _, err := ParseStat(bad, 4096); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
func TestContainerID(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, path := range []string{"0::/docker/" + id, "0::/system.slice/docker-" + id + ".scope", "2:cpu:/user.slice/user-1000.slice/docker-" + id + ".scope"} {
		if got := ContainerID(path); got != id {
			t.Fatal(path, got)
		}
	}
	for _, path := range []string{"0::/kubepods/" + id, "0::/docker/short", "0::/docker/" + strings.Repeat("z", 64), "bad"} {
		if ContainerID(path) != "" {
			t.Fatal(path)
		}
	}
}
func TestLiveSelfIdentity(t *testing.T) {
	r, err := New("/proc")
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if p.Identity.PID != os.Getpid() || p.Identity.PIDNamespace == "" || p.Key == "" || r.Hz <= 0 {
		t.Fatalf("bad live identity: %+v", p)
	}
	var index Index
	index.Replace(map[int]model.Process{p.PID: p})
	if _, ok := index.Match(p.Identity); !ok {
		t.Fatal("self must match")
	}
	changed := p.Identity
	changed.StartTicks++
	if _, ok := index.Match(changed); ok {
		t.Fatal("PID reuse must not match")
	}
}
func TestTrackerCPUAndReuse(t *testing.T) {
	tracker := Tracker{Hz: 100}
	var kinds []string
	var samples []model.Process
	emit := func(kind string, data any) {
		kinds = append(kinds, kind)
		if p, ok := data.(model.Process); ok {
			samples = append(samples, p)
		}
	}
	at := time.Now()
	p := model.Process{PID: 42, Key: "old", CPUTicks: 100}
	snapshot := func(p model.Process, at time.Time) Snapshot {
		return Snapshot{At: at, Processes: map[int]model.Process{42: p}, Present: map[int]bool{42: true}}
	}
	tracker.Apply(snapshot(p, at), emit)
	p.CPUTicks = 200
	tracker.Apply(snapshot(p, at.Add(time.Second)), emit)
	if samples[1].CPUPercent == nil || *samples[1].CPUPercent != 100 {
		t.Fatal("incorrect CPU delta")
	}
	p.Key = "new"
	tracker.Apply(snapshot(p, at.Add(2*time.Second)), emit)
	if fmt.Sprint(kinds) != "[process.observed process.sample process.disappeared process.observed]" {
		t.Fatal(kinds)
	}
	tracker.Apply(Snapshot{At: at.Add(3 * time.Second), Present: map[int]bool{42: true}}, emit)
	if len(kinds) != 4 {
		t.Fatal("unreadable does not mean exited")
	}
	tracker.Apply(snapshot(p, at.Add(4*time.Second)), emit)
	if samples[len(samples)-1].CPUPercent != nil {
		t.Fatal("CPU baseline must reset after unreadable sample")
	}
	tracker.Apply(Snapshot{At: at.Add(5 * time.Second)}, emit)
	if kinds[len(kinds)-1] != "process.disappeared" {
		t.Fatal(kinds)
	}
}
func BenchmarkParseStat(b *testing.B) {
	data := statFixture()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParseStat(data, 4096); err != nil {
			b.Fatal(err)
		}
	}
}

func TestExpiredIndexDoesNotCorrelate(t *testing.T) {
	id := model.Identity{PID: 1, PIDNamespace: "pid:[1]"}
	i := &Index{MaxAge: time.Second}
	i.Replace(map[int]model.Process{1: {Identity: id}})
	if _, ok := i.Match(id); !ok {
		t.Fatal("fresh identity missing")
	}
	i.mu.Lock()
	i.updated = time.Now().Add(-time.Hour)
	i.mu.Unlock()
	if _, ok := i.Match(id); ok {
		t.Fatal("stale identity matched")
	}
}
func FuzzParseStat(f *testing.F) {
	f.Add(statFixture())
	f.Add("1 (x)) R")
	f.Fuzz(func(t *testing.T, input string) { _, _ = ParseStat(input, 4096) })
}
func FuzzContainerID(f *testing.F) {
	f.Add("0::/docker/" + strings.Repeat("a", 64))
	f.Fuzz(func(t *testing.T, input string) {
		id := ContainerID(input)
		if id != "" && len(id) != 64 {
			t.Fatal("invalid ID length")
		}
	})
}

// A process can exit between reading the proc directory and its stat file.
// Losing its last-known identity here would suppress the next disappearance.
func TestTrackerUnreadableThenGone(t *testing.T) {
	tracker := Tracker{Hz: 100}
	var kinds []string
	emit := func(kind string, _ any) { kinds = append(kinds, kind) }
	p := model.Process{PID: 42, Key: "old"}
	tracker.Apply(Snapshot{Processes: map[int]model.Process{42: p}, Present: map[int]bool{42: true}}, emit)
	tracker.Apply(Snapshot{Present: map[int]bool{42: true}}, emit)
	tracker.Apply(Snapshot{}, emit)
	tracker.Apply(Snapshot{}, emit)
	if fmt.Sprint(kinds) != "[process.observed process.disappeared]" {
		t.Fatalf("lost or duplicated disappearance: %v", kinds)
	}
}
