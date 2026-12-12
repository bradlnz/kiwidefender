// Package procfs reads Linux procfs without reading command lines, environments,
// process memory or network payloads. Executable files are fingerprinted with
// bounded reads; arbitrary application data and source files are not collected.
package procfs

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type Snapshot struct {
	At         time.Time
	Processes  map[int]model.Process
	Present    map[int]bool
	ReadErrors int
	Limited    bool
}

type Reader struct {
	Root      string
	BootID    string
	Hz        float64
	codeMu    sync.Mutex
	codeCache map[string]model.Executable
}

func New(root string) (*Reader, error) {
	boot, err := os.ReadFile(filepath.Join(root, "sys/kernel/random/boot_id"))
	if err != nil {
		return nil, fmt.Errorf("read boot ID: %w", err)
	}
	id := strings.TrimSpace(string(boot))
	if len(id) != 36 {
		return nil, errors.New("invalid Linux boot ID")
	}
	hz, err := ClockTicks()
	if err != nil {
		return nil, err
	}
	return &Reader{Root: root, BootID: id, Hz: hz}, nil
}

// ClockTicks obtains USER_HZ from AT_CLKTCK, rather than assuming 100 Hz.
func ClockTicks() (float64, error) {
	data, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 0, fmt.Errorf("read AT_CLKTCK: %w", err)
	}
	word := strconv.IntSize / 8
	read := func(b []byte) uint64 {
		if word == 8 {
			return binary.NativeEndian.Uint64(b)
		}
		return uint64(binary.NativeEndian.Uint32(b))
	}
	for i := 0; i+2*word <= len(data); i += 2 * word {
		if read(data[i:i+word]) == 17 {
			n := read(data[i+word : i+2*word])
			if n > 0 {
				return float64(n), nil
			}
		}
	}
	return 0, errors.New("AT_CLKTCK not available")
}

func ParseStat(data string, pageSize uint64) (model.Process, error) {
	var p model.Process
	left, right := strings.IndexByte(data, '('), strings.LastIndexByte(data, ')')
	if left < 1 || right <= left {
		return p, errors.New("invalid proc stat name")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(data[:left]))
	if err != nil || pid <= 0 {
		return p, errors.New("invalid proc PID")
	}
	f := strings.Fields(data[right+1:]) // f[0] is field 3 (state).
	if len(f) < 22 {
		return p, errors.New("short proc stat")
	}
	var values [22]uint64
	for _, i := range []int{1, 11, 12, 17, 19, 20} {
		n, err := strconv.ParseUint(f[i], 10, 64)
		if err != nil {
			return p, fmt.Errorf("invalid proc stat field %d", i+3)
		}
		values[i] = n
	}
	rss, err := strconv.ParseInt(f[21], 10, 64)
	if err != nil {
		return p, errors.New("invalid proc RSS")
	}
	if rss < 0 {
		rss = 0
	}
	p.PID, p.PPID, p.Name, p.State = pid, int(values[1]), data[left+1:right], f[0]
	p.Threads, p.CPUTicks = values[17], values[11]+values[12]
	p.Identity.StartTicks = values[19]
	p.VirtualBytes, p.RSSBytes = values[20], uint64(rss)*pageSize
	return p, nil
}

// ContainerID handles Docker's cgroupfs, systemd and rootless systemd layouts.
// It deliberately does not classify arbitrary 64-character cgroups as Docker.
func ContainerID(data string) string {
	id, _, _ := ContainerIdentity(data)
	return id
}

var podCgroup = regexp.MustCompile(`(?:^|[-/])pod([a-f0-9]{8}[-_][a-f0-9]{4}[-_][a-f0-9]{4}[-_][a-f0-9]{4}[-_][a-f0-9]{12})(?:\.slice)?(?:/|$)`)

func ContainerIdentity(data string) (string, string, string) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		parts := strings.Split(fields[2], "/")
		pod := ""
		if match := podCgroup.FindStringSubmatch(fields[2]); len(match) > 1 && strings.Contains(fields[2], "kubepods") {
			pod = strings.ReplaceAll(match[1], "_", "-")
		}
		for i, part := range parts {
			id, runtime := "", "docker"
			if strings.HasPrefix(part, "docker-") && strings.HasSuffix(part, ".scope") {
				id = strings.TrimSuffix(strings.TrimPrefix(part, "docker-"), ".scope")
			} else if pod != "" && strings.HasPrefix(part, "cri-containerd-") && strings.HasSuffix(part, ".scope") {
				id, runtime = strings.TrimSuffix(strings.TrimPrefix(part, "cri-containerd-"), ".scope"), "containerd"
			} else if pod != "" && strings.HasPrefix(part, "crio-") && strings.HasSuffix(part, ".scope") {
				id, runtime = strings.TrimSuffix(strings.TrimPrefix(part, "crio-"), ".scope"), "cri-o"
			} else if pod != "" && i > 0 && strings.HasPrefix(parts[i-1], "pod") {
				id, runtime = part, "cri"
			} else if i > 0 && parts[i-1] == "docker" {
				id = part
			}
			if len(id) != 64 {
				continue
			}
			valid := true
			for _, c := range id {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
					valid = false
					break
				}
			}
			if valid {
				return id, runtime, pod
			}
		}
	}
	return "", "", ""
}

func (r *Reader) Read(pid int) (model.Process, error) {
	dir := filepath.Join(r.Root, strconv.Itoa(pid))
	data, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return model.Process{}, err
	}
	p, err := ParseStat(string(data), uint64(os.Getpagesize()))
	if err != nil {
		return p, err
	}
	p.Key = fmt.Sprintf("%s:%d:%d", r.BootID, p.PID, p.Identity.StartTicks)
	p.Identity.BootID = r.BootID
	// Read from the mounted procfs: this works across host/container PID namespaces.
	if ns, err := os.Readlink(filepath.Join(dir, "ns/pid")); err == nil {
		p.Identity.PIDNamespace = ns
	}
	if status, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if f[0] == "Uid:" {
				if uid, e := strconv.ParseUint(f[1], 10, 64); e == nil {
					p.UID = &uid
				}
			}
			if f[0] == "NSpid:" {
				p.Identity.PID, _ = strconv.Atoi(f[len(f)-1])
			}
		}
	}
	if cgroup, err := os.ReadFile(filepath.Join(dir, "cgroup")); err == nil {
		p.ContainerID, p.ContainerRuntime, p.PodUID = ContainerIdentity(string(cgroup))
	}
	if data, err := os.ReadFile(filepath.Join(dir, "io")); err == nil {
		s := bufio.NewScanner(strings.NewReader(string(data)))
		for s.Scan() {
			f := strings.Fields(s.Text())
			if len(f) != 2 {
				continue
			}
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				continue
			}
			if f[0] == "read_bytes:" {
				p.ReadBytes = &n
			}
			if f[0] == "write_bytes:" {
				p.WriteBytes = &n
			}
		}
	}
	p.Executable = r.executable(dir)
	// Avoid attributing metadata from a reused PID to the old process.
	check, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return p, err
	}
	latest, err := ParseStat(string(check), uint64(os.Getpagesize()))
	if err != nil || latest.Identity.StartTicks != p.Identity.StartTicks {
		return p, errors.New("PID changed during read")
	}
	return p, nil
}

func (r *Reader) Snapshot() (Snapshot, error) { return r.SnapshotContext(context.Background()) }

func (r *Reader) SnapshotContext(ctx context.Context) (Snapshot, error) {
	return r.SnapshotLimit(ctx, 0)
}

func (r *Reader) SnapshotLimit(ctx context.Context, limit int) (Snapshot, error) {
	s := Snapshot{At: time.Now(), Processes: make(map[int]model.Process), Present: make(map[int]bool)}
	entries, err := os.ReadDir(r.Root)
	if err != nil {
		return s, err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return s, err
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || !e.IsDir() {
			continue
		}
		if limit > 0 && len(s.Present) >= limit {
			s.Limited = true
			break
		}
		s.Present[pid] = true
		p, err := r.Read(pid)
		if err != nil {
			s.ReadErrors++
			continue
		}
		s.Processes[pid] = p
	}
	return s, nil
}

type Index struct {
	MaxAge  time.Duration // configure before use; defaults to 30s
	updated time.Time
	mu      sync.RWMutex
	items   map[model.Identity]model.Process
}

func (i *Index) Replace(ps map[int]model.Process) {
	items := make(map[model.Identity]model.Process, len(ps))
	for _, p := range ps {
		if p.Identity.PIDNamespace != "" && p.Identity.PID > 0 {
			items[p.Identity] = p
		}
	}
	i.mu.Lock()
	i.items = items
	i.updated = time.Now()
	i.mu.Unlock()
}
func (i *Index) Match(id model.Identity) (model.Process, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	age := i.MaxAge
	if age <= 0 {
		age = 30 * time.Second
	}
	if time.Since(i.updated) > age {
		return model.Process{}, false
	}
	p, ok := i.items[id]
	return p, ok
}

// Tracker reports observations, not guaranteed exec/exit events. Polling misses
// processes that begin and end between snapshots. It never invents exit codes.
type Tracker struct {
	previous Snapshot
	known    map[int]model.Process // retain identity across temporarily unreadable scans
	Hz       float64
}

func (t *Tracker) Apply(s Snapshot, emit func(string, any)) {
	if t.known == nil {
		t.known = make(map[int]model.Process)
	}
	for pid, p := range s.Processes {
		old, exists := t.known[pid]
		kind := "process.observed"
		if exists && old.Key == p.Key {
			kind = "process.sample"
			dt := s.At.Sub(t.previous.At).Seconds()
			baseline, readable := t.previous.Processes[pid]
			if readable && baseline.Key == p.Key && dt > 0 && t.Hz > 0 && p.CPUTicks >= baseline.CPUTicks {
				cpu := float64(p.CPUTicks-baseline.CPUTicks) / t.Hz / dt * 100
				p.CPUPercent = &cpu // 100% means one CPU core.
			}
		} else if exists {
			emit("process.disappeared", map[string]any{"key": old.Key, "pid": pid, "reason": "pid_reused"})
		}
		s.Processes[pid] = p
		t.known[pid] = p
		emit(kind, p)
	}
	for pid, old := range t.known {
		if !s.Present[pid] {
			emit("process.disappeared", map[string]any{"key": old.Key, "pid": pid, "reason": "not_visible_in_procfs"})
			delete(t.known, pid)
		}
	}
	// A still-present but unreadable process is not declared dead. Reset its CPU
	// baseline when it becomes readable again rather than dividing by the wrong dt.
	t.previous = s
}
