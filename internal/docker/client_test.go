package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUnixDockerCollectionAndPrivacy(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	var mu sync.Mutex
	var methods []string
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"ApiVersion":"1.52","MinAPIVersion":"1.44"}`)
		case "/v1.45/containers/json":
			json.NewEncoder(w).Encode([]any{map[string]any{"Id": id, "Names": []string{"/demo"}, "Image": "demo:local", "State": "running", "Command": "secret command", "Labels": map[string]string{"secret": "sensitive"}}})
		case "/v1.45/containers/" + id + "/stats":
			if r.URL.Query().Get("stream") != "false" || r.URL.Query().Get("one-shot") != "true" {
				t.Error("stats must be one-shot")
			}
			io.WriteString(w, `{"cpu_stats":{"cpu_usage":{"total_usage":123},"system_cpu_usage":456,"online_cpus":4},"memory_stats":{"usage":4096,"limit":8192},"pids_stats":{"current":2},"networks":{"eth0":{"rx_bytes":10,"tx_bytes":20}}}`)
		case "/v1.45/events":
			event := map[string]any{"Type": "container", "Action": "exec_create: echo secret", "Actor": map[string]any{"ID": id, "Attributes": map[string]string{"command": "secret", "token": "sensitive"}}, "time": 100, "timeNano": 100000000001}
			json.NewEncoder(w).Encode(event)
			json.NewEncoder(w).Encode(event)
		default:
			t.Errorf("unexpected Docker endpoint: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close(); listener.Close() })
	client, err := New(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var sample Sample
	if err := client.Poll(ctx, func(_ string, data any) { sample = data.(Sample) }); err != nil {
		t.Fatal(err)
	}
	if !sample.StatsAvailable || sample.CPUUsageNS != 123 || sample.RXBytes != 10 || sample.PIDs != 2 || sample.Name != "demo" {
		t.Fatal(sample)
	}
	var events []DockerEvent
	since := int64(0)
	err = client.stream(ctx, &since, &dedup{}, func(_ string, data any) { events = append(events, data.(DockerEvent)) }, func() {})
	if !errors.Is(err, io.EOF) || len(events) != 1 || events[0].Action != "exec_create" || since != 100 {
		t.Fatal(err, events, since)
	}
	out, _ := json.Marshal([]any{sample, events})
	if strings.Contains(string(out), "secret") || strings.Contains(string(out), "sensitive") {
		t.Fatal("private data leaked", string(out))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, method := range methods {
		if method != "GET" {
			t.Fatal("mutating Docker request")
		}
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAPIVersionCompatibility(t *testing.T) {
	for _, tc := range []struct {
		api, min string
		ok       bool
	}{{"1.45", "1.24", true}, {"1.52", "1.44", true}, {"1.41", "", true}, {"1.40", "", false}, {"1.55", "1.46", false}, {"2.0", "", false}, {"broken", "", false}} {
		c := &Client{http: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			b, _ := json.Marshal(map[string]string{"ApiVersion": tc.api, "MinAPIVersion": tc.min})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
		})}}
		err := c.Negotiate(context.Background())
		if (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
	}
}

func TestContainerPackageFile(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("b", 64)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			io.WriteString(w, `{"ApiVersion":"1.45"}`)
			return
		}
		if r.URL.Path != "/v1.45/containers/"+id+"/archive" || r.URL.Query().Get("path") != "/etc/os-release" {
			t.Error("unexpected archive request", r.URL.String())
			http.NotFound(w, r)
			return
		}
		var body bytes.Buffer
		writer := tar.NewWriter(&body)
		content := []byte("ID=alpine\nVERSION_ID=3.20.1\n")
		writer.WriteHeader(&tar.Header{Name: "os-release", Mode: 0644, Size: int64(len(content))})
		writer.Write(content)
		writer.Close()
		w.Write(body.Bytes())
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close(); listener.Close() })
	client, err := New(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Negotiate(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := client.File(context.Background(), id, "/etc/os-release", 64<<10)
	if err != nil || !bytes.Contains(data, []byte("ID=alpine")) {
		t.Fatal(string(data), err)
	}
	if _, err := client.File(context.Background(), id, "/etc/passwd", 1024); err == nil {
		t.Fatal("arbitrary container file accepted")
	}
}
func TestBoundedDedupAndActionAllowlist(t *testing.T) {
	var d dedup
	if d.duplicate("first") || !d.duplicate("first") {
		t.Fatal("incorrect dedup")
	}
	for i := 0; i < 5000; i++ {
		d.duplicate(time.Unix(int64(i), 0).String())
	}
	if len(d.seen) > 4096 || d.duplicate("first") {
		t.Fatal("dedup not bounded")
	}
	if cleanAction("exec_start: print secret") != "exec_start" || cleanAction("untrusted-secret") != "unknown" {
		t.Fatal("unsafe action")
	}
	if validContainerID("../../x") {
		t.Fatal("invalid ID accepted")
	}
	if _, err := New("relative.sock"); err == nil {
		t.Fatal("relative socket accepted")
	}
}

func TestInventoryArchiveBoundaries(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		c := &Client{version: "/v1.45", http: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet {
				t.Fatal("mutating inventory request")
			}
			if r.URL.Query().Get("path") != "/var/lib/pacman/local" {
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			var body bytes.Buffer
			w := tar.NewWriter(&body)
			for _, h := range []*tar.Header{
				{Name: "local/example/desc", Typeflag: tar.TypeReg, Mode: 0600, Size: 1},
				{Name: "local/example/install", Typeflag: tar.TypeReg, Mode: 0600, Size: 1},
				{Name: "local/link/desc", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			} {
				if unsafe {
					h.Name = "../escape"
				}
				if err := w.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
				if h.Size > 0 {
					if _, err := w.Write([]byte("x")); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(&body)}, nil
		})}}
		files, err := c.Inventory(context.Background(), strings.Repeat("a", 64))
		if unsafe {
			if err == nil {
				t.Fatal("archive traversal accepted")
			}
			continue
		}
		if err != nil || string(files["/var/lib/pacman/local/example/desc"]) != "x" {
			t.Fatal(files, err)
		}
		for path := range files {
			if strings.Contains(path, "install") || strings.Contains(path, "link") {
				t.Fatal("non-inventory entry accepted", path)
			}
		}
	}
}
