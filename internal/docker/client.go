// Package docker uses only a small allowlist of Docker Engine GET endpoints.
// Possession of the Docker socket still grants powerful daemon access: an
// application-level GET policy is NOT a security boundary for a compromised agent.
package docker

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxAPIMinor = 45

type Client struct {
	http    *http.Client
	mu      sync.RWMutex
	version string
}

func New(socket string) (*Client, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("Docker socket must be an absolute Unix socket path")
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 8, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 8,
		IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		DisableCompression: true,
	}
	return &Client{http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Close() { c.http.CloseIdleConnections() }
func apiMinor(s string) (int, error) {
	f := strings.Split(s, ".")
	if len(f) != 2 || f[0] != "1" {
		return 0, errors.New("unsupported Docker API version")
	}
	n, err := strconv.Atoi(f[1])
	if err != nil || n < 0 {
		return 0, errors.New("invalid Docker API version")
	}
	return n, nil
}
func (c *Client) Negotiate(ctx context.Context) error {
	var version struct {
		API     string `json:"ApiVersion"`
		Minimum string `json:"MinAPIVersion"`
	}
	if err := c.getJSON(ctx, "/version", &version); err != nil {
		return err
	}
	max, err := apiMinor(version.API)
	if err != nil {
		return err
	}
	min := 0
	if version.Minimum != "" {
		min, err = apiMinor(version.Minimum)
		if err != nil {
			return err
		}
	}
	if max > maxAPIMinor {
		max = maxAPIMinor
	}
	// This implementation relies on one-shot stats (API >= 1.41).
	if max < 41 || min > max {
		return errors.New("Docker API incompatible: agent supports 1.41 through 1.45")
	}
	c.mu.Lock()
	c.version = fmt.Sprintf("/v1.%d", max)
	c.mu.Unlock()
	return nil
}
func (c *Client) prefix() (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.version == "" {
		return "", errors.New("Docker API not negotiated")
	}
	return c.version, nil
}
func (c *Client) getJSON(ctx context.Context, path string, value any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Docker GET failed with HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 8*1024*1024+1))
	if err != nil {
		return err
	}
	if len(data) > 8*1024*1024 {
		return errors.New("Docker response too large")
	}
	if err := json.Unmarshal(data, value); err != nil {
		return errors.New("invalid Docker JSON response")
	}
	return nil
}

type Container struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
}

func validContainerID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (c *Client) Containers(ctx context.Context) ([]Container, error) {
	prefix, err := c.prefix()
	if err != nil {
		return nil, err
	}
	var containers []Container
	if err := c.getJSON(ctx, prefix+"/containers/json?all=1", &containers); err != nil {
		return nil, err
	}
	for _, container := range containers {
		if !validContainerID(container.ID) || len(container.ImageID) > 256 {
			return nil, errors.New("invalid Docker container ID")
		}
	}
	return containers, nil
}

// File reads one package-inventory file from a container through Docker's
// read-only archive endpoint. The allowlist prevents this helper becoming an
// arbitrary container filesystem reader.
func (c *Client) File(ctx context.Context, id, path string, limit int64) ([]byte, error) {
	if !validContainerID(id) || limit < 1 || limit > 16<<20 {
		return nil, errors.New("invalid container file request")
	}
	switch path {
	case "/etc/os-release", "/var/lib/dpkg/status", "/lib/apk/db/installed":
	default:
		return nil, errors.New("container file is not allowlisted")
	}
	prefix, err := c.prefix()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	query := url.Values{"path": {path}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+prefix+"/containers/"+id+"/archive?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, fs.ErrNotExist
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Docker archive GET failed with HTTP %d", res.StatusCode)
	}
	reader := tar.NewReader(io.LimitReader(res.Body, limit+(1<<20)))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, fs.ErrNotExist
		}
		if err != nil {
			return nil, errors.New("invalid Docker archive response")
		}
		if !header.FileInfo().Mode().IsRegular() {
			continue
		}
		if header.Size > limit {
			return nil, errors.New("container package file exceeds scan limit")
		}
		data, err := io.ReadAll(io.LimitReader(reader, limit+1))
		if err != nil {
			return nil, err
		}
		if len(data) > int(limit) {
			return nil, errors.New("container package file exceeds scan limit")
		}
		return data, nil
	}
}

type rawStats struct {
	CPU struct {
		Usage struct {
			Total uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		System uint64 `json:"system_cpu_usage"`
		Online uint64 `json:"online_cpus"`
	} `json:"cpu_stats"`
	Memory struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
	} `json:"memory_stats"`
	PIDs struct {
		Current uint64 `json:"current"`
	} `json:"pids_stats"`
	Networks map[string]struct {
		RX uint64 `json:"rx_bytes"`
		TX uint64 `json:"tx_bytes"`
	} `json:"networks"`
}

type Sample struct {
	ID               string `json:"container_id"`
	Name             string `json:"name"`
	Image            string `json:"image"`
	State            string `json:"state"`
	StatsAvailable   bool   `json:"stats_available"`
	CPUUsageNS       uint64 `json:"cpu_usage_ns,omitempty"`
	SystemCPUUsageNS uint64 `json:"system_cpu_usage_ns,omitempty"`
	OnlineCPUs       uint64 `json:"online_cpus,omitempty"`
	MemoryBytes      uint64 `json:"memory_bytes,omitempty"`
	MemoryLimit      uint64 `json:"memory_limit_bytes,omitempty"`
	PIDs             uint64 `json:"pids,omitempty"`
	RXBytes          uint64 `json:"rx_bytes,omitempty"`
	TXBytes          uint64 `json:"tx_bytes,omitempty"`
}

func short(s string) string {
	if len(s) > 256 {
		return s[:256]
	}
	return s
}
func (c *Client) sample(ctx context.Context, container Container) (Sample, error) {
	s := Sample{ID: container.ID, Image: short(container.Image), State: short(container.State)}
	if len(container.Names) > 0 {
		s.Name = short(strings.TrimPrefix(container.Names[0], "/"))
	}
	if container.State != "running" {
		return s, nil
	}
	prefix, err := c.prefix()
	if err != nil {
		return s, err
	}
	var raw rawStats
	if err := c.getJSON(ctx, prefix+"/containers/"+container.ID+"/stats?stream=false&one-shot=true", &raw); err != nil {
		return s, err
	}
	s.StatsAvailable = true
	s.CPUUsageNS, s.SystemCPUUsageNS, s.OnlineCPUs = raw.CPU.Usage.Total, raw.CPU.System, raw.CPU.Online
	s.MemoryBytes, s.MemoryLimit, s.PIDs = raw.Memory.Usage, raw.Memory.Limit, raw.PIDs.Current
	for _, n := range raw.Networks {
		s.RXBytes += n.RX
		s.TXBytes += n.TX
	}
	return s, nil
}

// Poll uses a fixed-size worker pool, not a goroutine per container.
func (c *Client) Poll(ctx context.Context, emit func(string, any)) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.Negotiate(ctx); err != nil {
		return err
	}
	containers, err := c.Containers(ctx)
	if err != nil {
		return err
	}
	jobs := make(chan Container)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstError error
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for container := range jobs {
				sample, err := c.sample(ctx, container)
				emit("docker.sample", sample)
				if err != nil {
					mu.Lock()
					if firstError == nil {
						firstError = err
					}
					mu.Unlock()
				}
			}
		}()
	}
loop:
	for _, container := range containers {
		select {
		case jobs <- container:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return firstError
}

type DockerEvent struct {
	ContainerID string `json:"container_id"`
	Action      string `json:"action"`
	TimeNano    int64  `json:"time_unix_nano"`
}

type dedup struct {
	keys []string
	seen map[string]bool
	next int
}

func (d *dedup) duplicate(key string) bool {
	if d.seen == nil {
		d.seen = make(map[string]bool)
		d.keys = make([]string, 4096)
	}
	if d.seen[key] {
		return true
	}
	delete(d.seen, d.keys[d.next])
	d.keys[d.next] = key
	d.seen[key] = true
	d.next = (d.next + 1) % len(d.keys)
	return false
}

func (c *Client) stream(ctx context.Context, since *int64, seen *dedup, emit func(string, any), connected func()) error {
	if err := c.Negotiate(ctx); err != nil {
		return err
	}
	prefix, err := c.prefix()
	if err != nil {
		return err
	}
	query := url.Values{"since": {strconv.FormatInt(*since, 10)}, "filters": {`{"type":["container"]}`}}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker"+prefix+"/events?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Docker events returned HTTP %d", res.StatusCode)
	}
	connected()
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	for scanner.Scan() {
		var raw struct {
			Type   string `json:"Type"`
			Action string `json:"Action"`
			Actor  struct {
				ID string `json:"ID"`
			} `json:"Actor"`
			Time int64 `json:"time"`
			Nano int64 `json:"timeNano"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			return errors.New("invalid Docker event")
		}
		if raw.Type != "container" || !validContainerID(raw.Actor.ID) {
			continue
		}
		if raw.Time > *since {
			*since = raw.Time
		}
		// exec_create/exec_start action suffixes may contain complete commands.
		// Never persist those suffixes or the arbitrary Actor.Attributes map.
		action := cleanAction(raw.Action)
		if raw.Nano == 0 {
			raw.Nano = raw.Time * int64(time.Second)
		}
		key := fmt.Sprintf("%d:%s:%s", raw.Nano, raw.Actor.ID, action)
		if seen.duplicate(key) {
			continue
		}
		emit("docker.event", DockerEvent{ContainerID: raw.Actor.ID, Action: short(action), TimeNano: raw.Nano})
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return io.EOF
}

// Events reconnects with bounded backoff and bounded deduplication. Docker replay
// is best effort; stream interruptions are explicitly recorded as possible gaps.
func (c *Client) Events(ctx context.Context, emit func(string, any), health func(bool, error)) {
	since := time.Now().Unix()
	seen := &dedup{}
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := c.stream(ctx, &since, seen, emit, func() { health(true, nil) })
		if ctx.Err() != nil {
			return
		}
		health(false, err)
		emit("docker.stream_gap", map[string]any{"replay": "best_effort", "since_unix_seconds": since})
		if time.Since(started) > 30*time.Second {
			backoff = time.Second
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

// Unknown action text is not persisted: metadata is a strict allowlist.
func cleanAction(raw string) string {
	action, _, _ := strings.Cut(raw, ":")
	switch action {
	case "attach", "commit", "copy", "create", "destroy", "detach", "die", "exec_create", "exec_detach", "exec_die", "exec_start", "export", "health_status", "kill", "oom", "pause", "rename", "resize", "restart", "start", "stop", "top", "unpause", "update":
		return action
	default:
		return "unknown"
	}
}
