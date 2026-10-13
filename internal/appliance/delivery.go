package appliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

type Delivery struct {
	Dir, URL, TokenFile string
	Client              *http.Client
	mu                  sync.Mutex
	flushMu             sync.Mutex
	lock                *os.File
}
type pending struct {
	Route string          `json:"route"`
	Body  json.RawMessage `json:"body"`
}

func Open(dir, url, tokenFile string, client *http.Client) (*Delivery, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := localio.CheckDir(dir, true); err != nil {
		return nil, err
	}
	f, err := localio.OpenPrivate(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("appliance spool already in use")
	}
	return &Delivery{Dir: dir, URL: strings.TrimRight(url, "/"), TokenFile: tokenFile, Client: client, lock: f}, nil
}
func (d *Delivery) Close() error { return d.lock.Close() }
func (d *Delivery) Enqueue(route string, body any) error {
	return d.enqueue(route, body, route != "/v1/events")
}
func (d *Delivery) enqueue(route string, body any, priority bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if route != "/v1/scans" && route != "/v1/events" && route != "/v1/heartbeat" {
		return errors.New("invalid appliance route")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if len(b) > 8<<20 {
		return errors.New("appliance report exceeds 8 MiB")
	}
	sum := sha256.Sum256(append([]byte(route), b...))
	suffix := hex.EncodeToString(sum[:]) + ".json"
	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return err
	}
	var size int64
	count := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || e.Name() == "cursor.json" {
			continue
		}
		if strings.HasSuffix(e.Name(), suffix) {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		count++
	}
	maxFiles, maxBytes := 4096, int64(256<<20)
	if route == "/v1/events" {
		// Keep room for scans and heartbeats when historical telemetry fills the spool.
		maxFiles, maxBytes = maxFiles-32, maxBytes-(16<<20)
	}
	if count >= maxFiles || size+int64(len(b)) > maxBytes {
		return errors.New("appliance spool full; retained unacknowledged data, collection paused")
	}
	encoded, _ := json.Marshal(pending{route, b})
	name := fmt.Sprintf("%020d-%s", time.Now().UnixNano(), suffix)
	if priority {
		name = "00000000000000000000-" + name
	}
	return localio.WriteAtomic(filepath.Join(d.Dir, name), encoded)
}
func (d *Delivery) Flush(ctx context.Context) error {
	return d.flush(ctx, 0)
}

// FlushBatch lets the daemon collect fresh telemetry between backlog uploads.
func (d *Delivery) FlushBatch(ctx context.Context) error {
	return d.flush(ctx, 10)
}

func (d *Delivery) flush(ctx context.Context, limit int) error {
	// A slow upload must not prevent new scans from reaching the durable queue.
	d.flushMu.Lock()
	defer d.flushMu.Unlock()
	// Reload on each retry so atomically rotated appliance credentials take effect.
	token, err := localio.Token(d.TokenFile)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	delivered := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || e.Name() == "cursor.json" {
			continue
		}
		path := filepath.Join(d.Dir, e.Name())
		b, err := localio.ReadPrivate(path, 9<<20)
		if err != nil {
			return err
		}
		var item pending
		if err = json.Unmarshal(b, &item); err != nil {
			return err
		}
		if item.Route != "/v1/scans" && item.Route != "/v1/events" && item.Route != "/v1/heartbeat" {
			return errors.New("invalid queued route")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL+item.Route, bytes.NewReader(item.Body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := d.Client.Do(req)
		if err != nil {
			return err
		}
		reply, readErr := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
		var ack struct {
			Accepted bool `json:"accepted"`
		}
		if readErr != nil || res.StatusCode != 200 || json.Unmarshal(reply, &ack) != nil || !ack.Accepted {
			return fmt.Errorf("index did not acknowledge queued report: HTTP %d (report retained)", res.StatusCode)
		}
		d.mu.Lock()
		err = os.Remove(path)
		d.mu.Unlock()
		if err != nil {
			return err
		}
		if err = localio.SyncDir(d.Dir); err != nil {
			return err
		}
		delivered++
		if limit > 0 && delivered >= limit {
			break
		}
	}
	return nil
}
