package appliance

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

// Forward commits a batch to the durable spool before advancing its cursor.
// Retries after a crash can duplicate a batch; event IDs deduplicate centrally.
func (d *Delivery) Forward(dir string, tags map[string]string) error {
	cursors := map[string]int64{}
	b, err := localio.ReadPrivate(filepath.Join(d.Dir, "cursor.json"), 64<<10)
	if err == nil {
		if err = json.Unmarshal(b, &cursors); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
	seen := map[string]bool{}
	for _, recent := range []bool{true, false} {
		for _, entry := range entries {
			name := entry.Name()
			if recent && name != "events.jsonl" {
				continue
			}
			if name != "events.jsonl" && !strings.HasPrefix(name, "events.jsonl.") {
				continue
			}
			f, err := localio.OpenPrivate(filepath.Join(dir, name), os.O_RDONLY)
			if err != nil {
				return err
			}
			st, err := f.Stat()
			if err != nil {
				f.Close()
				return err
			}
			stat := st.Sys().(*syscall.Stat_t)
			// Inodes can be reused while an old cursor still exists. The first complete
			// event distinguishes log generations without changing when the file grows.
			first, firstErr := bufio.NewReaderSize(f, 64<<10).ReadSlice('\n')
			if firstErr == io.EOF {
				f.Close()
				continue
			}
			if firstErr != nil || len(first) > 32<<10 || !json.Valid(first) {
				f.Close()
				return fmt.Errorf("invalid first collector record: %s", name)
			}
			key := fmt.Sprintf("%d:%d:%x", stat.Dev, stat.Ino, sha256.Sum256(first))
			if recent {
				key += ":live"
			}
			seen[key] = true
			offset, exists := cursors[key]
			align := false
			if recent && !exists && st.Size() > 64<<10 {
				offset = st.Size() - (64 << 10)
				align = true
			}
			if offset > st.Size() {
				f.Close()
				return fmt.Errorf("telemetry file truncated before cursor: %s", name)
			}
			if _, err = f.Seek(offset, io.SeekStart); err != nil {
				f.Close()
				return err
			}
			reader := bufio.NewReaderSize(f, 64<<10)
			batch := []json.RawMessage{}
			next := offset
			if align {
				line, err := reader.ReadSlice('\n')
				if err != nil {
					f.Close()
					return err
				}
				next += int64(len(line))
			}
			// Keep historical replay requests small so current observations and
			// heartbeats can make progress while old retained logs catch up.
			limit := 512
			if recent {
				limit = 4096
			}
			for len(batch) < limit && next-offset < 4<<20 {
				line, err := reader.ReadSlice('\n')
				if err == io.EOF {
					break
				}
				if err != nil {
					f.Close()
					return fmt.Errorf("telemetry record unreadable: %w", err)
				}
				if len(line) > 32<<10 {
					f.Close()
					return fmt.Errorf("telemetry record exceeds 32 KiB")
				}
				if !json.Valid(line) {
					f.Close()
					return fmt.Errorf("invalid collector JSON at %s:%d", name, next)
				}
				batch = append(batch, append(json.RawMessage(nil), line...))
				next += int64(len(line))
			}
			f.Close()
			if len(batch) > 0 {
				if err = d.enqueue("/v1/events", map[string]any{"format": "kiwidefender.events/v1", "tags": tags, "events": batch}, recent); err != nil {
					return err
				}
				cursors[key] = next
				b, _ := json.Marshal(cursors)
				if err = localio.WriteAtomic(filepath.Join(d.Dir, "cursor.json"), b); err != nil {
					return err
				}
			}
		}
	}
	for key := range cursors {
		if !seen[key] {
			delete(cursors, key)
		}
	}
	b, _ = json.Marshal(cursors)
	return localio.WriteAtomic(filepath.Join(d.Dir, "cursor.json"), b)
}
