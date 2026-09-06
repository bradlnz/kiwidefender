package pipeline

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

// Rolling stores local JSONL metadata in a private directory. It is a bounded
// rolling log, NOT a durable export/retry spool or an audit log.
type Rolling struct {
	dir            string
	maxBytes       int64
	files          int
	file           *os.File
	lock           *os.File
	buffer         *bufio.Writer
	size           int64
	dirty          bool
	RecoveredBytes int64
	MinFreeBytes   uint64 // configure before handing ownership to the writer
	lastSpaceCheck time.Time
	directory      *os.File
}

func NewRolling(dir string, maxBytes int64, files int) (*Rolling, error) {
	if maxBytes < 1024*1024 || files < 1 || files > 100 {
		return nil, errors.New("rotation needs >= 1 MiB and 1..100 files")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := localio.CheckDir(dir, true); err != nil {
		return nil, err
	}
	lock, err := localio.OpenPrivate(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("data directory is already in use")
	}
	r := &Rolling{dir: dir, maxBytes: maxBytes, files: files, lock: lock}
	r.directory, err = os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		r.Close()
		return nil, err
	}
	if err := r.prune(); err != nil {
		r.Close()
		return nil, err
	}
	if err := r.open(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}
func (r *Rolling) path() string { return filepath.Join(r.dir, "events.jsonl") }
func (r *Rolling) open() error {
	if info, err := os.Lstat(r.path()); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("events.jsonl must be a private regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := localio.OpenPrivate(r.path(), os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		return err
	}
	recovered, err := repairTail(f)
	if err != nil {
		f.Close()
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if st.Size() > r.maxBytes {
		f.Close()
		return errors.New("existing log exceeds rotate-bytes; archive it or restore the previous limit")
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := r.directory.Sync(); err != nil {
		f.Close()
		return err
	}
	r.file, r.buffer, r.size = f, bufio.NewWriterSize(f, 64*1024), st.Size()
	r.RecoveredBytes += recovered
	return nil
}

// A crash can leave a partial final JSON line. Remove only that partial line;
// previously completed records are preserved.
func repairTail(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	if size == 0 {
		return 0, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil {
		return 0, err
	}
	if last[0] == '\n' {
		return 0, nil
	}
	end := size
	for end > 0 {
		start := end - 64*1024
		if start < 0 {
			start = 0
		}
		b := make([]byte, end-start)
		if _, err := f.ReadAt(b, start); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			keep := start + int64(i) + 1
			return size - keep, f.Truncate(keep)
		}
		end = start
	}
	return size, f.Truncate(0)
}

func (r *Rolling) WriteEvent(e model.Event) error {
	if r.file == nil {
		return errors.New("storage is closed")
	}
	if err := r.checkSpace(); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	data = append(data, '\n')
	if int64(len(data)) > r.maxBytes {
		return errors.New("event exceeds rotation file size")
	}
	if r.size+int64(len(data)) > r.maxBytes {
		if err := r.rotate(); err != nil {
			return err
		}
	}
	if _, err := r.buffer.Write(data); err != nil {
		return err
	}
	r.size += int64(len(data))
	r.dirty = true
	return nil
}
func (r *Rolling) Flush() error {
	if r.file == nil || !r.dirty {
		return nil
	}
	if err := r.buffer.Flush(); err != nil {
		return err
	}
	if err := r.file.Sync(); err != nil {
		return err
	}
	r.dirty = false
	return nil
}
func (r *Rolling) Close() error {
	err := r.closeFile()
	if r.directory != nil {
		err = errors.Join(err, r.directory.Close())
		r.directory = nil
	}
	if r.lock != nil {
		err = errors.Join(err, r.lock.Close())
		r.lock = nil
	}
	return err
}
func (r *Rolling) closeFile() error {
	if r.file == nil {
		return nil
	}
	err := r.Flush()
	closeErr := r.file.Close()
	r.file = nil
	if err != nil {
		return err
	}
	return closeErr
}
func (r *Rolling) rotate() error {
	if err := r.closeFile(); err != nil {
		return err
	}
	for i := r.files - 1; i >= 1; i-- {
		old := r.path()
		if i > 1 {
			old = fmt.Sprintf("%s.%d", r.path(), i-1)
		}
		if err := os.Rename(old, fmt.Sprintf("%s.%d", r.path(), i)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if r.files == 1 {
		if err := os.Remove(r.path()); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return r.open()
}

// prune enforces file-count retention even after a configuration reduction.
// Unknown files are untouched; unsafe or oversized retained segments fail closed.
func (r *Rolling) prune() error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		suffix, ok := strings.CutPrefix(e.Name(), "events.jsonl.")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 1 || strconv.Itoa(n) != suffix {
			continue
		}
		path := filepath.Join(r.dir, e.Name())
		f, err := localio.OpenPrivate(path, os.O_RDONLY)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		f.Close()
		if err != nil {
			return err
		}
		if n >= r.files {
			if err := os.Remove(path); err != nil {
				return err
			}
		} else if st.Size() > r.maxBytes {
			return errors.New("retained log exceeds rotate-bytes; archive it or restore the previous limit")
		}
	}
	return r.directory.Sync()
}
func (r *Rolling) checkSpace() error {
	if r.MinFreeBytes == 0 || time.Since(r.lastSpaceCheck) < time.Second {
		return nil
	}
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(r.directory.Fd()), &st); err != nil {
		return err
	}
	if st.Bavail*uint64(st.Bsize) < r.MinFreeBytes {
		return errors.New("storage free-space reserve reached")
	}
	r.lastSpaceCheck = time.Now()
	return nil
}
