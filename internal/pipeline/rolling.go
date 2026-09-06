package pipeline

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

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
}

func NewRolling(dir string, maxBytes int64, files int) (*Rolling, error) {
	if maxBytes < 1024*1024 || files < 1 || files > 100 {
		return nil, errors.New("rotation needs >= 1 MiB and 1..100 files")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("data directory must be a real directory with mode 0700")
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	st, err := lock.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		lock.Close()
		return nil, errors.New("storage lock must be a private regular file")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("data directory is already in use")
	}
	r := &Rolling{dir: dir, maxBytes: maxBytes, files: files, lock: lock}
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
	f, err := os.OpenFile(r.path(), os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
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
