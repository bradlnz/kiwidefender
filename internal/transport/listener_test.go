package transport

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixLockAndCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "ingest.sock")
	l, err := ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := ListenUnix(path); err == nil {
		other.Close()
		t.Fatal("second listener allowed")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0660 {
		t.Fatal(info.Mode())
	}
	l.Close()
	// Simulate a process exit which left a socket inode but no held lock.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	l, err = ListenUnix(path)
	if err != nil {
		t.Fatal("stale socket recovery", err)
	}
	l.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("socket not removed")
	}
}
func TestUnixRefusesUnsafeOrLivePaths(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "ingest.sock")
	os.WriteFile(path, []byte("do not delete"), 0600)
	if l, err := ListenUnix(path); err == nil {
		l.Close()
		t.Fatal("regular file removed")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "do not delete" {
		t.Fatal("file changed")
	}
	os.Remove(path)
	raw, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if l, err := ListenUnix(path); err == nil {
		l.Close()
		t.Fatal("live noncooperating listener stolen")
	}
}
func TestLimitCloseUnblocksAccept(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 1)
	l := Limit(raw, slots)
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := l.Accept(); result <- err }()
	l.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Accept leaked after Close")
	}
	accepted.Close()
	accepted.Close()
	if len(slots) != 0 {
		t.Fatal("connection slot leaked")
	}
}
