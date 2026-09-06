package localio

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPrivateTokenAndUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	token := strings.Repeat("a", 64)
	if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := Token(path); err != nil || got != token {
		t.Fatal(got, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(path); err == nil {
		t.Fatal("hardlink accepted")
	}
	os.Remove(link)
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(link); err == nil {
		t.Fatal("symlink accepted")
	}
	os.Chmod(path, 0644)
	if _, err := Token(path); err == nil {
		t.Fatal("public token accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(fifo); err == nil {
		t.Fatal("FIFO accepted")
	}
}
func TestTokenBoundsAndDirectories(t *testing.T) {
	for _, value := range []string{"", "short", strings.Repeat("a", 257), strings.Repeat("a", 32) + " ", strings.Repeat("a", 32) + "\n"} {
		if ValidToken(value) {
			t.Fatal("unsafe token accepted")
		}
	}
	dir := t.TempDir()
	os.Chmod(dir, 0750)
	if err := CheckDir(dir, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(dir, true); err == nil {
		t.Fatal("nonprivate directory accepted")
	}
	os.Chmod(dir, 0770)
	if err := CheckDir(dir, false); err == nil {
		t.Fatal("group writable directory accepted")
	}
}
