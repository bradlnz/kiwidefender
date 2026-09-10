package procfs

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecutableFingerprintTracksReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "binary")
	if err := os.WriteFile(target, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	r := &Reader{}
	first := r.executable(dir)
	if first.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("first"))) || first.Coverage != "binary_only" {
		t.Fatalf("%+v", first)
	}
	if again := r.executable(dir); *again != *first || len(r.codeCache) != 1 {
		t.Fatal("cache mismatch")
	}
	if err := os.WriteFile(target, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if next := r.executable(dir); next.SHA256 == first.SHA256 || next.SHA256 == "" {
		t.Fatal("stale executable identity", next)
	}
	if missing := r.executable(t.TempDir()); missing.Coverage != "unavailable" || missing.SHA256 != "" {
		t.Fatal("invented metadata")
	}
	self := r.executable(filepath.Join("/proc", fmt.Sprint(os.Getpid())))
	if len(self.SHA256) != 64 || !strings.HasPrefix(self.GoVersion, "go") || self.Coverage != "go_build_metadata" {
		t.Fatalf("live Go metadata: %+v", self)
	}
}
