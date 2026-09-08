package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestHostUpdatesAndParsing(t *testing.T) {
	packages := []Package{{Name: "linux", Version: "6.1", Manager: "pacman"}}
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	path := filepath.Join(bin, "checkupdates")
	for _, tc := range []struct {
		script, status string
		count          int
	}{
		{"printf 'linux 6.1 -> 6.2\\n'", "available", 1},
		{"exit 2", "available", 0},
		{"exit 1", "unavailable", 0},
		{"printf 'linux 6.0 -> 6.2\\n'", "unavailable", 0},
	} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		u := HostUpdates(context.Background(), "/", packages)
		if u.Status != tc.status || len(u.Packages) != tc.count {
			t.Fatalf("%s: %+v", tc.script, u)
		}
	}
	if u := HostUpdates(context.Background(), t.TempDir(), packages); u.Status != "unavailable" {
		t.Fatal(u)
	}
	apt := []Package{{Name: "libc6", Version: "2.36-1", Manager: "dpkg"}}
	u, err := parseUpdates("dpkg", []byte("Listing...\nlibc6/stable 2.36-2 amd64 [upgradable from: 2.36-1]\n"), apt)
	if err != nil || len(u) != 1 || u[0].Available != "2.36-2" {
		t.Fatal(u, err)
	}
	if _, err := parseUpdates("dpkg", []byte("unexpected output"), apt); err == nil {
		t.Fatal("accepted malformed output")
	}
}
