package portal

import (
	"bytes"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

func TestOSPatchHistoryUsesObservedVersionsAndPersists(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC().Add(-time.Minute)
	old := Scan{ID: "old", ApplianceID: "edge-a", Artifact: "host:a", ArtifactType: "linux_host", ScannedAt: now, ReceivedAt: now,
		Inventory: []scanner.Package{{Name: "linux", Version: "6.1", Manager: "pacman", Target: "/var/lib/pacman/local/linux-6.1/desc"}, {Name: "app", Version: "1", Manager: "flatpak"}}}
	if _, err := s.ApplyScan(old); err != nil {
		t.Fatal(err)
	}
	updated := old
	updated.ID, updated.ScannedAt, updated.ReceivedAt = "new", now.Add(time.Second), now.Add(time.Second)
	updated.Inventory = []scanner.Package{{Name: "linux", Version: "6.2", Manager: "pacman", Target: "/var/lib/pacman/local/linux-6.2/desc"}, {Name: "app", Version: "2", Manager: "flatpak"}}
	if _, err := s.ApplyScan(updated); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"kind": {"os.package.changed"}, "appliance": {"edge-a"}}
	r, err := s.Search(q)
	if err != nil || r.Total != 1 {
		t.Fatal(r, err)
	}
	var change map[string]string
	json.Unmarshal(r.Items[0].Data, &change)
	if change["before"] != "6.1" || change["after"] != "6.2" || change["manager"] != "pacman" {
		t.Fatal(change)
	}
	if changed, err := s.ApplyScan(updated); err != nil || changed {
		t.Fatal("duplicate scan changed history", err)
	}
	old.ID = "late"
	if _, err := s.ApplyScan(old); err != ErrOlderScan {
		t.Fatal("older report accepted", err)
	}
	container := updated
	container.ArtifactType = "docker_container"
	if len(patchChanges(old, container)) != 0 {
		t.Fatal("container recorded as host patch")
	}
	duplicate := updated
	duplicate.Inventory = append(append([]scanner.Package(nil), updated.Inventory...), updated.Inventory[0])
	if len(patchChanges(old, duplicate)) != 0 {
		t.Fatal("ambiguous multi-version package recorded")
	}
	dir := s.dir
	s.Close()
	s, err = OpenStore(dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err = s.Search(q)
	if err != nil || r.Total != 1 {
		t.Fatal("patch history did not survive restart", err)
	}
}
