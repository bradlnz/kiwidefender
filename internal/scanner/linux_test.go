package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxPackageInventories(t *testing.T) {
	debian := []byte("ID=debian\nVERSION_ID=12\n")
	if ecosystem, err := linuxEcosystem(debian); err != nil || ecosystem != "Debian:12" {
		t.Fatal(ecosystem, err)
	}
	dpkg := []byte("Package: binary\nStatus: install ok installed\nSource: source (1.2-3)\nVersion: 1.2-3+b1\n\nPackage: removed\nStatus: deinstall ok config-files\nVersion: 1\n")
	packages := parseDPKG(dpkg, "Debian:12")
	if len(packages) != 1 || packages[0].Name != "binary" || packages[0].SourceName != "source" || packages[0].SourceVersion != "1.2-3" {
		t.Fatal(packages)
	}
	alpine := []byte("P:binary\nV:1.2-r0\no:source\n\nP:source\nV:1.2-r0\n")
	packages = parseAPK(alpine, "Alpine:v3.20")
	if len(packages) != 2 || packages[0].SourceName != "source" || packages[0].Version != "1.2-r0" {
		t.Fatal(packages)
	}
}

func TestUnsupportedLinuxIsExplicit(t *testing.T) {
	if _, err := linuxEcosystem([]byte("ID=arch\n")); err == nil {
		t.Fatal("unsupported distribution accepted")
	}
}

func TestPackageManagerDetectionAcrossLinux(t *testing.T) {
	for _, tc := range []struct{ manager, path, body, name, version string }{
		{"dpkg", "var/lib/dpkg/status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0-1\n", "openssl", "3.0-1"},
		{"apk", "lib/apk/db/installed", "P:openssl\nV:3.0-r0\no:openssl\n", "openssl", "3.0-r0"},
		{"pacman", "var/lib/pacman/local/openssl-3.0/desc", "%NAME%\nopenssl\n\n%VERSION%\n3.0-1\n\n%ARCH%\nx86_64\n", "openssl", "3.0-1"},
		{"portage", "var/db/pkg/dev-libs/openssl-3.0/PF", "openssl-3.0\n", "dev-libs/openssl", "3.0"},
		{"slackware", "var/log/packages/openssl-3.0-x86_64-1", "PACKAGE NAME: openssl\n", "openssl", "3.0-1"},
		{"opkg", "usr/lib/opkg/status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0-1\n", "openssl", "3.0-1"},
		{"pkgsrc", "var/db/pkg/openssl-3.0/+CONTENTS", "@name openssl-3.0\n", "openssl", "3.0"},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, tc.path)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			_, pkgs, _, err := Linux(root)
			if err != nil || len(pkgs) != 1 || pkgs[0].Manager != tc.manager || pkgs[0].Name != tc.name || pkgs[0].Version != tc.version {
				t.Fatalf("%+v %v", pkgs, err)
			}
		})
	}
	for _, tc := range []struct {
		manager, input string
		count          int
	}{
		{"rpm", "openssl\t1:3.0-2.el9\tx86_64\n", 1}, {"xbps", "ii openssl-3.0_1 OpenSSL libraries\n", 1},
		{"nix", `{"path":{"name":"hello-2.12"}}`, 1}, {"guix", "hello\t2.12\tout\t/store/hello\n", 1},
		{"flatpak", "org.example.App\t1.2\tx86_64\n", 1}, {"snap", "Name Version Rev Tracking Publisher Notes\nhello 1.0 1 stable example -\n", 1},
	} {
		pkgs, err := parseQuery(tc.manager, []byte(tc.input), "test")
		if err != nil || len(pkgs) != tc.count {
			t.Fatalf("%s: %+v %v", tc.manager, pkgs, err)
		}
	}
}

func TestInventoryCannotEscapeAlternateRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Linux(root); err == nil {
		t.Fatal("outside-root inventory read accepted")
	}
}

func TestRelativeRootAndOversizedMetadata(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "var/lib/dpkg/status")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(cwd, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example", strings.Repeat("x", 257)} {
		if err := os.WriteFile(path, []byte("Package: "+name+"\nStatus: install ok installed\nVersion: 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, packages, _, err := Linux(relative)
		if len(name) > 256 {
			if err == nil {
				t.Fatal("oversized metadata silently discarded")
			}
			continue
		}
		if err != nil || len(packages) != 1 {
			t.Fatal(packages, err)
		}
	}
}

func TestMalformedPackageDoesNotEraseValidInventory(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{"valid": "%NAME%\nvalid\n\n%VERSION%\n1\n", "damaged": ""} {
		dir := filepath.Join(root, "var/lib/pacman/local", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "desc"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, packages, warnings, err := Linux(root)
	if err != nil || len(packages) != 1 || len(warnings) != 1 || !strings.Contains(warnings[0], "damaged/desc") {
		t.Fatal(packages, warnings, err)
	}
}
