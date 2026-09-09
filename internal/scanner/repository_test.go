package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryUnreadablePathsKeepReadableEvidence(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission denial requires an unprivileged process")
	}
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"Dockerfile": 0600, "private.txt": 0000} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("FROM scratch\nUSER root\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	private := filepath.Join(dir, "private-directory")
	if err := os.Mkdir(private, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(private, 0700) })
	_, findings, warnings, _, err := Repository(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Advisory != "KDF-CODE-002" {
		t.Fatalf("lost readable evidence: %+v", findings)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "Skipped unreadable path: private-directory") || !strings.Contains(joined, "Skipped unreadable file: private.txt") {
		t.Fatal(warnings)
	}
}

func TestRepositoryReadOnlyInventoryAndAudit(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":            "module example.test/app\n\ngo 1.25\nrequire example.test/old v1.0.0\nreplace example.test/old => example.test/new v1.2.0\n",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"main","version":"1"},"node_modules/example":{"version":"1.2.3"}}}`,
		"requirements.txt":  "Example_Pkg==1.0.0\nunpinned>=1\n",
		"Dockerfile":        "FROM example:latest\nUSER root\n",
		"key.pem":           "-----BEGIN PRIVATE KEY-----\nnever-export-secret\n-----END PRIVATE KEY-----\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.pem")
	os.WriteFile(outside, []byte(files["key.pem"]), 0600)
	if err := os.Symlink(outside, filepath.Join(dir, "escape.pem")); err != nil {
		t.Fatal(err)
	}
	packages, audits, warnings, _, err := Repository(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != 3 || len(audits) != 3 || len(warnings) == 0 {
		t.Fatalf("packages=%v audits=%v warnings=%v", packages, audits, warnings)
	}
	if packages[0].Name != "example.test/new" || packages[0].Version != "v1.2.0" {
		t.Fatal("replacement ignored", packages)
	}
	for _, finding := range audits {
		if strings.Contains(finding.Title, "never-export-secret") || strings.Contains(finding.Target, "escape") {
			t.Fatal("secret/symlink leaked")
		}
	}
	for name, content := range files {
		actual, _ := os.ReadFile(filepath.Join(dir, name))
		if string(actual) != content {
			t.Fatal("repository modified", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, _, err := Repository(ctx, dir); err == nil {
		t.Fatal("cancel ignored")
	}
}
