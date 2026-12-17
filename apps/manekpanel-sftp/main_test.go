package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateSFTPRootAndJailedFS(t *testing.T) {
	for _, bad := range []string{"", "/etc", "/var/www_evil", "/var/www/../etc"} {
		if _, err := validateSFTPRoot(bad); err == nil {
			t.Fatalf("expected validateSFTPRoot(%q) to fail", bad)
		}
	}
	for _, ok := range []string{"/var/www", "/var/www/acme.test", "/var/www/acme.test/public"} {
		if _, err := validateSFTPRoot(ok); err != nil {
			t.Fatalf("expected validateSFTPRoot(%q) to pass, got %v", ok, err)
		}
	}

	base := t.TempDir()
	jailDir := filepath.Join(base, "tenant-www")
	outsideDir := filepath.Join(base, "outside-secret")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(jailDir, "escape-link")); err != nil {
		t.Fatal(err)
	}

	j := &jailedFS{root: jailDir}
	validPath, err := j.resolve("/public/index.html")
	if err != nil {
		t.Fatalf("expected /public/index.html inside jail to resolve without error: %v", err)
	}
	if filepath.Dir(validPath) != filepath.Join(jailDir, "public") {
		t.Fatalf("unexpected resolved path %q", validPath)
	}

	if _, err := j.resolve("/escape-link/secret.txt"); err == nil {
		t.Fatal("expected symlink escape outside home_dir to be blocked")
	}
	if _, err := j.resolve("/escape-link"); err == nil {
		t.Fatal("expected symlink root target outside home_dir to be blocked")
	}
}
