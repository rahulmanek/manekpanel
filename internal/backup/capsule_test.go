package backup

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestCapsuleRoundTripEncryptedAndPlain(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "www", "example.com"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "www", "example.com", "index.html"), []byte("<h1>Hello ManekPanel</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Big payload spanning multiple 64KB AEAD chunks cleanly.
	bigPayload := bytes.Repeat([]byte("MANEKPANEL-CHUNK-DATA-"), 8000)
	if err := os.WriteFile(filepath.Join(srcDir, "pg_dump.bin"), bigPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := Manifest{
		CreatedAt:         time.Unix(1797500000, 0).UTC(),
		ManekPanelVersion: "1.0.0",
		PanelHostname:     "post.example.com",
		PanelBrandName:    "ManekPanel",
		Scope:             "full",
		PostgresDBs:       []string{"manekpanel"},
		MariaDBs:          []string{"app_db"},
		Components: map[string]ComponentInfo{
			"postgres": {OK: true, Bytes: int64(len(bigPayload)), Items: 1},
			"www":      {OK: true, Bytes: 25, Items: 1},
		},
		Secrets: &SecretEnvelope{MasterKeyHex: "00112233"},
	}

	// 1. Encrypted round-trip.
	var encBuf bytes.Buffer
	written, err := WriteCapsule(&encBuf, srcDir, manifest, "StrongPassphrase!2026")
	if err != nil || written <= 0 {
		t.Fatalf("WriteCapsule encrypted failed: n=%d err=%v", written, err)
	}

	// Wrong passphrase must fail cleanly.
	if _, err := ReadCapsule(bytes.NewReader(encBuf.Bytes()), t.TempDir(), "WrongPass"); err == nil {
		t.Fatal("expected wrong passphrase to fail AEAD verification")
	}

	// Truncated encrypted stream must fail cleanly.
	if _, err := ReadCapsule(bytes.NewReader(encBuf.Bytes()[:len(encBuf.Bytes())-10]), t.TempDir(), "StrongPassphrase!2026"); err == nil {
		t.Fatal("expected truncated encrypted capsule to fail")
	}

	outDir := t.TempDir()
	gotM, err := ReadCapsule(bytes.NewReader(encBuf.Bytes()), outDir, "StrongPassphrase!2026")
	if err != nil {
		t.Fatalf("ReadCapsule encrypted failed: %v", err)
	}
	if gotM.PanelHostname != "post.example.com" || gotM.Secrets == nil || gotM.Secrets.MasterKeyHex != "00112233" {
		t.Fatalf("manifest mismatch: %+v", gotM)
	}
	gotBig, err := os.ReadFile(filepath.Join(outDir, "pg_dump.bin"))
	if err != nil || !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("big payload mismatch (len=%d err=%v)", len(gotBig), err)
	}

	// 2. Unencrypted round-trip.
	var plainBuf bytes.Buffer
	if _, err := WriteCapsule(&plainBuf, srcDir, manifest, ""); err != nil {
		t.Fatalf("WriteCapsule plain failed: %v", err)
	}
	plainOut := t.TempDir()
	if _, err := ReadCapsule(bytes.NewReader(plainBuf.Bytes()), plainOut, ""); err != nil {
		t.Fatalf("ReadCapsule plain failed: %v", err)
	}
}

func TestCapsuleRejectsPathTraversal(t *testing.T) {
	var raw bytes.Buffer
	raw.WriteString(magicPlain)
	zw, _ := zstd.NewWriter(&raw)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "../etc/passwd", Mode: 0o644, Size: 4})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	_ = zw.Close()

	if _, err := ReadCapsule(&raw, t.TempDir(), ""); err == nil || !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("expected path traversal rejection, got %v", err)
	}
}

func TestSanitizeExcludeGlobsAndDiskHeadroom(t *testing.T) {
	if _, err := SanitizeExcludeGlobs("--option=evil"); err == nil {
		t.Fatal("expected flag injection exclude glob to fail")
	}
	globs, err := SanitizeExcludeGlobs("*.tmp, **/cache/**\n**/*.bak")
	if err != nil || len(globs) != 3 {
		t.Fatalf("unexpected exclude globs result: %v err=%v", globs, err)
	}
	if _, err := CheckDiskHeadroom([]string{t.TempDir()}, 1024, 0.01); err != nil {
		t.Fatalf("expected CheckDiskHeadroom to pass for tiny threshold: %v", err)
	}
}
