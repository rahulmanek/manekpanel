package main

import (
	"testing"
)

func TestBackupRepoAndCapsuleValidation(t *testing.T) {
	if err := validateBackupRepo("/var/backups/manekpanel"); err != nil {
		t.Fatalf("expected /var/backups/manekpanel valid, got %v", err)
	}
	if err := validateBackupRepo("/etc/passwd"); err == nil {
		t.Fatal("expected /etc/passwd repo rejected")
	}
	if err := validateBackupRepo("s3:https://acct.r2.cloudflarestorage.com/manek"); err != nil {
		t.Fatalf("expected R2 S3 repo valid, got %v", err)
	}
	if err := validateBackupRepo("-evil-flag"); err == nil {
		t.Fatal("expected flag injection rejected")
	}

	if _, err := validateCapsuleFilePath("/var/backups/manekpanel/site.mpbak"); err != nil {
		t.Fatalf("expected .mpbak under /var/backups valid: %v", err)
	}
	if _, err := validateCapsuleFilePath(backupExportsDir + "/full.mpbak"); err != nil {
		t.Fatalf("expected .mpbak under exports dir valid: %v", err)
	}
	if _, err := validateCapsuleFilePath("/etc/evil.mpbak"); err == nil {
		t.Fatal("expected /etc/evil.mpbak rejected")
	}
	if _, err := validateCapsuleFilePath("/var/backups/noext.tar.gz"); err == nil {
		t.Fatal("expected non-.mpbak rejected")
	}
}

func TestNormalizeBackupScopeAndResourceLimits(t *testing.T) {
	for _, s := range []string{"", "full", "mail", "websites", "website", "databases"} {
		if got := normalizeBackupScope(s); got == "" {
			t.Fatalf("expected valid scope %q", s)
		}
	}
	if got := normalizeBackupScope("evil;rm"); got != "" {
		t.Fatalf("expected invalid scope rejected, got %q", got)
	}

	goLim, hi, max := buildResourceLimits(1500)
	if goLim < 384 || hi < goLim || max <= hi || max > 1500 {
		t.Fatalf("unexpected 1500MB limits: go=%d high=%d max=%d", goLim, hi, max)
	}
}

func TestMutableRocksDBFileClassification(t *testing.T) {
	if !isMutableRocksDBFile("CURRENT") || !isMutableRocksDBFile("MANIFEST-000123") || !isMutableRocksDBFile("000012.log") {
		t.Fatal("expected WAL/MANIFEST/CURRENT classified mutable")
	}
	if isMutableRocksDBFile("000045.sst") || isMutableRocksDBFile("abc123.blob") {
		t.Fatal("expected SST/blob classified immutable for zero-copy hardlink")
	}
}
