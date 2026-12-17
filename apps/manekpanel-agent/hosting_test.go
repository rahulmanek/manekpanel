package main

import (
	"archive/zip"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
)

func TestSafeWebPathJail(t *testing.T) {
	root := t.TempDir()

	okPath, err := safeWebPath(root, "site.com/index.html")
	if err != nil {
		t.Fatalf("expected valid path, got %v", err)
	}
	if okPath != filepath.Join(root, "site.com", "index.html") {
		t.Fatalf("unexpected resolved path %q", okPath)
	}

	if _, err := safeWebPath(root, "../../etc/passwd"); err == nil {
		t.Fatal("expected traversal ../etc/passwd to be rejected")
	}

	if err := fsDelete(root, "/"); err == nil {
		t.Fatal("expected deleting web root to be rejected")
	}

	if err := fsWrite(root, "demo/hello.txt", []byte("world")); err != nil {
		t.Fatalf("fsWrite: %v", err)
	}
	got, err := fsRead(root, "demo/hello.txt")
	if err != nil || string(got) != "world" {
		t.Fatalf("fsRead got %q err=%v", got, err)
	}
	if err := fsZip(root, "demo", "demo.zip"); err != nil {
		t.Fatalf("fsZip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "demo.zip")); err != nil {
		t.Fatalf("expected demo.zip: %v", err)
	}
}

func TestRenderStalwartFail2banFiles(t *testing.T) {
	f, j, err := RenderStalwartFail2banFiles(rpc.Fail2banConfigParams{
		MaxRetry:    7,
		FindTimeSec: 900,
		BanTimeSec:  1800,
	})
	if err != nil {
		t.Fatalf("RenderStalwartFail2banFiles: %v", err)
	}
	if !strings.Contains(f, "auth\\.failed") || !strings.Contains(j, "maxretry = 7") || !strings.Contains(j, "bantime = 1800") {
		t.Fatalf("unexpected fail2ban files:\n%s\n%s", f, j)
	}
	if _, _, err := RenderStalwartFail2banFiles(rpc.Fail2banConfigParams{MaxRetry: 1, FindTimeSec: 600, BanTimeSec: 3600}); err == nil {
		t.Fatal("expected invalid max_retry error")
	}
}

func TestRemoveSafeDocRoot(t *testing.T) {
	webRoot := t.TempDir()
	siteDir := filepath.Join(webRoot, "acme.test", "public")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_ = os.WriteFile(filepath.Join(siteDir, "index.php"), []byte("ok"), 0o644)

	if err := removeSafeDocRoot(webRoot, webRoot); err == nil {
		t.Fatal("expected refusal when doc_root equals webRoot")
	}
	if err := removeSafeDocRoot(webRoot, "/etc"); err == nil {
		t.Fatal("expected refusal outside webRoot")
	}
	if err := removeSafeDocRoot(webRoot, siteDir); err != nil {
		t.Fatalf("removeSafeDocRoot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(webRoot, "acme.test")); !os.IsNotExist(err) {
		t.Fatalf("expected empty parent domain folder to be removed")
	}
}

func TestSecurityGuardsAgentOpsAndHosting(t *testing.T) {
	// 1. DB identifier validation rejects SQL/shell injection & reserved system DBs/roles.
	for _, bad := range []string{"postgres", "root", "mysql", "information_schema", "pg_catalog", "foo; DROP TABLE x", "123start"} {
		if err := validateDBIdentifier(bad); err == nil {
			t.Fatalf("expected validateDBIdentifier(%q) to fail", bad)
		}
	}
	if err := validateDBIdentifier("app_db_1"); err != nil {
		t.Fatalf("expected valid identifier app_db_1, got %v", err)
	}

	// 2. Zip Slip & symlink rejection in fsUnzip.
	root := t.TempDir()
	evilZip := filepath.Join(root, "evil-sym.zip")
	f, err := os.Create(evilZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	hdr := &zip.FileHeader{Name: "pwn"}
	hdr.SetMode(fs.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	_ = f.Close()
	if err := fsUnzip(root, "evil-sym.zip", "out"); err == nil {
		t.Fatal("expected fsUnzip to reject symlink inside archive")
	}

	// 3. Fail2ban jail includes HTTP listener + ports 80,443, and unban rejects injection inputs.
	fConf, jConf, err := RenderStalwartFail2banFiles(rpc.Fail2banConfigParams{MaxRetry: 5, FindTimeSec: 600, BanTimeSec: 3600})
	if err != nil {
		t.Fatalf("RenderStalwartFail2banFiles: %v", err)
	}
	if !strings.Contains(fConf, "http") || !strings.Contains(jConf, "80,443") {
		t.Fatalf("fail2ban files must guard webmail HTTP auth too:\n%s\n%s", fConf, jConf)
	}
	if err := fail2banUnban("stalwart;id", "1.2.3.4"); err == nil {
		t.Fatal("expected malformed jail name to fail")
	}
	if err := fail2banUnban("stalwart", "1.2.3.4 && rm -rf /"); err == nil {
		t.Fatal("expected non-IP string to fail fail2banUnban")
	}
	if got := queryFail2banJailIPs(context.Background(), "-bad"); len(got) != 0 {
		t.Fatalf("expected invalid jail query to return nil, got %v", got)
	}

	// 4. Cron validator blocks env vars, newlines, and invalid schedules/users.
	if err := validateCronContent("0 2 * * * root /usr/local/bin/backup\n"); err != nil {
		t.Fatalf("expected valid cron line to pass: %v", err)
	}
	for _, bad := range []string{
		"BASH_ENV=/tmp/evil.sh\n0 * * * * root /bin/true\n",
		"0 2 * * * -root /bin/true\n",
		"* * * root /bin/true\n",
	} {
		if err := validateCronContent(bad); err == nil {
			t.Fatalf("expected bad cron content to be rejected: %q", bad)
		}
	}

	// 5. Restic repo & include paths reject option injection & out-of-scope paths.
	if err := validateBackupRepo("-r"); err == nil {
		t.Fatal("expected leading dash restic repo to fail")
	}
	if err := validateBackupRepo("/etc/shadow"); err == nil {
		t.Fatal("expected local backup repo outside /var/backups to fail")
	}
	if err := validateBackupRepo("s3:https://s3.example.com/mybucket"); err != nil {
		t.Fatalf("expected s3:https repo to succeed: %v", err)
	}
	if _, err := validateBackupIncludePaths([]string{"/etc/shadow"}); err == nil {
		t.Fatal("expected /etc/shadow include path to be rejected")
	}
	if _, err := validateBackupIncludePaths([]string{"/var/www/site"}); err != nil {
		t.Fatalf("expected /var/www/site to be allowed: %v", err)
	}

	// 6. PTY single-use ticket cannot be replayed.
	tok, err := issuePTYTicket()
	if err != nil || tok == "" {
		t.Fatalf("issuePTYTicket failed: %v", err)
	}
	if !consumePTYTicket(tok) {
		t.Fatal("expected valid PTY ticket to be consumed once")
	}
	if consumePTYTicket(tok) {
		t.Fatal("expected PTY ticket replay to fail")
	}
	if consumePTYTicket("invalid") || consumePTYTicket("") {
		t.Fatal("expected arbitrary PTY token to fail")
	}
}

func TestListPHPRuntimesIn(t *testing.T) {
	etcDir := filepath.Join(t.TempDir(), "php")
	runDir := filepath.Join(t.TempDir(), "runphp")
	for _, ver := range []string{"8.2", "8.4"} {
		if err := os.MkdirAll(filepath.Join(etcDir, ver, "fpm"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(etcDir, ver, "fpm", "php-fpm.conf"), []byte("[global]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(etcDir, "cli-only", "cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "php8.4-fpm.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	got := listPHPRuntimesIn(etcDir, runDir)
	if len(got) != 2 {
		t.Fatalf("expected 2 discovered PHP-FPM runtimes, got %d (%+v)", len(got), got)
	}
	if got[0].Version != "8.4" || !got[0].Active {
		t.Fatalf("expected active 8.4 sorted first, got %+v", got[0])
	}
	if got[1].Version != "8.2" || got[1].Active {
		t.Fatalf("expected inactive 8.2 sorted second, got %+v", got[1])
	}
}
