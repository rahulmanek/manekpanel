package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/backup"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

const (
	backupMetaStageDir    = "/var/lib/manekpanel/backup-stage"
	backupExportsDir      = "/var/lib/manekpanel/exports"
	stalwartDataDir       = "/var/lib/stalwart-mail/data"
	stalwartStageDir      = "/var/lib/stalwart-mail/.backup-stage"
	stalwartConfPath      = "/etc/stalwart-mail/config.json"
	minBackupFreeBytes    = 1536 * 1024 * 1024 // 1.5 GiB safety cushion
	minBackupFreePct      = 10.0               // at least 10% free blocks
	defaultResticPackMB   = "16"
	defaultMaxRepackQuota = "256M"
)

var (
	backupRunMu      sync.Mutex
	safeSnapshotIDRe = regexp.MustCompile(`^(?:latest|[a-fA-F0-9]{8,64})$`)
	phpSockVerRe     = regexp.MustCompile(`/run/php/php([0-9]+\.[0-9]+)-fpm\.sock`)
	systemMariaDBs   = map[string]bool{
		"information_schema": true,
		"performance_schema": true,
		"mysql":              true,
		"sys":                true,
	}
)

// recoverInterruptedBackupStage ensures Stalwart is healthy and temporary stages are cleared on agent startup.
func recoverInterruptedBackupStage() {
	if _, err := os.Stat(stalwartStageDir); err == nil {
		if exec.Command("systemctl", "is-active", "--quiet", "stalwart-mail").Run() != nil {
			log.Printf("recovering stalwart-mail after interrupted backup stage...")
			_ = exec.Command("systemctl", "start", "stalwart-mail").Run()
		}
		_ = os.RemoveAll(stalwartStageDir)
	}
	_ = os.RemoveAll(backupMetaStageDir)
}

func validateBackupRepo(repo string) error {
	repo = strings.TrimSpace(repo)
	if repo == "" || strings.HasPrefix(repo, "-") || strings.ContainsAny(repo, "\r\n\x00") {
		return fmt.Errorf("invalid backup repository %q", repo)
	}
	if strings.HasPrefix(repo, "s3:https://") || strings.HasPrefix(repo, "s3:http://") {
		if strings.ContainsAny(repo, " \t") {
			return fmt.Errorf("invalid s3 repository URI")
		}
		return nil
	}
	if strings.Contains(repo, ":") {
		return fmt.Errorf("unsupported restic repository scheme in %q (allowed: local /var/backups/ path or s3:https://...)", repo)
	}
	clean := filepath.Clean(repo)
	if clean != "/var/backups/manekpanel" && !strings.HasPrefix(clean, "/var/backups/") {
		return fmt.Errorf("local restic repository %q must reside inside /var/backups/", repo)
	}
	return nil
}

func validateBackupIncludePaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return []string{"/var/www", "/etc/manekpanel"}, nil
	}
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		if strings.HasPrefix(strings.TrimSpace(raw), "-") || strings.ContainsAny(raw, "\r\n\x00") {
			return nil, fmt.Errorf("invalid backup include path %q", raw)
		}
		clean := filepath.Clean(strings.TrimSpace(raw))
		allowed := false
		for _, root := range allowedBackupRoots {
			if clean == root || strings.HasPrefix(clean, root+"/") {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("backup path %q is not inside an allowed backup directory", raw)
		}
		out = append(out, clean)
	}
	return out, nil
}

func validateCapsuleFilePath(raw string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid capsule path %q", raw)
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".mpbak") {
		return "", fmt.Errorf("capsule filename must end with .mpbak")
	}
	for _, root := range []string{"/var/backups", backupExportsDir} {
		if strings.HasPrefix(clean, root+"/") {
			return clean, nil
		}
	}
	return "", fmt.Errorf("capsule path %q must live under /var/backups/ or %s/", raw, backupExportsDir)
}

func normalizeBackupScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "full":
		return "full"
	case "mail", "mail_domain", "websites", "website", "databases":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func readSystemMemTotalMB() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 2048
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 2048
}

// buildResourceLimits calculates safe Go/cgroup ceilings based on host RAM so live sites stay responsive.
func buildResourceLimits(memTotalMB uint64) (goMemLimitMB, memHighMB, memMaxMB uint64) {
	if memTotalMB < 1024 {
		memTotalMB = 1024
	}
	goMemLimitMB = memTotalMB * 35 / 100
	if goMemLimitMB < 384 {
		goMemLimitMB = 384
	}
	if goMemLimitMB > 2048 {
		goMemLimitMB = 2048
	}
	memHighMB = memTotalMB * 40 / 100
	if memHighMB < 512 {
		memHighMB = 512
	}
	memMaxMB = memTotalMB * 50 / 100
	if memMaxMB < 640 {
		memMaxMB = 640
	}
	return goMemLimitMB, memHighMB, memMaxMB
}

// runCagedCommand executes heavy backup/dump workloads inside a systemd cgroup slice (Nice/IO/CPU/RAM capped).
func runCagedCommand(ctx context.Context, extraEnv []string, bin string, args ...string) ([]byte, error) {
	goMemMB, memHighMB, memMaxMB := buildResourceLimits(readSystemMemTotalMB())
	env := append(os.Environ(), extraEnv...)
	env = append(env,
		fmt.Sprintf("GOMEMLIMIT=%dMiB", goMemMB),
		"GOGC=20",
		"GOMAXPROCS=1",
	)

	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		if _, stErr := os.Stat("/run/systemd/system"); stErr == nil {
			if _, srErr := exec.LookPath("systemd-run"); srErr == nil {
				unitArgs := []string{
					"--scope", "--quiet",
					"-p", "Nice=15",
					"-p", "IOWeight=10",
					"-p", "CPUQuota=40%",
					"-p", fmt.Sprintf("MemoryHigh=%dM", memHighMB),
					"-p", fmt.Sprintf("MemoryMax=%dM", memMaxMB),
					"--", bin,
				}
				unitArgs = append(unitArgs, args...)
				cmd = exec.CommandContext(ctx, "systemd-run", unitArgs...)
			}
		}
	}
	if cmd == nil {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

func buildResticEnv(repo, repoPassword string, extra map[string]string) []string {
	env := []string{
		"RESTIC_REPOSITORY=" + strings.TrimSpace(repo),
		"RESTIC_PASSWORD=" + repoPassword,
	}
	for k, v := range extra {
		if !allowedResticEnv[k] || strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}

func clearStaleResticLock(ctx context.Context, env []string) {
	out, err := runCagedCommand(ctx, env, "restic", "locks", "--no-lock", "--json")
	if err != nil {
		return
	}
	var lockIDs []string
	// Restic emits JSON array or newline-delimited lock IDs depending on version; only unlock if lock age > 2h.
	var arr []string
	if json.Unmarshal(out, &arr) == nil {
		lockIDs = arr
	}
	if len(lockIDs) == 0 {
		return
	}
	cutoff := time.Now().Add(-2 * time.Hour)
	for _, lid := range lockIDs {
		catOut, cErr := runCagedCommand(ctx, env, "restic", "cat", "--no-lock", "lock", lid)
		if cErr != nil {
			continue
		}
		var lockMeta struct {
			Time     time.Time `json:"time"`
			Hostname string    `json:"hostname"`
		}
		if json.Unmarshal(catOut, &lockMeta) == nil && !lockMeta.Time.IsZero() && lockMeta.Time.Before(cutoff) {
			_, _ = runCagedCommand(ctx, env, "restic", "unlock")
			return
		}
	}
}

func getDiskSpaceStatus() rpc.DiskSpaceResult {
	mounts, _ := backup.MeasureDiskMounts(
		[]string{"/", "/var/www", stalwartDataDir, "/var/backups/manekpanel"},
		minBackupFreeBytes,
		minBackupFreePct,
	)
	return rpc.DiskSpaceResult{Mounts: mounts}
}

// runResticBackup executes a full-stack resource-capped Restic backup (PG + MariaDB + Stalwart + Websites + Configs).
func runResticBackup(p rpc.BackupRunParams) (*rpc.BackupRunResult, error) {
	if p.Repository == "" || p.RepoPassword == "" {
		return nil, fmt.Errorf("repository and repo_password are required")
	}
	if err := validateBackupRepo(p.Repository); err != nil {
		return nil, err
	}
	userExcludes, err := backup.SanitizeExcludeGlobs(p.ExcludeGlobs)
	if err != nil {
		return nil, err
	}

	backupRunMu.Lock()
	defer backupRunMu.Unlock()

	if _, err := backup.CheckDiskHeadroom([]string{"/", "/var/www", stalwartDataDir, p.Repository}, minBackupFreeBytes, minBackupFreePct); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	var logLines []string
	defer func() {
		_ = os.RemoveAll(backupMetaStageDir)
		_ = os.RemoveAll(stalwartStageDir)
	}()

	manifest, includePaths, err := prepareFullStage(ctx, "full", "", p.PanelHostname, p.PanelBrand, p.PanelVersion, &logLines)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll("/var/backups/manekpanel", 0o700); err != nil {
		return nil, err
	}
	env := buildResticEnv(p.Repository, p.RepoPassword, p.Env)

	if _, err := runCagedCommand(ctx, env, "restic", "snapshots", "--no-lock"); err != nil {
		initOut, iErr := runCagedCommand(ctx, env, "restic", "init")
		if iErr != nil {
			logLines = append(logLines, fmt.Sprintf("[WARN] restic init: %s", strings.TrimSpace(string(initOut))))
		}
	}
	clearStaleResticLock(ctx, env)

	args := []string{"backup", "--json", "--pack-size", defaultResticPackMB}
	for _, g := range append(append([]string{}, backup.DefaultExcludeGlobs...), userExcludes...) {
		args = append(args, "--exclude", g)
	}
	args = append(args, "--tag", "manekpanel", "--tag", "full", "--")
	args = append(args, includePaths...)

	outBytes, bErr := runCagedCommand(ctx, env, "restic", args...)
	if bErr != nil {
		return nil, fmt.Errorf("restic backup failed: %v (%s)", bErr, strings.TrimSpace(string(outBytes)))
	}
	logLines = append(logLines, strings.TrimSpace(string(outBytes)))

	if !p.SkipPrune && p.RetentionDays > 0 {
		pruneOut, pErr := runCagedCommand(ctx, env, "restic", "forget",
			"--keep-within", fmt.Sprintf("%dd", p.RetentionDays),
			"--prune", "--max-repack-size", defaultMaxRepackQuota)
		if pErr != nil {
			logLines = append(logLines, fmt.Sprintf("[WARN] restic prune skipped/failed: %s", strings.TrimSpace(string(pruneOut))))
		} else {
			logLines = append(logLines, "[OK] Retention prune completed safely")
		}
	}

	res := &rpc.BackupRunResult{
		Output:   strings.Join(logLines, "\n"),
		Manifest: manifest,
	}
	for _, line := range strings.Split(string(outBytes), "\n") {
		var summary struct {
			MessageType         string `json:"message_type"`
			SnapshotID          string `json:"snapshot_id"`
			TotalBytesProcessed int64  `json:"total_bytes_processed"`
		}
		if json.Unmarshal([]byte(line), &summary) == nil && summary.MessageType == "summary" {
			res.SnapshotID = summary.SnapshotID
			res.SizeBytes = summary.TotalBytesProcessed
		}
	}
	return res, nil
}

func prepareFullStage(ctx context.Context, scope, domainFilter, host, brand, ver string, logs *[]string) (*backup.Manifest, []string, error) {
	_ = os.RemoveAll(backupMetaStageDir)
	_ = os.RemoveAll(stalwartStageDir)
	if err := os.MkdirAll(backupMetaStageDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create backup stage dir: %w", err)
	}

	m := &backup.Manifest{
		FormatVersion:     "1",
		CreatedAt:         time.Now().UTC(),
		ManekPanelVersion: ver,
		PanelHostname:     host,
		PanelBrandName:    brand,
		Scope:             scope,
		Components:        map[string]backup.ComponentInfo{},
	}

	// Capture host cryptographic secrets into stage dir (protected 0600 inside encrypted Restic/capsule).
	agentCfg := config.LoadFromEnvFile("/etc/manekpanel/manekpanel.env")
	if agentCfg.MasterKeyHex != "" || agentCfg.HookBearerSecret != "" {
		sec := &backup.SecretEnvelope{
			MasterKeyHex:     agentCfg.MasterKeyHex,
			HookSecret:       agentCfg.HookBearerSecret,
			StalwartAdminKey: agentCfg.StalwartAdminKey,
		}
		m.Secrets = sec
		secBytes, _ := json.MarshalIndent(sec, "", "  ")
		_ = os.WriteFile(filepath.Join(backupMetaStageDir, "secrets.json"), secBytes, 0o600)
	}

	// Gather metadata for Websites & Mail Domains cleanly from PostgreSQL if reachable.
	m.Websites, m.MailDomains = queryPanelInventoryMetadata(ctx)

	var includePaths []string
	includePaths = append(includePaths, backupMetaStageDir)

	// 1. PostgreSQL + MariaDB dumps.
	if scope == "full" || scope == "databases" || scope == "mail" || scope == "mail_domain" || scope == "websites" || scope == "website" {
		pgBytes, pgDBs, pgErr := dumpPostgresAll(ctx, filepath.Join(backupMetaStageDir, "pg"))
		if pgErr != nil {
			return nil, nil, fmt.Errorf("postgresql backup failed: %w", pgErr)
		}
		m.PostgresDBs = pgDBs
		m.Components["postgres"] = backup.ComponentInfo{OK: true, Bytes: pgBytes, Items: len(pgDBs)}
		*logs = append(*logs, fmt.Sprintf("[OK] PostgreSQL dumped (%d DBs, %d KB)", len(pgDBs), pgBytes/1024))

		mariaBytes, mariaDBs, mErr := dumpMariaDBAll(ctx, filepath.Join(backupMetaStageDir, "mariadb"))
		if mErr != nil {
			return nil, nil, fmt.Errorf("mariadb backup failed: %w", mErr)
		}
		m.MariaDBs = mariaDBs
		m.Components["mariadb"] = backup.ComponentInfo{OK: true, Bytes: mariaBytes, Items: len(mariaDBs)}
		*logs = append(*logs, fmt.Sprintf("[OK] MariaDB dumped (%d DBs, %d KB)", len(mariaDBs), mariaBytes/1024))
	}

	// 2. Stalwart Mail consistent same-mount hardlink freeze (~2-5 seconds).
	if scope == "full" || scope == "mail" || scope == "mail_domain" {
		mailBytes, mailItems, swMode, swErr := snapshotStalwartConsistent(filepath.Join(backupMetaStageDir, "stalwart-config"))
		if swErr != nil {
			return nil, nil, fmt.Errorf("stalwart snapshot failed: %w", swErr)
		}
		m.StalwartMode = swMode
		m.Components["mail"] = backup.ComponentInfo{OK: true, Bytes: mailBytes, Items: mailItems, Note: swMode}
		if _, err := os.Stat(stalwartStageDir); err == nil {
			includePaths = append(includePaths, stalwartStageDir)
		}
		*logs = append(*logs, fmt.Sprintf("[OK] Stalwart Mail frozen cleanly (%s, %d files)", swMode, mailItems))
	}

	// 3. Websites (/var/www) & Host configs (/etc/manekpanel, Nginx sites, Cron).
	if scope == "full" || scope == "websites" || scope == "website" {
		if scope == "website" && domainFilter != "" && safeDomainRe.MatchString(domainFilter) {
			sitePath := filepath.Join(defaultWebRoot, domainFilter)
			if _, err := os.Stat(sitePath); err == nil {
				includePaths = append(includePaths, sitePath)
			}
		} else if _, err := os.Stat(defaultWebRoot); err == nil {
			includePaths = append(includePaths, defaultWebRoot)
		}
		wwwBytes, wwwFiles := measureDirQuick(defaultWebRoot)
		m.Components["websites"] = backup.ComponentInfo{OK: true, Bytes: wwwBytes, Items: len(m.Websites), Note: fmt.Sprintf("%d files", wwwFiles)}
	}

	if scope == "full" {
		copyOptionalTree("/etc/manekpanel/certs", filepath.Join(backupMetaStageDir, "certs"))
		copyOptionalTree("/etc/nginx/sites-available", filepath.Join(backupMetaStageDir, "nginx-sites"))
		if rawCron, cErr := os.ReadFile("/etc/cron.d/manekpanel"); cErr == nil {
			_ = os.MkdirAll(filepath.Join(backupMetaStageDir, "cron"), 0o700)
			_ = os.WriteFile(filepath.Join(backupMetaStageDir, "cron", "manekpanel"), rawCron, 0o644)
		}
		m.Components["configs"] = backup.ComponentInfo{OK: true, Items: len(m.Websites) + 1}
	}

	rawM, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(backupMetaStageDir, "manifest.json"), rawM, 0o600); err != nil {
		return nil, nil, err
	}
	return m, includePaths, nil
}

func dumpPostgresAll(ctx context.Context, outDir string) (int64, []string, error) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		return 0, nil, fmt.Errorf("pg_dump not installed")
	}
	dbsDir := filepath.Join(outDir, "dbs")
	if err := os.MkdirAll(dbsDir, 0o700); err != nil {
		return 0, nil, err
	}

	dsn := os.Getenv("PANEL_PG_ADMIN_DSN")
	if dsn == "" {
		dsn = "postgres:///postgres?host=/var/run/postgresql"
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return 0, nil, fmt.Errorf("pg connect: %w", err)
	}
	rows, err := conn.Query(ctx, "SELECT datname FROM pg_database WHERE datistemplate = false AND datallowconn = true ORDER BY datname")
	if err != nil {
		_ = conn.Close(ctx)
		return 0, nil, fmt.Errorf("list pg databases: %w", err)
	}
	var dbNames []string
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr == nil && name != "" {
			dbNames = append(dbNames, name)
		}
	}
	rows.Close()
	_ = conn.Close(ctx)

	var totalBytes int64
	if _, err := exec.LookPath("pg_dumpall"); err == nil {
		globalsPath := filepath.Join(outDir, "globals.sql")
		if out, gErr := runCagedCommand(ctx, nil, "pg_dumpall", "--globals-only", "--file", globalsPath); gErr != nil {
			return 0, nil, fmt.Errorf("pg_dumpall globals failed: %v (%s)", gErr, strings.TrimSpace(string(out)))
		}
		if fi, sErr := os.Stat(globalsPath); sErr == nil {
			totalBytes += fi.Size()
		}
	}

	for _, dbName := range dbNames {
		if dbName == "postgres" {
			continue
		}
		outPath := filepath.Join(dbsDir, dbName+".dump")
		if out, dErr := runCagedCommand(ctx, nil, "pg_dump", "--format=custom", "--compress=3", "--no-owner", "--file", outPath, "--dbname", dbName); dErr != nil {
			return 0, nil, fmt.Errorf("pg_dump %s failed: %v (%s)", dbName, dErr, strings.TrimSpace(string(out)))
		}
		fi, sErr := os.Stat(outPath)
		if sErr != nil || fi.Size() == 0 {
			return 0, nil, fmt.Errorf("pg_dump %s produced empty output", dbName)
		}
		totalBytes += fi.Size()
	}
	return totalBytes, dbNames, nil
}

func dumpMariaDBAll(ctx context.Context, outDir string) (int64, []string, error) {
	dumpBin := "mariadb-dump"
	if _, err := exec.LookPath(dumpBin); err != nil {
		if _, err2 := exec.LookPath("mysqldump"); err2 != nil {
			return 0, nil, nil
		}
		dumpBin = "mysqldump"
	}
	dsn := os.Getenv("PANEL_MARIADB_ADMIN_DSN")
	if dsn == "" {
		dsn = "root@unix(/run/mysqld/mysqld.sock)/"
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return 0, nil, nil
	}
	defer db.Close()
	if pingErr := db.PingContext(ctx); pingErr != nil {
		// MariaDB might be stopped or skipped when Mail-only profile was selected.
		return 0, nil, nil
	}

	rows, err := db.QueryContext(ctx, "SHOW DATABASES")
	if err != nil {
		return 0, nil, fmt.Errorf("show mariadb databases: %w", err)
	}
	var dbNames []string
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr == nil && name != "" && !systemMariaDBs[strings.ToLower(name)] {
			dbNames = append(dbNames, name)
		}
	}
	rows.Close()

	dbsDir := filepath.Join(outDir, "dbs")
	if err := os.MkdirAll(dbsDir, 0o700); err != nil {
		return 0, nil, err
	}

	var totalBytes int64
	// Export non-system MariaDB grants cleanly so database usernames & passwords survive restore.
	var grantSQL strings.Builder
	uRows, uErr := db.QueryContext(ctx, "SELECT User, Host FROM mysql.user WHERE User NOT IN ('root','mariadb.sys','mysql','')")
	if uErr == nil {
		var userSpecs []string
		for uRows.Next() {
			var uName, uHost string
			if uRows.Scan(&uName, &uHost) == nil {
				userSpecs = append(userSpecs, fmt.Sprintf("'%s'@'%s'", strings.ReplaceAll(uName, "'", "''"), strings.ReplaceAll(uHost, "'", "''")))
			}
		}
		uRows.Close()
		for _, spec := range userSpecs {
			gRows, gErr := db.QueryContext(ctx, "SHOW GRANTS FOR "+spec)
			if gErr == nil {
				for gRows.Next() {
					var stmt string
					if gRows.Scan(&stmt) == nil {
						grantSQL.WriteString(stmt)
						grantSQL.WriteString(";\n")
					}
				}
				gRows.Close()
			}
		}
	}
	if grantSQL.Len() > 0 {
		grantsPath := filepath.Join(outDir, "grants.sql")
		_ = os.WriteFile(grantsPath, []byte(grantSQL.String()), 0o600)
		totalBytes += int64(grantSQL.Len())
	}

	for _, name := range dbNames {
		outPath := filepath.Join(dbsDir, name+".sql")
		if out, dErr := runCagedCommand(ctx, nil, dumpBin, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--databases", name, "--result-file="+outPath); dErr != nil {
			return 0, nil, fmt.Errorf("%s %s failed: %v (%s)", dumpBin, name, dErr, strings.TrimSpace(string(out)))
		}
		fi, sErr := os.Stat(outPath)
		if sErr != nil || fi.Size() == 0 {
			return 0, nil, fmt.Errorf("%s %s produced empty output", dumpBin, name)
		}
		totalBytes += fi.Size()
	}
	return totalBytes, dbNames, nil
}

func isMutableRocksDBFile(name string) bool {
	upper := strings.ToUpper(name)
	return upper == "CURRENT" ||
		upper == "LOCK" ||
		strings.HasPrefix(upper, "MANIFEST") ||
		strings.HasPrefix(upper, "OPTIONS") ||
		strings.HasPrefix(upper, "LOG") ||
		strings.HasSuffix(upper, ".LOG")
}

// snapshotStalwartConsistent briefly stops Stalwart, hardlinks immutable SSTables on the same mount
// + copies mutable WAL/manifest files, and immediately restarts Stalwart before uploading starts.
func snapshotStalwartConsistent(confOutDir string) (int64, int, string, error) {
	if _, err := os.Stat(stalwartDataDir); os.IsNotExist(err) {
		return 0, 0, "none", nil
	}
	copyOptionalTree(stalwartConfPath, filepath.Join(confOutDir, "config.json"))

	_ = os.RemoveAll(stalwartStageDir)
	if err := os.MkdirAll(stalwartStageDir, 0o700); err != nil {
		return 0, 0, "", err
	}

	wasActive := exec.Command("systemctl", "is-active", "--quiet", "stalwart-mail").Run() == nil
	if wasActive {
		if out, err := exec.Command("systemctl", "stop", "stalwart-mail").CombinedOutput(); err != nil {
			return 0, 0, "", fmt.Errorf("pause stalwart-mail: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		defer func() {
			_ = exec.Command("systemctl", "start", "stalwart-mail").Run()
		}()
	}

	var totalBytes int64
	var itemCount int
	mode := "hardlink_freeze"

	err := filepath.WalkDir(stalwartDataDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, rErr := filepath.Rel(stalwartDataDir, p)
		if rErr != nil || rel == "." {
			return rErr
		}
		dst := filepath.Join(stalwartStageDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o750)
		}
		info, iErr := d.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if !isMutableRocksDBFile(d.Name()) {
			if lErr := os.Link(p, dst); lErr == nil {
				totalBytes += info.Size()
				itemCount++
				return nil
			}
			mode = "tar_freeze"
		}
		if cErr := copyRegularFile(p, dst, info.Mode()&0o777); cErr != nil {
			return cErr
		}
		totalBytes += info.Size()
		itemCount++
		return nil
	})
	if err != nil {
		return 0, 0, mode, err
	}
	return totalBytes, itemCount, mode, nil
}

func listBackupSnapshots(p rpc.BackupRepoParams) ([]rpc.BackupSnapshotInfo, error) {
	if err := validateBackupRepo(p.Repository); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	env := buildResticEnv(p.Repository, p.RepoPassword, p.Env)

	out, err := runCagedCommand(ctx, env, "restic", "snapshots", "--no-lock", "--json", "--latest", "30")
	if err != nil {
		return nil, fmt.Errorf("restic snapshots failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	var snaps []struct {
		ID       string   `json:"id"`
		ShortID  string   `json:"short_id"`
		Time     string   `json:"time"`
		Hostname string   `json:"hostname"`
		Tags     []string `json:"tags"`
		Paths    []string `json:"paths"`
	}
	if err := json.Unmarshal(out, &snaps); err != nil {
		return nil, fmt.Errorf("parse restic snapshots JSON: %w", err)
	}

	res := make([]rpc.BackupSnapshotInfo, 0, len(snaps))
	for i := len(snaps) - 1; i >= 0; i-- {
		s := snaps[i]
		info := rpc.BackupSnapshotInfo{
			ID:       s.ID,
			ShortID:  s.ShortID,
			Time:     s.Time,
			Hostname: s.Hostname,
			Tags:     s.Tags,
			Paths:    s.Paths,
		}
		if mOut, mErr := runCagedCommand(ctx, env, "restic", "dump", "--no-lock", s.ID, backupMetaStageDir+"/manifest.json"); mErr == nil {
			var m backup.Manifest
			if json.Unmarshal(mOut, &m) == nil {
				info.Manifest = &m
			}
		}
		res = append(res, info)
	}
	return res, nil
}

func verifyBackupRepo(p rpc.BackupVerifyParams) (*rpc.BackupVerifyResult, error) {
	if err := validateBackupRepo(p.Repository); err != nil {
		return nil, err
	}
	pct := p.ReadDataPct
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	env := buildResticEnv(p.Repository, p.RepoPassword, p.Env)

	args := []string{"check", "--no-lock"}
	if pct > 0 {
		args = append(args, fmt.Sprintf("--read-data-subset=%d%%", pct))
	}
	out, err := runCagedCommand(ctx, env, "restic", args...)
	if err != nil {
		return &rpc.BackupVerifyResult{OK: false, Output: strings.TrimSpace(string(out))}, fmt.Errorf("verify failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return &rpc.BackupVerifyResult{OK: true, Output: strings.TrimSpace(string(out))}, nil
}

func restoreFromResticSnapshot(p rpc.BackupRestoreParams) (*rpc.BackupRestoreResult, error) {
	if err := validateBackupRepo(p.Repository); err != nil {
		return nil, err
	}
	snapID := strings.TrimSpace(p.SnapshotID)
	if !safeSnapshotIDRe.MatchString(snapID) {
		return nil, fmt.Errorf("invalid snapshot_id %q", p.SnapshotID)
	}
	scope := normalizeBackupScope(p.Scope)
	if scope == "" {
		return nil, fmt.Errorf("invalid restore scope %q", p.Scope)
	}

	backupRunMu.Lock()
	defer backupRunMu.Unlock()

	if _, err := backup.CheckDiskHeadroom([]string{"/", "/var/www", stalwartDataDir}, minBackupFreeBytes, minBackupFreePct); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	tmpDir, err := os.MkdirTemp("/var/lib/manekpanel", "restore-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	env := buildResticEnv(p.Repository, p.RepoPassword, p.Env)
	args := []string{"restore", "--no-lock", snapID, "--target", tmpDir}
	switch scope {
	case "websites", "website":
		args = append(args, "--include", backupMetaStageDir+"/manifest.json")
		if scope == "website" && p.DomainFilter != "" && safeDomainRe.MatchString(p.DomainFilter) {
			args = append(args, "--include", filepath.Join(defaultWebRoot, p.DomainFilter))
		} else {
			args = append(args, "--include", defaultWebRoot)
		}
		args = append(args, "--include", backupMetaStageDir+"/nginx-sites")
		args = append(args, "--include", backupMetaStageDir+"/certs")
	case "mail", "mail_domain":
		args = append(args, "--include", backupMetaStageDir, "--include", stalwartStageDir)
	case "databases":
		args = append(args, "--include", backupMetaStageDir+"/pg", "--include", backupMetaStageDir+"/mariadb", "--include", backupMetaStageDir+"/manifest.json")
	}

	out, rErr := runCagedCommand(ctx, env, "restic", args...)
	if rErr != nil {
		return nil, fmt.Errorf("restic restore failed: %v (%s)", rErr, strings.TrimSpace(string(out)))
	}

	// Normalize extracted Restic layout into standard stage layout expected by restoreFromExtractedTree.
	normDir := filepath.Join(tmpDir, "normalized")
	if err := os.MkdirAll(normDir, 0o700); err != nil {
		return nil, err
	}
	metaSrc := filepath.Join(tmpDir, strings.TrimPrefix(backupMetaStageDir, "/"))
	if _, err := os.Stat(metaSrc); err == nil {
		_ = moveTreeInto(metaSrc, normDir)
	}
	wwwSrc := filepath.Join(tmpDir, strings.TrimPrefix(defaultWebRoot, "/"))
	if _, err := os.Stat(wwwSrc); err == nil {
		_ = os.Rename(wwwSrc, filepath.Join(normDir, "www"))
	}
	mailSrc := filepath.Join(tmpDir, strings.TrimPrefix(stalwartStageDir, "/"))
	if _, err := os.Stat(mailSrc); err == nil {
		_ = os.Rename(mailSrc, filepath.Join(normDir, "stalwart"))
	}
	return applyExtractedRestore(ctx, normDir, scope, p.DomainFilter, strings.TrimSpace(string(out)))
}

func exportCapsuleBundle(p rpc.CapsuleExportParams) (*rpc.CapsuleResult, error) {
	outPath, err := validateCapsuleFilePath(p.OutputPath)
	if err != nil {
		return nil, err
	}
	scope := normalizeBackupScope(p.Scope)
	if scope == "" {
		return nil, fmt.Errorf("invalid export scope %q", p.Scope)
	}
	if _, err := backup.SanitizeExcludeGlobs(p.ExcludeGlobs); err != nil {
		return nil, err
	}

	backupRunMu.Lock()
	defer backupRunMu.Unlock()

	if _, err := backup.CheckDiskHeadroom([]string{"/", "/var/www", stalwartDataDir, outPath}, minBackupFreeBytes, minBackupFreePct); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	var logLines []string
	defer func() {
		_ = os.RemoveAll(backupMetaStageDir)
		_ = os.RemoveAll(stalwartStageDir)
	}()

	manifest, _, err := prepareFullStage(ctx, scope, p.DomainFilter, p.PanelHostname, p.PanelBrand, p.PanelVersion, &logLines)
	if err != nil {
		return nil, err
	}

	// Build unified capsule tree linking www + stalwart safely into backupMetaStageDir.
	if scope == "full" || scope == "websites" || scope == "website" {
		if _, err := os.Stat(defaultWebRoot); err == nil {
			wwwDst := filepath.Join(backupMetaStageDir, "www")
			if scope == "website" && p.DomainFilter != "" && safeDomainRe.MatchString(p.DomainFilter) {
				copyOptionalTree(filepath.Join(defaultWebRoot, p.DomainFilter), filepath.Join(wwwDst, p.DomainFilter))
			} else {
				copyOptionalTree(defaultWebRoot, wwwDst)
			}
		}
	}
	if scope == "full" || scope == "mail" || scope == "mail_domain" {
		if _, err := os.Stat(stalwartStageDir); err == nil {
			copyOptionalTree(stalwartStageDir, filepath.Join(backupMetaStageDir, "stalwart"))
		}
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return nil, err
	}
	tmpOut := outPath + ".tmp"
	f, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, err
	}
	sizeBytes, wErr := backup.WriteCapsule(f, backupMetaStageDir, *manifest, p.Passphrase)
	closeErr := f.Close()
	if wErr != nil || closeErr != nil {
		_ = os.Remove(tmpOut)
		if wErr != nil {
			return nil, wErr
		}
		return nil, closeErr
	}
	if err := os.Rename(tmpOut, outPath); err != nil {
		_ = os.Remove(tmpOut)
		return nil, err
	}
	// If written under API-shared exports dir, grant manekpanel ownership so unprivileged API can stream download.
	if strings.HasPrefix(outPath, backupExportsDir+"/") {
		if u, uErr := user.Lookup("manekpanel"); uErr == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(filepath.Dir(outPath), uid, gid)
			_ = os.Chown(outPath, uid, gid)
		}
	}
	logLines = append(logLines, fmt.Sprintf("[OK] Exported portable capsule %s (%d MiB)", filepath.Base(outPath), sizeBytes/(1024*1024)))
	return &rpc.CapsuleResult{
		FilePath:  outPath,
		SizeBytes: sizeBytes,
		Output:    strings.Join(logLines, "\n"),
		Manifest:  manifest,
	}, nil
}

func importCapsuleBundle(p rpc.CapsuleImportParams) (*rpc.BackupRestoreResult, error) {
	inPath, err := validateCapsuleFilePath(p.InputPath)
	if err != nil {
		return nil, err
	}
	scope := normalizeBackupScope(p.Scope)
	if scope == "" {
		return nil, fmt.Errorf("invalid import scope %q", p.Scope)
	}

	backupRunMu.Lock()
	defer backupRunMu.Unlock()

	if _, err := backup.CheckDiskHeadroom([]string{"/", "/var/www", stalwartDataDir}, minBackupFreeBytes, minBackupFreePct); err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("/var/lib/manekpanel", "import-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	f, err := os.Open(inPath)
	if err != nil {
		return nil, fmt.Errorf("open capsule: %w", err)
	}
	manifest, rErr := backup.ReadCapsule(f, tmpDir, p.Passphrase)
	_ = f.Close()
	if rErr != nil {
		return nil, rErr
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	res, err := applyExtractedRestore(ctx, tmpDir, scope, p.DomainFilter, fmt.Sprintf("[OK] Verified capsule manifest (from %s)", manifest.PanelHostname))
	if err == nil && res != nil && res.Manifest == nil {
		res.Manifest = manifest
	}
	return res, err
}

func applyExtractedRestore(ctx context.Context, rootDir, scope, domainFilter, initialLog string) (*rpc.BackupRestoreResult, error) {
	var logs []string
	var warnings []string
	if initialLog != "" {
		logs = append(logs, initialLog)
	}

	var manifest *backup.Manifest
	if rawM, err := os.ReadFile(filepath.Join(rootDir, "manifest.json")); err == nil {
		var m backup.Manifest
		if json.Unmarshal(rawM, &m) == nil {
			manifest = &m
		}
	}

	// 1. Restore Databases (Postgres + MariaDB) before panel/mail configs.
	if scope == "full" || scope == "databases" {
		if err := restorePostgresAll(ctx, filepath.Join(rootDir, "pg")); err != nil {
			return nil, fmt.Errorf("restore postgresql: %w", err)
		}
		logs = append(logs, "[OK] Restored PostgreSQL databases")
		if err := restoreMariaDBAll(ctx, filepath.Join(rootDir, "mariadb")); err != nil {
			warnings = append(warnings, "MariaDB restore warning: "+err.Error())
		} else {
			logs = append(logs, "[OK] Restored MariaDB databases & grants")
		}
		if _, err := exec.LookPath("/usr/local/bin/manekpanel"); err == nil {
			if mOut, mErr := exec.CommandContext(ctx, "/usr/local/bin/manekpanel", "migrate").CombinedOutput(); mErr != nil {
				warnings = append(warnings, "Schema migrate check: "+strings.TrimSpace(string(mOut)))
			} else {
				logs = append(logs, "[OK] Applied ManekPanel database migrations")
			}
		}
	}

	// 2. Restore Websites (/var/www + PHP-FPM dynamic Nginx recompilation).
	if scope == "full" || scope == "websites" || scope == "website" {
		wwwStage := filepath.Join(rootDir, "www")
		if _, err := os.Stat(wwwStage); err == nil {
			if scope == "website" && domainFilter != "" && safeDomainRe.MatchString(domainFilter) {
				copyOptionalTree(filepath.Join(wwwStage, domainFilter), filepath.Join(defaultWebRoot, domainFilter))
				chownWebPath(filepath.Join(defaultWebRoot, domainFilter), true)
			} else {
				copyOptionalTree(wwwStage, defaultWebRoot)
				chownWebPath(defaultWebRoot, true)
			}
			logs = append(logs, "[OK] Restored website files with manekpanel-sftp:www-data ownership")
		}
		reconcileRestoredWebsites(ctx, filepath.Join(rootDir, "nginx-sites"), manifest, &warnings, &logs)
	}

	// 3. Restore Stalwart Mail Store (stop -> swap -> chown by username -> start).
	if scope == "full" || scope == "mail" {
		mailStage := filepath.Join(rootDir, "stalwart")
		if _, err := os.Stat(mailStage); err == nil {
			if err := restoreStalwartTree(mailStage, filepath.Join(rootDir, "stalwart-config", "config.json")); err != nil {
				return nil, fmt.Errorf("restore stalwart mail: %w", err)
			}
			logs = append(logs, "[OK] Restored Stalwart mail store and permissions")
		}
	}

	// 4. Restore Cron & Certs + Resync secrets on full restore.
	if scope == "full" {
		copyOptionalTree(filepath.Join(rootDir, "certs"), "/etc/manekpanel/certs")
		if rawCron, err := os.ReadFile(filepath.Join(rootDir, "cron", "manekpanel")); err == nil {
			if syncErr := syncCronJobs(string(rawCron)); syncErr != nil {
				warnings = append(warnings, "Cron restore warning: "+syncErr.Error())
			}
		}
		// Apply recovered MasterKeyHex & HookSecret if present in manifest secrets and panel env exists.
		if rawSec, err := os.ReadFile(filepath.Join(rootDir, "secrets.json")); err == nil {
			var sec backup.SecretEnvelope
			if json.Unmarshal(rawSec, &sec) == nil {
				if sec.MasterKeyHex != "" {
					_ = upsertEnvFile("/etc/manekpanel/manekpanel.env", "PANEL_MASTER_KEY", sec.MasterKeyHex, "manekpanel")
				}
				if sec.HookSecret != "" {
					_ = upsertEnvFile("/etc/manekpanel/manekpanel.env", "PANEL_HOOK_SECRET", sec.HookSecret, "manekpanel")
					_ = upsertEnvFile("/etc/manekpanel/stalwart.env", "PANEL_HOOK_SECRET", sec.HookSecret, "stalwart-mail")
				}
			}
		}
		if _, err := exec.LookPath("/usr/local/bin/manekpanel"); err == nil {
			_ = exec.CommandContext(ctx, "/usr/local/bin/manekpanel", "sync-nginx").Run()
			_ = exec.CommandContext(ctx, "/usr/local/bin/manekpanel", "sync-stalwart").Run()
		}
		_ = exec.Command("systemctl", "reload", "manekpanel-api").Run()
		logs = append(logs, "[OK] Synchronized Nginx, Stalwart, and panel services")
	}

	return &rpc.BackupRestoreResult{
		OK:       true,
		Output:   strings.Join(logs, "\n"),
		Manifest: manifest,
		Warnings: warnings,
	}, nil
}

func restorePostgresAll(ctx context.Context, pgDir string) error {
	if _, err := os.Stat(pgDir); os.IsNotExist(err) {
		return nil
	}
	dsn := os.Getenv("PANEL_PG_ADMIN_DSN")
	if dsn == "" {
		dsn = "postgres:///postgres?host=/var/run/postgresql"
	}
	globalsPath := filepath.Join(pgDir, "globals.sql")
	if _, err := os.Stat(globalsPath); err == nil {
		_, _ = runCagedCommand(ctx, nil, "psql", "-d", dsn, "-f", globalsPath)
	}
	dbsDir := filepath.Join(pgDir, "dbs")
	entries, err := os.ReadDir(dbsDir)
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".dump") {
			continue
		}
		dbName := strings.TrimSuffix(e.Name(), ".dump")
		if dbName == "postgres" || (!validateDBIdentifierSafe(dbName) && dbName != "manekpanel") {
			continue
		}
		// Ensure target DB exists cleanly before pg_restore.
		if conn, cErr := pgx.Connect(ctx, dsn); cErr == nil {
			var createSQL string
			if conn.QueryRow(ctx, "SELECT format('CREATE DATABASE %I', $1::text)", dbName).Scan(&createSQL) == nil {
				_, _ = conn.Exec(ctx, createSQL)
			}
			_ = conn.Close(ctx)
		}
		out, rErr := runCagedCommand(ctx, nil, "pg_restore", "--clean", "--if-exists", "--no-owner", "--dbname", dbName, filepath.Join(dbsDir, e.Name()))
		if rErr != nil && len(bytes.TrimSpace(out)) > 0 {
			return fmt.Errorf("pg_restore %s: %v (%s)", dbName, rErr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func restoreMariaDBAll(ctx context.Context, mariaDir string) error {
	dbsDir := filepath.Join(mariaDir, "dbs")
	entries, err := os.ReadDir(dbsDir)
	if err != nil {
		return nil
	}
	clientBin := "mariadb"
	if _, err := exec.LookPath(clientBin); err != nil {
		if _, err2 := exec.LookPath("mysql"); err2 != nil {
			return fmt.Errorf("mariadb client not installed")
		}
		clientBin = "mysql"
	}
	grantsPath := filepath.Join(mariaDir, "grants.sql")
	if rawGrants, gErr := os.ReadFile(grantsPath); gErr == nil && len(rawGrants) > 0 {
		cmd := exec.CommandContext(ctx, clientBin)
		cmd.Stdin = bytes.NewReader(rawGrants)
		_ = cmd.Run()
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		f, oErr := os.Open(filepath.Join(dbsDir, e.Name()))
		if oErr != nil {
			return oErr
		}
		cmd := exec.CommandContext(ctx, clientBin)
		cmd.Stdin = f
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		rErr := cmd.Run()
		_ = f.Close()
		if rErr != nil {
			return fmt.Errorf("import %s: %v (%s)", e.Name(), rErr, strings.TrimSpace(errBuf.String()))
		}
	}
	return nil
}

func restoreStalwartTree(srcDataDir, srcConfFile string) error {
	wasActive := exec.Command("systemctl", "is-active", "--quiet", "stalwart-mail").Run() == nil
	if wasActive {
		if out, err := exec.Command("systemctl", "stop", "stalwart-mail").CombinedOutput(); err != nil {
			return fmt.Errorf("stop stalwart-mail: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		defer func() {
			_ = exec.Command("systemctl", "start", "stalwart-mail").Run()
		}()
	}

	backupPrev := stalwartDataDir + ".pre-restore"
	_ = os.RemoveAll(backupPrev)
	if _, err := os.Stat(stalwartDataDir); err == nil {
		if rErr := os.Rename(stalwartDataDir, backupPrev); rErr != nil {
			return rErr
		}
	}
	if err := os.MkdirAll(stalwartDataDir, 0o750); err != nil {
		return err
	}
	copyOptionalTree(srcDataDir, stalwartDataDir)
	copyOptionalTree(srcConfFile, stalwartConfPath)

	// Re-apply permissions strictly by username (cross-VPS UID safety).
	if u, uErr := user.Lookup("stalwart-mail"); uErr == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = filepath.WalkDir(stalwartDataDir, func(p string, _ fs.DirEntry, e error) error {
			if e == nil {
				_ = os.Chown(p, uid, gid)
			}
			return nil
		})
		_ = os.Chown(stalwartConfPath, uid, gid)
	}
	_ = os.RemoveAll(backupPrev)
	return nil
}

func reconcileRestoredWebsites(ctx context.Context, nginxDir string, manifest *backup.Manifest, warnings, logs *[]string) {
	installedPHP := listPHPRuntimes()
	defaultPHP := ""
	phpInstalledSet := map[string]bool{}
	for _, rt := range installedPHP {
		phpInstalledSet[rt.Version] = true
		if defaultPHP == "" {
			defaultPHP = rt.Version
		}
	}

	entries, err := os.ReadDir(nginxDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") || e.Name() == "manekpanel.conf" {
			continue
		}
		dom := strings.TrimSuffix(e.Name(), ".conf")
		if !safeDomainRe.MatchString(dom) {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(nginxDir, e.Name()))
		if rErr != nil {
			continue
		}
		content := string(raw)
		// Rewrite PHP-FPM socket if restored vhost references an older PHP version not present on this OS.
		content = phpSockVerRe.ReplaceAllStringFunc(content, func(match string) string {
			m := phpSockVerRe.FindStringSubmatch(match)
			if len(m) == 2 && phpInstalledSet[m[1]] {
				return match
			}
			if defaultPHP != "" {
				*warnings = append(*warnings, fmt.Sprintf("Site %s adapted from PHP %s to installed PHP %s", dom, m[1], defaultPHP))
				return fmt.Sprintf("/run/php/php%s-fpm.sock", defaultPHP)
			}
			return match
		})
		avail := filepath.Join("/etc/nginx/sites-available", e.Name())
		enabled := filepath.Join("/etc/nginx/sites-enabled", e.Name())
		_ = os.WriteFile(avail, []byte(content), 0o644)
		_ = os.Symlink(avail, enabled)
	}
	if out, err := exec.CommandContext(ctx, "nginx", "-t").CombinedOutput(); err == nil {
		_ = exec.CommandContext(ctx, "systemctl", "reload", "nginx").Run()
		*logs = append(*logs, "[OK] Verified & reloaded restored Nginx website configs")
	} else {
		*warnings = append(*warnings, "nginx -t warning after restore: "+strings.TrimSpace(string(out)))
	}
	_ = nginx.IsValidDomain // keeps explicit package link validated
}

func queryPanelInventoryMetadata(ctx context.Context) ([]backup.WebsiteMeta, []string) {
	dsn := os.Getenv("PANEL_PG_ADMIN_DSN")
	if dsn == "" {
		dsn = "postgres:///postgres?host=/var/run/postgresql"
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, nil
	}
	defer conn.Close(ctx)
	var sites []backup.WebsiteMeta
	if sRows, sErr := conn.Query(ctx, "SELECT domain, runtime_type, php_version, doc_root FROM manekpanel.public.websites ORDER BY domain"); sErr == nil {
		for sRows.Next() {
			var w backup.WebsiteMeta
			if sRows.Scan(&w.Domain, &w.RuntimeType, &w.PHPVersion, &w.DocRoot) == nil {
				sites = append(sites, w)
			}
		}
		sRows.Close()
	}
	var doms []string
	if dRows, dErr := conn.Query(ctx, "SELECT name FROM manekpanel.public.domains WHERE deleted_at IS NULL ORDER BY name"); dErr == nil {
		for dRows.Next() {
			var n string
			if dRows.Scan(&n) == nil {
				doms = append(doms, n)
			}
		}
		dRows.Close()
	}
	return sites, doms
}

func validateDBIdentifierSafe(name string) bool {
	return validateDBIdentifier(name) == nil
}

func measureDirQuick(dir string) (int64, int) {
	var total int64
	var files int
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == "node_modules" || base == ".cache" || base == "_acme" {
				return filepath.SkipDir
			}
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Mode().IsRegular() {
			total += info.Size()
			files++
		}
		return nil
	})
	return total, files
}

func copyOptionalTree(src, dst string) {
	info, err := os.Stat(src)
	if err != nil {
		return
	}
	if !info.IsDir() {
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		_ = copyRegularFile(src, dst, info.Mode()&0o777)
		return
	}
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, rErr := filepath.Rel(src, p)
		if rErr != nil {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			base := d.Name()
			if base == "node_modules" || base == ".cache" || base == "_acme" {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			if lt, lErr := os.Readlink(p); lErr == nil && !filepath.IsAbs(lt) {
				_ = os.MkdirAll(filepath.Dir(target), 0o755)
				_ = os.Remove(target)
				_ = os.Symlink(lt, target)
			}
			return nil
		}
		if fInfo, iErr := d.Info(); iErr == nil && fInfo.Mode().IsRegular() {
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = copyRegularFile(p, target, fInfo.Mode()&0o777)
		}
		return nil
	})
}

func moveTreeInto(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		_ = os.Rename(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()))
	}
	return nil
}

func copyRegularFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if mode == 0 {
		mode = 0o640
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, in)
	closeErr := out.Close()
	if cpErr != nil {
		return cpErr
	}
	return closeErr
}
