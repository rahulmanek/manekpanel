package main

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/web/acme"
)

const defaultWebRoot = "/var/www"

var (
	safeDomainRe          = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	safeIdentRe           = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`)
	reservedDBIdentifiers = map[string]bool{
		"postgres":           true,
		"template0":          true,
		"template1":          true,
		"manekpanel":         true,
		"mysql":              true,
		"sys":                true,
		"information_schema": true,
		"performance_schema": true,
		"mariadb":            true,
		"mariadb.sys":        true,
		"root":               true,
		"panel":              true,
		"debian-sys-maint":   true,
		"pg_catalog":         true,
		"pg_toast":           true,
	}
)

func validateDBIdentifier(id string) error {
	if !safeIdentRe.MatchString(id) {
		return fmt.Errorf("invalid db_name or db_user identifier")
	}
	low := strings.ToLower(id)
	if reservedDBIdentifiers[low] || strings.HasPrefix(low, "pg_") {
		return fmt.Errorf("reserved database or user identifier %q is not permitted", id)
	}
	return nil
}

func escapeMySQLStringLit(s string) (string, error) {
	if strings.ContainsRune(s, '\x00') || strings.ContainsRune(s, '\x1a') {
		return "", fmt.Errorf("password contains forbidden control character")
	}
	r := strings.NewReplacer(`\`, `\\`, `'`, `''`, `"`, `\"`)
	return r.Replace(s), nil
}

func dispatchHosting(req rpc.Request) (any, bool, error) {
	switch req.Method {
	case "WriteWebsiteConfig":
		var p rpc.WebsiteConfigParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, writeWebsiteConfig(p)

	case "DeleteWebsiteConfig":
		var p rpc.DomainCleanupParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, deleteWebsiteConfig(p)

	case "IssueSSL":
		var p rpc.IssueSSLParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := issueSiteSSL(p)
		return res, true, err

	case "FsList":
		var p rpc.FsPathParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		entries, err := fsList(defaultWebRoot, p.Path)
		return rpc.FsListResult{Entries: entries}, true, err

	case "FsRead":
		var p rpc.FsPathParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		data, err := fsRead(defaultWebRoot, p.Path)
		return rpc.FsReadResult{Data: data}, true, err

	case "FsWrite":
		var p rpc.FsWriteParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fsWrite(defaultWebRoot, p.Path, p.Data)

	case "FsMkdir":
		var p rpc.FsPathParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fsMkdir(defaultWebRoot, p.Path)

	case "FsDelete":
		var p rpc.FsPathParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fsDelete(defaultWebRoot, p.Path)

	case "FsZip":
		var p rpc.FsArchiveParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fsZip(defaultWebRoot, p.Src, p.Dst)

	case "FsUnzip":
		var p rpc.FsArchiveParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fsUnzip(defaultWebRoot, p.Src, p.Dst)

	case "ProvisionDB":
		var p rpc.DBProvisionParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, provisionDB(p)

	case "DropDB":
		var p rpc.DBProvisionParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, dropDB(p)

	case "ListPHPRuntimes":
		return rpc.ListPHPRuntimesResult{Runtimes: listPHPRuntimes()}, true, nil

	default:
		return nil, false, nil
	}
}

func chownWebPath(target string, recursive bool) {
	if os.Geteuid() != 0 {
		return
	}
	u, uErr := user.Lookup("manekpanel-sftp")
	g, gErr := user.LookupGroup("www-data")
	if uErr != nil || gErr != nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(g.Gid)
	if err1 != nil || err2 != nil {
		return
	}
	if !recursive {
		_ = os.Chown(target, uid, gid)
		return
	}
	_ = filepath.Walk(target, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			_ = os.Lchown(p, uid, gid)
			return nil
		}
		_ = os.Chown(p, uid, gid)
		return nil
	})
}

func listPHPRuntimes() []rpc.PHPRuntimeInfo {
	return listPHPRuntimesIn("/etc/php", "/run/php")
}

func listPHPRuntimesIn(etcPHPDir, runPHPDir string) []rpc.PHPRuntimeInfo {
	byVer := map[string]rpc.PHPRuntimeInfo{}
	if entries, err := os.ReadDir(etcPHPDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			ver := strings.TrimSpace(e.Name())
			fpmConf := filepath.Join(etcPHPDir, ver, "fpm", "php-fpm.conf")
			if _, statErr := os.Stat(fpmConf); statErr == nil {
				sock := filepath.Join(runPHPDir, fmt.Sprintf("php%s-fpm.sock", ver))
				_, sErr := os.Stat(sock)
				byVer[ver] = rpc.PHPRuntimeInfo{
					Version:    ver,
					SocketPath: sock,
					Active:     sErr == nil,
				}
			}
		}
	}
	if entries, err := os.ReadDir(runPHPDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, "php") && strings.HasSuffix(name, "-fpm.sock") {
				ver := strings.TrimSuffix(strings.TrimPrefix(name, "php"), "-fpm.sock")
				if ver != "" {
					byVer[ver] = rpc.PHPRuntimeInfo{
						Version:    ver,
						SocketPath: filepath.Join(runPHPDir, name),
						Active:     true,
					}
				}
			}
		}
	}
	out := make([]rpc.PHPRuntimeInfo, 0, len(byVer))
	for _, item := range byVer {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Version > out[j].Version
	})
	return out
}

func writeWebsiteConfig(p rpc.WebsiteConfigParams) error {
	dom := strings.ToLower(strings.TrimSpace(p.Domain))
	if !safeDomainRe.MatchString(dom) {
		return fmt.Errorf("invalid domain %q", p.Domain)
	}
	if strings.EqualFold(strings.TrimSpace(p.RuntimeType), "php") && os.Geteuid() == 0 {
		ver := strings.TrimSpace(p.PHPVersion)
		installed := listPHPRuntimes()
		found := false
		avail := make([]string, 0, len(installed))
		for _, rt := range installed {
			avail = append(avail, rt.Version)
			if rt.Version == ver {
				found = true
			}
		}
		if len(installed) == 0 {
			return fmt.Errorf("PHP-FPM is not installed on this server (no /etc/php/*/fpm runtime found)")
		}
		if !found {
			return fmt.Errorf("PHP %s FPM is not installed (installed: %s)", ver, strings.Join(avail, ", "))
		}
	}
	if p.DocRoot != "" {
		safeRoot, err := safeWebPath(defaultWebRoot, p.DocRoot)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(safeRoot, 0o755); err != nil {
			return err
		}
		idx := filepath.Join(safeRoot, "index.html")
		if _, statErr := os.Stat(idx); os.IsNotExist(statErr) {
			_ = os.WriteFile(idx, []byte(fmt.Sprintf("<h1>%s — Hosted Site</h1>\n", dom)), 0o644)
		}
		domDir := filepath.Join(defaultWebRoot, dom)
		if rel, rErr := filepath.Rel(domDir, safeRoot); rErr == nil && !strings.HasPrefix(rel, "..") {
			chownWebPath(domDir, false)
		}
		chownWebPath(safeRoot, true)
	}
	_ = os.MkdirAll(filepath.Join(defaultWebRoot, "_acme"), 0o755)

	availPath := filepath.Join("/etc/nginx/sites-available", dom+".conf")
	enabledPath := filepath.Join("/etc/nginx/sites-enabled", dom+".conf")

	prev, hadPrev := readIfExists(availPath)
	if err := os.WriteFile(availPath, []byte(p.Content), 0o644); err != nil {
		return err
	}
	_ = os.Symlink(availPath, enabledPath)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "nginx", "-t").CombinedOutput(); err != nil {
		if hadPrev {
			_ = os.WriteFile(availPath, prev, 0o644)
		} else {
			_ = os.Remove(enabledPath)
			_ = os.Remove(availPath)
		}
		return fmt.Errorf("nginx -t failed (rolled back): %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "reload", "nginx").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl reload nginx: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func deleteWebsiteConfig(p rpc.DomainCleanupParams) error {
	dom := strings.ToLower(strings.TrimSpace(p.Domain))
	if !safeDomainRe.MatchString(dom) {
		return fmt.Errorf("invalid domain %q", p.Domain)
	}
	for _, path := range []string{
		filepath.Join("/etc/nginx/sites-enabled", dom+".conf"),
		filepath.Join("/etc/nginx/sites-available", dom+".conf"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "reload", "nginx").CombinedOutput(); err != nil {
		return fmt.Errorf("reload nginx: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	if p.DeleteCerts {
		if p.ProtectHost == "" || !strings.EqualFold(dom, strings.TrimSpace(p.ProtectHost)) {
			certDir := filepath.Join("/etc/manekpanel/certs", dom)
			if err := os.RemoveAll(certDir); err != nil {
				return fmt.Errorf("remove cert dir %s: %w", certDir, err)
			}
		}
	}
	if p.DeleteDocRoot && strings.TrimSpace(p.DocRoot) != "" {
		if err := removeSafeDocRoot(defaultWebRoot, p.DocRoot); err != nil {
			return err
		}
	}
	return nil
}

func removeSafeDocRoot(webRoot, docRoot string) error {
	absRoot, err := filepath.Abs(webRoot)
	if err != nil {
		return err
	}
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}
	cleaned := filepath.Clean(strings.TrimSpace(docRoot))
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return fmt.Errorf("refusing to delete invalid doc_root %q", docRoot)
	}
	if filepath.IsAbs(cleaned) && cleaned != absRoot && !strings.HasPrefix(cleaned, absRoot+string(filepath.Separator)) {
		return fmt.Errorf("doc_root %q is outside web root %q", docRoot, absRoot)
	}
	safeTarget, err := safeWebPath(absRoot, cleaned)
	if err != nil {
		return err
	}
	if safeTarget == absRoot {
		return fmt.Errorf("refusing to delete web root %q", absRoot)
	}
	if err := os.RemoveAll(safeTarget); err != nil {
		return fmt.Errorf("remove doc_root %s: %w", safeTarget, err)
	}
	parent := filepath.Dir(safeTarget)
	if parent != absRoot && strings.HasPrefix(parent, absRoot+string(filepath.Separator)) {
		if entries, err := os.ReadDir(parent); err == nil && len(entries) == 0 {
			_ = os.Remove(parent)
		}
	}
	return nil
}

func issueSiteSSL(p rpc.IssueSSLParams) (*rpc.IssueSSLResult, error) {
	dom := strings.ToLower(strings.TrimSpace(p.Domain))
	if !safeDomainRe.MatchString(dom) {
		return nil, fmt.Errorf("invalid domain %q", p.Domain)
	}
	domains := []string{dom}
	for _, a := range p.Aliases {
		al := strings.ToLower(strings.TrimSpace(a))
		if safeDomainRe.MatchString(al) {
			domains = append(domains, al)
		}
	}
	res, err := acme.IssueHTTP01SAN(domains, p.Email, filepath.Join(defaultWebRoot, "_acme"), "/etc/manekpanel/certs")
	if err != nil {
		return nil, err
	}
	if p.NginxContent != "" {
		if err := writeWebsiteConfig(rpc.WebsiteConfigParams{Domain: dom, Content: p.NginxContent}); err != nil {
			return nil, err
		}
	}
	return &rpc.IssueSSLResult{
		CertPath:  res.CertPath,
		KeyPath:   res.KeyPath,
		ExpiresAt: res.ExpiresAt,
	}, nil
}

func readIfExists(path string) ([]byte, bool) {
	b, err := os.ReadFile(path)
	return b, err == nil
}

// safeWebPath jails all File Manager operations strictly inside rootDir.
func safeWebPath(rootDir, target string) (string, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}

	cleaned := filepath.Clean(strings.TrimSpace(target))
	var candidate string
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		candidate = absRoot
	} else if strings.HasPrefix(cleaned, absRoot+"/") || cleaned == absRoot {
		candidate = cleaned
	} else {
		rel := strings.TrimPrefix(cleaned, "/")
		candidate = filepath.Join(absRoot, rel)
	}

	relCheck, err := filepath.Rel(absRoot, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes web root", target)
	}

	// If target or its parent already exists, verify symlinks don't escape rootDir.
	check := candidate
	for {
		if _, statErr := os.Lstat(check); statErr == nil {
			resolved, symErr := filepath.EvalSymlinks(check)
			if symErr != nil {
				return "", symErr
			}
			rRel, rErr := filepath.Rel(absRoot, resolved)
			if rErr != nil || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("symlink %q escapes web root", target)
			}
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
	}
	return candidate, nil
}

func fsList(rootDir, p string) ([]rpc.FsEntry, error) {
	target, err := safeWebPath(rootDir, p)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		return nil, err
	}
	items, err := os.ReadDir(target)
	if err != nil {
		return nil, err
	}
	out := make([]rpc.FsEntry, 0, len(items))
	for _, it := range items {
		info, iErr := it.Info()
		if iErr != nil {
			continue
		}
		full := filepath.Join(target, it.Name())
		out = append(out, rpc.FsEntry{
			Name:    it.Name(),
			Path:    full,
			IsDir:   it.IsDir(),
			Size:    info.Size(),
			Mode:    info.Mode().String(),
			ModTime: info.ModTime(),
		})
	}
	return out, nil
}

func fsRead(rootDir, p string) ([]byte, error) {
	target, err := safeWebPath(rootDir, p)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(target)
}

func fsWrite(rootDir, p string, data []byte) error {
	target, err := safeWebPath(rootDir, p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return err
	}
	chownWebPath(filepath.Dir(target), false)
	chownWebPath(target, false)
	return nil
}

func fsMkdir(rootDir, p string) error {
	target, err := safeWebPath(rootDir, p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	chownWebPath(target, false)
	return nil
}

func fsDelete(rootDir, p string) error {
	target, err := safeWebPath(rootDir, p)
	if err != nil {
		return err
	}
	absRoot, _ := filepath.Abs(rootDir)
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}
	if target == absRoot {
		return fmt.Errorf("cannot delete web root")
	}
	return os.RemoveAll(target)
}

func fsZip(rootDir, src, dst string) error {
	srcPath, err := safeWebPath(rootDir, src)
	if err != nil {
		return err
	}
	dstPath, err := safeWebPath(rootDir, dst)
	if err != nil {
		return err
	}
	outFile, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer outFile.Close()
	zw := zip.NewWriter(outFile)
	defer zw.Close()

	base := filepath.Dir(srcPath)
	if err := filepath.Walk(srcPath, func(path string, info os.FileInfo, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if path == dstPath || info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		w, err := zw.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}); err != nil {
		return err
	}
	chownWebPath(dstPath, false)
	return nil
}

const (
	maxUnzipEntryBytes = 256 * 1024 * 1024
	maxUnzipTotalBytes = 512 * 1024 * 1024
	maxUnzipEntries    = 5000
)

func fsUnzip(rootDir, src, dst string) error {
	srcPath, err := safeWebPath(rootDir, src)
	if err != nil {
		return err
	}
	dstPath, err := safeWebPath(rootDir, dst)
	if err != nil {
		return err
	}
	r, err := zip.OpenReader(srcPath)
	if err != nil {
		return err
	}
	defer r.Close()
	if len(r.File) > maxUnzipEntries {
		return fmt.Errorf("archive exceeds max entry count (%d)", maxUnzipEntries)
	}
	var totalWritten int64
	for _, f := range r.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive symlink entry %q is not permitted", f.Name)
		}
		target, err := safeWebPath(dstPath, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		n, cpErr := io.Copy(out, io.LimitReader(rc, maxUnzipEntryBytes+1))
		out.Close()
		rc.Close()
		if cpErr != nil {
			return cpErr
		}
		if n > maxUnzipEntryBytes {
			_ = os.Remove(target)
			return fmt.Errorf("archive entry %q exceeds per-file extraction limit (%d bytes)", f.Name, maxUnzipEntryBytes)
		}
		totalWritten += n
		if totalWritten > maxUnzipTotalBytes {
			_ = os.Remove(target)
			return fmt.Errorf("archive exceeds cumulative extraction limit (%d bytes)", maxUnzipTotalBytes)
		}
	}
	chownWebPath(dstPath, true)
	return nil
}

func provisionDB(p rpc.DBProvisionParams) error {
	if err := validateDBIdentifier(p.DBName); err != nil {
		return err
	}
	if err := validateDBIdentifier(p.DBUser); err != nil {
		return err
	}
	if strings.ContainsRune(p.DBPass, '\x00') || len(p.DBPass) < 8 {
		return fmt.Errorf("invalid database password")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch p.Engine {
	case "postgresql":
		dsn := os.Getenv("PANEL_PG_ADMIN_DSN")
		if dsn == "" {
			dsn = "postgres:///postgres?host=/var/run/postgresql"
		}
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return fmt.Errorf("pg admin connect: %w", err)
		}
		defer conn.Close(ctx)
		var createUserSQL, createDBSQL, dropUserSQL string
		if err := conn.QueryRow(ctx, "SELECT format('CREATE USER %I WITH PASSWORD %L', $1::text, $2::text)", p.DBUser, p.DBPass).Scan(&createUserSQL); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, createUserSQL); err != nil {
			return err
		}
		if err := conn.QueryRow(ctx, "SELECT format('CREATE DATABASE %I OWNER %I', $1::text, $2::text)", p.DBName, p.DBUser).Scan(&createDBSQL); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, createDBSQL); err != nil {
			if conn.QueryRow(ctx, "SELECT format('DROP USER IF EXISTS %I', $1::text)", p.DBUser).Scan(&dropUserSQL) == nil {
				_, _ = conn.Exec(ctx, dropUserSQL)
			}
			return err
		}
		return nil

	case "mariadb":
		escapedPass, err := escapeMySQLStringLit(p.DBPass)
		if err != nil {
			return err
		}
		dsn := os.Getenv("PANEL_MARIADB_ADMIN_DSN")
		if dsn == "" {
			dsn = "root@unix(/run/mysqld/mysqld.sock)/"
		}
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", p.DBName)); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'", p.DBUser, escapedPass)); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'", p.DBName, p.DBUser)); err != nil {
			return err
		}
		_, err = db.ExecContext(ctx, "FLUSH PRIVILEGES")
		return err

	default:
		return fmt.Errorf("unsupported db engine %q", p.Engine)
	}
}

func dropDB(p rpc.DBProvisionParams) error {
	if err := validateDBIdentifier(p.DBName); err != nil {
		return err
	}
	if err := validateDBIdentifier(p.DBUser); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch p.Engine {
	case "postgresql":
		dsn := os.Getenv("PANEL_PG_ADMIN_DSN")
		if dsn == "" {
			dsn = "postgres:///postgres?host=/var/run/postgresql"
		}
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		_, _ = conn.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", p.DBName)
		var dropDBSQL, dropUserSQL string
		if err := conn.QueryRow(ctx, "SELECT format('DROP DATABASE IF EXISTS %I', $1::text)", p.DBName).Scan(&dropDBSQL); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, dropDBSQL); err != nil {
			return fmt.Errorf("drop database %s: %w", p.DBName, err)
		}
		if err := conn.QueryRow(ctx, "SELECT format('DROP USER IF EXISTS %I', $1::text)", p.DBUser).Scan(&dropUserSQL); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, dropUserSQL); err != nil {
			return fmt.Errorf("drop user %s: %w", p.DBUser, err)
		}
		return nil

	case "mariadb":
		dsn := os.Getenv("PANEL_MARIADB_ADMIN_DSN")
		if dsn == "" {
			dsn = "root@unix(/run/mysqld/mysqld.sock)/"
		}
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", p.DBName)); err != nil {
			return fmt.Errorf("drop database %s: %w", p.DBName, err)
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("DROP USER IF EXISTS '%s'@'localhost'", p.DBUser)); err != nil {
			return fmt.Errorf("drop user %s: %w", p.DBUser, err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported db engine %q", p.Engine)
	}
}
