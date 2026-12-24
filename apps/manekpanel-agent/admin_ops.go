package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/web/acme"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

var (
	safeFail2banJailRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	safeCronFieldRe    = regexp.MustCompile(`^[a-zA-Z0-9*/,_-]+$`)
	safeCronUserRe     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	allowedResticEnv   = map[string]bool{
		"AWS_ACCESS_KEY_ID":     true,
		"AWS_SECRET_ACCESS_KEY": true,
		"AWS_DEFAULT_REGION":    true,
		"AWS_SESSION_TOKEN":     true,
	}
	allowedBackupRoots = []string{"/var/www", "/etc/manekpanel", "/var/backups"}

	ptyTicketMu sync.Mutex
	ptyTickets  = map[string]time.Time{}
)

func dispatchAdminOps(req rpc.Request) (any, bool, error) {
	switch req.Method {
	case "ApplyFirewall":
		var p rpc.FirewallApplyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, applyFirewall(p.Script)

	case "Fail2banStatus":
		return fail2banStatus(), true, nil

	case "Fail2banUnban":
		var p rpc.Fail2banUnbanParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, fail2banUnban(p.Jail, p.IP)

	case "ApplyFail2banConfig":
		var p rpc.Fail2banConfigParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, applyFail2banConfig(p)

	case "SetServerIdentity":
		var p rpc.ServerIdentityParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := setServerIdentity(p)
		return res, true, err

	case "UpdateWebmailBranding":
		var p rpc.WebmailBrandingParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, updateWebmailBranding(p)

	case "RunBackup":
		var p rpc.BackupRunParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := runResticBackup(p)
		return res, true, err

	case "ListBackupSnapshots":
		var p rpc.BackupRepoParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		snaps, err := listBackupSnapshots(p)
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"snapshots": snaps}, true, nil

	case "VerifyBackup":
		var p rpc.BackupVerifyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := verifyBackupRepo(p)
		return res, true, err

	case "RestoreBackup":
		var p rpc.BackupRestoreParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := restoreFromResticSnapshot(p)
		return res, true, err

	case "ExportCapsule":
		var p rpc.CapsuleExportParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := exportCapsuleBundle(p)
		return res, true, err

	case "ImportCapsule":
		var p rpc.CapsuleImportParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := importCapsuleBundle(p)
		return res, true, err

	case "DiskSpaceStatus":
		return getDiskSpaceStatus(), true, nil

	case "SyncCronJobs":
		var p rpc.CronSyncParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, syncCronJobs(p.Content)

	case "StartPanelUpdate":
		var p rpc.StartPanelUpdateParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, startPanelUpdate(p)

	case "PanelUpdateStatus":
		return getPanelUpdateStatus(), true, nil

	case "SetServerTimezone":
		var p rpc.ServerTimezoneParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		return nil, true, setHostTimezone(p.Timezone)

	default:
		if res, handled, err := dispatchSecurityOps(req); handled {
			return res, true, err
		}
		return nil, false, nil
	}
}

func applyFirewall(script string) error {
	sshPort := detectCustomSSHPort()
	if sshPort > 0 && sshPort != 22 && !strings.Contains(script, fmt.Sprintf(" %d", sshPort)) && !strings.Contains(script, fmt.Sprintf("{ %d,", sshPort)) {
		script = strings.Replace(script, "tcp dport {", fmt.Sprintf("tcp dport { %d,", sshPort), 1)
	}
	_ = os.MkdirAll("/etc/nftables.d", 0o755)
	persistPath := "/etc/nftables.d/manekpanel.nft"
	compatPath := "/etc/nftables-manekpanel.nft"
	if err := os.WriteFile(persistPath, []byte(script), 0o640); err != nil {
		return err
	}
	_ = os.WriteFile(compatPath, []byte(script), 0o640)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "nft", "-c", "-f", persistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("nft syntax check failed: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "nft", "-f", persistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func detectCustomSSHPort() int {
	if raw, err := os.ReadFile(sshdManagedDropInPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) == 2 && strings.EqualFold(fields[0], "Port") {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	if raw, err := os.ReadFile("/etc/manekpanel/install.env"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "SSH_PORT=") {
				v := strings.Trim(strings.TrimPrefix(line, "SSH_PORT="), `" `)
				if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return 22
}

func fail2banStatus() rpc.Fail2banStatusResult {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "fail2ban-client", "status").CombinedOutput()
	if err != nil {
		return rpc.Fail2banStatusResult{Available: false}
	}
	res := rpc.Fail2banStatusResult{Available: true}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Jail list:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				for _, j := range strings.Split(parts[1], ",") {
					jail := strings.TrimSpace(j)
					if jail == "" {
						continue
					}
					res.Jails = append(res.Jails, rpc.Fail2banJail{
						Name:      jail,
						BannedIPs: queryFail2banJailIPs(ctx, jail),
					})
				}
			}
		}
	}
	return res
}

func queryFail2banJailIPs(ctx context.Context, jail string) []string {
	if !safeFail2banJailRe.MatchString(jail) {
		return nil
	}
	out, err := exec.CommandContext(ctx, "fail2ban-client", "status", "--", jail).CombinedOutput()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Banned IP list:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.Fields(parts[1])
			}
		}
	}
	return nil
}

func fail2banUnban(jail, ip string) error {
	jail = strings.TrimSpace(jail)
	if !safeFail2banJailRe.MatchString(jail) {
		return fmt.Errorf("invalid fail2ban jail %q", jail)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("invalid IP address %q", ip)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "fail2ban-client", "set", jail, "unbanip", "--", addr.Unmap().String()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("unban failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderStalwartFail2banFiles renders both filter and jail definitions deterministically.
func RenderStalwartFail2banFiles(p rpc.Fail2banConfigParams) (filterConf, jailConf string, err error) {
	if p.MaxRetry < 2 || p.MaxRetry > 50 {
		return "", "", fmt.Errorf("fail2ban max_retry must be between 2 and 50")
	}
	if p.FindTimeSec < 60 || p.FindTimeSec > 86400 {
		return "", "", fmt.Errorf("fail2ban find_time_sec must be between 60 and 86400")
	}
	if p.BanTimeSec < 60 || p.BanTimeSec > 604800 {
		return "", "", fmt.Errorf("fail2ban ban_time_sec must be between 60 and 604800")
	}
	filterConf = `[Definition]
failregex = ^.*\b(?:auth\.failed|smtp\.authentication-failed)\b.*?\blistenerId\s*=\s*"(?:imaps?|smtps?|submissions?|submission|pop3s?|http)".*?\bremoteIp\s*=\s*"?<HOST>"?
ignoreregex =
`
	jailConf = fmt.Sprintf(`[stalwart]
enabled = true
port = smtp,465,587,imap,993,995,80,443
protocol = tcp
filter = stalwart
logpath = /var/log/stalwart/stalwart.log*
maxretry = %d
findtime = %d
bantime = %d
`, p.MaxRetry, p.FindTimeSec, p.BanTimeSec)
	return filterConf, jailConf, nil
}

func applyFail2banConfig(p rpc.Fail2banConfigParams) error {
	filterConf, jailConf, err := RenderStalwartFail2banFiles(p)
	if err != nil {
		return err
	}
	if err := os.WriteFile("/etc/fail2ban/filter.d/stalwart.conf", []byte(filterConf), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/fail2ban/jail.d/stalwart.conf", []byte(jailConf), 0o644); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	syncFail2banSSHDJail(ctx, detectCustomSSHPort(), p.MaxRetry, p.FindTimeSec, p.BanTimeSec)
	out, err := exec.CommandContext(ctx, "systemctl", "reload-or-restart", "fail2ban").CombinedOutput()
	if err != nil {
		return fmt.Errorf("fail2ban reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func setServerIdentity(p rpc.ServerIdentityParams) (*rpc.ServerIdentityResult, error) {
	dom := strings.ToLower(strings.TrimSpace(p.Hostname))
	if !safeDomainRe.MatchString(dom) {
		return nil, fmt.Errorf("invalid hostname %q", p.Hostname)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if out, err := exec.CommandContext(ctx, "hostnamectl", "set-hostname", dom).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("hostnamectl: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if hostsB, err := os.ReadFile("/etc/hosts"); err == nil && !strings.Contains(string(hostsB), dom) {
		line := fmt.Sprintf("127.0.1.1 %s\n", dom)
		_ = os.WriteFile("/etc/hosts", append(hostsB, []byte(line)...), 0o644)
	}
	if err := upsertEnvFile("/etc/manekpanel/manekpanel.env", "PANEL_HOSTNAME", dom, "manekpanel"); err != nil {
		return nil, err
	}
	_ = upsertEnvFile("/etc/manekpanel/agent.env", "PANEL_HOSTNAME", dom, "root")
	agentCfg := config.LoadFromEnvFile("/etc/manekpanel/agent.env")

	_ = os.MkdirAll("/var/www/_acme", 0o755)
	certPath := filepath.Join("/etc/manekpanel/certs", dom, "fullchain.pem")
	keyPath := filepath.Join("/etc/manekpanel/certs", dom, "privkey.pem")
	_, cErr := os.Stat(certPath)
	_, kErr := os.Stat(keyPath)
	sslReady := cErr == nil && kErr == nil

	availPath := "/etc/nginx/sites-available/manekpanel.conf"
	enabledPath := "/etc/nginx/sites-enabled/manekpanel.conf"
	_ = os.Remove("/etc/nginx/sites-enabled/default")
	prevConf, hadPrev := readIfExists(availPath)

	writeAndTestNginx := func(content string) error {
		if err := os.WriteFile(availPath, []byte(content), 0o644); err != nil {
			return err
		}
		_ = os.Symlink(availPath, enabledPath)
		nCtx, nCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer nCancel()
		if out, err := exec.CommandContext(nCtx, "nginx", "-t").CombinedOutput(); err != nil {
			if hadPrev {
				_ = os.WriteFile(availPath, prevConf, 0o644)
			}
			return fmt.Errorf("nginx -t failed: %s", strings.TrimSpace(string(out)))
		}
		if out, err := exec.CommandContext(nCtx, "systemctl", "reload", "nginx").CombinedOutput(); err != nil {
			return fmt.Errorf("nginx reload: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	hasV6 := hasHostIPv6()
	rejectHandshake := nginx.SupportsSSLRejectHandshake()
	if !sslReady || p.IssueSSL {
		httpConf, err := nginx.RenderPanelHostWithOpts(nginx.PanelHostOpts{
			Hostname:           dom,
			SSLEnabled:         false,
			SSLRejectHandshake: rejectHandshake,
			ListenIPv6:         hasV6,
			PanelUpstream:      agentCfg.ListenAddr,
			StalwartUpstream:   agentCfg.StalwartBaseURL,
		})
		if err != nil {
			return nil, err
		}
		if !sslReady {
			if err := writeAndTestNginx(httpConf); err != nil {
				return nil, err
			}
		}
		if p.IssueSSL {
			email := strings.TrimSpace(p.AdminEmail)
			if email == "" {
				email = "admin@" + dom
			}
			res, err := acme.IssueHTTP01(dom, email, "/var/www/_acme", "/etc/manekpanel/certs")
			if err != nil {
				return nil, fmt.Errorf("acme ssl for %s: %w", dom, err)
			}
			certPath = res.CertPath
			keyPath = res.KeyPath
			sslReady = true
			_ = upsertEnvFile("/etc/manekpanel/install.env", "PANEL_ADMIN_EMAIL", email, "root")
			_ = upsertEnvFile("/etc/manekpanel/install.env", "PANEL_SSL_MODE", "acme", "root")
		}
	}

	finalConf, err := nginx.RenderPanelHostWithOpts(nginx.PanelHostOpts{
		Hostname:           dom,
		SSLEnabled:         sslReady,
		SSLRejectHandshake: rejectHandshake,
		ListenIPv6:         hasV6,
		PanelUpstream:      agentCfg.ListenAddr,
		StalwartUpstream:   agentCfg.StalwartBaseURL,
	})
	if err != nil {
		return nil, err
	}
	if err := writeAndTestNginx(finalConf); err != nil {
		return nil, err
	}

	out := &rpc.ServerIdentityResult{
		Hostname:   dom,
		SSLEnabled: sslReady,
	}
	if sslReady {
		out.SSLIssuer = detectCertIssuer(certPath)
		if out.SSLIssuer == "selfsigned" {
			_ = upsertEnvFile("/etc/manekpanel/install.env", "PANEL_SSL_MODE", "selfsigned", "root")
		}
		out.CertPath = certPath
		out.KeyPath = keyPath
		if cb, err := os.ReadFile(certPath); err == nil {
			out.CertPEM = string(cb)
		}
		if kb, err := os.ReadFile(keyPath); err == nil {
			out.KeyPEM = string(kb)
		}
	}
	return out, nil
}

func detectCertIssuer(certPath string) string {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "selfsigned"
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return "selfsigned"
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "selfsigned"
	}
	if cert.Subject.String() == cert.Issuer.String() {
		return "selfsigned"
	}
	return "letsencrypt"
}

func hasHostIPv6() bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" && !strings.HasSuffix(strings.TrimSpace(line), " lo") {
			return true
		}
	}
	return false
}

func writeBrandingSVGFiles(brandingDir, rawSVG string, names ...string) error {
	clean := strings.TrimSpace(rawSVG)
	if clean == "" {
		return nil
	}
	low := strings.ToLower(clean)
	if len(clean) > 128*1024 || !strings.Contains(low, "<svg") || strings.Contains(low, "<script") || strings.Contains(low, "<foreignobject") {
		return fmt.Errorf("invalid or unsafe SVG branding payload")
	}
	if err := os.MkdirAll(brandingDir, 0o755); err != nil {
		return err
	}
	for _, name := range names {
		dest := filepath.Join(brandingDir, name)
		if err := os.WriteFile(dest, append([]byte(clean), '\n'), 0o644); err != nil {
			return err
		}
		chownWebPath(dest, false)
	}
	return nil
}

func updateWebmailBranding(p rpc.WebmailBrandingParams) error {
	const webmailDir = "/var/www/bulwark-webmail/mail"
	const cfgPath = webmailDir + "/config.json"
	brandingDir := filepath.Join(webmailDir, "branding")

	if _, err := os.Stat(webmailDir); os.IsNotExist(err) {
		return nil
	}
	if err := writeBrandingSVGFiles(brandingDir, p.FaviconSVG, "favicon.svg", "Bulwark_Favicon.svg"); err != nil {
		return err
	}
	if err := writeBrandingSVGFiles(brandingDir, p.LogoLightSVG, "logo-light.svg", "Bulwark_Logo_Color.svg"); err != nil {
		return err
	}
	if err := writeBrandingSVGFiles(brandingDir, p.LogoDarkSVG, "logo-dark.svg", "Bulwark_Logo_White.svg"); err != nil {
		return err
	}

	brand := strings.TrimSpace(p.AppName)
	if brand == "" && strings.TrimSpace(p.Hostname) == "" {
		return nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if brand != "" {
		doc["appName"] = brand + " — Webmail"
		doc["loginCompanyName"] = brand + " Webmail"
	}
	if host := strings.TrimSpace(p.Hostname); host != "" {
		doc["_panelHostname"] = host
		if cur, _ := doc["jmapServerUrl"].(string); cur == "" || cur == "same-origin" {
			doc["jmapServerUrl"] = "https://" + host
		}
	}
	for _, key := range []string{"faviconUrl", "appLogoLightUrl", "appLogoDarkUrl", "loginLogoLightUrl", "loginLogoDarkUrl"} {
		if v, ok := doc[key].(string); ok && strings.HasPrefix(v, "/branding/") {
			doc[key] = "/mail" + v
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfgPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	chownWebPath(cfgPath, false)
	return nil
}

func upsertEnvFile(path, key, val, ownerName string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var lines []string
	replaced := false
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, key+"=") {
			lines = append(lines, key+"="+val)
			replaced = true
		} else {
			lines = append(lines, line)
		}
	}
	if !replaced {
		lines = append(lines, key+"="+val)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if os.Geteuid() == 0 && ownerName != "" {
		if u, uErr := user.Lookup(ownerName); uErr == nil {
			uid, err1 := strconv.Atoi(u.Uid)
			gid, err2 := strconv.Atoi(u.Gid)
			if err1 == nil && err2 == nil {
				_ = os.Chown(path, uid, gid)
			}
		}
	}
	return nil
}

func validateCronContent(content string) error {
	if strings.ContainsRune(content, '\r') || strings.ContainsRune(content, '\x00') {
		return fmt.Errorf("invalid control characters in cron configuration")
	}
	for idx, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "SHELL=/bin/bash" || trimmed == "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin" {
			continue
		}
		if strings.Contains(trimmed, "=") && !strings.ContainsAny(trimmed[:strings.Index(trimmed, "=")], " \t") {
			return fmt.Errorf("disallowed cron environment assignment on line %d", idx+1)
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 7 {
			return fmt.Errorf("invalid cron entry on line %d: expected 5 schedule fields, user, and command", idx+1)
		}
		for i := 0; i < 5; i++ {
			if !safeCronFieldRe.MatchString(fields[i]) {
				return fmt.Errorf("invalid cron schedule field %q on line %d", fields[i], idx+1)
			}
		}
		if !safeCronUserRe.MatchString(fields[5]) {
			return fmt.Errorf("invalid cron run_as user %q on line %d", fields[5], idx+1)
		}
	}
	return nil
}

func syncCronJobs(content string) error {
	if err := validateCronContent(content); err != nil {
		return err
	}
	return os.WriteFile("/etc/cron.d/manekpanel", []byte(content), 0o644)
}

// Backup helpers moved to backup_ops.go.

func issuePTYTicket() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	now := time.Now()
	ptyTicketMu.Lock()
	defer ptyTicketMu.Unlock()
	for k, exp := range ptyTickets {
		if !exp.After(now) {
			delete(ptyTickets, k)
		}
	}
	if len(ptyTickets) >= 32 {
		ptyTickets = map[string]time.Time{}
	}
	ptyTickets[tok] = now.Add(20 * time.Second)
	return tok, nil
}

func consumePTYTicket(tok string) bool {
	tok = strings.TrimSpace(tok)
	if len(tok) != 64 {
		return false
	}
	now := time.Now()
	ptyTicketMu.Lock()
	defer ptyTicketMu.Unlock()
	matched := false
	var matchedKey string
	for k, exp := range ptyTickets {
		if !exp.After(now) {
			delete(ptyTickets, k)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k), []byte(tok)) == 1 {
			matched = true
			matchedKey = k
		}
	}
	if matched {
		delete(ptyTickets, matchedKey)
	}
	return matched
}

// startPTYServer listens on a sibling Unix socket for interactive Web Terminal sessions.
func startPTYServer(ctx context.Context, rpcSocketPath string) {
	ptySock := filepath.Join(filepath.Dir(rpcSocketPath), "pty.sock")
	_ = os.Remove(ptySock)
	ln, err := net.Listen("unix", ptySock)
	if err != nil {
		return
	}
	_ = os.Chmod(ptySock, 0o660)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handlePTYConn(conn)
	}
}

func handlePTYConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(io.LimitReader(conn, 256))
	authLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	const prefix = "AUTH "
	if !strings.HasPrefix(authLine, prefix) || !consumePTYTicket(strings.TrimPrefix(authLine, prefix)) {
		_, _ = io.WriteString(conn, "\r\n[unauthorized PTY session]\r\n")
		return
	}

	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return
	}
	defer func() {
		_ = ptmx.Close()
		_ = cmd.Wait()
	}()
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: 30, Cols: 110})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(ptmx, io.MultiReader(br, conn))
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, ptmx)
		done <- struct{}{}
	}()
	<-done
}

const (
	panelUpdaterBin = "/usr/local/bin/manekpanel-update"
	panelUpdateLog  = "/var/log/manekpanel-update.log"
	panelUpdateUnit = "manekpanel-upgrade.service"
)

func startPanelUpdate(p rpc.StartPanelUpdateParams) error {
	ch := strings.ToLower(strings.TrimSpace(p.Channel))
	if ch == "" {
		ch = "stable"
	}
	if ch != "stable" && ch != "edge" {
		return fmt.Errorf("invalid update channel %q (expected stable or edge)", p.Channel)
	}
	if _, err := os.Stat(panelUpdaterBin); err != nil {
		return fmt.Errorf("updater binary missing at %s", panelUpdaterBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "is-active", panelUpdateUnit).Output(); err == nil {
		st := strings.TrimSpace(string(out))
		if st == "active" || st == "activating" {
			return fmt.Errorf("a panel update is already running")
		}
	}

	_ = exec.CommandContext(ctx, "systemctl", "reset-failed", panelUpdateUnit).Run()
	args := []string{"--unit=manekpanel-upgrade", "--collect", panelUpdaterBin, "--yes", "--channel", ch}
	if p.Force {
		args = append(args, "--force")
	}
	if out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("start update unit: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func getPanelUpdateStatus() rpc.PanelUpdateStatusResult {
	res := rpc.PanelUpdateStatusResult{LogLines: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "is-active", panelUpdateUnit).Output(); err == nil {
		st := strings.TrimSpace(string(out))
		res.Running = st == "active" || st == "activating"
	}
	if raw, err := os.ReadFile(panelUpdateLog); err == nil {
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) > 120 {
			lines = lines[len(lines)-120:]
		}
		if !(len(lines) == 1 && lines[0] == "") {
			res.LogLines = lines
		}
	}
	return res
}

var safeTimezoneRe = regexp.MustCompile(`^[A-Za-z0-9_/+\\-]{1,64}$`)

func readHostTimezone() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil {
		if tz := strings.TrimSpace(string(out)); tz != "" {
			return tz
		}
	}
	if raw, err := os.ReadFile("/etc/timezone"); err == nil {
		if tz := strings.TrimSpace(string(raw)); tz != "" {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		const prefix = "/usr/share/zoneinfo/"
		if idx := strings.Index(target, prefix); idx >= 0 {
			if tz := strings.TrimSpace(target[idx+len(prefix):]); tz != "" {
				return tz
			}
		}
	}
	return "UTC"
}

func setHostTimezone(raw string) error {
	tz := strings.TrimSpace(raw)
	if tz == "" || strings.EqualFold(tz, "local") || strings.Contains(tz, "..") || !safeTimezoneRe.MatchString(tz) {
		return fmt.Errorf("invalid timezone %q", raw)
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return fmt.Errorf("unknown timezone %q: %w", tz, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "timedatectl", "set-timezone", tz).CombinedOutput(); err == nil {
		return nil
	} else {
		zonePath := filepath.Join("/usr/share/zoneinfo", tz)
		if _, stErr := os.Stat(zonePath); stErr != nil {
			return fmt.Errorf("timedatectl set-timezone: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		tmpLink := "/etc/localtime.tmp"
		_ = os.Remove(tmpLink)
		if lErr := os.Symlink(zonePath, tmpLink); lErr != nil {
			return fmt.Errorf("symlink timezone: %w", lErr)
		}
		if rErr := os.Rename(tmpLink, "/etc/localtime"); rErr != nil {
			_ = os.Remove(tmpLink)
			return fmt.Errorf("replace /etc/localtime: %w", rErr)
		}
		_ = os.WriteFile("/etc/timezone", []byte(tz+"\n"), 0o644)
	}
	return nil
}
