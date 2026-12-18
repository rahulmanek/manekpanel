package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/web/acme"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

const (
	ansiCyan  = "\033[1;36m"
	ansiGreen = "\033[1;32m"
	ansiAmber = "\033[1;33m"
	ansiDim   = "\033[2m"
	ansiBold  = "\033[1m"
	ansiReset = "\033[0m"
)

func printBrandBanner(detectedIP, detectedHost string) {
	fmt.Println()
	fmt.Printf("%s╔══════════════════════════════════════════════════════════════════════╗%s\n", ansiCyan, ansiReset)
	fmt.Printf("%s║                                                                      ║%s\n", ansiCyan, ansiReset)
	fmt.Printf("%s║%s   %sManekPanel — Powered by iDevelop Pro (Rahul Manek)%s                 %s║%s\n", ansiCyan, ansiReset, ansiBold, ansiReset, ansiCyan, ansiReset)
	fmt.Printf("%s║%s   %s100%% Go + Stalwart Mail v1.x + PostgreSQL + Nginx%s                  %s║%s\n", ansiCyan, ansiReset, ansiDim, ansiReset, ansiCyan, ansiReset)
	fmt.Printf("%s║                                                                      ║%s\n", ansiCyan, ansiReset)
	fmt.Printf("%s╚══════════════════════════════════════════════════════════════════════╝%s\n", ansiCyan, ansiReset)
	fmt.Printf("  Detected Server IPv4 : %s%s%s\n", ansiGreen, detectedIP, ansiReset)
	fmt.Printf("  Detected OS Hostname : %s%s%s\n\n", ansiGreen, detectedHost, ansiReset)
}

func runSetupCommand(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	hostnameFlag := fs.String("hostname", "", "Primary panel and mail server FQDN (e.g. post.example.com)")
	emailFlag := fs.String("email", "", "Owner administrator email address")
	passFlag := fs.String("password", "", "Owner administrator password (auto-generated if blank in --yes mode)")
	brandFlag := fs.String("brand", "ManekPanel", "Control panel & webmail brand name")
	dkimSelFlag := fs.String("dkim-selector", "manekpanel", "Default DKIM DNS selector")
	panelPathFlag := fs.String("panel-path", "/manekpanel", "Admin control panel URL path (e.g. /manekpanel)")
	noSSL := fs.Bool("no-ssl", false, "Skip automated Let's Encrypt TLS certificate issuance")
	nonInteractive := fs.Bool("yes", false, "Run non-interactively using flags/defaults")
	_ = fs.Parse(args)

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "[ERR] manekpanel setup must run as root")
		os.Exit(1)
	}

	pubIP := detectPublicIPv4()
	osHost, _ := os.Hostname()
	if osHost == "" {
		osHost = "mail.example.com"
	}

	printBrandBanner(pubIP, osHost)

	reader := bufio.NewReader(os.Stdin)
	ask := func(label, def string) string {
		if def != "" {
			fmt.Printf("  %s?%s %s [%s%s%s]: ", ansiCyan, ansiReset, label, ansiDim, def, ansiReset)
		} else {
			fmt.Printf("  %s?%s %s: ", ansiCyan, ansiReset, label)
		}
		line, _ := reader.ReadString('\n')
		val := strings.TrimSpace(line)
		if val == "" {
			return def
		}
		return val
	}

	hostname := strings.ToLower(strings.TrimSpace(*hostnameFlag))
	adminEmail := strings.ToLower(strings.TrimSpace(*emailFlag))
	adminPass := *passFlag
	wantSSL := !*noSSL

	if !*nonInteractive {
		fmt.Printf("%s  Initial Setup (additional settings can be configured in the admin console later)%s\n\n", ansiBold, ansiReset)
		if hostname == "" {
			hostname = strings.ToLower(ask("Panel & Mail Server Hostname (FQDN)", osHost))
		}
		for adminEmail == "" || !strings.Contains(adminEmail, "@") {
			defaultEmail := "admin@" + hostname
			if hostname == "" || hostname == "mail.example.com" {
				defaultEmail = "admin@example.com"
			}
			adminEmail = strings.ToLower(ask("Owner Admin Email", defaultEmail))
		}
		if adminPass == "" {
			p := promptPassword(reader, "Owner admin password (leave blank to generate a random password)")
			if strings.TrimSpace(p) == "" {
				adminPass = randHex(10) + "!Ap9"
			} else {
				adminPass = p
			}
		}
		sslAns := strings.ToLower(ask("Issue Let's Encrypt SSL automatically? (requires A record -> "+pubIP+") [Y/n]", "y"))
		wantSSL = sslAns == "" || sslAns == "y" || sslAns == "yes"
	} else {
		if hostname == "" {
			hostname = strings.ToLower(osHost)
		}
		if adminEmail == "" {
			adminEmail = "admin@" + hostname
		}
		if adminPass == "" {
			adminPass = randHex(10) + "!Ap9"
		}
	}

	fmt.Printf("\n%s  ==> Provisioning %s (%s)...%s\n\n", ansiCyan, strings.TrimSpace(*brandFlag), hostname, ansiReset)

	step := func(label string, fn func() error) {
		fmt.Printf("  [..] %s", label)
		if err := fn(); err != nil {
			fmt.Printf("\r  %s[FAIL]%s %s: %v\n", "\033[1;31m", ansiReset, label, err)
			os.Exit(1)
		}
		fmt.Printf("\r  %s[OK]%s   %s\n", ansiGreen, ansiReset, label)
	}

	var dbPass, masterKey, hookSecret, stalwartAdminPass string

	step("Ensuring system users ('manekpanel', 'manekpanel-sftp') & runtime directories", func() error {
		if exec.Command("id", "-u", "manekpanel").Run() != nil {
			if out, err := exec.Command("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "manekpanel").CombinedOutput(); err != nil {
				return fmt.Errorf("useradd manekpanel: %v (%s)", err, string(out))
			}
		}
		if exec.Command("getent", "group", "www-data").Run() != nil {
			_ = exec.Command("groupadd", "--system", "www-data").Run()
		}
		if exec.Command("id", "-u", "manekpanel-sftp").Run() != nil {
			if out, err := exec.Command("useradd", "--system", "--no-create-home", "--gid", "www-data", "--shell", "/usr/sbin/nologin", "manekpanel-sftp").CombinedOutput(); err != nil {
				return fmt.Errorf("useradd manekpanel-sftp: %v (%s)", err, string(out))
			}
		}
		for _, d := range []string{"/etc/manekpanel", "/etc/manekpanel/certs", "/var/lib/manekpanel/quarantine", "/var/lib/manekpanel/exports", "/var/lib/manekpanel-sftp", "/var/www/_acme"} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return err
			}
		}
		_ = exec.Command("chown", "-R", "manekpanel:manekpanel", "/var/lib/manekpanel").Run()
		_ = exec.Command("chown", "-R", "manekpanel-sftp:www-data", "/var/lib/manekpanel-sftp").Run()
		_ = exec.Command("chown", "root:www-data", "/var/www").Run()
		_ = exec.Command("chmod", "0755", "/var/www").Run()
		if exec.Command("id", "-u", "stalwart-mail").Run() == nil {
			_ = os.MkdirAll("/var/log/stalwart", 0o750)
			_ = exec.Command("chown", "-R", "stalwart-mail:stalwart-mail", "/var/log/stalwart").Run()
		}
		return nil
	})

	step("Setting OS hostname & hosts mapping", func() error {
		if err := exec.Command("hostnamectl", "set-hostname", hostname).Run(); err != nil {
			_ = os.WriteFile("/etc/hostname", []byte(hostname+"\n"), 0o644)
		}
		if hb, err := os.ReadFile("/etc/hosts"); err == nil && !strings.Contains(string(hb), hostname) {
			_ = os.WriteFile("/etc/hosts", append(hb, []byte("127.0.1.1 "+hostname+"\n")...), 0o644)
		}
		return nil
	})

	step("Configuring PostgreSQL role & database", func() error {
		existing := loadEnvMap("/etc/manekpanel/manekpanel.env")
		if dsn := existing["PANEL_DATABASE_URL"]; dsn != "" {
			return nil
		}
		dbPass = randHex(20)
		sql := fmt.Sprintf(`DO $$ BEGIN
IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'manekpanel') THEN
  CREATE ROLE manekpanel LOGIN PASSWORD '%s';
ELSE
  ALTER ROLE manekpanel WITH LOGIN PASSWORD '%s';
END IF;
END $$;`, dbPass, dbPass)
		cmd := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", "psql -v ON_ERROR_STOP=1")
		cmd.Stdin = strings.NewReader(sql)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("create role: %v (%s)", err, string(out))
		}
		checkDB := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='manekpanel'\"")
		out, _ := checkDB.Output()
		if strings.TrimSpace(string(out)) != "1" {
			mkDB := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", "createdb -O manekpanel manekpanel")
			if dbOut, err := mkDB.CombinedOutput(); err != nil {
				return fmt.Errorf("createdb: %v (%s)", err, string(dbOut))
			}
		}
		extCmd := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", "psql -d manekpanel -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE EXTENSION IF NOT EXISTS pg_trgm;'")
		if extOut, err := extCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("create extensions: %v (%s)", err, string(extOut))
		}
		return nil
	})

	step("Generating master keys & /etc/manekpanel/*.env", func() error {
		existing := loadEnvMap("/etc/manekpanel/manekpanel.env")
		masterKey = existing["PANEL_MASTER_KEY"]
		if masterKey == "" {
			masterKey = randHex(32)
		}
		hookSecret = existing["PANEL_HOOK_SECRET"]
		if hookSecret == "" {
			hookSecret = randHex(24)
		}
		dbURL := existing["PANEL_DATABASE_URL"]
		if dbURL == "" {
			dbURL = fmt.Sprintf("postgres://manekpanel:%s@127.0.0.1:5432/manekpanel?sslmode=disable", dbPass)
		}
		swKey := existing["STALWART_ADMIN_KEY"]
		if swKey == "" {
			stalwartAdminPass = randHex(20)
			swKey = "admin:" + stalwartAdminPass
		}
		swURL := existing["STALWART_BASE_URL"]
		if swURL == "" {
			swURL = "http://127.0.0.1:8085"
		}
		listenAddr := existing["PANEL_LISTEN_ADDR"]
		if listenAddr == "" {
			listenAddr = "127.0.0.1:8080"
		}

		panelEnv := fmt.Sprintf(`PANEL_ALLOW_DEV_DEFAULTS=0
PANEL_DEV_INSECURE_COOKIE=0
PANEL_LISTEN_ADDR=%s
PANEL_DATABASE_URL=%s
PANEL_MASTER_KEY=%s
PANEL_AGENT_SOCKET=/run/manekpanel-agent/agent.sock
PANEL_QUARANTINE_DIR=/var/lib/manekpanel/quarantine
PANEL_HOSTNAME=%s
PANEL_HOOK_SECRET=%s
STALWART_BASE_URL=%s
STALWART_ADMIN_KEY=%s
STALWART_SMTP_HOST=127.0.0.1:587
STALWART_LMTP_HOST=127.0.0.1:24
PANEL_TRUSTED_PROXIES=127.0.0.1/32,::1/128
`, listenAddr, dbURL, masterKey, hostname, hookSecret, swURL, swKey)
		if err := os.WriteFile("/etc/manekpanel/manekpanel.env", []byte(panelEnv), 0o600); err != nil {
			return err
		}
		_ = exec.Command("chown", "manekpanel:manekpanel", "/etc/manekpanel/manekpanel.env").Run()

		agentEnv := fmt.Sprintf(`PANEL_ALLOW_DEV_DEFAULTS=0
PANEL_AGENT_SOCKET=/run/manekpanel-agent/agent.sock
PANEL_AGENT_PTY_SOCKET=/run/manekpanel-agent/pty.sock
PANEL_AGENT_SOCKET_GROUP=manekpanel
PANEL_QUARANTINE_DIR=/var/lib/manekpanel/quarantine
PANEL_PG_ADMIN_DSN=postgres:///postgres?host=/var/run/postgresql
PANEL_MARIADB_ADMIN_DSN=root@unix(/run/mysqld/mysqld.sock)/
PANEL_LISTEN_ADDR=%s
STALWART_BASE_URL=%s
PANEL_HOSTNAME=%s
`, listenAddr, swURL, hostname)
		if err := os.WriteFile("/etc/manekpanel/agent.env", []byte(agentEnv), 0o600); err != nil {
			return err
		}

		stalwartEnv := fmt.Sprintf("PANEL_HOOK_SECRET=%s\n", hookSecret)
		if err := os.WriteFile("/etc/manekpanel/stalwart.env", []byte(stalwartEnv), 0o600); err != nil {
			return err
		}
		_ = exec.Command("chown", "stalwart-mail:stalwart-mail", "/etc/manekpanel/stalwart.env").Run()

		sftpEnv := fmt.Sprintf(`PANEL_DATABASE_URL=%s
PANEL_SFTP_ADDR=0.0.0.0:2022
PANEL_SFTP_HOST_KEY=/var/lib/manekpanel-sftp/sftp_host_ed25519
`, dbURL)
		if err := os.WriteFile("/etc/manekpanel/sftp.env", []byte(sftpEnv), 0o600); err != nil {
			return err
		}
		_ = exec.Command("chown", "manekpanel-sftp:www-data", "/etc/manekpanel/sftp.env").Run()
		return nil
	})

	step("Running embedded SQL migrations & seeding owner account", func() error {
		cfg := config.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			return err
		}
		defer store.Close()

		if _, err := store.ApplyMigrations(ctx); err != nil {
			return err
		}
		if _, err := store.Q.UpdateSystemHostname(ctx, db.UpdateSystemHostnameParams{
			PanelHostname:   strings.ToLower(strings.TrimSpace(hostname)),
			PanelAdminEmail: strings.ToLower(strings.TrimSpace(adminEmail)),
		}); err != nil {
			return err
		}
		if _, err := store.Q.UpdatePlatformIdentitySettings(ctx, db.UpdatePlatformIdentitySettingsParams{
			PanelBrandName:      strings.TrimSpace(*brandFlag),
			DefaultDkimSelector: strings.ToLower(strings.TrimSpace(*dkimSelFlag)),
		}); err != nil {
			return err
		}
		panelPath := strings.ToLower(strings.TrimSpace(*panelPathFlag))
		if panelPath == "" {
			panelPath = "/manekpanel"
		}
		if !strings.HasPrefix(panelPath, "/") {
			panelPath = "/" + panelPath
		}
		if _, err := store.Q.UpdatePlatformPortalSettings(ctx, db.UpdatePlatformPortalSettingsParams{
			PanelBasePath:   panelPath,
			WebmailBasePath: "/mail",
			ApplyLanding:    false,
		}); err != nil {
			return err
		}
		_, _ = store.Q.EnsureDefaultTenant(ctx)
		cnt, err := store.Q.CountUsers(ctx)
		if err != nil {
			return err
		}
		if cnt == 0 {
			hash, err := auth.HashPassword(adminPass)
			if err != nil {
				return err
			}
			if _, err := store.Q.CreateUser(ctx, db.CreateUserParams{
				TenantID:     db.ToPgUUID(&db.DefaultTenantID),
				Email:        strings.ToLower(strings.TrimSpace(adminEmail)),
				PasswordHash: hash,
				Role:         "owner",
			}); err != nil {
				return err
			}
		}
		return nil
	})

	step("Configuring Fail2ban SSH + Stalwart jails", func() error {
		filterConf := `[Definition]
failregex = ^.*\b(?:auth\.failed|smtp\.authentication-failed)\b.*?\blistenerId\s*=\s*"(?:imaps?|smtps?|submissions?|submission|pop3s?|http)".*?\bremoteIp\s*=\s*"?<HOST>"?
ignoreregex =
`
		jailConf := `[stalwart]
enabled = true
port = smtp,465,587,imap,993,995,80,443
protocol = tcp
filter = stalwart
logpath = /var/log/stalwart/stalwart.log*
maxretry = 5
findtime = 600
bantime = 3600
`
		_ = os.MkdirAll("/etc/fail2ban/filter.d", 0o755)
		_ = os.MkdirAll("/etc/fail2ban/jail.d", 0o755)
		if err := os.WriteFile("/etc/fail2ban/filter.d/stalwart.conf", []byte(filterConf), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile("/etc/fail2ban/jail.d/stalwart.conf", []byte(jailConf), 0o644); err != nil {
			return err
		}
		_ = exec.Command("systemctl", "enable", "--now", "fail2ban").Run()
		_ = exec.Command("systemctl", "reload-or-restart", "fail2ban").Run()
		return nil
	})

	var sslActive bool
	step("Configuring Nginx & Let's Encrypt TLS", func() error {
		httpConf, err := nginx.RenderPanelHost(hostname, false)
		if err != nil {
			return err
		}
		avail := "/etc/nginx/sites-available/manekpanel.conf"
		enabled := "/etc/nginx/sites-enabled/manekpanel.conf"
		_ = os.Remove("/etc/nginx/sites-enabled/default")
		if err := os.WriteFile(avail, []byte(httpConf), 0o644); err != nil {
			return err
		}
		_ = os.Symlink(avail, enabled)
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			return fmt.Errorf("nginx -t: %s", strings.TrimSpace(string(out)))
		}
		_ = exec.Command("systemctl", "enable", "--now", "nginx").Run()
		_ = exec.Command("systemctl", "reload", "nginx").Run()

		if wantSSL {
			res, err := acme.IssueHTTP01(hostname, adminEmail, "/var/www/_acme", "/etc/manekpanel/certs")
			if err != nil {
				fmt.Printf("\n  %s[WARN]%s ACME SSL issuance skipped (%v). Run: manekpanel issue-ssl %s %s\n", ansiAmber, ansiReset, err, hostname, adminEmail)
				return nil
			}
			sslConf, err := nginx.RenderPanelHostWithOpts(nginx.PanelHostOpts{
				Hostname:           hostname,
				SSLEnabled:         true,
				SSLRejectHandshake: nginx.SupportsSSLRejectHandshake(),
			})
			if err != nil {
				return err
			}
			if err := os.WriteFile(avail, []byte(sslConf), 0o644); err != nil {
				return err
			}
			_ = exec.Command("systemctl", "reload", "nginx").Run()
			sslActive = res.CertPath != ""
		}
		return nil
	})

	step("Starting ManekPanel daemons & syncing Stalwart Mail", func() error {
		_ = exec.Command("systemctl", "daemon-reload").Run()
		for _, svc := range []string{"manekpanel-agent", "manekpanel-sftp", "manekpanel-api"} {
			_ = exec.Command("systemctl", "enable", svc).Run()
			if out, err := exec.Command("systemctl", "restart", svc).CombinedOutput(); err != nil {
				return fmt.Errorf("start %s: %v (%s)", svc, err, strings.TrimSpace(string(out)))
			}
		}
		cfg := config.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
		_ = sw.EnsureSubmissionListener(ctx)
		_, _ = sw.EnsureServerMailIdentityWithSelector(ctx, hostname, strings.ToLower(strings.TrimSpace(*dkimSelFlag)), cloudflare.GenerateDKIMKeypair)
		if sslActive {
			certB, err1 := os.ReadFile("/etc/manekpanel/certs/" + hostname + "/fullchain.pem")
			keyB, err2 := os.ReadFile("/etc/manekpanel/certs/" + hostname + "/privkey.pem")
			if err1 == nil && err2 == nil {
				_ = sw.SyncTLSCertificate(ctx, string(certB), string(keyB))
			}
		}
		_ = exec.Command("systemctl", "restart", "stalwart-mail").Run()
		return nil
	})

	scheme := "http"
	if sslActive {
		scheme = "https"
	}
	fmt.Printf("\n%s╔══════════════════════════════════════════════════════════════════════╗%s\n", ansiGreen, ansiReset)
	fmt.Printf("%s║  Installation Complete — %-43s ║%s\n", ansiGreen, strings.TrimSpace(*brandFlag), ansiReset)
	fmt.Printf("%s╚══════════════════════════════════════════════════════════════════════╝%s\n", ansiGreen, ansiReset)
	panelPath := strings.ToLower(strings.TrimSpace(*panelPathFlag))
	if panelPath == "" {
		panelPath = "/manekpanel"
	}
	if !strings.HasPrefix(panelPath, "/") {
		panelPath = "/" + panelPath
	}
	fmt.Printf("  Landing URL : %s%s://%s/%s\n", ansiBold, scheme, hostname, ansiReset)
	fmt.Printf("  Admin Panel : %s%s://%s%s/%s\n", ansiBold, scheme, hostname, panelPath, ansiReset)
	fmt.Printf("  Webmail URL : %s%s://%s/mail/%s\n", ansiBold, scheme, hostname, ansiReset)
	fmt.Printf("  Admin Email : %s%s%s\n", ansiBold, adminEmail, ansiReset)
	if *passFlag == "" && adminPass != "" {
		fmt.Printf("  Admin Pass  : %s%s%s\n", ansiBold, adminPass, ansiReset)
	}
	fmt.Printf("  Run checks  : manekpanel doctor\n\n")
}

func runSetHostnameCommand(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: manekpanel set-hostname <new-hostname> [--no-ssl]")
		os.Exit(1)
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	issueSSL := true
	for _, a := range args[1:] {
		if a == "--no-ssl" {
			issueSSL = false
		}
	}
	cfg := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	agent := rpc.NewClient(cfg.AgentSocketPath)
	res, err := agent.SetServerIdentity(ctx, rpc.ServerIdentityParams{
		Hostname:   target,
		AdminEmail: "admin@" + target,
		IssueSSL:   issueSSL,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "set-hostname error: %v\n", err)
		os.Exit(1)
	}
	defaultSel := "manekpanel"
	if store, err := db.Open(ctx, cfg.DatabaseURL, agent, cfg.QuarantineDir); err == nil {
		if sys, sErr := store.Q.GetSystemSettings(ctx); sErr == nil && strings.TrimSpace(sys.DefaultDkimSelector) != "" {
			defaultSel = strings.TrimSpace(sys.DefaultDkimSelector)
		}
		_, _ = store.Q.UpdateSystemHostname(ctx, db.UpdateSystemHostnameParams{
			PanelHostname: strings.ToLower(strings.TrimSpace(res.Hostname)),
		})
		store.Close()
	}
	sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
	_, _ = sw.EnsureServerMailIdentityWithSelector(ctx, res.Hostname, defaultSel, cloudflare.GenerateDKIMKeypair)
	if res.CertPEM != "" && res.KeyPEM != "" {
		_ = sw.EnsureSubmissionListener(ctx)
		if sErr := sw.SyncTLSCertificate(ctx, res.CertPEM, res.KeyPEM); sErr != nil {
			fmt.Fprintf(os.Stderr, "[WARN] stalwart cert sync: %v\n", sErr)
		}
	}
	_ = agent.ReloadService(ctx, "stalwart")
	_ = agent.ReloadService(ctx, "manekpanel-api")
	fmt.Printf("[OK] Hostname switched to %s (ssl=%v)\n", res.Hostname, res.SSLEnabled)
}

func promptPassword(r *bufio.Reader, label string) string {
	fmt.Printf("  %s?%s %s: ", ansiCyan, ansiReset, label)
	_ = exec.Command("stty", "-F", "/dev/tty", "-echo").Run()
	defer func() {
		_ = exec.Command("stty", "-F", "/dev/tty", "echo").Run()
		fmt.Println()
	}()
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func randHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func detectPublicIPv4() string {
	client := &http.Client{Timeout: 3 * time.Second}
	if resp, err := client.Get("https://api.ipify.org"); err == nil {
		defer resp.Body.Close()
		if raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 64)); rErr == nil {
			ip := strings.TrimSpace(string(raw))
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
					return ipNet.IP.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func loadEnvMap(path string) map[string]string {
	m := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return m
}

// Keep filepath imported for future migration helpers.
var _ = filepath.Base
