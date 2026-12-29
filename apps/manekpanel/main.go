package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/version"
	"github.com/rahulmanek/manekpanel/internal/web/acme"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: manekpanel <setup|update|backup|export|import|migrate|sync-nginx|renew-certs|set-hostname|bootstrap-admin|doctor|version|issue-ssl|sync-stalwart|sync-stalwart-cert|sync-stalwart-dkim> [args]")
		os.Exit(1)
	}
	if os.Args[1] == "version" || os.Args[1] == "-v" || os.Args[1] == "--version" {
		info := version.Current()
		if len(os.Args) >= 3 && os.Args[2] == "--json" {
			b, _ := json.Marshal(info)
			fmt.Println(string(b))
			return
		}
		fmt.Printf("ManekPanel v%s (%s · built %s)\n", info.Version, info.Commit, info.BuildDate)
		fmt.Println("Built by Rahul Manek · Powered by iDevelop Pro (https://idevelop.pro)")
		return
	}
	if os.Args[1] == "update" {
		runUpdateCommand(os.Args[2:])
		return
	}
	cfg := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch os.Args[1] {
	case "backup":
		runBackupCLI(cfg, os.Args[2:])
		return

	case "export":
		runExportCLI(cfg, os.Args[2:])
		return

	case "import":
		runImportCLI(cfg, os.Args[2:])
		return

	case "setup":
		runSetupCommand(os.Args[2:])
		return

	case "set-hostname":
		runSetHostnameCommand(os.Args[2:])
		return

	case "migrate":
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db error: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()
		applied, err := store.ApplyMigrations(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "migrate error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] Migrations complete (%d newly applied)\n", len(applied))
		return

	case "bootstrap-admin":
		if len(os.Args) < 4 {
			fmt.Println("usage: manekpanel bootstrap-admin <email> <password>")
			os.Exit(1)
		}
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db error: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()

		hash, err := auth.HashPassword(os.Args[3])
		if err != nil {
			fmt.Fprintf(os.Stderr, "hash error: %v\n", err)
			os.Exit(1)
		}
		_, _ = store.Q.EnsureDefaultTenant(ctx)
		u, err := store.Q.CreateUser(ctx, db.CreateUserParams{
			TenantID:     db.ToPgUUID(&db.DefaultTenantID),
			Email:        strings.ToLower(strings.TrimSpace(os.Args[2])),
			PasswordHash: hash,
			Role:         "owner",
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "create user error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Created owner admin: %s (%s)\n", u.Email, u.ID)

	case "sync-stalwart":
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db error: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()

		var box *crypto.Box
		if cfg.MasterKeyHex != "" {
			box, err = crypto.NewBoxFromHex(cfg.MasterKeyHex)
			if err != nil {
				fmt.Fprintf(os.Stderr, "master key error: %v\n", err)
				os.Exit(1)
			}
		}
		sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)

		relays, err := store.Q.ListRelayProfiles(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list relays: %v\n", err)
			os.Exit(1)
		}
		relayNameByID := map[uuid.UUID]string{}
		var fallback string
		for _, rp := range relays {
			relayNameByID[rp.ID] = rp.Name
			if rp.IsDefaultSmarthost && rp.IsActive {
				fallback = rp.Name
			}
			var pass string
			if len(rp.SecretEnc) > 0 && box != nil {
				if raw, dErr := box.Decrypt(rp.SecretEnc); dErr == nil {
					pass = string(raw)
				}
			}
			if rp.Host != "" {
				if sErr := sw.SyncRelayRoute(ctx, stalwart.RelayRouteConfig{
					Name:        rp.Name,
					Host:        rp.Host,
					Port:        int(rp.Port),
					Username:    rp.Username,
					Password:    pass,
					ImplicitTLS: rp.TlsMode == "tls",
				}); sErr != nil {
					fmt.Fprintf(os.Stderr, "sync route %s: %v\n", rp.Name, sErr)
				} else {
					fmt.Printf("[OK] Synced relay route %q (%s:%d)\n", rp.Name, rp.Host, rp.Port)
				}
			}
		}

		mbs, err := store.Q.ListMailboxes(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list mailboxes: %v\n", err)
			os.Exit(1)
		}
		senderRoutes := map[string]string{}
		for _, mb := range mbs {
			if mb.OutboundMode == "relay" {
				if rid := db.FromPgUUID(mb.RelayProfileID); rid != nil {
					if rName, ok := relayNameByID[*rid]; ok {
						senderRoutes[mb.Email] = rName
					}
				}
			}
		}
		var systemRoute string
		var systemSenders []string
		if sys, sErr := store.Q.GetSystemSettings(ctx); sErr == nil {
			if sid := db.FromPgUUID(sys.SystemMailRelayProfileID); sid != nil {
				for _, rp := range relays {
					if rp.ID == *sid && rp.IsActive && strings.TrimSpace(rp.Host) != "" {
						systemRoute = rp.Name
						host := strings.ToLower(strings.TrimSpace(sys.PanelHostname))
						if host == "" {
							host = strings.ToLower(strings.TrimSpace(cfg.Hostname))
						}
						systemSenders = []string{""}
						if host != "" {
							for _, local := range []string{"mailer-daemon", "noreply-dmarc", "noreply-tls", "postmaster", "root"} {
								systemSenders = append(systemSenders, local+"@"+host)
							}
						}
						break
					}
				}
			}
		}
		if err := sw.SyncOutboundStrategyWithSystem(ctx, senderRoutes, systemRoute, systemSenders, fallback); err != nil {
			fmt.Fprintf(os.Stderr, "sync outbound strategy: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] Synced outbound strategy for %d relay mailbox(es)\n", len(senderRoutes))

	case "doctor":
		fmt.Println("== ManekPanel Doctor (by iDevelop Pro) ==")
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			fmt.Printf("[FAIL] PostgreSQL: %v\n", err)
		} else {
			fmt.Println("[OK]   PostgreSQL connected")
			store.Close()
		}

		agent := rpc.NewClient(cfg.AgentSocketPath)
		if st, err := agent.SystemStatus(ctx); err != nil {
			fmt.Printf("[FAIL] manekpanel-agent (%s): %v\n", cfg.AgentSocketPath, err)
		} else {
			fmt.Printf("[OK]   manekpanel-agent (%s): host=%s load=%.2f mem=%d/%dMB\n",
				cfg.AgentSocketPath, st.Hostname, st.LoadAvg1, st.MemUsedMB, st.MemTotalMB)
		}

		sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
		if err := sw.Health(ctx); err != nil {
			fmt.Printf("[WARN] Stalwart (%s): %v\n", cfg.StalwartBaseURL, err)
		} else {
			fmt.Printf("[OK]   Stalwart JMAP/HTTP (%s)\n", cfg.StalwartBaseURL)
			wantEvents := len(stalwart.TelemetryEventsAllowlist())
			if wh, wErr := sw.GetTelemetryWebhook(ctx); wErr == nil && wh.Configured && wh.Enabled &&
				wh.SignatureConfigured && strings.EqualFold(wh.Level, "debug") && wh.EventCount >= wantEvents {
				fmt.Printf("[OK]   Stalwart telemetry webhook (%s · level=%s · hmac=on · %d events)\n", wh.URL, wh.Level, wh.EventCount)
			} else if wErr == nil && wh.Configured && wh.Enabled {
				fmt.Printf("[WARN] Stalwart telemetry webhook syncing/stale (level=%s hmac=%t events=%d/%d)\n", wh.Level, wh.SignatureConfigured, wh.EventCount, wantEvents)
			} else {
				fmt.Printf("[WARN] Stalwart telemetry webhook is not configured yet (manekpanel-api configures it on startup)\n")
			}
			if strat, sErr := sw.GetMXLookupStrategy(ctx); sErr == nil && strat != "" {
				fmt.Printf("[OK]   Stalwart MX Outbound IP Strategy (%s)\n", strat)
			}
		}

	case "issue-ssl":
		if len(os.Args) < 4 {
			fmt.Println("usage: manekpanel issue-ssl <domain> <email>")
			os.Exit(1)
		}
		res, err := acme.IssueHTTP01(os.Args[2], os.Args[3], "/var/www/_acme", "/etc/manekpanel/certs")
		if err != nil {
			fmt.Fprintf(os.Stderr, "issue-ssl error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] Issued SSL for %s: cert=%s key=%s expires=%s\n", os.Args[2], res.CertPath, res.KeyPath, res.ExpiresAt.Format(time.RFC3339))
		if strings.EqualFold(os.Args[2], cfg.Hostname) {
			certB, err1 := os.ReadFile(res.CertPath)
			keyB, err2 := os.ReadFile(res.KeyPath)
			if err1 == nil && err2 == nil {
				sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
				if sErr := sw.SyncTLSCertificate(ctx, string(certB), string(keyB)); sErr != nil {
					fmt.Fprintf(os.Stderr, "[WARN] Stalwart TLS sync: %v\n", sErr)
				} else {
					fmt.Println("[OK] Synced Let's Encrypt certificate to Stalwart")
				}
			}
		}

	case "sync-stalwart-cert":
		dom := cfg.Hostname
		if len(os.Args) >= 3 {
			dom = os.Args[2]
		}
		certPath := "/etc/manekpanel/certs/" + dom + "/fullchain.pem"
		keyPath := "/etc/manekpanel/certs/" + dom + "/privkey.pem"
		certB, err := os.ReadFile(certPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read cert: %v\n", err)
			os.Exit(1)
		}
		keyB, err := os.ReadFile(keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read key: %v\n", err)
			os.Exit(1)
		}
		sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
		if err := sw.EnsureSubmissionListener(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "ensure 587 submission listener error: %v\n", err)
			os.Exit(1)
		}
		if err := sw.SyncTLSCertificate(ctx, string(certB), string(keyB)); err != nil {
			fmt.Fprintf(os.Stderr, "sync stalwart TLS error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] Port 587 enabled & TLS cert synced for %s\n", dom)

	case "sync-stalwart-dkim":
		store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "db error: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()
		box, err := crypto.NewBoxFromHex(cfg.MasterKeyHex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "master key error: %v\n", err)
			os.Exit(1)
		}
		sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
		doms, err := store.Q.ListDomains(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list domains error: %v\n", err)
			os.Exit(1)
		}
		defaultSel := "manekpanel"
		if sys, sErr := store.Q.GetSystemSettings(ctx); sErr == nil && strings.TrimSpace(sys.DefaultDkimSelector) != "" {
			defaultSel = strings.TrimSpace(sys.DefaultDkimSelector)
		}
		for _, d := range doms {
			if len(d.DkimPrivateEnc) == 0 {
				continue
			}
			rawPriv, dErr := box.Decrypt(d.DkimPrivateEnc)
			if dErr != nil {
				fmt.Fprintf(os.Stderr, "decrypt dkim for %s: %v\n", d.Name, dErr)
				continue
			}
			sel := strings.TrimSpace(d.DkimSelector)
			if sel == "" {
				sel = defaultSel
				_, _ = store.Q.RotateDomainDKIM(ctx, db.RotateDomainDKIMParams{
					DomainID:       d.ID,
					DkimSelector:   sel,
					DkimPrivateEnc: d.DkimPrivateEnc,
					DkimPublic:     d.DkimPublic,
				})
			}
			if sErr := sw.ConfigureDomain(ctx, d.Name, d.CatchAllEmail, d.MailRouting == "remote"); sErr != nil {
				fmt.Fprintf(os.Stderr, "configure domain %s: %v\n", d.Name, sErr)
				continue
			}
			if sErr := sw.SyncDKIMSignature(ctx, d.Name, sel, string(rawPriv)); sErr != nil {
				fmt.Fprintf(os.Stderr, "sync dkim %s: %v\n", d.Name, sErr)
				continue
			}
			fmt.Printf("[OK] Synced domain %s with DKIM selector %s\n", d.Name, sel)
		}

	case "renew-certs":
		runRenewCertsCommand(cfg)

	case "sync-nginx":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		panelHost := strings.TrimSpace(cfg.Hostname)
		adminEmail := strings.TrimSpace(os.Getenv("PANEL_ADMIN_EMAIL"))
		if store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir); err == nil {
			if sys, sErr := store.Q.GetSystemSettings(ctx); sErr == nil {
				if strings.TrimSpace(sys.PanelHostname) != "" {
					panelHost = strings.TrimSpace(sys.PanelHostname)
				}
				if strings.TrimSpace(sys.PanelAdminEmail) != "" {
					adminEmail = strings.TrimSpace(sys.PanelAdminEmail)
				}
			}
			store.Close()
		}
		if panelHost == "" || panelHost == "localhost" || panelHost == "mail.localhost" {
			fmt.Println("[WARN] Skipping Nginx sync: panel hostname not configured.")
			return
		}
		ag := rpc.NewClient(cfg.AgentSocketPath)
		res, err := ag.SetServerIdentity(ctx, rpc.ServerIdentityParams{
			Hostname:   panelHost,
			AdminEmail: adminEmail,
			IssueSSL:   false,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERR] sync-nginx failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] Nginx vhost synced for %s (ssl=%v)\n", res.Hostname, res.SSLEnabled)

	default:
		fmt.Printf("unknown command %q\n", os.Args[1])
		os.Exit(1)
	}
}

func runRenewCertsCommand(cfg config.Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	email := strings.TrimSpace(os.Getenv("PANEL_ADMIN_EMAIL"))
	panelHost := strings.TrimSpace(cfg.Hostname)
	if store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir); err == nil {
		defer store.Close()
		if sys, sErr := store.Q.GetSystemSettings(ctx); sErr == nil {
			if strings.TrimSpace(sys.PanelHostname) != "" {
				panelHost = strings.TrimSpace(sys.PanelHostname)
			}
			if strings.TrimSpace(sys.PanelAdminEmail) != "" {
				email = strings.TrimSpace(sys.PanelAdminEmail)
			}
		}
		if email == "" && panelHost != "" {
			email = "postmaster@" + panelHost
		}
		renewed := false

		if panelHost != "" && os.Getenv("PANEL_SSL_MODE") == "acme" {
			certPath := "/etc/manekpanel/certs/" + panelHost + "/fullchain.pem"
			if certNeedsRenewal(certPath, 30*24*time.Hour) {
				if res, rErr := acme.IssueHTTP01(panelHost, email, "/var/www/_acme", "/etc/manekpanel/certs"); rErr == nil {
					renewed = true
					fmt.Printf("[OK] Renewed panel host SSL for %s\n", panelHost)
					cb, e1 := os.ReadFile(res.CertPath)
					kb, e2 := os.ReadFile(res.KeyPath)
					if e1 == nil && e2 == nil {
						sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
						_ = sw.SyncTLSCertificate(ctx, string(cb), string(kb))
					}
				} else {
					fmt.Fprintf(os.Stderr, "[WARN] panel host SSL renewal (%s): %v\n", panelHost, rErr)
				}
			}
		}

		if certs, lErr := store.Q.ListSSLCertificates(ctx); lErr == nil {
			for _, c := range certs {
				if !c.AutoRenew || strings.EqualFold(c.Domain, panelHost) {
					continue
				}
				if time.Until(c.ExpiresAt) >= 30*24*time.Hour && !certNeedsRenewal(c.CertPath, 30*24*time.Hour) {
					continue
				}
				domains := []string{c.Domain}
				if c.WebsiteID.Valid {
					wid := uuid.UUID(c.WebsiteID.Bytes)
					if w, wErr := store.Q.GetWebsite(ctx, wid); wErr == nil {
						domains = append(domains, w.Aliases...)
					}
				}
				res, rErr := acme.IssueHTTP01SAN(domains, email, "/var/www/_acme", "/etc/manekpanel/certs")
				if rErr != nil {
					fmt.Fprintf(os.Stderr, "[WARN] SSL renewal failed for %s: %v\n", c.Domain, rErr)
					continue
				}
				renewed = true
				_, _ = store.Q.UpsertSSLCertificate(ctx, db.UpsertSSLCertificateParams{
					Scope:     c.Scope,
					WebsiteID: c.WebsiteID,
					DomainID:  c.DomainID,
					Domain:    c.Domain,
					CertPath:  res.CertPath,
					KeyPath:   res.KeyPath,
					Issuer:    "letsencrypt",
					ExpiresAt: res.ExpiresAt,
					AutoRenew: true,
				})
				if c.WebsiteID.Valid {
					wid := uuid.UUID(c.WebsiteID.Bytes)
					_, _ = store.Q.UpdateWebsiteSSL(ctx, db.UpdateWebsiteSSLParams{
						ID:           wid,
						SslEnabled:   true,
						SslExpiresAt: pgtype.Timestamptz{Time: res.ExpiresAt, Valid: true},
					})
				}
				fmt.Printf("[OK] Renewed SSL for %s (expires %s)\n", c.Domain, res.ExpiresAt.Format(time.RFC3339))
			}
		}

		if renewed {
			_ = exec.CommandContext(ctx, "systemctl", "reload", "nginx").Run()
		}
		return
	}
}

func certNeedsRenewal(certPath string, window time.Duration) bool {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return false
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	return time.Until(cert.NotAfter) < window
}

func runUpdateCommand(args []string) {
	const updaterBin = "/usr/local/bin/manekpanel-update"
	if _, err := os.Stat(updaterBin); err != nil {
		fmt.Fprintf(os.Stderr, "[ERR] %s not found. Bootstrap once with:\n  curl -fsSL https://raw.githubusercontent.com/%s/main/deploy/update.sh | sudo bash\n", updaterBin, version.Repo)
		os.Exit(1)
	}
	cmd := exec.Command(updaterBin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "[ERR] manekpanel update failed: %v\n", err)
		os.Exit(1)
	}
}
