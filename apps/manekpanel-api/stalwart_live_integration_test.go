package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
)

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func stopStalwartProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func waitStalwartSession(t *testing.T, baseURL string, keys ...string) (*stalwart.Client, string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, k := range keys {
			cl := stalwart.NewClient(baseURL, k, "", "")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := cl.Health(ctx)
			cancel()
			if err == nil {
				return cl, k
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("stalwart JMAP session at %s did not become healthy in time", baseURL)
	return nil, ""
}

func TestStalwartLiveWebhookAndTelemetryIntegration(t *testing.T) {
	binPath := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_STALWART_BIN"))
	dsn := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_PG_DSN"))
	if binPath == "" || dsn == "" {
		t.Skip("set MANEKPANEL_TEST_STALWART_BIN and MANEKPANEL_TEST_PG_DSN to run live Stalwart binary test")
	}

	ctx := context.Background()
	store, err := db.Open(ctx, dsn, nil, t.TempDir())
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if _, err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	for _, stmt := range []string{
		`TRUNCATE mail_events, mail_ledger_recipients, quarantine_items, mail_ledger, mail_hourly_rollups, mail_daily_mailbox_rollups, mail_daily_provider_rollups, mail_daily_smtp_error_rollups, mail_security_events, mail_security_daily_rollups, server_metrics_samples, server_metrics_daily_rollups, analytics_alerts, analytics_report_schedules, analytics_dirty_hours, audit_logs, sessions, users RESTART IDENTITY CASCADE`,
		`UPDATE analytics_rollup_state SET last_ledger_updated_at = NULL, last_security_event_id = 0, last_reconcile_at = NULL, last_error = '' WHERE id = 1`,
	} {
		if _, err := store.Pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup stmt %q: %v", stmt, err)
		}
	}

	// Seed admin user, tenant, and domain live.test
	tLive := uuid.MustParse("44444444-4444-4444-4444-444444444444")
	if _, err := store.Pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Live Stalwart Tenant', 'live-stalwart') ON CONFLICT (id) DO NOTHING`, tLive); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `INSERT INTO domains (id, tenant_id, name, status) VALUES ('55555555-5555-5555-5555-555555555501', $1, 'live.test', 'active') ON CONFLICT (name) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, deleted_at = NULL, status = 'active'`, tLive); err != nil {
		t.Fatalf("seed domain: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `INSERT INTO domain_mail_configs (domain_id, enabled) VALUES ('55555555-5555-5555-5555-555555555501', TRUE) ON CONFLICT (domain_id) DO NOTHING`); err != nil {
		t.Fatalf("seed domain_mail_configs: %v", err)
	}
	adminID := uuid.MustParse("00000000-0000-0000-0000-0000000000b1")
	adminSess := "live-admin-sess"
	if _, err := store.Pool.Exec(ctx, `INSERT INTO users (id, tenant_id, email, password_hash, role) VALUES ($1, $2, 'admin@live.test', 'x', 'owner')`, adminID, db.DefaultTenantID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '2 hours')`, adminID, crypto.HashSHA256Hex(adminSess)); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	confPath := filepath.Join(tmpDir, "config.json")
	confBytes, _ := json.Marshal(map[string]any{
		"@type": "RocksDb",
		"path":  dataDir,
	})
	if err := os.WriteFile(confPath, confBytes, 0o640); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	httpPort := reserveLoopbackPort(t)
	smtpPort := reserveLoopbackPort(t)
	submPort := reserveLoopbackPort(t)
	httpAddr := fmt.Sprintf("127.0.0.1:%d", httpPort)
	smtpAddr := fmt.Sprintf("127.0.0.1:%d", smtpPort)
	submAddr := fmt.Sprintf("127.0.0.1:%d", submPort)
	baseURL := "http://" + httpAddr
	adminPass := "LiveTestPass123"
	recoveryAdmin := "admin:" + adminPass

	// Step A: Boot Stalwart in recovery mode to configure loopback listeners, domain, and admin user
	var cmd1Log bytes.Buffer
	cmd1 := exec.Command(binPath, "--config", confPath)
	cmd1.Env = append(os.Environ(),
		"STALWART_RECOVERY_MODE=1",
		"STALWART_RECOVERY_MODE_BIND=127.0.0.1",
		fmt.Sprintf("STALWART_RECOVERY_MODE_PORT=%d", httpPort),
		"STALWART_RECOVERY_ADMIN="+recoveryAdmin,
	)
	cmd1.Stdout = &cmd1Log
	cmd1.Stderr = &cmd1Log
	if err := cmd1.Start(); err != nil {
		t.Fatalf("start stalwart recovery: %v", err)
	}
	cleaned1 := false
	defer func() {
		if !cleaned1 {
			stopStalwartProcess(cmd1)
		}
	}()

	cl1, _ := waitStalwartSession(t, baseURL, recoveryAdmin)
	acctID, err := cl1.PrimaryMailAccountID(ctx, "")
	if err != nil {
		t.Fatalf("PrimaryMailAccountID: %v (logs:\n%s)", err, cmd1Log.String())
	}

	// Replace listeners with unprivileged loopback HTTP + SMTP (remove any 443/8080/25 listeners)
	existingResp, err := cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:NetworkListener/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		t.Fatalf("NetworkListener/get: %v", err)
	}
	var lList struct {
		List []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"list"`
	}
	if err := json.Unmarshal(existingResp.MethodResponses[0][1], &lList); err != nil {
		t.Fatalf("decode listeners: %v", err)
	}
	var destroyL []string
	for _, it := range lList.List {
		destroyL = append(destroyL, it.ID)
	}
	listenerSetArgs := map[string]any{
		"accountId": acctID,
		"create": map[string]any{
			"http": map[string]any{
				"name":        "http",
				"bind":        map[string]bool{httpAddr: true},
				"protocol":    "http",
				"useTls":      false,
				"implicitTls": false,
			},
			"smtp": map[string]any{
				"name":        "smtp",
				"bind":        map[string]bool{smtpAddr: true},
				"protocol":    "smtp",
				"useTls":      true,
				"implicitTls": false,
			},
			"submission": map[string]any{
				"name":        "submission",
				"bind":        map[string]bool{submAddr: true},
				"protocol":    "smtp",
				"useTls":      true,
				"implicitTls": false,
			},
		},
	}
	if len(destroyL) > 0 {
		listenerSetArgs["destroy"] = destroyL
	}
	lSetResp, err := cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:NetworkListener/set", listenerSetArgs, "0"}},
	})
	if err != nil {
		t.Fatalf("NetworkListener/set: %v", err)
	}
	if len(lSetResp.MethodResponses) == 0 || fmt.Sprint(lSetResp.MethodResponses[0][0]) == "error" {
		t.Fatalf("NetworkListener/set error: %s", string(lSetResp.MethodResponses[0][1]))
	}

	// Enable Stdout debug tracer so normal-mode logs capture any webhook/bootstrap diagnostics
	_, _ = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Tracer/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"stdout_dbg": map[string]any{
					"@type":        "Stdout",
					"enable":       true,
					"level":        "debug",
					"ansi":         false,
					"multiline":    false,
					"eventsPolicy": "exclude",
				},
			},
		}, "0"}},
	})

	// Provision domain + admin account for normal mode
	domResp, err := cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Domain/set", map[string]any{"accountId": acctID, "create": map[string]any{"dom": map[string]any{"name": "live.test"}}}, "0"}},
	})
	if err != nil {
		t.Fatalf("Domain/set: %v", err)
	}
	var domCreated struct {
		Created map[string]struct {
			ID string `json:"id"`
		} `json:"created"`
	}
	_ = json.Unmarshal(domResp.MethodResponses[0][1], &domCreated)
	domID := domCreated.Created["dom"].ID
	_, _ = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:SystemSettings/set", map[string]any{"accountId": acctID, "update": map[string]any{"singleton": map[string]any{"defaultDomainId": domID, "defaultHostname": "live.test"}}}, "0"}},
	})
	_, err = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"admin_acct": map[string]any{
					"@type":    "User",
					"name":     "admin",
					"domainId": domID,
					"roles":    map[string]any{"@type": "Admin"},
					"credentials": map[string]any{
						"0": map[string]any{"@type": "Password", "secret": adminPass},
					},
				},
			},
		}, "0"}},
	})
	if err != nil {
		t.Fatalf("Account/set admin: %v", err)
	}

	stopStalwartProcess(cmd1)
	cleaned1 = true

	// Step B: Boot ManekPanel live HTTP webhook receiver + PG backend, then boot Stalwart in normal mode
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	cfg := config.Load()
	cfg.Hostname = "panel.live.invalid"
	cfg.HookBearerSecret = "live-stalwart-hook-secret"
	srv := newServer(cfg, store, box, nil, nil, nil)
	srv.hookProc = hooks.NewProcessor(store, box, cfg.HookBearerSecret)

	type capturedHook struct {
		Path   string
		Auth   string
		Sig    string
		Status int
		Body   string
	}
	var hookMu sync.Mutex
	var captured []capturedHook

	apiHandler := srv.handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/hooks/stalwart-telemetry" || r.URL.Path == "/internal/hooks/stalwart" {
			raw, _ := io.ReadAll(r.Body)
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(raw))

			rec := httptest.NewRecorder()
			apiHandler.ServeHTTP(rec, r)

			hookMu.Lock()
			captured = append(captured, capturedHook{
				Path:   r.URL.Path,
				Auth:   r.Header.Get("Authorization"),
				Sig:    r.Header.Get("X-Signature"),
				Status: rec.Code,
				Body:   string(raw),
			})
			hookMu.Unlock()

			for k, vals := range rec.Header() {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		apiHandler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	var cmd2Log bytes.Buffer
	cmd2 := exec.Command(binPath, "--config", confPath)
	cmd2.Stdout = &cmd2Log
	cmd2.Stderr = &cmd2Log
	if err := cmd2.Start(); err != nil {
		t.Fatalf("start stalwart normal mode: %v", err)
	}
	defer stopStalwartProcess(cmd2)

	cl2, matchedAdmin := waitStalwartSession(t, baseURL, recoveryAdmin, "admin@live.test:"+adminPass)
	t.Logf("Live Stalwart normal mode online as %s (JMAP %s, SMTP %s)", strings.Split(matchedAdmin, ":")[0], baseURL, smtpAddr)

	if err := cl2.UpsertAccount(ctx, "alice@live.test", "Q9$xLm!7pV#2nR8kW4@vT6z", 10*1024*1024); err != nil {
		t.Fatalf("UpsertAccount alice@live.test: %v (logs:\n%s)", err, cmd2Log.String())
	}

	// Register panel_policy MtaHook so live Stalwart calls /internal/hooks/stalwart -> creates mail_ledger!
	mtaAcctID, _ := cl2.PrimaryMailAccountID(ctx, "")
	mtaResp, mtaErr := cl2.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaHook/set", map[string]any{
			"accountId": mtaAcctID,
			"create": map[string]any{
				"panel_policy": map[string]any{
					"enable":            map[string]any{"match": map[string]any{}, "else": "true"},
					"url":               ts.URL + "/internal/hooks/stalwart",
					"stages":            map[string]bool{"mail": true, "rcpt": true, "data": true},
					"timeout":           5000,
					"tempFailOnError":   false,
					"allowInvalidCerts": true,
					"httpAuth": map[string]any{
						"@type": "Bearer",
						"bearerToken": map[string]any{
							"@type":  "Value",
							"secret": cfg.HookBearerSecret,
						},
					},
				},
			},
		}, "0"}},
	})
	if mtaErr != nil {
		t.Fatalf("MtaHook/set failed: %v", mtaErr)
	}
	if len(mtaResp.MethodResponses) == 0 || fmt.Sprint(mtaResp.MethodResponses[0][0]) == "error" {
		t.Fatalf("MtaHook/set JMAP error: %v", mtaResp.MethodResponses)
	}

	// Provision ephemeral TLS cert so Stalwart advertises STARTTLS + AUTH PLAIN cleanly on the SMTP listener
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen TLS key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "live.test"},
		DNSNames:     []string{"live.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err := cl2.SyncTLSCertificate(ctx, certPEM, keyPEM); err != nil {
		t.Fatalf("SyncTLSCertificate: %v", err)
	}

	// Register webhook using ManekPanel's EXACT EnsureTelemetryWebhook code (including 60s ReloadSettings)!
	webhookTarget := ts.URL + "/internal/hooks/stalwart-telemetry"
	if err := cl2.EnsureTelemetryWebhook(ctx, webhookTarget, cfg.HookBearerSecret); err != nil {
		t.Fatalf("EnsureTelemetryWebhook rejected by live Stalwart: %v (logs:\n%s)", err, cmd2Log.String())
	}
	whStatus, err := cl2.GetTelemetryWebhook(ctx)
	if err != nil {
		t.Fatalf("GetTelemetryWebhook: %v", err)
	}
	if !whStatus.Enabled || !whStatus.Configured || !whStatus.SignatureConfigured || whStatus.EventsPolicy != "include" || whStatus.Level != "debug" || whStatus.EventCount != len(stalwart.TelemetryEventsAllowlist()) {
		t.Fatalf("unexpected GetTelemetryWebhook status on live Stalwart (want %d events): %+v", len(stalwart.TelemetryEventsAllowlist()), whStatus)
	}
	// Second EnsureTelemetryWebhook must be idempotent
	if err := cl2.EnsureTelemetryWebhook(ctx, webhookTarget, cfg.HookBearerSecret); err != nil {
		t.Fatalf("EnsureTelemetryWebhook 2nd call failed: %v", err)
	}
	t.Logf("Live Stalwart accepted ALL %d telemetry event types + httpAuth Bearer + signatureKey HMAC + level=debug", len(stalwart.TelemetryEventsAllowlist()))

	// Step C: Trigger live SMTP events against Stalwart's live STARTTLS SMTP listener:
	// 1) STARTTLS + invalid AUTH PLAIN -> real auth.failed event
	// 2) Authenticated MAIL/RCPT/DATA local delivery to alice@live.test -> real smtp.* & delivery.* events
	sc1, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatalf("dial live Stalwart SMTP %s: %v (logs:\n%s)", smtpAddr, err, cmd2Log.String())
	}
	if err := sc1.Hello("audit.local"); err != nil {
		t.Fatalf("EHLO: %v", err)
	}
	if err := sc1.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("STARTTLS: %v (logs:\n%s)", err, cmd2Log.String())
	}
	authErr := sc1.Auth(smtp.PlainAuth("", "alice@live.test", "WrongPassword!", "127.0.0.1"))
	t.Logf("Live Stalwart SMTP AUTH bad password resp: %v", authErr)
	if authErr == nil || !strings.Contains(authErr.Error(), "535") {
		t.Fatalf("expected live Stalwart 535 AUTH failure, got: %v", authErr)
	}
	_ = sc1.Quit()
	_ = sc1.Close()

	// Send an authenticated message with correct password so Stalwart emits MtaHook + queue + delivery telemetry!
	sc2, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatalf("dial sc2: %v", err)
	}
	if err := sc2.Hello("audit.local"); err != nil {
		t.Fatalf("sc2 EHLO: %v", err)
	}
	if err := sc2.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("sc2 STARTTLS: %v", err)
	}
	if err := sc2.Auth(smtp.PlainAuth("", "alice@live.test", "Q9$xLm!7pV#2nR8kW4@vT6z", "127.0.0.1")); err != nil {
		t.Fatalf("sc2 AUTH: %v", err)
	}
	if err := sc2.Mail("alice@live.test"); err != nil {
		t.Fatalf("sc2 MAIL: %v", err)
	}
	if err := sc2.Rcpt("alice@live.test"); err != nil {
		t.Fatalf("sc2 RCPT: %v", err)
	}
	wc, err := sc2.Data()
	if err != nil {
		t.Fatalf("sc2 DATA: %v", err)
	}
	if _, err := fmt.Fprintf(wc, "Message-ID: <live-stalwart-probe-1@live.test>\r\nFrom: <alice@live.test>\r\nTo: <alice@live.test>\r\nSubject: Live Stalwart Probe\r\n\r\nHello telemetry.\r\n"); err != nil {
		t.Fatalf("sc2 write: %v", err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("sc2 Data Close: %v", err)
	}
	_ = sc2.Quit()
	_ = sc2.Close()

	// Wait up to 8s for live Stalwart to flush webhook batch(es) over HTTP with HMAC X-Signature
	deadline := time.Now().Add(8 * time.Second)
	seenTelCount := 0
	for time.Now().Before(deadline) {
		hookMu.Lock()
		seenTelCount = 0
		for _, h := range captured {
			if h.Path == "/internal/hooks/stalwart-telemetry" {
				seenTelCount++
			}
		}
		hookMu.Unlock()
		if seenTelCount >= 4 {
			time.Sleep(1200 * time.Millisecond)
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	hookMu.Lock()
	gotHooks := append([]capturedHook(nil), captured...)
	hookMu.Unlock()

	if seenTelCount == 0 {
		t.Fatalf("live Stalwart sent 0 telemetry webhooks within 8s! Stalwart logs:\n%s", cmd2Log.String())
	}

	var combinedPayloads strings.Builder
	mtaCount := 0
	for i, h := range gotHooks {
		if h.Path == "/internal/hooks/stalwart" {
			mtaCount++
			t.Logf("Captured live Stalwart MTA hook #%d: status=%d len=%d body=%s", mtaCount, h.Status, len(h.Body), h.Body)
			if h.Status != http.StatusOK {
				t.Fatalf("MTA hook returned HTTP %d: %s", h.Status, h.Body)
			}
			continue
		}
		t.Logf("Captured live Stalwart webhook #%d: status=%d hasAuth=%v hasXSignature=%v len=%d body=%s",
			i+1, h.Status, strings.HasPrefix(h.Auth, "Bearer "), h.Sig != "", len(h.Body), h.Body)
		if h.Status != http.StatusOK {
			t.Fatalf("live Stalwart webhook #%d failed validation with HTTP %d", i+1, h.Status)
		}
		if h.Sig == "" {
			t.Fatalf("live Stalwart webhook #%d missing X-Signature HMAC header!", i+1)
		}
		combinedPayloads.WriteString(h.Body)
	}
	if mtaCount == 0 {
		t.Fatalf("expected live Stalwart to invoke /internal/hooks/stalwart MtaHook!")
	}

	// Verify real auth_failed & delivered ledger message persisted into PostgreSQL 16 and surfaced in APIs!
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("reconcileAnalyticsIncremental: %v", err)
	}
	var authFailRows, deliveredLedger int
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mail_security_events WHERE event_type = 'auth_failed'`).Scan(&authFailRows)
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mail_ledger WHERE final_status = 'delivered'`).Scan(&deliveredLedger)
	t.Logf("PostgreSQL counts from live Stalwart: auth_failed=%d delivered_ledger=%d", authFailRows, deliveredLedger)
	if authFailRows == 0 {
		t.Fatalf("expected live Stalwart auth.failed webhook to persist mail_security_events row! Payloads seen: %s", combinedPayloads.String())
	}
	if deliveredLedger == 0 {
		t.Fatalf("expected live Stalwart MtaHook + delivery.completed webhook to correlate & transition mail_ledger -> delivered!")
	}

	reqSec := httptest.NewRequest(http.MethodGet, "/api/v1/analytics/security", nil)
	reqSec.Host = cfg.Hostname
	reqSec.Header.Set("Cookie", "panel_session="+adminSess)
	recSec := httptest.NewRecorder()
	srv.handler().ServeHTTP(recSec, reqSec)
	var secOut struct {
		Summary struct {
			AuthFailed      int64 `json:"auth_failed"`
			AuthSuccess     int64 `json:"auth_success"`
			SmtpConnections int64 `json:"smtp_connections"`
		} `json:"summary"`
	}
	if recSec.Code != http.StatusOK || json.Unmarshal(recSec.Body.Bytes(), &secOut) != nil || secOut.Summary.AuthFailed < 1 || secOut.Summary.AuthSuccess < 1 {
		t.Fatalf("expected GET /api/v1/analytics/security auth_failed>=1 & auth_success>=1, got %d: %s", recSec.Code, recSec.Body.String())
	}

	reqOv := httptest.NewRequest(http.MethodGet, "/api/v1/analytics/overview", nil)
	reqOv.Host = cfg.Hostname
	reqOv.Header.Set("Cookie", "panel_session="+adminSess)
	recOv := httptest.NewRecorder()
	srv.handler().ServeHTTP(recOv, reqOv)
	var ovOut struct {
		Summary struct {
			ConfirmedDelivered int64 `json:"confirmed_delivered"`
		} `json:"summary"`
	}
	if recOv.Code != http.StatusOK || json.Unmarshal(recOv.Body.Bytes(), &ovOut) != nil || ovOut.Summary.ConfirmedDelivered < 1 {
		t.Fatalf("expected GET /api/v1/analytics/overview confirmed_delivered>=1 from live Stalwart delivery, got %d: %s", recOv.Code, recOv.Body.String())
	}

	// Verify production port 587 submission (STARTTLS with hostname-only cert without 127.0.0.1 SAN + SMTP AUTH) for SendSystemReport
	hostPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hostTmpl := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "panel.live.test"},
		DNSNames:     []string{"panel.live.test"}, // No 127.0.0.1 IP SAN (like Let's Encrypt!)
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	hostDER, _ := x509.CreateCertificate(rand.Reader, &hostTmpl, &hostTmpl, &hostPriv.PublicKey, hostPriv)
	hostKeyDER, _ := x509.MarshalECPrivateKey(hostPriv)
	if err := cl2.SyncTLSCertificate(ctx, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hostDER})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: hostKeyDER}))); err != nil {
		t.Fatalf("SyncTLSCertificate host-only cert: %v", err)
	}

	// Test both admin@live.test:pass and bare admin:pass credentials over port 587 submission STARTTLS + AUTH
	for _, cred := range []string{"admin@live.test:" + adminPass, matchedAdmin} {
		clSubm := stalwart.NewClient(baseURL, cred, submAddr, "")
		if rErr := clSubm.SendSystemReport("admin@live.test", "ops@external.example", "Scheduled Report", "text/plain", []byte("report body"), "r.csv", "text/csv", []byte("a,b\n1,2\n")); rErr != nil {
			t.Fatalf("SendSystemReport failed with cred=%s on production-like submission listener: %v", strings.Split(cred, ":")[0], rErr)
		}
	}
	_ = ts.CloseClientConnections
}

func TestStalwartUpgradeLegacyWebhookOnStartup(t *testing.T) {
	binPath := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_STALWART_BIN"))
	dsn := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_PG_DSN"))
	if binPath == "" || dsn == "" {
		t.Skip("set MANEKPANEL_TEST_STALWART_BIN and MANEKPANEL_TEST_PG_DSN to run live Stalwart upgrade test")
	}

	ctx := context.Background()
	store, err := db.Open(ctx, dsn, nil, t.TempDir())
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()
	if _, err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	for _, stmt := range []string{
		`TRUNCATE mail_events, mail_ledger_recipients, quarantine_items, mail_ledger, mail_hourly_rollups, mail_daily_mailbox_rollups, mail_daily_provider_rollups, mail_daily_smtp_error_rollups, mail_security_events, mail_security_daily_rollups, server_metrics_samples, server_metrics_daily_rollups, analytics_alerts, analytics_report_schedules, analytics_dirty_hours, audit_logs, sessions, users RESTART IDENTITY CASCADE`,
		`UPDATE analytics_rollup_state SET last_ledger_updated_at = NULL, last_security_event_id = 0, last_reconcile_at = NULL, last_error = '' WHERE id = 1`,
	} {
		if _, err := store.Pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup stmt %q: %v", stmt, err)
		}
	}

	tLive := uuid.MustParse("44444444-4444-4444-4444-444444444445")
	_, _ = store.Pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Upgrade Tenant', 'upgrade-tenant') ON CONFLICT (id) DO NOTHING`, tLive)
	_, _ = store.Pool.Exec(ctx, `INSERT INTO domains (id, tenant_id, name, status) VALUES ('55555555-5555-5555-5555-555555555502', $1, 'upgrade.test', 'active') ON CONFLICT (name) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, deleted_at = NULL, status = 'active'`, tLive)
	_, _ = store.Pool.Exec(ctx, `INSERT INTO domain_mail_configs (domain_id, enabled) VALUES ('55555555-5555-5555-5555-555555555502', TRUE) ON CONFLICT (domain_id) DO NOTHING`)

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "data")
	_ = os.MkdirAll(dataDir, 0o750)
	confPath := filepath.Join(tmpDir, "config.json")
	confBytes, _ := json.Marshal(map[string]any{"@type": "RocksDb", "path": dataDir})
	_ = os.WriteFile(confPath, confBytes, 0o640)

	httpPort := reserveLoopbackPort(t)
	smtpPort := reserveLoopbackPort(t)
	httpAddr := fmt.Sprintf("127.0.0.1:%d", httpPort)
	smtpAddr := fmt.Sprintf("127.0.0.1:%d", smtpPort)
	baseURL := "http://" + httpAddr
	adminPass := "UpgTestPass123"
	recoveryAdmin := "admin:" + adminPass

	cmd1 := exec.Command(binPath, "--config", confPath)
	cmd1.Env = append(os.Environ(),
		"STALWART_RECOVERY_MODE=1",
		"STALWART_RECOVERY_MODE_BIND=127.0.0.1",
		fmt.Sprintf("STALWART_RECOVERY_MODE_PORT=%d", httpPort),
		"STALWART_RECOVERY_ADMIN="+recoveryAdmin,
	)
	if err := cmd1.Start(); err != nil {
		t.Fatalf("start stalwart recovery: %v", err)
	}
	cl1, _ := waitStalwartSession(t, baseURL, recoveryAdmin)
	acctID, _ := cl1.PrimaryMailAccountID(ctx, "")
	lResp, _ := cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:NetworkListener/get", map[string]any{"accountId": acctID}, "0"}},
	})
	var lList struct {
		List []struct{ ID string `json:"id"` } `json:"list"`
	}
	_ = json.Unmarshal(lResp.MethodResponses[0][1], &lList)
	var dIDs []string
	for _, x := range lList.List {
		dIDs = append(dIDs, x.ID)
	}
	_, _ = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:NetworkListener/set", map[string]any{
			"accountId": acctID,
			"destroy":   dIDs,
			"create": map[string]any{
				"http": map[string]any{"name": "http", "bind": map[string]bool{httpAddr: true}, "protocol": "http", "useTls": false, "implicitTls": false},
				"smtp": map[string]any{"name": "smtp", "bind": map[string]bool{smtpAddr: true}, "protocol": "smtp", "useTls": true, "implicitTls": false},
			},
		}, "0"}},
	})
	domResp, _ := cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Domain/set", map[string]any{"accountId": acctID, "create": map[string]any{"dom": map[string]any{"name": "upgrade.test"}}}, "0"}},
	})
	var domCreated struct {
		Created map[string]struct{ ID string `json:"id"` } `json:"created"`
	}
	_ = json.Unmarshal(domResp.MethodResponses[0][1], &domCreated)
	domID := domCreated.Created["dom"].ID
	_, _ = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:SystemSettings/set", map[string]any{"accountId": acctID, "update": map[string]any{"singleton": map[string]any{"defaultDomainId": domID, "defaultHostname": "upgrade.test"}}}, "0"}},
	})
	_, _ = cl1.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"admin_acct": map[string]any{
					"@type": "User", "name": "admin", "domainId": domID,
					"roles":       map[string]any{"@type": "Admin"},
					"credentials": map[string]any{"0": map[string]any{"@type": "Password", "secret": adminPass}},
				},
			},
		}, "0"}},
	})
	stopStalwartProcess(cmd1)

	box, _ := crypto.NewEphemeralBox()
	cfg := config.Load()
	cfg.Hostname = "upgrade.test"
	cfg.HookBearerSecret = "upg-hook-secret"
	var apiMu sync.RWMutex
	var innerHandler http.Handler
	var sawStatuses []int
	var sawSigned bool

	// Front listener starts before new manekpanel-api is created to capture webhooks both before & after startup sync
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiMu.RLock()
		h := innerHandler
		apiMu.RUnlock()
		if h == nil {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/internal/hooks/stalwart-telemetry" {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			apiMu.Lock()
			sawStatuses = append(sawStatuses, rec.Code)
			if rec.Code == http.StatusOK && r.Header.Get("X-Signature") != "" {
				sawSigned = true
			}
			apiMu.Unlock()
			for k, vals := range rec.Header() {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()
	listenerAddr := strings.TrimPrefix(ts.URL, "http://")
	cfg.ListenAddr = listenerAddr

	cmd2 := exec.Command(binPath, "--config", confPath)
	if err := cmd2.Start(); err != nil {
		t.Fatalf("start stalwart normal mode: %v", err)
	}
	defer stopStalwartProcess(cmd2)

	cl2, matchedAdmin := waitStalwartSession(t, baseURL, recoveryAdmin, "admin@upgrade.test:"+adminPass)
	if err := cl2.UpsertAccount(ctx, "bob@upgrade.test", "Q9$xLm!7pV#2nR8kW4@vT6z", 10*1024*1024); err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "upgrade.test"},
		DNSNames:     []string{"upgrade.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	kDer, _ := x509.MarshalECPrivateKey(priv)
	_ = cl2.SyncTLSCertificate(ctx, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDer})))

	// Seed LEGACY pre-upgrade webhook (Bearer auth, level=info, partial events, NO signatureKey) and reload once
	mAcct, _ := cl2.PrimaryMailAccountID(ctx, "")
	_, err = cl2.CallJMAP(ctx, "", stalwart.JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:WebHook/set", map[string]any{
			"accountId": mAcct,
			"create": map[string]any{
				"panel_telemetry": map[string]any{
					"enable":            true,
					"url":               ts.URL + "/internal/hooks/stalwart-telemetry",
					"level":             "info",
					"timeout":           5000,
					"throttle":          250,
					"allowInvalidCerts": true,
					"eventsPolicy":      "include",
					"events":            map[string]bool{"auth.failed": true, "delivery.delivered": true},
					"httpAuth": map[string]any{
						"@type":       "Bearer",
						"bearerToken": map[string]any{"@type": "Value", "secret": cfg.HookBearerSecret},
					},
				},
			},
		}, "0"}},
	})
	if err != nil {
		t.Fatalf("seed legacy webhook: %v", err)
	}
	if err := cl2.ReloadSettings(ctx); err != nil {
		t.Fatalf("reload legacy webhook: %v", err)
	}
	preStat, _ := cl2.GetTelemetryWebhook(ctx)
	if preStat.SignatureConfigured {
		t.Fatalf("expected legacy pre-upgrade webhook to lack signatureKey, got %+v", preStat)
	}

	// Boot upgraded server handler (without restarting Stalwart!)
	swForSrv := stalwart.NewClient(baseURL, matchedAdmin, smtpAddr, "")
	srv := newServer(cfg, store, box, nil, swForSrv, nil)
	srv.hookProc = hooks.NewProcessor(store, box, cfg.HookBearerSecret)
	apiMu.Lock()
	innerHandler = srv.handler()
	apiMu.Unlock()

	// Verify unsigned webhook payload from pre-upgrade state fails with 401 before upgrade sync
	unReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(`{"events":[]}`))
	unReq.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	unRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(unRec, unReq)
	if unRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned legacy webhook, got %d", unRec.Code)
	}

	// Run exact server startup sync path WITHOUT restarting Stalwart or calling manual endpoints!
	tStart := time.Now()
	srv.syncTelemetryAndOutboundIP(ctx)
	t.Logf("Startup syncTelemetryAndOutboundIP completed in %v without restarting Stalwart", time.Since(tStart))

	postStat, err := cl2.GetTelemetryWebhook(ctx)
	if err != nil {
		t.Fatalf("GetTelemetryWebhook after startup sync: %v", err)
	}
	if !postStat.Configured || !postStat.Enabled || !postStat.SignatureConfigured || postStat.Level != "debug" || postStat.EventCount != len(stalwart.TelemetryEventsAllowlist()) {
		t.Fatalf("expected startup sync to upgrade legacy webhook to HMAC-signed 51-event debug config without restart, got %+v", postStat)
	}

	// Trigger live SMTP auth failure and verify newly signed HMAC webhook activates immediately -> 200 & persisted in PG!
	sc, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	_ = sc.Hello("upg.local")
	_ = sc.StartTLS(&tls.Config{InsecureSkipVerify: true})
	_ = sc.Auth(smtp.PlainAuth("", "bob@upgrade.test", "WrongPass!", "127.0.0.1"))
	_ = sc.Quit()
	_ = sc.Close()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		apiMu.RLock()
		ok := sawSigned
		apiMu.RUnlock()
		if ok {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	apiMu.RLock()
	gotSigned := sawSigned
	statuses := append([]int(nil), sawStatuses...)
	apiMu.RUnlock()
	if !gotSigned {
		t.Fatalf("expected live Stalwart to automatically start sending X-Signature HMAC webhooks after startup sync; statuses=%v", statuses)
	}
	var af int
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mail_security_events WHERE event_type = 'auth_failed'`).Scan(&af)
	if af == 0 {
		t.Fatalf("expected upgraded signed auth.failed event persisted in PG")
	}
}
