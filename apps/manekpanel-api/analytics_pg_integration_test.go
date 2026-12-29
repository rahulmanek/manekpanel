package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
)

func signStalwartTestBody(bearerSecret string, body []byte) string {
	key := stalwart.TelemetrySignatureSecret(bearerSecret)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestAnalyticsPostgreSQLIntegrationEndToEnd(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("set MANEKPANEL_TEST_PG_DSN to run real PostgreSQL integration tests")
	}

	ctx := context.Background()
	store, err := db.Open(ctx, dsn, nil, t.TempDir())
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	// Verify idempotent full migration application 0001..0009
	applied, err := store.ApplyMigrations(ctx)
	if err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	t.Logf("Migrations verified against real PostgreSQL: %v", applied)

	// Clean transient mail & analytics tables for isolated deterministic test
	for _, stmt := range []string{
		`TRUNCATE mail_events, mail_ledger_recipients, quarantine_items, mail_ledger, mail_hourly_rollups, mail_daily_mailbox_rollups, mail_daily_provider_rollups, mail_daily_smtp_error_rollups, mail_security_events, mail_security_daily_rollups, server_metrics_samples, server_metrics_daily_rollups, analytics_alerts, analytics_report_schedules, analytics_dirty_hours, audit_logs, sessions, users RESTART IDENTITY CASCADE`,
		`UPDATE analytics_rollup_state SET last_ledger_updated_at = NULL, last_security_event_id = 0, last_reconcile_at = NULL, last_error = '' WHERE id = 1`,
	} {
		if _, err := store.Pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("clean stmt %q: %v", stmt, err)
		}
	}

	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	// Create two separate tenants, domains (one active, one soft-deleted history), mailboxes & sessions
	tA := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	tB := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	for _, idName := range []struct {
		id   uuid.UUID
		name string
		slug string
	}{{tA, "Tenant A", "tenant-a"}, {tB, "Tenant B", "tenant-b"}} {
		_, err := store.Pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`, idName.id, idName.name, idName.slug)
		if err != nil {
			t.Fatalf("seed tenant: %v", err)
		}
	}

	if _, err := store.Pool.Exec(ctx, `INSERT INTO domains (id, tenant_id, name, status) VALUES
			('33333333-3333-3333-3333-333333333301', $1, 'tenanta.test', 'active'),
			('33333333-3333-3333-3333-333333333302', $1, 'old-tenanta.test', 'trashed'),
			('33333333-3333-3333-3333-333333333303', $2, 'tenantb.test', 'active')
		 ON CONFLICT (name) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, status = EXCLUDED.status`, tA, tB); err != nil {
		t.Fatalf("seed domains: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `INSERT INTO domain_mail_configs (domain_id, enabled) VALUES
			('33333333-3333-3333-3333-333333333301', TRUE),
			('33333333-3333-3333-3333-333333333302', TRUE),
			('33333333-3333-3333-3333-333333333303', TRUE)
		 ON CONFLICT (domain_id) DO NOTHING`); err != nil {
		t.Fatalf("seed domain mail configs: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `UPDATE domains SET deleted_at = NOW() - INTERVAL '10 days' WHERE name = 'old-tenanta.test'`); err != nil {
		t.Fatalf("soft delete domain: %v", err)
	}

	adminSess := "pg-admin-sess"
	tenantASess := "pg-tenanta-sess"
	adminID := uuid.MustParse("00000000-0000-0000-0000-0000000000a1")
	userAID := uuid.MustParse("00000000-0000-0000-0000-0000000000a2")
	for _, u := range []struct {
		id    uuid.UUID
		tid   uuid.UUID
		email string
		role  string
		sess  string
	}{
		{adminID, db.DefaultTenantID, "owner@panel.test", "owner", adminSess},
		{userAID, tA, "ops@tenanta.test", "tenant", tenantASess},
	} {
		if _, err := store.Pool.Exec(ctx, `INSERT INTO users (id, tenant_id, email, password_hash, role) VALUES ($1,$2,$3,'x',$4) ON CONFLICT (email) DO UPDATE SET id = EXCLUDED.id, role = EXCLUDED.role, tenant_id = EXCLUDED.tenant_id`,
			u.id, u.tid, u.email, u.role); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		if _, err := store.Pool.Exec(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '2 hours')`,
			u.id, crypto.HashSHA256Hex(u.sess)); err != nil {
			t.Fatalf("insert session: %v", err)
		}
	}

	cfg := config.Load()
	cfg.Hostname = "panel.pgtest.invalid"
	cfg.HookBearerSecret = "pg-live-secret"

	// Mock agent only for host metrics RPC
	srv := newServer(cfg, store, box, nil, nil, nil)
	srv.hookProc = hooks.NewProcessor(store, box, cfg.HookBearerSecret)

	// 1. Authentic Stalwart HMAC X-Signature validation & forgery rejection
	secPayload := []byte(`{"events":[{"id":"sw-sec-1","createdAt":"` + time.Now().UTC().Format(time.RFC3339) + `","type":"auth.failed","data":{"remoteIp":"198.51.100.99","accountName":"alice@tenanta.test","listenerId":"smtp","reason":"Invalid password"}}]}`)

	// Missing X-Signature MUST fail 401 even with valid Bearer
	reqNoSig := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(string(secPayload)))
	reqNoSig.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	recNoSig := httptest.NewRecorder()
	srv.handler().ServeHTTP(recNoSig, reqNoSig)
	if recNoSig.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when X-Signature missing, got %d", recNoSig.Code)
	}

	// Tampered body with old X-Signature MUST fail 401
	goodSig := signStalwartTestBody(cfg.HookBearerSecret, secPayload)
	tampered := strings.ReplaceAll(string(secPayload), "198.51.100.99", "198.51.100.1")
	reqTamper := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(tampered))
	reqTamper.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	reqTamper.Header.Set("X-Signature", goodSig)
	recTamper := httptest.NewRecorder()
	srv.handler().ServeHTTP(recTamper, reqTamper)
	if recTamper.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered body with reused X-Signature, got %d", recTamper.Code)
	}

	// Valid Bearer + HMAC X-Signature succeeds & duplicates are ignored idempotently!
	for i := 0; i < 2; i++ {
		reqOK := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(string(secPayload)))
		reqOK.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
		reqOK.Header.Set("X-Signature", goodSig)
		recOK := httptest.NewRecorder()
		srv.handler().ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("attempt %d valid signed webhook failed %d: %s", i, recOK.Code, recOK.Body.String())
		}
		if i == 0 && !strings.Contains(recOK.Body.String(), `"processed":1`) {
			t.Fatalf("expected processed:1 on first webhook, got %s", recOK.Body.String())
		}
		if i == 1 && !strings.Contains(recOK.Body.String(), `"processed":0`) {
			t.Fatalf("expected duplicate replay processed:0, got %s", recOK.Body.String())
		}
	}

	// 2. Real Hook Outcome + Multi-Recipient Mixed Outcomes (Delivered Attempt 1, Retried Delivered Attempt 2, Hard Bounced) + Active Deferred + Relay Handoff
	lMulti, err := store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
		MessageID:   "msg-multi-pg-1",
		SessionID:   "qpg1",
		Direction:   rules.DirectionOutbound,
		FromAddr:    "sales@tenanta.test",
		ToAddrs:     []string{"ok1@gmail.com", "retry2@yahoo.com", "fail3@bad.invalid"},
		Subject:     "Invoice Batch",
		RouteUsed:   "direct",
		FinalStatus: "accepted",
		Stage:       "data",
		Reason:      "Accepted",
		TLSUsed:     true,
		TLSVersion:  "TLSv1.3",
		SizeBytes:   20480,
		SPFResult:   "pass",
		DKIMResult:  "pass",
		DMARCResult: "pass",
	})
	if err != nil {
		t.Fatalf("RecordHookOutcome multi: %v", err)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	multiTel := []byte(fmt.Sprintf(`{"events":[
		{"id":"d1","createdAt":%q,"type":"delivery.attempt-start","data":{"queueId":"qpg1","to":["ok1@gmail.com"]}},
		{"id":"d2","createdAt":%q,"type":"delivery.mx-lookup","data":{"queueId":"qpg1","hostname":"gmail-smtp-in.l.google.com","to":["ok1@gmail.com"]}},
		{"id":"d3","createdAt":%q,"type":"delivery.delivered","data":{"queueId":"qpg1","to":["ok1@gmail.com"],"code":250,"elapsed":210}},
		{"id":"d3","createdAt":%q,"type":"delivery.delivered","data":{"queueId":"qpg1","to":["ok1@gmail.com"],"code":250,"elapsed":210}},
		{"id":"d4","createdAt":%q,"type":"delivery.attempt-start","data":{"queueId":"qpg1","to":["retry2@yahoo.com"]}},
		{"id":"d5","createdAt":%q,"type":"delivery.connect-error","data":{"queueId":"qpg1","to":["retry2@yahoo.com"],"ip":["98.136.96.77"],"code":421,"details":"421 4.2.1 Resources temporarily unavailable"}},
		{"id":"d6","createdAt":%q,"type":"delivery.attempt-start","data":{"queueId":"qpg1","to":["retry2@yahoo.com"]}},
		{"id":"d7","createdAt":%q,"type":"delivery.delivered","data":{"queueId":"qpg1","to":["retry2@yahoo.com"],"code":250,"elapsed":1800}},
		{"id":"d8","createdAt":%q,"type":"delivery.attempt-start","data":{"queueId":"qpg1","to":["fail3@bad.invalid"]}},
		{"id":"d9","createdAt":%q,"type":"delivery.rcpt-to-rejected","data":{"queueId":"qpg1","to":["fail3@bad.invalid"],"code":550,"details":"550 5.1.1 The email account does not exist"}}
	]}`, nowStr, nowStr, nowStr, nowStr, nowStr, nowStr, nowStr, nowStr, nowStr, nowStr))
	reqMulti := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(string(multiTel)))
	reqMulti.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	reqMulti.Header.Set("X-Signature", signStalwartTestBody(cfg.HookBearerSecret, multiTel))
	recMulti := httptest.NewRecorder()
	srv.handler().ServeHTTP(recMulti, reqMulti)
	if recMulti.Code != http.StatusOK {
		t.Fatalf("multi telemetry post failed %d: %s", recMulti.Code, recMulti.Body.String())
	}

	// Message 2: Active deferral ONLY
	lDef, err := store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
		MessageID: "msg-def-pg-2", SessionID: "qpg2", Direction: rules.DirectionOutbound,
		FromAddr: "sales@tenanta.test", ToAddrs: []string{"slow@outlook.com"}, RouteUsed: "direct",
		FinalStatus: "accepted", Stage: "data", Reason: "Accepted", SizeBytes: 4096,
	})
	if err != nil {
		t.Fatalf("RecordHookOutcome deferred: %v", err)
	}
	defTel := []byte(fmt.Sprintf(`{"events":[{"id":"df1","createdAt":%q,"type":"delivery.rate-limit-exceeded","data":{"queueId":"qpg2","to":["slow@outlook.com"],"details":"421 4.4.2 Throttled"}}]}`, nowStr))
	reqDef := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(string(defTel)))
	reqDef.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	reqDef.Header.Set("X-Signature", signStalwartTestBody(cfg.HookBearerSecret, defTel))
	srv.handler().ServeHTTP(httptest.NewRecorder(), reqDef)

	// Message 3: Relay handoff (Brevo, awaiting provider webhook confirmation)
	_, err = store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
		MessageID: "msg-rel-pg-3", SessionID: "qpg3", Direction: rules.DirectionOutbound,
		FromAddr: "sales@tenanta.test", ToAddrs: []string{"vip@partner.com"}, RouteUsed: "relay:brevo",
		FinalStatus: "accepted", Stage: "data", Reason: "Accepted", SizeBytes: 2048,
	})
	if err != nil {
		t.Fatalf("RecordHookOutcome relay: %v", err)
	}
	relTel := []byte(fmt.Sprintf(`{"events":[{"id":"rl1","createdAt":%q,"type":"delivery.delivered","data":{"queueId":"qpg3","to":["vip@partner.com"],"code":250}}]}`, nowStr))
	reqRel := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(string(relTel)))
	reqRel.Header.Set("Authorization", "Bearer "+cfg.HookBearerSecret)
	reqRel.Header.Set("X-Signature", signStalwartTestBody(cfg.HookBearerSecret, relTel))
	srv.handler().ServeHTTP(httptest.NewRecorder(), reqRel)

	// Message 4 (180 days ago, soft-deleted domain old-tenanta.test) + 180d Security + 180d Infra sample
	oldTS := time.Now().UTC().AddDate(0, 0, -180).Truncate(time.Hour)
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO mail_ledger (message_id, stalwart_queue_id, domain_id, domain_name, direction, from_addr, to_addrs, subject, route_used, final_status, tenant_id, size_bytes, recipient_count, created_at, updated_at)
		VALUES ('old-180', 'qold1', '33333333-3333-3333-3333-333333333302', 'old-tenanta.test', 'outbound', 'archive@old-tenanta.test', ARRAY['hist@example.com'], 'Historical', 'direct', 'delivered', $1, 51200, 1, $2, $2)
	`, tA, oldTS); err != nil {
		t.Fatalf("seed 180d ledger: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO mail_ledger_recipients (ledger_id, recipient_email, status, attempt_count, latency_ms, delivery_latency_ms, updated_at)
		SELECT id, 'hist@example.com', 'delivered', 1, 300, 300, $1 FROM mail_ledger WHERE message_id = 'old-180'
	`, oldTS); err != nil {
		t.Fatalf("seed 180d rcpt: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO mail_security_events (external_event_id, source, tenant_id, domain_name, event_type, protocol, remote_ip, username, reason, occurred_at)
		VALUES ('old-sec-1', 'stalwart_webhook', $1, 'old-tenanta.test', 'auth_failed', 'imap', '203.0.113.88', 'user@old-tenanta.test', 'Old failure', $2)
	`, tA, oldTS); err != nil {
		t.Fatalf("seed 180d security: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO server_metrics_samples (sampled_at, cpu_percent, load_1m, mem_used_mb, mem_total_mb, disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps, mail_queue_depth, fail2ban_banned_count)
		VALUES ($1, 42.5, 1.25, 4096, 8192, 30, 100, 10000, 20000, 3, 2)
	`, oldTS); err != nil {
		t.Fatalf("seed 180d infra: %v", err)
	}

	// Reconcile dirty hours & rebuild 180d infra/security rollups BEFORE pruning
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("reconcileAnalyticsIncremental: %v", err)
	}
	if err := store.Q.RebuildServerMetricsDailyRollupForDate(ctx, pgtype.Date{Time: oldTS, Valid: true}); err != nil {
		t.Fatalf("RebuildServerMetricsDailyRollupForDate: %v", err)
	}

	// Verify exact counts on Tenanta today (3 msgs: lMulti[1]+lDef[1]+lRel[1]; sizes = 20480+4096+2048 = 26624 NOT 3x)
	_ = lMulti
	doGet := func(path, sess string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = cfg.Hostname
		req.Header.Set("Cookie", "panel_session="+sess)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	todayFrom := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	todayTo := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
	code, body := doGet(fmt.Sprintf("/api/v1/analytics/overview?from=%s&to=%s&tz=Asia/Kolkata", todayFrom, todayTo), tenantASess)
	if code != http.StatusOK {
		t.Fatalf("PG overview 200 expected, got %d: %s", code, body)
	}
	var ov struct {
		Summary struct {
			MessagesTotal         int64 `json:"messages_total"`
			UniqueRecipients      int64 `json:"unique_recipients"`
			ConfirmedDelivered    int64 `json:"confirmed_delivered"`
			FirstAttemptDelivered int64 `json:"first_attempt_delivered"`
			RetriedDelivered      int64 `json:"retried_delivered"`
			RelayedHandoff        int64 `json:"relayed_handoff"`
			DeferredActive        int64 `json:"deferred_active"`
			BouncedHard           int64 `json:"bounced_hard"`
			TotalSizeBytes        int64 `json:"total_size_bytes"`
		} `json:"summary"`
		Rates struct {
			ConfirmedDeliveryPct float64 `json:"confirmed_delivery_pct"`
			ConfirmedDenominator int64   `json:"confirmed_denominator"`
		} `json:"rates"`
	}
	if err := json.Unmarshal([]byte(body), &ov); err != nil {
		t.Fatalf("unmarshal PG overview: %v", err)
	}
	if ov.Summary.MessagesTotal != 3 || ov.Summary.TotalSizeBytes != 26624 ||
		ov.Summary.UniqueRecipients != 5 || ov.Summary.ConfirmedDelivered != 2 ||
		ov.Summary.FirstAttemptDelivered != 1 || ov.Summary.RetriedDelivered != 1 ||
		ov.Summary.RelayedHandoff != 1 || ov.Summary.DeferredActive != 1 || ov.Summary.BouncedHard != 1 {
		t.Fatalf("unexpected PG multi-recipient rollup counters: %+v", ov.Summary)
	}
	// ConfirmedDenominator MUST exclude DeferredActive (1) and RelayedHandoff (1) -> 2 confirmed / (2+1) = 66.67%!
	if ov.Rates.ConfirmedDenominator != 3 || ov.Rates.ConfirmedDeliveryPct < 66.6 || ov.Rates.ConfirmedDeliveryPct > 66.7 {
		t.Fatalf("expected ConfirmedDenominator=3 (excl. active deferral) and ConfirmedDeliveryPct=66.67, got %+v", ov.Rates)
	}

	// 3. Test Trigger + Late Delivery Correction (Message 2 transitions deferred -> delivered)
	_, err = store.Pool.Exec(ctx, `UPDATE mail_ledger_recipients SET status = 'delivered', completed_at = NOW(), delivery_latency_ms = 5500 WHERE ledger_id = $1`, lDef)
	if err != nil {
		t.Fatalf("late update: %v", err)
	}
	// Verify DB trigger automatically queued dirty hour
	var dirtyCnt int
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM analytics_dirty_hours`).Scan(&dirtyCnt)
	if dirtyCnt == 0 {
		t.Fatalf("expected trg_analytics_dirty_rcpt trigger to queue dirty bucket_hour after status transition")
	}
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("reconcile after late correction: %v", err)
	}
	_, bodyAfter := doGet(fmt.Sprintf("/api/v1/analytics/overview?from=%s&to=%s", todayFrom, todayTo), tenantASess)
	_ = json.Unmarshal([]byte(bodyAfter), &ov)
	if ov.Summary.ConfirmedDelivered != 3 || ov.Summary.DeferredActive != 0 {
		t.Fatalf("expected late reconciliation to move deferred -> confirmed (3 confirmed, 0 deferred), got %+v", ov.Summary)
	}

	// 4. Test Pruning Ordering (Raw Ledger=30d, Security=90d, Infra=90d pruned, 180d rollups PRESERVED!)
	_, _ = store.Pool.Exec(ctx, `UPDATE system_settings SET ledger_retention_days = 30, audit_retention_days = 0, job_retention_days = 0, domain_trash_days = 0 WHERE id = 1`)
	srv.runScheduledMaintenance(ctx)

	var oldRawLedger, oldRawSec, oldRawInfra int
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mail_ledger WHERE message_id = 'old-180'`).Scan(&oldRawLedger)
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mail_security_events WHERE external_event_id = 'old-sec-1'`).Scan(&oldRawSec)
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM server_metrics_samples WHERE sampled_at < NOW() - INTERVAL '90 days'`).Scan(&oldRawInfra)
	if oldRawLedger != 0 || oldRawSec != 0 || oldRawInfra != 0 {
		t.Fatalf("expected old raw rows pruned (ledger=%d sec=%d infra=%d)", oldRawLedger, oldRawSec, oldRawInfra)
	}

	// Query 365-day window across ALL three domains: mail rollups (deleted domain included!), security rollups, and infra daily rollups!
	yFrom := time.Now().UTC().AddDate(0, 0, -365).Format(time.RFC3339)
	_, yOvBody := doGet(fmt.Sprintf("/api/v1/analytics/overview?from=%s&to=%s", yFrom, todayTo), tenantASess)
	_ = json.Unmarshal([]byte(yOvBody), &ov)
	if ov.Summary.ConfirmedDelivered != 4 {
		// 3 from today + 1 from 180d pruned deleted domain!
		t.Fatalf("expected 180d pruned historical domain rollup preserved (confirmed=4), got %+v", ov.Summary)
	}

	// 12-month security rollups still have 180d old event even though raw PII row was pruned!
	sCode, sBody := doGet(fmt.Sprintf("/api/v1/analytics/security?from=%s&to=%s", yFrom, todayTo), tenantASess)
	if sCode != http.StatusOK || !strings.Contains(sBody, `"using_rollups":true`) || !strings.Contains(sBody, `"auth_failed":2`) {
		t.Fatalf("expected 365d security rollups preserving both today + 180d auth_failed=2, got %d: %s", sCode, sBody)
	}

	// 12-month infra daily rollups (admin-only!) still retain 180d CPU/mem point even though 1m raw sample was pruned!
	iCode, iBody := doGet(fmt.Sprintf("/api/v1/analytics/infrastructure?from=%s&to=%s", yFrom, todayTo), adminSess)
	if iCode != http.StatusOK || !strings.Contains(iBody, `"resolution":"daily_rollups"`) || !strings.Contains(iBody, `"cpu_percent":42.5`) {
		t.Fatalf("expected 365d infra daily rollups preserving 180d sample after 90d pruning, got %d: %s", iCode, iBody)
	}

	// Verify DST & half-hour timezone time-series alignment (no SQL errors or duplicate/dropped days across DST)
	tsCode, tsBody := doGet("/api/v1/analytics/timeseries?from=2026-03-06T00:00:00Z&to=2026-03-11T00:00:00Z&granularity=day&tz=America/New_York", adminSess)
	if tsCode != http.StatusOK {
		t.Fatalf("expected DST America/New_York timeseries 200, got %d: %s", tsCode, tsBody)
	}
	var tsOut struct {
		Points []struct {
			BucketTs string `json:"bucket_ts"`
		} `json:"points"`
	}
	_ = json.Unmarshal([]byte(tsBody), &tsOut)
	if len(tsOut.Points) != 6 {
		t.Fatalf("expected 6 calendar day buckets across DST boundary in America/New_York, got %d (%+v)", len(tsOut.Points), tsOut.Points)
	}

	// 5. Remaining Analytics Endpoints: /domains, /mailboxes, /providers, /admin/overview (Flight Deck)
	domCode, domBody := doGet(fmt.Sprintf("/api/v1/analytics/domains?from=%s&to=%s", yFrom, todayTo), tenantASess)
	if domCode != http.StatusOK || !strings.Contains(domBody, `"tenanta.test"`) || !strings.Contains(domBody, `"old-tenanta.test"`) {
		t.Fatalf("expected 200 /domains with tenanta & historical old-tenanta, got %d: %s", domCode, domBody)
	}
	if strings.Contains(domBody, `"tenantb.test"`) {
		t.Fatalf("cross-tenant leak in /domains: %s", domBody)
	}

	mbCode, mbBody := doGet(fmt.Sprintf("/api/v1/analytics/mailboxes?from=%s&to=%s", todayFrom, todayTo), tenantASess)
	if mbCode != http.StatusOK || !strings.Contains(mbBody, `"sales@tenanta.test"`) {
		t.Fatalf("expected 200 /mailboxes with sales@tenanta.test, got %d: %s", mbCode, mbBody)
	}

	prCode, prBody := doGet(fmt.Sprintf("/api/v1/analytics/providers?from=%s&to=%s", todayFrom, todayTo), tenantASess)
	if prCode != http.StatusOK ||
		!strings.Contains(prBody, `"gmail.com"`) ||
		!strings.Contains(prBody, `"gmail-smtp-in.l.google.com"`) ||
		!strings.Contains(prBody, `"bad.invalid"`) ||
		!strings.Contains(prBody, `"smtp_5xx_count":1`) {
		t.Fatalf("expected 200 /providers with MX & SMTP diagnostics, got %d: %s", prCode, prBody)
	}

	fdCode, fdBody := doGet("/api/v1/admin/overview", adminSess)
	if fdCode != http.StatusOK || !strings.Contains(fdBody, `"sparkline_accurate"`) || !strings.Contains(fdBody, `"confirmed_delivery_pct"`) {
		t.Fatalf("expected 200 Flight Deck /admin/overview with sparkline_accurate, got %d: %s", fdCode, fdBody)
	}

	// 6. Open-Ended >5m Latency Histogram Uncertainty (>14d window forces histogram path instead of exact percentiles)
	lateTS := time.Now().UTC().AddDate(0, 0, -20).Truncate(time.Hour)
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO mail_ledger (message_id, stalwart_queue_id, domain_id, domain_name, direction, from_addr, to_addrs, subject, route_used, final_status, tenant_id, size_bytes, recipient_count, created_at, updated_at)
		VALUES ('slow-20d', 'qslow20', '33333333-3333-3333-3333-333333333301', 'tenanta.test', 'outbound', 'slow@tenanta.test', ARRAY['slow@example.net'], 'Slow', 'direct', 'delivered', $1, 1024, 1, $2, $2)
	`, tA, lateTS); err != nil {
		t.Fatalf("seed 20d slow ledger: %v", err)
	}
	if _, err := store.Pool.Exec(ctx, `
		INSERT INTO mail_ledger_recipients (ledger_id, recipient_email, status, attempt_count, latency_ms, delivery_latency_ms, updated_at)
		SELECT id, 'slow@example.net', 'delivered', 1, 420000, 420000, $1 FROM mail_ledger WHERE message_id = 'slow-20d'
	`, lateTS); err != nil {
		t.Fatalf("seed 20d slow rcpt: %v", err)
	}
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("reconcile 20d slow hour: %v", err)
	}
	monthFrom := time.Now().UTC().AddDate(0, 0, -30).Format(time.RFC3339)
	hCode, hBody := doGet(fmt.Sprintf("/api/v1/analytics/overview?from=%s&to=%s&domain=tenanta.test", monthFrom, todayTo), tenantASess)
	if hCode != http.StatusOK {
		t.Fatalf("30d overview failed %d: %s", hCode, hBody)
	}
	var latOv struct {
		Latency struct {
			Source       string  `json:"source"`
			P95Ms        float64 `json:"p95_ms"`
			P95Bounded   bool    `json:"p95_bounded"`
			P99Bounded   bool    `json:"p99_bounded"`
			CensoredNote string  `json:"censored_note"`
		} `json:"latency"`
	}
	_ = json.Unmarshal([]byte(hBody), &latOv)
	if latOv.Latency.Source != "histogram_estimated" || latOv.Latency.P95Bounded || latOv.Latency.P99Bounded || latOv.Latency.P95Ms != 300000 || latOv.Latency.CensoredNote == "" {
		t.Fatalf("expected uncensored lower-bound warning for >5m histogram bucket, got %+v", latOv.Latency)
	}

	// 7. Helper for mutating HTTP requests + Settings validation + Reports CRUD + Alerts / Anomaly + Cross-Tenant 403
	doReq := func(method, path, bodyStr, sess string) (int, string) {
		var rBody *strings.Reader
		if bodyStr != "" {
			rBody = strings.NewReader(bodyStr)
		} else {
			rBody = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, rBody)
		req.Host = cfg.Hostname
		csrfTok := "csrf-" + sess
		req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrfTok))
		req.Header.Set("X-CSRF-Token", csrfTok)
		if bodyStr != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Retention <365 (non-zero) MUST be rejected cleanly with 400! Valid 730 must succeed.
	badSetCode, badSetBody := doReq(http.MethodPut, "/api/v1/analytics/settings",
		`{"analytics_retention_days":90,"infra_retention_days":90,"security_events_retention_days":90,"anomaly_alerts_enabled":true,"anomaly_min_volume":5,"anomaly_bounce_pct_threshold":5.0,"anomaly_deferral_pct_threshold":10.0,"anomaly_auth_fail_per_hour_threshold":10}`, adminSess)
	if badSetCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting <365d non-zero analytics retention, got %d: %s", badSetCode, badSetBody)
	}
	okSetCode, okSetBody := doReq(http.MethodPut, "/api/v1/analytics/settings",
		`{"analytics_retention_days":730,"infra_retention_days":90,"security_events_retention_days":90,"anomaly_alerts_enabled":true,"anomaly_min_volume":5,"anomaly_bounce_pct_threshold":5.0,"anomaly_deferral_pct_threshold":10.0,"anomaly_auth_fail_per_hour_threshold":10}`, adminSess)
	if okSetCode != http.StatusOK || !strings.Contains(okSetBody, `"analytics_retention_days":730`) {
		t.Fatalf("expected 200 updating analytics_retention_days=730, got %d: %s", okSetCode, okSetBody)
	}
	getSetCode, getSetBody := doGet("/api/v1/analytics/settings", adminSess)
	if getSetCode != http.StatusOK || !strings.Contains(getSetBody, `"analytics_retention_days":730`) {
		t.Fatalf("expected GET /analytics/settings 730, got %d: %s", getSetCode, getSetBody)
	}

	// TenantB bounce burst -> Real anomaly evaluator + Alert Ack/Resolve + Cross-tenant 403 isolation!
	if _, err := store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
		MessageID: "tb-burst-1", SessionID: "qtb1", Direction: rules.DirectionOutbound,
		FromAddr: "mailer@tenantb.test", ToAddrs: []string{"b1@x.test", "b2@x.test", "b3@x.test", "b4@x.test", "b5@x.test", "b6@x.test"},
		RouteUsed: "direct", FinalStatus: "bounced", Stage: "data", Reason: "550 5.7.1 Rejected", SizeBytes: 1000,
	}); err != nil {
		t.Fatalf("seed tenantB bounce burst: %v", err)
	}
	recCode, recBody := doReq(http.MethodPost, "/api/v1/analytics/reconcile", `{}`, adminSess)
	if recCode != http.StatusOK || !strings.Contains(recBody, `"ok":true`) {
		t.Fatalf("expected 200 POST /analytics/reconcile, got %d: %s", recCode, recBody)
	}
	alCode, alBody := doGet("/api/v1/analytics/alerts?status=open", adminSess)
	if alCode != http.StatusOK || !strings.Contains(alBody, `"bounce_spike"`) {
		t.Fatalf("expected 200 /alerts with bounce_spike alert from anomaly evaluator, got %d: %s", alCode, alBody)
	}
	var alList struct {
		Items []struct {
			ID        string `json:"id"`
			TenantKey string `json:"tenant_key"`
			Category  string `json:"category"`
		} `json:"items"`
	}
	// Query directly from DB for a tenantB-owned alert ID (if scope created one, else seed one tied to tB)
	var tbAlertID string
	_ = store.Pool.QueryRow(ctx, `SELECT id::text FROM analytics_alerts WHERE tenant_id = $1 LIMIT 1`, tB).Scan(&tbAlertID)
	if tbAlertID == "" {
		_ = store.Pool.QueryRow(ctx, `
			INSERT INTO analytics_alerts (tenant_id, domain_name, category, severity, metric_value, baseline_value, summary, recommendation)
			VALUES ($1, 'tenantb.test', 'bounce_spike', 'critical', 100, 0, 'Tenant B bounce spike', 'Check SPF/DKIM')
			RETURNING id::text`, tB).Scan(&tbAlertID)
	}
	_ = alList
	// Cross-tenant alert isolation (tenantA CANNOT ack/resolve tenantB alert)
	xAckCode, _ := doReq(http.MethodPost, "/api/v1/analytics/alerts/"+tbAlertID+"/acknowledge", "", tenantASess)
	xResCode, _ := doReq(http.MethodPost, "/api/v1/analytics/alerts/"+tbAlertID+"/resolve", "", tenantASess)
	if xAckCode != http.StatusForbidden || xResCode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant alert ack/resolve, got ack=%d res=%d", xAckCode, xResCode)
	}
	okAckCode, _ := doReq(http.MethodPost, "/api/v1/analytics/alerts/"+tbAlertID+"/acknowledge", "", adminSess)
	okResCode, _ := doReq(http.MethodPost, "/api/v1/analytics/alerts/"+tbAlertID+"/resolve", "", adminSess)
	if okAckCode != http.StatusOK || okResCode != http.StatusOK {
		t.Fatalf("expected admin ack/resolve 200, got ack=%d res=%d", okAckCode, okResCode)
	}

	// Report Schedules CRUD + Cross-tenant isolation
	crRepCode, crRepBody := doReq(http.MethodPost, "/api/v1/analytics/reports",
		`{"name":"TenantA Weekly","report_type":"executive","cadence":"weekly","format":"csv","timezone":"Asia/Kolkata","domain_filter":"tenanta.test","recipients":["ops@tenanta.test"],"enabled":true}`, tenantASess)
	if crRepCode != http.StatusOK {
		t.Fatalf("expected 200 creating tenantA report, got %d: %s", crRepCode, crRepBody)
	}
	xRepCode, _ := doReq(http.MethodPost, "/api/v1/analytics/reports",
		`{"name":"Hijack","report_type":"executive","cadence":"daily","format":"csv","timezone":"UTC","domain_filter":"tenantb.test","recipients":["ops@tenanta.test"],"enabled":true}`, tenantASess)
	if xRepCode != http.StatusForbidden {
		t.Fatalf("expected 403 creating report for tenantB domain, got %d", xRepCode)
	}
	var tbRepID string
	_ = store.Pool.QueryRow(ctx, `
		INSERT INTO analytics_report_schedules (tenant_id, name, report_type, cadence, format, timezone, domain_filter, recipients, enabled, next_run_at)
		VALUES ($1, 'TenantB Daily', 'executive', 'daily', 'html', 'UTC', 'tenantb.test', ARRAY['sec@tenantb.test'], TRUE, NOW() + INTERVAL '1 day')
		RETURNING id::text`, tB).Scan(&tbRepID)
	xDelCode, _ := doReq(http.MethodDelete, "/api/v1/analytics/reports/"+tbRepID, "", tenantASess)
	if xDelCode != http.StatusForbidden {
		t.Fatalf("expected 403 deleting tenantB report, got %d", xDelCode)
	}
	var taRep struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(crRepBody), &taRep)
	lsRepCode, lsRepBody := doGet("/api/v1/analytics/reports", tenantASess)
	if lsRepCode != http.StatusOK || !strings.Contains(lsRepBody, taRep.ID) || strings.Contains(lsRepBody, tbRepID) {
		t.Fatalf("expected /reports isolated to tenantA, got %d: %s", lsRepCode, lsRepBody)
	}
	delOK, _ := doReq(http.MethodDelete, "/api/v1/analytics/reports/"+taRep.ID, "", tenantASess)
	if delOK != http.StatusOK {
		t.Fatalf("expected 200 deleting own report, got %d", delOK)
	}

	// Cross-tenant query isolation across GET analytics routes
	for _, xPath := range []string{
		fmt.Sprintf("/api/v1/analytics/overview?domain=tenantb.test&from=%s&to=%s", todayFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/overview?tenant_id=%s&from=%s&to=%s", tB, todayFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/security?domain=tenantb.test&from=%s&to=%s", todayFrom, todayTo),
		"/api/v1/analytics/infrastructure",
		fmt.Sprintf("/api/v1/analytics/export?format=csv&domain=tenantb.test&from=%s&to=%s", todayFrom, todayTo),
	} {
		xc, _ := doGet(xPath, tenantASess)
		if xc != http.StatusForbidden {
			t.Fatalf("expected 403 cross-tenant/admin boundary for %s, got %d", xPath, xc)
		}
	}

	// Export endpoints (CSV / JSON / Printable HTML)
	for _, exp := range []struct {
		fmt  string
		want string
	}{
		{"csv", "EXECUTIVE SUMMARY"},
		{"json", `"summary":`},
		{"html", "<!doctype html>"},
	} {
		ec, eb := doGet(fmt.Sprintf("/api/v1/analytics/export?format=%s&from=%s&to=%s", exp.fmt, todayFrom, todayTo), tenantASess)
		if ec != http.StatusOK || !strings.Contains(strings.ToLower(eb), strings.ToLower(exp.want)) {
			t.Fatalf("export format=%s failed (%d): %s", exp.fmt, ec, eb)
		}
	}

	// 8. Rollup Failure & Recovery: insert dirty hour, abort reconcile via canceled ctx, verify dirty queue + error persisted, then recover cleanly!
	recFailHr := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	if _, err := store.Pool.Exec(ctx, `INSERT INTO analytics_dirty_hours (bucket_hour) VALUES ($1) ON CONFLICT (bucket_hour) DO NOTHING`, recFailHr); err != nil {
		t.Fatalf("insert dirty hour: %v", err)
	}
	canceledCtx, cancelFn := context.WithCancel(ctx)
	cancelFn()
	_ = srv.reconcileAnalyticsIncremental(canceledCtx)
	var remDirty int
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM analytics_dirty_hours WHERE bucket_hour = $1`, recFailHr).Scan(&remDirty)
	if remDirty != 1 {
		t.Fatalf("expected dirty hour preserved after failed/canceled reconcile, got %d", remDirty)
	}
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("expected clean recovery after failed reconcile: %v", err)
	}
	_ = store.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM analytics_dirty_hours WHERE bucket_hour = $1`, recFailHr).Scan(&remDirty)
	if remDirty != 0 {
		t.Fatalf("expected dirty hour drained after recovery, got %d", remDirty)
	}

	// 9. Concurrent Query Burst (12 parallel analytical queries against real PG 16)
	var wg sync.WaitGroup
	errCh := make(chan error, 12)
	paths := []string{
		fmt.Sprintf("/api/v1/analytics/overview?from=%s&to=%s&compare=true", yFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/timeseries?from=%s&to=%s&granularity=day&tz=Asia/Kolkata", yFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/domains?from=%s&to=%s", yFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/mailboxes?from=%s&to=%s", yFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/providers?from=%s&to=%s", yFrom, todayTo),
		fmt.Sprintf("/api/v1/analytics/security?from=%s&to=%s", yFrom, todayTo),
	}
	for i := 0; i < 12; i++ {
		p := paths[i%len(paths)]
		wg.Add(1)
		go func(urlPath string) {
			defer wg.Done()
			c, b := doGet(urlPath, adminSess)
			if c != http.StatusOK {
				errCh <- fmt.Errorf("concurrent GET %s -> %d: %s", urlPath, c, b)
			}
		}(p)
	}
	wg.Wait()
	close(errCh)
	for ce := range errCh {
		t.Fatal(ce)
	}

	// Suppress unused import notice if rpc isn't referenced directly
	_ = rpc.ServiceStatus{}
}

func TestAnalyticsTriggerConcurrencyPG16(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MANEKPANEL_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("set MANEKPANEL_TEST_PG_DSN to run real PostgreSQL concurrency test")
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
		`TRUNCATE mail_events, mail_ledger_recipients, quarantine_items, mail_ledger, mail_hourly_rollups, mail_daily_mailbox_rollups, mail_daily_provider_rollups, mail_daily_smtp_error_rollups, analytics_dirty_hours RESTART IDENTITY CASCADE`,
		`UPDATE analytics_rollup_state SET last_ledger_updated_at = NULL, last_security_event_id = 0, last_reconcile_at = NULL, last_error = '' WHERE id = 1`,
	} {
		if _, err := store.Pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("clean stmt %q: %v", stmt, err)
		}
	}

	box, _ := crypto.NewEphemeralBox()
	srv := newServer(config.Load(), store, box, nil, nil, nil)

	const workers = 32
	const msgsPerWorker = 5 // 160 messages * 2 recipients each = 480 trigger fires in the SAME UTC hour!
	stopRec := make(chan struct{})
	recDone := make(chan error, 1)
	go func() {
		var firstErr error
		for {
			select {
			case <-stopRec:
				recDone <- firstErr
				return
			default:
				if rErr := srv.reconcileAnalyticsIncremental(ctx); rErr != nil && firstErr == nil {
					firstErr = rErr
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, workers*msgsPerWorker)
	latCh := make(chan time.Duration, workers*msgsPerWorker)
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < msgsPerWorker; i++ {
				t0 := time.Now()
				_, rErr := store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
					MessageID:   fmt.Sprintf("conc-%d-%d", wid, i),
					SessionID:   fmt.Sprintf("qconc-%d-%d", wid, i),
					Direction:   rules.DirectionOutbound,
					FromAddr:    "sender@conc.test",
					ToAddrs:     []string{"r1@example.com", "r2@example.net"},
					RouteUsed:   "direct",
					FinalStatus: "delivered",
					Stage:       "data",
					Reason:      "Accepted",
					SizeBytes:   1024,
				})
				latCh <- time.Since(t0)
				if rErr != nil {
					errCh <- rErr
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(stopRec)
	close(errCh)
	close(latCh)

	if recErr := <-recDone; recErr != nil {
		t.Fatalf("concurrent reconcile error: %v", recErr)
	}
	for e := range errCh {
		t.Fatalf("concurrent RecordHookOutcome error (lock/deadlock?): %v", e)
	}
	var maxLat, sumLat time.Duration
	var count int
	for l := range latCh {
		count++
		sumLat += l
		if l > maxLat {
			maxLat = l
		}
	}
	if err := srv.reconcileAnalyticsIncremental(ctx); err != nil {
		t.Fatalf("final reconcile error: %v", err)
	}

	var rolledMsgs, rolledRcpts int64
	_ = store.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(messages_total), 0), COALESCE(SUM(unique_recipients), 0) FROM mail_hourly_rollups`).Scan(&rolledMsgs, &rolledRcpts)
	t.Logf("PG16 concurrency (%d workers x %d msgs in same UTC hour): wall=%v avg=%v max=%v rolledMsgs=%d rolledRcpts=%d",
		workers, msgsPerWorker, elapsed, sumLat/time.Duration(count), maxLat, rolledMsgs, rolledRcpts)
	if rolledMsgs != int64(workers*msgsPerWorker) || rolledRcpts != int64(workers*msgsPerWorker*2) {
		t.Fatalf("lost rollup count under concurrency! got msgs=%d rcpts=%d, want %d/%d",
			rolledMsgs, rolledRcpts, workers*msgsPerWorker, workers*msgsPerWorker*2)
	}
}
