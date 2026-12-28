package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/brevo"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/mail/telemetry"
	"github.com/rahulmanek/manekpanel/internal/migrate/cpanel"
	"github.com/rahulmanek/manekpanel/internal/security/host"
	"github.com/rahulmanek/manekpanel/internal/security/firewall"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

type qaHookStore struct {
	rules       []rules.Rule
	ledger      []hooks.LedgerOutcome
	quarantined []hooks.QuarantineInput
}

func (q *qaHookStore) LookupMailboxRules(_ context.Context, email string, _ rules.Direction) (uuid.UUID, string, *uuid.UUID, []rules.Rule, bool, error) {
	id := uuid.New()
	if strings.HasPrefix(email, "sales@") {
		return id, "brevo:brevo-main", nil, q.rules, true, nil
	}
	return id, "direct", nil, q.rules, true, nil
}

func (q *qaHookStore) RecordHookOutcome(_ context.Context, rec hooks.LedgerOutcome) (uuid.UUID, error) {
	q.ledger = append(q.ledger, rec)
	return uuid.New(), nil
}

func (q *qaHookStore) SaveQuarantine(_ context.Context, item hooks.QuarantineInput) error {
	q.quarantined = append(q.quarantined, item)
	return nil
}

// TestQAOnboardingEndToEnd validates full Mail + Website + Security onboarding flows together.
func TestQAOnboardingEndToEnd(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	cfg := config.Load()
	cfg.HookBearerSecret = "qa-hook-secret"
	srv := newServer(cfg, nil, box, nil, nil, nil)

	// 1. Security Boundary: protected endpoints must reject unauthenticated callers.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/admin/system"},
		{http.MethodGet, "/api/v1/admin/overview"},
		{http.MethodGet, "/api/v1/admin/relays"},
		{http.MethodGet, "/api/v1/mail/domains"},
		{http.MethodGet, "/api/v1/mail/domains/trashed"},
		{http.MethodGet, "/api/v1/mail/mailboxes"},
		{http.MethodGet, "/api/v1/mail/quarantine"},
		{http.MethodGet, "/api/v1/mail/ledger"},
		{http.MethodGet, "/api/v1/hosting/websites"},
		{http.MethodGet, "/api/v1/hosting/databases"},
		{http.MethodGet, "/api/v1/hosting/files"},
		{http.MethodGet, "/api/v1/hosting/sftp"},
		{http.MethodGet, "/api/v1/admin/firewall"},
		{http.MethodGet, "/api/v1/admin/security-settings"},
		{http.MethodGet, "/api/v1/admin/host-security"},
		{http.MethodGet, "/api/v1/admin/server-settings"},
		{http.MethodGet, "/api/v1/admin/mail-server-settings"},
		{http.MethodGet, "/api/v1/admin/retention-settings"},
		{http.MethodGet, "/api/v1/admin/spam"},
		{http.MethodGet, "/api/v1/admin/jobs"},
		{http.MethodGet, "/api/v1/admin/backups"},
		{http.MethodGet, "/api/v1/admin/cron"},
		{http.MethodGet, "/api/v1/admin/nodes"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 401/503 without session, got %d", ep.method, ep.path, rec.Code)
		}
	}

	for _, ep := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/api/v1/admin/retention-settings", `{"ledger_retention_days":30,"audit_retention_days":90,"job_retention_days":14,"domain_trash_days":7}`},
	} {
		req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 401/503 without session, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Domain Onboarding: dynamic DKIM generation/rotation + SPF merging Direct IP and Brevo + MTA-STS.
	privPEM, pubTXT, err := cloudflare.GenerateDKIMKeypair()
	if err != nil || !strings.Contains(privPEM, "RSA PRIVATE KEY") {
		t.Fatalf("DKIM keygen failed: %v", err)
	}
	if got := nextDKIMSelector("manekpanel", ""); got != "manekpanel" {
		t.Fatalf("expected default selector manekpanel, got %q", got)
	}
	if got := nextDKIMSelector("manekpanel", "manekpanel"); got != "manekpanel2" {
		t.Fatalf("expected rotated selector manekpanel2, got %q", got)
	}
	if got := nextDKIMSelector("manekpanel", "manekpanel2"); got != "manekpanel3" {
		t.Fatalf("expected rotated selector manekpanel3, got %q", got)
	}
	if got := nextDKIMSelector("mail2026", ""); got != "mail2026" {
		t.Fatalf("expected custom base selector mail2026, got %q", got)
	}
	if got := nextDKIMSelector("mail2026", "mail2026"); got != "mail20262" {
		t.Fatalf("expected rotated custom selector mail20262, got %q", got)
	}
	if got := nextDKIMSelector("mail2026", "mail20262"); got != "mail20263" {
		t.Fatalf("expected rotated custom selector mail20263, got %q", got)
	}
	recs := cloudflare.BuildRequiredRecords("acme.test", "mail.acme.test", "203.0.113.10", "dkim", pubTXT, true, true)
	var hasMX, hasMergedSPF, hasDKIM, hasDMARC, hasMTASTS, hasSRV bool
	for _, r := range recs {
		switch {
		case r.Type == "PTR":
			t.Fatalf("client domain DNS records must not contain a PTR row: %+v", r)
		case r.Type == "MX" && r.Content == "mail.acme.test" && r.Prio != nil && *r.Prio == 10:
			hasMX = true
		case r.Type == "TXT" && r.Name == "acme.test" && strings.Contains(r.Content, "ip4:203.0.113.10") && strings.Contains(r.Content, "include:spf.brevo.com"):
			hasMergedSPF = true
		case r.Type == "TXT" && r.Name == "dkim._domainkey.acme.test":
			hasDKIM = true
		case r.Type == "TXT" && r.Name == "_dmarc.acme.test" && strings.Contains(r.Content, "v=DMARC1"):
			hasDMARC = true
		case r.Type == "TXT" && r.Name == "_mta-sts.acme.test":
			hasMTASTS = true
		case r.Type == "SRV" && r.Name == "_imaps._tcp.acme.test":
			hasSRV = true
		}
	}
	if !hasMX || !hasMergedSPF || !hasDKIM || !hasDMARC || !hasMTASTS || !hasSRV {
		t.Fatalf("incomplete DNS onboarding records: mx=%v spf=%v dkim=%v dmarc=%v mta_sts=%v srv=%v", hasMX, hasMergedSPF, hasDKIM, hasDMARC, hasMTASTS, hasSRV)
	}

	// 3. Mail Hook Pipeline (Stalwart v1.2.2 nested JSON): auth guard, inbound block, outbound quarantine, HMAC release.
	qStore := &qaHookStore{
		rules: []rules.Rule{
			{
				ID:        uuid.NewString(),
				Direction: rules.DirectionInbound,
				Name:      "Block blocked.org inbound",
				Priority:  10,
				IsActive:  true,
				Conditions: []rules.Condition{
					{Field: "sender_domain", Operator: "equals", Value: "blocked.org"},
				},
				Actions: []rules.Action{{Type: "block_logged", Value: "Domain blocked by policy"}},
			},
			{
				ID:        uuid.NewString(),
				Direction: rules.DirectionOutbound,
				Name:      "Quarantine outbound zip/exe",
				Priority:  10,
				IsActive:  true,
				Conditions: []rules.Condition{
					{Field: "subject", Operator: "contains", Value: "INVOICE_EXE"},
				},
				Actions: []rules.Action{{Type: "quarantine", Value: "Needs manual review"}},
			},
		},
	}
	srv.hookProc = hooks.NewProcessor(qStore, box, cfg.HookBearerSecret)

	// 3a. Unauthorized hook call must be rejected.
	badHookReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart", strings.NewReader(`{}`))
	badHookRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(badHookRec, badHookReq)
	if badHookRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing hook bearer, got %d", badHookRec.Code)
	}

	// 3b. Nested Stalwart v1.2.2 inbound block -> lowercase "reject" + logged in ledger.
	stalwartInbound := map[string]any{
		"context": map[string]any{
			"stage":  "data",
			"client": map[string]any{"ip": "1.2.3.4", "helo": "mail.blocked.org"},
			"server": map[string]any{"port": 25},
			"queue":  map[string]any{"id": "q-in-1"},
		},
		"envelope": map[string]any{
			"from": map[string]any{"address": "evil@blocked.org"},
			"to":   []map[string]any{{"address": "sales@acme.test"}},
		},
		"message": map[string]any{
			"headers": [][]string{{"Subject", "Wire transfer"}, {"Message-ID", "<in-1@blocked.org>"}},
			"body":    "payload",
		},
	}
	bIn, _ := json.Marshal(stalwartInbound)
	inReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart", bytes.NewReader(bIn))
	inReq.Header.Set("Authorization", "Bearer qa-hook-secret")
	inRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(inRec, inReq)
	if inRec.Code != http.StatusOK {
		t.Fatalf("inbound hook HTTP %d", inRec.Code)
	}
	var inResp hooks.HookResponse
	_ = json.Unmarshal(inRec.Body.Bytes(), &inResp)
	if inResp.Action != "reject" || inResp.Response == nil || inResp.Response.Status != 550 {
		t.Fatalf("expected reject 550, got %+v", inResp)
	}

	// 3c. Nested Stalwart v1.2.2 outbound quarantine -> lowercase "discard" + saved to quarantine.
	stalwartOutbound := map[string]any{
		"context": map[string]any{
			"stage":  "data",
			"client": map[string]any{"ip": "127.0.0.1"},
			"sasl":   map[string]any{"login": "sales@acme.test"},
			"server": map[string]any{"port": 465},
			"queue":  map[string]any{"id": "q-out-1"},
		},
		"envelope": map[string]any{
			"from": map[string]any{"address": "sales@acme.test"},
			"to":   []map[string]any{{"address": "client@gmail.com"}},
		},
		"message": map[string]any{
			"headers": [][]string{{"Subject", "INVOICE_EXE attached"}, {"Message-ID", "<out-1@acme.test>"}},
			"body":    "raw content",
		},
	}
	bOut, _ := json.Marshal(stalwartOutbound)
	outReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart", bytes.NewReader(bOut))
	outReq.Header.Set("Authorization", "Bearer qa-hook-secret")
	outRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(outRec, outReq)
	var outResp hooks.HookResponse
	_ = json.Unmarshal(outRec.Body.Bytes(), &outResp)
	if outResp.Action != "discard" || len(qStore.quarantined) != 1 || len(qStore.ledger) != 2 {
		t.Fatalf("expected discard + 1 quarantine + 2 ledger items, got resp=%+v quar=%d ledger=%d", outResp, len(qStore.quarantined), len(qStore.ledger))
	}

	// 3d. Re-injecting released message with HMAC bypass header must return "accept".
	relSig := hooks.ReleaseToken(box, "sales@acme.test", []string{"client@gmail.com"})
	stalwartOutbound["message"].(map[string]any)["headers"] = [][]string{
		{"Subject", "INVOICE_EXE attached"},
		{"X-Panel-Release", relSig},
	}
	bRel, _ := json.Marshal(stalwartOutbound)
	relReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart", bytes.NewReader(bRel))
	relReq.Header.Set("Authorization", "Bearer qa-hook-secret")
	relRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(relRec, relReq)
	var relResp hooks.HookResponse
	_ = json.Unmarshal(relRec.Body.Bytes(), &relResp)
	if relResp.Action != "accept" {
		t.Fatalf("expected accept on HMAC release, got %+v", relResp)
	}

	// 4. Brevo Webhook Parsing & Normalization.
	evs, err := brevo.ParseEvents([]byte(`[{"event":"delivered","message-id":"<out-1@acme.test>"},{"event":"soft_bounce","message-id":"<out-2@acme.test>"}]`))
	if err != nil || len(evs) != 2 || brevo.NormalizeStatus(evs[0].Event) != "delivered" || brevo.NormalizeStatus(evs[1].Event) != "deferred" {
		t.Fatalf("brevo webhook QA failed: %+v err=%v", evs, err)
	}

	// 5. Website Onboarding: Nginx compiler across static, php, proxy + SSL + bad-path guards.
	for _, spec := range []nginx.SiteSpec{
		{Domain: "static.acme.test", DocRoot: "/var/www/static.acme.test/public", RuntimeType: "static"},
		{Domain: "php.acme.test", DocRoot: "/var/www/php.acme.test/public", RuntimeType: "php", PHPVersion: "8.5", SSLEnabled: true},
		{Domain: "app.acme.test", DocRoot: "/var/www/app.acme.test/public", RuntimeType: "proxy", UpstreamPort: 3000, SSLEnabled: true},
	} {
		conf, cErr := nginx.RenderSite(spec)
		if cErr != nil || !strings.Contains(conf, "/.well-known/acme-challenge/") {
			t.Fatalf("RenderSite(%s) failed: %v", spec.Domain, cErr)
		}
	}
	if _, err := nginx.RenderSite(nginx.SiteSpec{Domain: "evil.test", DocRoot: "/etc/nginx", RuntimeType: "static"}); err == nil {
		t.Fatal("expected nginx compiler to reject doc_root outside /var/www")
	}

	// 6. Verify OpenAPI spec still exposes all Phase 1 and Phase 2 routes.
	specBytes, err := srv.api.OpenAPI().MarshalJSON()
	if err != nil {
		t.Fatalf("OpenAPI marshal: %v", err)
	}
	specStr := string(specBytes)
	for _, requiredPath := range []string{
		"/api/v1/auth/login",
		"/api/v1/admin/relays",
		"/api/v1/mail/domains",
		"/api/v1/mail/domains/trashed",
		"/api/v1/mail/domains/{id}/impact",
		"/api/v1/mail/domains/{id}/restore",
		"/api/v1/mail/domains/{id}/dkim/rotate",
		"/api/v1/mail/domains/{id}/settings",
		"/api/v1/mail/mailboxes",
		"/api/v1/mail/mailboxes/{id}/password",
		"/api/v1/mail/aliases",
		"/api/v1/mail/queue",
		"/api/v1/mail/rules",
		"/api/v1/mail/quarantine",
		"/api/v1/mail/ledger",
		"/api/v1/hosting/websites",
		"/api/v1/hosting/databases",
		"/api/v1/hosting/files",
		"/api/v1/hosting/sftp",
		"/api/v1/admin/firewall",
		"/api/v1/admin/security-settings",
		"/api/v1/admin/host-security",
		"/api/v1/admin/host-security/ssh",
		"/api/v1/admin/host-security/ssh-keys",
		"/api/v1/admin/host-security/ssh-keys/generate",
		"/api/v1/admin/host-security/ssh-keys/revoke",
		"/api/v1/admin/host-security/sysctl",
		"/api/v1/admin/server-settings",
		"/api/v1/admin/jobs",
		"/api/v1/admin/jobs/{id}/retry",
		"/api/v1/admin/backups",
		"/api/v1/admin/cron",
		"/api/v1/admin/nodes",
	} {
		if !strings.Contains(specStr, requiredPath) {
			t.Fatalf("OpenAPI schema missing expected path %q", requiredPath)
		}
	}

	// 8. Client Autoconfig / Autodiscover / MTA-STS endpoints.
	for _, ep := range []struct{ method, path, expectSubstr string }{
		{http.MethodGet, "/.well-known/mta-sts.txt", "version: STSv1"},
		{http.MethodGet, "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=user@acme.test", "<emailProvider"},
		{http.MethodPost, "/autodiscover/autodiscover.xml", "<Autodiscover"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ep.expectSubstr) {
			t.Fatalf("%s %s expected 200 containing %q, got %d: %s", ep.method, ep.path, ep.expectSubstr, rec.Code, rec.Body.String())
		}
	}

	// 9. Panel / Webmail login brute-force rate limit (>= 10 failures in 5m -> HTTP 429).
	// Also verifies spoofed X-Real-IP from an untrusted peer cannot bypass or spoof the key.
	for i := 0; i < 10; i++ {
		srv.recordLoginFailure("ip:203.0.113.99")
	}
	if !srv.isLoginRateLimited("ip:203.0.113.99") {
		t.Fatal("expected IP 203.0.113.99 to be rate-limited after 10 failures")
	}
	rlReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"a@b.com","password":"wrong"}`))
	rlReq.Header.Set("Content-Type", "application/json")
	rlReq.Header.Set("X-Real-IP", "203.0.113.99")
	rlReq.RemoteAddr = "127.0.0.1:45678"
	rlRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on rate-limited login from trusted proxy, got %d", rlRec.Code)
	}
	spoofReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"a@b.com","password":"wrong"}`))
	spoofReq.Header.Set("Content-Type", "application/json")
	spoofReq.Header.Set("X-Real-IP", "203.0.113.99")
	spoofReq.RemoteAddr = "198.51.100.10:1234"
	spoofRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code == http.StatusTooManyRequests {
		t.Fatalf("untrusted peer must not have spoofed X-Real-IP accepted as trusted client IP")
	}

	// Dynamic rate limit threshold update (no hardcoding).
	srv.setSecurityLimits(3, 5)
	for i := 0; i < 3; i++ {
		srv.recordLoginFailure("203.0.113.100")
	}
	if !srv.isLoginRateLimited("203.0.113.100") {
		t.Fatal("expected IP 203.0.113.100 to be rate-limited when dynamic threshold set to 3")
	}

	// 7. Phase 3 Firewall Anti-Lockout Guard.
	fwScript, err := firewall.RenderNftables([]firewall.Rule{
		{Protocol: "tcp", Port: "3306", SourceCIDR: "0.0.0.0/0", Action: "drop", IsActive: true},
	})
	if err != nil || !strings.Contains(fwScript, "22, 2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190") {
		t.Fatalf("firewall anti-lockout QA failed: %v", err)
	}
	_ = rpc.WebsiteConfigParams{}
}

// TestZeroDirtCleanupAndStalwartPurge validates safe quarantine deletion and external-first Stalwart teardown.
func TestZeroDirtCleanupAndStalwartPurge(t *testing.T) {
	qDir := t.TempDir()
	outsideFile := filepath.Join(filepath.Dir(qDir), "outside-secret.eml")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(outsideFile) })
	targetBlob := filepath.Join(qDir, "msg-1.eml")
	if err := os.WriteFile(targetBlob, []byte("spam"), 0o600); err != nil {
		t.Fatalf("write blob: %v", err)
	}

	box, _ := crypto.NewEphemeralBox()
	cfg := config.Load()
	cfg.QuarantineDir = qDir
	srv := newServer(cfg, nil, box, nil, nil, nil)

	// Path traversal attempt must never delete outside QuarantineDir.
	_ = srv.deleteQuarantineBlobSafe(context.Background(), "../../"+filepath.Base(outsideFile))
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("expected outside file untouched, got stat err: %v", err)
	}
	if err := srv.deleteQuarantineBlobSafe(context.Background(), targetBlob); err != nil {
		t.Fatalf("deleteQuarantineBlobSafe: %v", err)
	}
	if _, err := os.Stat(targetBlob); !os.IsNotExist(err) {
		t.Fatalf("expected quarantine blob to be deleted")
	}

	// Verify Stalwart self-querying PurgeDomainResources deletes queued msgs, accounts, DKIM, and domain.
	var destroyed []string
	failDestroy := false
	mockStalwart := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jmap/session" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiUrl":          "http://" + r.Host + "/jmap/",
				"primaryAccounts": map[string]string{"urn:stalwart:jmap": "sys", "urn:ietf:params:jmap:mail": "sys"},
			})
			return
		}
		if r.URL.Path == "/jmap/" {
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				MethodCalls [][]any `json:"methodCalls"`
			}
			_ = json.Unmarshal(raw, &req)
			var resps [][]any
			for _, mc := range req.MethodCalls {
				method, _ := mc[0].(string)
				args, _ := mc[1].(map[string]any)
				callID, _ := mc[2].(string)
				switch method {
				case "x:QueuedMessage/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{
						{"id": "q1", "returnPath": "sales@acme.test", "recipients": map[string]any{}},
						{"id": "q2", "returnPath": "other@unrelated.test", "recipients": map[string]any{}},
					}}, callID})
				case "x:Domain/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{
						{"id": "d-acme", "name": "acme.test"},
						{"id": "d-other", "name": "other.test"},
					}}, callID})
				case "x:Account/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{
						{"id": "a1", "name": "sales@acme.test", "domainId": "d-acme"},
						{"id": "a2", "name": "admin@other.test", "domainId": "d-other"},
					}}, callID})
				case "x:DkimSignature/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{
						{"id": "dk1", "domainId": "d-acme"},
					}}, callID})
				case "x:QueuedMessage/set", "x:Account/set", "x:DkimSignature/set", "x:Domain/set":
					if failDestroy && method == "x:Account/set" {
						resps = append(resps, []any{method, map[string]any{
							"notDestroyed": map[string]any{"a1": map[string]any{"description": "simulated failure"}},
						}, callID})
						continue
					}
					if ids, ok := args["destroy"].([]any); ok {
						for _, id := range ids {
							destroyed = append(destroyed, method+":"+id.(string))
						}
					}
					resps = append(resps, []any{method, map[string]any{"destroyed": args["destroy"]}, callID})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockStalwart.Close()

	st := stalwart.NewClient(mockStalwart.URL, "admin-secret", "127.0.0.1:25", "127.0.0.1:24")
	if err := st.PurgeDomainResources(context.Background(), "acme.test"); err != nil {
		t.Fatalf("PurgeDomainResources: %v", err)
	}
	want := "x:QueuedMessage/set:q1,x:Account/set:a1,x:DkimSignature/set:dk1,x:Domain/set:d-acme"
	if strings.Join(destroyed, ",") != want {
		t.Fatalf("unexpected Stalwart teardown calls: got %v want %s", destroyed, want)
	}

	// External-first failure safety: if Stalwart returns an error, PurgeDomainResources MUST return error (aborting DB delete).
	failDestroy = true
	if err := st.PurgeDomainResources(context.Background(), "acme.test"); err == nil {
		t.Fatal("expected PurgeDomainResources to fail when Stalwart refuses account destruction")
	}
}

// TestV2SchemaAndOpenAPIContract verifies V2 baseline migration SQL and newly added Admin V2 OpenAPI endpoints.
func TestV2SchemaAndOpenAPIContract(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	cfg := config.Load()
	srv := newServer(cfg, nil, box, nil, nil, nil)

	specReq := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	specRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(specRec, specReq)
	if specRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated /openapi.json to return 401 by default, got %d", specRec.Code)
	}

	rawSpec, err := srv.api.OpenAPI().MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON OpenAPI spec: %v", err)
	}
	spec := string(rawSpec)
	for _, wantPath := range []string{
		"/api/v1/admin/overview",
		"/api/v1/admin/retention-settings",
		"/api/v1/admin/spam",
		"/api/v1/profile",
		"/api/v1/profile/password",
		"/api/v1/profile/sessions",
		"/api/v1/profile/sessions/{id}",
		"/api/v1/profile/sessions/revoke-others",
		"/api/v1/profile/activity",
		"/api/v1/auth/totp/disable",
		"/api/v1/admin/backups",
		"/api/v1/admin/backups/disk-status",
		"/api/v1/admin/backups/{id}/snapshots",
		"/api/v1/admin/backups/{id}/verify",
		"/api/v1/admin/backups/{id}/restore",
		"/api/v1/admin/backup-capsules/export",
		"/api/v1/admin/backup-capsules/import",
		"/api/v1/admin/relays/system-mail",
	} {
		if !strings.Contains(spec, wantPath) {
			t.Fatalf("OpenAPI spec missing V2 endpoint %s", wantPath)
		}
	}

	migDir := filepath.Join("..", "..", "internal", "db", "migrations")
	migFiles, err := filepath.Glob(filepath.Join(migDir, "*.sql"))
	if err != nil || len(migFiles) < 1 || filepath.Base(migFiles[0]) != "0001_v2_architecture.sql" {
		t.Fatalf("expected 0001_v2_architecture.sql as base migration, got %v (err=%v)", migFiles, err)
	}
	migPath := migFiles[0]
	rawMig, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("read V2 migration %s: %v", migPath, err)
	}
	migSQL := string(rawMig)
	for _, wantObj := range []string{
		"CREATE TABLE tenants",
		"CREATE TABLE system_settings",
		"CREATE TABLE domain_mail_configs",
		"CREATE TABLE ssl_certificates",
		"CREATE TABLE quarantine_items",
		"idx_mail_ledger_search_trgm",
		"mail_ledger_sync_search",
		"totp_pending_secret_enc",
		"display_name",
		"panel_brand_name",
		"default_dkim_selector",
		"brand_favicon_svg",
		"brand_logo_light_svg",
		"brand_logo_dark_svg",
	} {
		if !strings.Contains(migSQL, wantObj) {
			t.Fatalf("V2 baseline migration missing %s", wantObj)
		}
	}

	// Verify consolidated migration tables + /api/v1/migrations OpenAPI endpoints and auth boundary.
	for _, wantTbl := range []string{
		"CREATE TABLE migration_runs",
		"CREATE TABLE migration_domains",
		"CREATE TABLE migration_mailboxes",
		"CREATE TABLE migration_synced_messages",
		"ssh_secret_enc",
		"shadow_hash_enc",
		"scanned",
		"dkim_public",
		"'discovering'",
	} {
		if !strings.Contains(migSQL, wantTbl) {
			t.Fatalf("consolidated baseline migration missing %s", wantTbl)
		}
	}
	for _, wantPath := range []string{
		"/api/v1/migrations",
		"/api/v1/migrations/discover",
		"/api/v1/migrations/{id}/scan-domains",
		"/api/v1/migrations/{id}/plan",
		"/api/v1/migrations/{id}/start",
		"/api/v1/migrations/{id}/delta",
		"/api/v1/migrations/{id}/verify-dns",
		"/api/v1/migrations/{id}/credentials",
	} {
		if !strings.Contains(spec, wantPath) {
			t.Fatalf("OpenAPI spec missing migration endpoint %s", wantPath)
		}
	}
	// Security boundary: unauthenticated discover/start must never return 200.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/migrations/discover", strings.NewReader(`{"host":"x","secret":"y"}`))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code == http.StatusOK || unauthRec.Code == http.StatusCreated {
		t.Fatalf("unauthenticated /api/v1/migrations/discover unexpectedly succeeded: status=%d", unauthRec.Code)
	}

	if spfChk := cloudflare.InspectSPF(context.Background(), cloudflare.DNSLookupFuncs{}, "acme.test", "v=spf1 include:acme.test ~all", "post.example.com", []string{"203.0.113.10"}, false); spfChk.Valid || !spfChk.LoopDetected {
		t.Fatalf("expected InspectSPF to reject self-loop SPF, got %+v", spfChk)
	}

	// Verify delivery tracking and telemetry schema fragments, webhook auth boundary, and relay/outbound API routes.
	for _, wantFrag := range []string{
		"mail_ledger_recipients",
		"outbound_ip_mode",
		"idx_mail_ledger_queue_id",
		"'mailjet'",
	} {
		if !strings.Contains(migSQL, wantFrag) {
			t.Fatalf("consolidated baseline migration missing %s", wantFrag)
		}
	}
	for _, wantPath := range []string{
		"/api/v1/admin/relays/providers",
		"/api/v1/admin/relays/webhook-events",
		"/api/v1/admin/relays/{id}",
		"/api/v1/admin/relays/{id}/test",
		"/api/v1/admin/outbound-network",
		"/api/v1/mail/policies/{id}",
		"/api/v1/admin/firewall/{id}",
		"/api/v1/admin/backups/{id}",
		"/api/v1/admin/cron/{id}",
		"/api/v1/admin/nodes/{id}",
		"/api/v1/hosting/websites/{id}",
		"/api/v1/hosting/sftp/{id}",
	} {
		if !strings.Contains(spec, wantPath) {
			t.Fatalf("OpenAPI spec missing endpoint %s", wantPath)
		}
	}
	unauthPutReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/relays/00000000-0000-0000-0000-000000000001", strings.NewReader(`{"name":"x"}`))
	unauthPutReq.Header.Set("Content-Type", "application/json")
	unauthPutRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(unauthPutRec, unauthPutReq)
	if unauthPutRec.Code == http.StatusOK {
		t.Fatalf("unauthenticated PUT /api/v1/admin/relays/{id} unexpectedly returned 200")
	}
	srv.hookProc = hooks.NewProcessor(&qaHookStore{}, box, "test-hook-secret")
	telReq := httptest.NewRequest(http.MethodPost, "/internal/hooks/stalwart-telemetry", strings.NewReader(`{"events":[]}`))
	telRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(telRec, telReq)
	if telRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated stalwart telemetry webhook to return 401, got %d", telRec.Code)
	}
	unauthNetReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/outbound-network", nil)
	unauthNetRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(unauthNetRec, unauthNetReq)
	if unauthNetRec.Code == http.StatusOK {
		t.Fatalf("unauthenticated /api/v1/admin/outbound-network unexpectedly returned 200")
	}
	unauthSysRelayReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/relays/system-mail", strings.NewReader(`{"relay_profile_id":""}`))
	unauthSysRelayReq.Header.Set("Content-Type", "application/json")
	unauthSysRelayRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(unauthSysRelayRec, unauthSysRelayReq)
	if unauthSysRelayRec.Code == http.StatusOK {
		t.Fatalf("unauthenticated PUT /api/v1/admin/relays/system-mail unexpectedly returned 200")
	}

	// Admin-only login invariant: public web registration (/api/v1/auth/bootstrap) must not be exposed.
	if strings.Contains(spec, "/api/v1/auth/bootstrap") {
		t.Fatalf("OpenAPI spec must not expose public registration endpoint /api/v1/auth/bootstrap")
	}

	// Logout contract & security headers: must return 200 JSON, no-store cache header, and expire panel_session cookie.
	loReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	loRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(loRec, loReq)
	if loRec.Code != http.StatusOK || !strings.Contains(loRec.Body.String(), `"logged_out":true`) {
		t.Fatalf("POST /api/v1/auth/logout status=%d body=%s", loRec.Code, loRec.Body.String())
	}
	if cc := loRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store on logout, got %q", cc)
	}
	setCookies := strings.Join(loRec.Header().Values("Set-Cookie"), "\n")
	if !strings.Contains(setCookies, "panel_session=;") || !strings.Contains(setCookies, "Max-Age=0") {
		t.Fatalf("logout did not clear panel session cookie: %s", setCookies)
	}

	// Legacy SnappyMail/React webmail proxy routes are retired (Bulwark Lite connects directly via JMAP).
	oldWebmailReq := httptest.NewRequest(http.MethodPost, "/api/v1/webmail/jmap", nil)
	oldWebmailRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(oldWebmailRec, oldWebmailReq)
	if oldWebmailRec.Code == http.StatusOK || oldWebmailRec.Code == http.StatusUnauthorized {
		t.Fatalf("expected legacy /api/v1/webmail/jmap to be retired, got %d", oldWebmailRec.Code)
	}

	// Server Settings hub endpoints enforce authentication on GET, PUT, sync, and DKIM rotate.
	for _, ep := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/admin/mail-server-settings", `{"dsn_from_local":"mailer-daemon","dsn_from_name":"Mail Delivery Subsystem","dmarc_from_local":"noreply-dmarc","dmarc_from_name":"Report Subsystem","tlsrpt_from_local":"noreply-tls","role_catchall_email":"","smtp_greeting_suffix":"Stalwart ESMTP","reject_non_fqdn_helo":true,"max_connections":8192,"auth_max_failures":3,"must_match_sender":true,"max_recipients":100,"max_messages_per_conn":10,"max_message_size_mb":100,"remote_queue_expiry_hours":72,"dsn_max_attempts":10,"outbound_starttls":"optional","outbound_mta_sts":"optional","outbound_dane":"optional","queue_quota_max_messages":100000,"queue_quota_max_gb":10}`},
		{http.MethodPost, "/api/v1/admin/mail-server-settings/sync-identity", `{}`},
		{http.MethodPost, "/api/v1/admin/mail-server-settings/rotate-dkim", `{}`},
	} {
		req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 401/503 without session, got %d", ep.method, ep.path, rec.Code)
		}
	}

	// Security boundaries: WebSocket PTY terminal requires owner auth & rejects cross-origin handshake;
	// Huma /docs endpoint is gated when AllowDevDefaults=false.
	wsReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/terminal/ws", nil)
	wsRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1/admin/terminal/ws expected 401, got %d", wsRec.Code)
	}
	docsReq := httptest.NewRequest(http.MethodGet, "/docs", nil)
	docsRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(docsRec, docsReq)
	if docsRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /docs expected 401 when AllowDevDefaults=false, got %d", docsRec.Code)
	}

	// Security boundaries: Profile, password rotation, session controls, activity audit & TOTP disable require auth + CSRF.
	for _, ep := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/profile", ""},
		{http.MethodPut, "/api/v1/profile", `{"email":"x@example.com","timezone":"UTC","default_landing_tab":"overview","ui_density":"comfortable","notify_security_alerts":true,"notify_failed_logins":true,"notify_quarantine_digest":false,"notify_backup_reports":true,"notify_cert_expiry":true}`},
		{http.MethodPost, "/api/v1/profile/password", `{"current_password":"a","new_password":"longpassword123","revoke_other_sessions":true}`},
		{http.MethodGet, "/api/v1/profile/sessions", ""},
		{http.MethodPost, "/api/v1/profile/sessions/revoke-others", ""},
		{http.MethodGet, "/api/v1/profile/activity", ""},
		{http.MethodPost, "/api/v1/auth/totp/disable", `{"password":"a","code":"000000"}`},
	} {
		req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
		if ep.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s expected 401 without session, got %d", ep.method, ep.path, rec.Code)
		}
	}

	csrfProfReq := httptest.NewRequest(http.MethodDelete, "/api/v1/profile/sessions/00000000-0000-0000-0000-000000000002", nil)
	csrfProfReq.Header.Set("Cookie", "panel_session=sess1; panel_csrf=tok1")
	csrfProfRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(csrfProfRec, csrfProfReq)
	if csrfProfRec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /api/v1/profile/sessions/{id} without X-CSRF-Token expected 403, got %d", csrfProfRec.Code)
	}
}

type qaFnRow func(dest ...any) error

func (f qaFnRow) Scan(dest ...any) error { return f(dest...) }

type qaEmptyRows struct{ pgx.Rows }

func (qaEmptyRows) Close()     {}
func (qaEmptyRows) Err() error { return nil }
func (qaEmptyRows) Next() bool { return false }

type qaDynamicDB struct {
	mu       sync.Mutex
	settings db.SystemSetting
	sessions map[string]db.GetSessionByTokenHashRow
	domains  map[string]db.CreateDomainRow
}

func (q *qaDynamicDB) Exec(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

func (q *qaDynamicDB) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return qaEmptyRows{}, nil
}

func (q *qaDynamicDB) scanSettings(dest ...any) error {
	*(dest[0].(*int32)) = q.settings.ID
	*(dest[1].(*string)) = q.settings.PanelHostname
	*(dest[2].(*string)) = q.settings.PanelAdminEmail
	*(dest[3].(*int32)) = q.settings.LoginMaxAttempts
	*(dest[4].(*int32)) = q.settings.LoginWindowMinutes
	*(dest[5].(*int32)) = q.settings.Fail2banMaxretry
	*(dest[6].(*int32)) = q.settings.Fail2banFindtimeMinutes
	*(dest[7].(*int32)) = q.settings.Fail2banBantimeMinutes
	*(dest[8].(*bool)) = q.settings.SpamEnabled
	*(dest[9].(*float64)) = q.settings.SpamThreshold
	*(dest[10].(*float64)) = q.settings.RejectThreshold
	*(dest[11].(*float64)) = q.settings.DiscardThreshold
	*(dest[12].(*bool)) = q.settings.SpamTrustContacts
	*(dest[13].(*bool)) = q.settings.SpamTrustReplies
	*(dest[14].(*int32)) = q.settings.LedgerRetentionDays
	*(dest[15].(*int32)) = q.settings.AuditRetentionDays
	*(dest[16].(*int32)) = q.settings.JobRetentionDays
	*(dest[17].(*int32)) = q.settings.DomainTrashDays
	*(dest[18].(*time.Time)) = q.settings.UpdatedAt
	*(dest[19].(*string)) = q.settings.OutboundIpMode
	*(dest[20].(*bool)) = q.settings.Ipv4OnlyActive
	*(dest[21].(*string)) = q.settings.PanelBrandName
	*(dest[22].(*string)) = q.settings.DefaultDkimSelector
	*(dest[23].(*string)) = q.settings.BrandFaviconSvg
	*(dest[24].(*string)) = q.settings.BrandLogoLightSvg
	*(dest[25].(*string)) = q.settings.BrandLogoDarkSvg
	*(dest[26].(*string)) = q.settings.PanelBasePath
	*(dest[27].(*string)) = q.settings.WebmailBasePath
	*(dest[28].(*string)) = q.settings.LandingBadge
	*(dest[29].(*string)) = q.settings.LandingHeadline
	*(dest[30].(*string)) = q.settings.LandingSubheadline
	*(dest[31].(*string)) = q.settings.LandingCtaLabel
	return nil
}

func (q *qaDynamicDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case strings.Contains(sql, "FROM sessions s"):
		tokHash := args[0].(string)
		sess, ok := q.sessions[tokHash]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = sess.ID
			*(dest[1].(*uuid.UUID)) = sess.UserID
			*(dest[2].(*string)) = sess.TokenHash
			*(dest[3].(*string)) = sess.IpAddr
			*(dest[4].(*string)) = sess.UserAgent
			*(dest[5].(*time.Time)) = sess.ExpiresAt
			*(dest[6].(*time.Time)) = sess.CreatedAt
			*(dest[7].(*string)) = sess.UserEmail
			*(dest[8].(*string)) = sess.UserRole
			*(dest[9].(*bool)) = sess.TotpEnabled
			*(dest[10].(*pgtype.UUID)) = sess.UserTenantID
			*(dest[11].(*string)) = sess.UserDisplayName
			*(dest[12].(*string)) = sess.UserDefaultLandingTab
			*(dest[13].(*string)) = sess.UserUiDensity
			return nil
		})
	case strings.Contains(sql, "name: GetSystemSettings"):
		return qaFnRow(q.scanSettings)
	case strings.Contains(sql, "name: UpdateSystemHostname"):
		if h := args[0].(string); h != "" {
			q.settings.PanelHostname = h
		}
		if e := args[1].(string); e != "" {
			q.settings.PanelAdminEmail = e
		}
		return qaFnRow(q.scanSettings)
	case strings.Contains(sql, "name: UpdatePlatformIdentitySettings"):
		if b := strings.TrimSpace(args[0].(string)); b != "" {
			q.settings.PanelBrandName = b
		}
		if sel := strings.TrimSpace(args[1].(string)); sel != "" {
			q.settings.DefaultDkimSelector = sel
		}
		return qaFnRow(q.scanSettings)
	case strings.Contains(sql, "name: UpdatePlatformBrandingAssets"):
		if args[0].(bool) {
			q.settings.BrandFaviconSvg = args[1].(string)
		}
		if args[2].(bool) {
			q.settings.BrandLogoLightSvg = args[3].(string)
		}
		if args[4].(bool) {
			q.settings.BrandLogoDarkSvg = args[5].(string)
		}
		return qaFnRow(q.scanSettings)
	case strings.Contains(sql, "name: UpdatePlatformPortalSettings"):
		if p := strings.TrimSpace(args[0].(string)); p != "" {
			q.settings.PanelBasePath = p
		}
		if w := strings.TrimSpace(args[1].(string)); w != "" {
			q.settings.WebmailBasePath = w
		}
		if args[2].(bool) {
			q.settings.LandingBadge = args[3].(string)
			q.settings.LandingHeadline = args[4].(string)
			q.settings.LandingSubheadline = args[5].(string)
			q.settings.LandingCtaLabel = args[6].(string)
		}
		return qaFnRow(q.scanSettings)
	case strings.Contains(sql, "name: GetDomainByName"):
		name := strings.ToLower(strings.TrimSpace(args[0].(string)))
		dom, ok := q.domains[name]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = dom.ID
			*(dest[1].(*uuid.UUID)) = dom.TenantID
			*(dest[2].(*string)) = dom.Name
			*(dest[3].(*string)) = dom.Status
			*(dest[4].(*pgtype.Timestamptz)) = dom.DeletedAt
			*(dest[5].(*string)) = dom.DeleteError
			*(dest[6].(*time.Time)) = dom.CreatedAt
			*(dest[7].(*time.Time)) = dom.UpdatedAt
			*(dest[8].(*bool)) = dom.MailEnabled
			*(dest[9].(*string)) = dom.MailRouting
			*(dest[10].(*string)) = dom.DkimSelector
			*(dest[11].(*[]byte)) = dom.DkimPrivateEnc
			*(dest[12].(*string)) = dom.DkimPublic
			*(dest[13].(*string)) = dom.CatchAllEmail
			*(dest[14].(*bool)) = dom.MtaStsEnabled
			return nil
		})
	case strings.Contains(sql, "name: CreateDomain"):
		now := time.Now()
		dom := db.CreateDomainRow{
			ID:             uuid.New(),
			TenantID:       args[0].(uuid.UUID),
			Name:           strings.ToLower(args[1].(string)),
			Status:         args[2].(string),
			MailRouting:    args[3].(string),
			DkimSelector:   args[4].(string),
			DkimPrivateEnc: args[5].([]byte),
			DkimPublic:     args[6].(string),
			CatchAllEmail:  args[7].(string),
			MailEnabled:    true,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		q.domains[dom.Name] = dom
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = dom.ID
			*(dest[1].(*uuid.UUID)) = dom.TenantID
			*(dest[2].(*string)) = dom.Name
			*(dest[3].(*string)) = dom.Status
			*(dest[4].(*pgtype.Timestamptz)) = dom.DeletedAt
			*(dest[5].(*string)) = dom.DeleteError
			*(dest[6].(*time.Time)) = dom.CreatedAt
			*(dest[7].(*time.Time)) = dom.UpdatedAt
			*(dest[8].(*bool)) = dom.MailEnabled
			*(dest[9].(*string)) = dom.MailRouting
			*(dest[10].(*string)) = dom.DkimSelector
			*(dest[11].(*[]byte)) = dom.DkimPrivateEnc
			*(dest[12].(*string)) = dom.DkimPublic
			*(dest[13].(*string)) = dom.CatchAllEmail
			*(dest[14].(*bool)) = dom.MtaStsEnabled
			return nil
		})
	case strings.Contains(sql, "name: CountLedgerEntries"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 0
			return nil
		})
	default:
		return qaFnRow(func(...any) error { return pgx.ErrNoRows })
	}
}

func TestDynamicPlatformIdentityAndRuntimeContracts(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	var mu sync.Mutex
	activeServerSel := "manekpanel"
	activeServerHost := "panel.example.invalid"
	domainDKIMSelectors := map[string]string{}

	swSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d1"}}`))
		case "/jmap/":
			var req stalwart.JMAPRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			defer mu.Unlock()
			var resps [][]any
			for _, mc := range req.MethodCalls {
				mName := mc[0].(string)
				args := mc[1].(map[string]any)
				id := mc[2].(string)
				switch mName {
				case "x:Domain/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "list": []map[string]any{{"id": "dom_srv", "name": activeServerHost}, {"id": "dom_acme", "name": "acme.invalid"}}}, id})
				case "x:Domain/set":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "created": map[string]any{"d": map[string]any{"id": "dom_new"}}}, id})
				case "x:DkimSignature/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "list": []map[string]any{{"id": "dk_srv", "domainId": "dom_srv", "selector": activeServerSel, "publicKey": "PUBKEY"}}}, id})
				case "x:DkimSignature/set":
					if cr, ok := args["create"].(map[string]any); ok {
						for _, item := range cr {
							if m, ok := item.(map[string]any); ok {
								sel, _ := m["selector"].(string)
								domID, _ := m["domainId"].(string)
								if domID == "dom_srv" && sel != "" {
									activeServerSel = sel
								}
								if sel != "" {
									domainDKIMSelectors[domID] = sel
								}
							}
						}
					}
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "created": map[string]any{"dkim": map[string]any{"id": "dk1"}}}, id})
				case "x:SystemSettings/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "list": []map[string]any{{"defaultHostname": activeServerHost, "defaultDomainId": "dom_srv"}}}, id})
				case "x:ReportSettings/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "list": []map[string]any{{"outboundReportDomain": activeServerHost}}}, id})
				default:
					resps = append(resps, []any{mName, map[string]any{"accountId": "d1", "list": []any{}, "updated": map[string]any{"singleton": nil}, "created": map[string]any{"r": map[string]any{"id": "r1"}}}, id})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer swSrv.Close()

	tenantID := db.DefaultTenantID
	ownerSess := "owner-qa-session"
	tenantSess := "tenant-qa-session"
	fakeDB := &qaDynamicDB{
		settings: db.SystemSetting{
			ID:                  1,
			PanelHostname:       "panel.example.invalid",
			PanelAdminEmail:     "ops@example.invalid",
			PanelBrandName:      "ManekPanel",
			DefaultDkimSelector: "manekpanel",
			OutboundIpMode:      "auto",
		},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(ownerSess): {
				ID:           uuid.New(),
				UserID:       uuid.New(),
				UserEmail:    "ops@example.invalid",
				UserRole:     "owner",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
			crypto.HashSHA256Hex(tenantSess): {
				ID:           uuid.New(),
				UserID:       uuid.New(),
				UserEmail:    "client@example.invalid",
				UserRole:     "tenant",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
		},
		domains: map[string]db.CreateDomainRow{},
	}

	cfg := config.Load()
	cfg.Hostname = "panel.example.invalid"
	cfg.HookBearerSecret = "qa-hook-secret"
	store := &db.Store{Q: db.New(fakeDB)}
	sw := stalwart.NewClient(swSrv.URL, "admin:pass", "", "")
	srv := newServer(cfg, store, box, nil, sw, nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		mu.Lock()
		req.Host = fakeDB.settings.PanelHostname
		mu.Unlock()
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sess != "" {
			csrf := "csrf-" + sess
			req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
			if method != http.MethodGet {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated /api/v1/auth/status reflects DB brand & hostname dynamically.
	stRec := doReq(http.MethodGet, "/api/v1/auth/status", "", "")
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"panel_brand_name":"ManekPanel"`) {
		t.Fatalf("expected initial brand ManekPanel on /api/v1/auth/status, got %d: %s", stRec.Code, stRec.Body.String())
	}

	// 2. Tenant cannot mutate server identity settings (403 Forbidden).
	tenRec := doReq(http.MethodPut, "/api/v1/admin/server-settings", `{"panel_hostname":"hijack.example.invalid","issue_ssl":false,"panel_brand_name":"Evil"}`, tenantSess)
	if tenRec.Code != http.StatusForbidden {
		t.Fatalf("expected tenant PUT /api/v1/admin/server-settings to return 403, got %d: %s", tenRec.Code, tenRec.Body.String())
	}

	// 3. Owner updates brand_name, default_dkim_selector, server_timezone, and hostname (and invalid timezone returns 400).
	badTzRec := doReq(http.MethodPut, "/api/v1/admin/server-settings", `{"panel_hostname":"mail.acme.invalid","issue_ssl":false,"server_timezone":"Invalid/Zone_999"}`, ownerSess)
	if badTzRec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid server_timezone to return 400, got %d: %s", badTzRec.Code, badTzRec.Body.String())
	}
	updRec := doReq(http.MethodPut, "/api/v1/admin/server-settings", `{"panel_hostname":"mail.acme.invalid","issue_ssl":false,"panel_brand_name":"Acme Cloud Panel","default_dkim_selector":"mail2026","server_timezone":"Asia/Kolkata"}`, ownerSess)
	if updRec.Code != http.StatusOK {
		t.Fatalf("owner PUT /api/v1/admin/server-settings failed %d: %s", updRec.Code, updRec.Body.String())
	}
	if !strings.Contains(updRec.Body.String(), `"panel_brand_name":"Acme Cloud Panel"`) ||
		!strings.Contains(updRec.Body.String(), `"default_dkim_selector":"mail2026"`) ||
		!strings.Contains(updRec.Body.String(), `"server_timezone":"Asia/Kolkata"`) {
		t.Fatalf("unexpected server-settings response: %s", updRec.Body.String())
	}

	// 4. Unauthenticated auth/status reflects dynamic brand/host while hiding server_timezone; authenticated auth/status exposes server_timezone.
	st2Rec := doReq(http.MethodGet, "/api/v1/auth/status", "", "")
	if st2Rec.Code != http.StatusOK || !strings.Contains(st2Rec.Body.String(), `"panel_brand_name":"Acme Cloud Panel"`) || !strings.Contains(st2Rec.Body.String(), `"panel_hostname":"mail.acme.invalid"`) {
		t.Fatalf("expected updated brand/hostname on /api/v1/auth/status, got %d: %s", st2Rec.Code, st2Rec.Body.String())
	}
	if strings.Contains(st2Rec.Body.String(), "server_timezone") {
		t.Fatalf("unauthenticated /api/v1/auth/status must omit server_timezone, got: %s", st2Rec.Body.String())
	}
	stAuthRec := doReq(http.MethodGet, "/api/v1/auth/status", "", ownerSess)
	if stAuthRec.Code != http.StatusOK || !strings.Contains(stAuthRec.Body.String(), `"server_timezone":"Asia/Kolkata"`) {
		t.Fatalf("expected authenticated /api/v1/auth/status to return server_timezone Asia/Kolkata, got %d: %s", stAuthRec.Code, stAuthRec.Body.String())
	}
	mcRec := doReq(http.MethodGet, "/api/v1/mail/mobileconfig?email=ops@acme.invalid", "", "")
	if mcRec.Code != http.StatusOK || !strings.Contains(mcRec.Body.String(), "invalid.acme.mail.profile.") || !strings.Contains(mcRec.Body.String(), "Acme Cloud Panel") {
		t.Fatalf("expected dynamic reverse-DNS identifier and brand in .mobileconfig, got %d:\n%s", mcRec.Code, mcRec.Body.String())
	}

	// 5. Creating a new domain inherits configured default_dkim_selector ("mail2026").
	domRec := doReq(http.MethodPost, "/api/v1/mail/domains", `{"name":"acme.invalid","mail_routing":"local"}`, ownerSess)
	if domRec.Code != http.StatusOK || !strings.Contains(domRec.Body.String(), `"dkim_selector":"mail2026"`) {
		t.Fatalf("expected new domain to inherit dkim_selector mail2026, got %d: %s", domRec.Code, domRec.Body.String())
	}

	// 6. Rotating server DKIM via query param (?selector=keyq4) persists without a JSON body.
	mu.Lock()
	activeServerHost = "mail.acme.invalid"
	mu.Unlock()
	rotRec := doReq(http.MethodPost, "/api/v1/admin/mail-server-settings/rotate-dkim?selector=keyq4", "", ownerSess)
	if rotRec.Code != http.StatusOK || !strings.Contains(rotRec.Body.String(), `"dkim_selector":"keyq4"`) {
		t.Fatalf("expected rotate-dkim?selector=keyq4 to return dkim_selector keyq4, got %d: %s", rotRec.Code, rotRec.Body.String())
	}
	if fakeDB.settings.DefaultDkimSelector != "keyq4" {
		t.Fatalf("expected stored DefaultDkimSelector to be updated to keyq4, got %q", fakeDB.settings.DefaultDkimSelector)
	}

	// 7. Hosting PHP runtimes endpoint enforces auth and returns clean JSON when authenticated.
	rtUnauth := doReq(http.MethodGet, "/api/v1/hosting/runtimes", "", "")
	if rtUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/v1/hosting/runtimes without auth, got %d", rtUnauth.Code)
	}
	rtAuth := doReq(http.MethodGet, "/api/v1/hosting/runtimes", "", tenantSess)
	if rtAuth.Code != http.StatusOK || !strings.Contains(rtAuth.Body.String(), `"php"`) {
		t.Fatalf("expected 200 JSON from /api/v1/hosting/runtimes, got %d: %s", rtAuth.Code, rtAuth.Body.String())
	}

	// 8. Custom SVG branding assets enforce RBAC, block XSS SVGs, serve sanitized assets, and reset properly.
	bTenRec := doReq(http.MethodPut, "/api/v1/admin/branding-assets", `{"favicon_svg":"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"}`, tenantSess)
	if bTenRec.Code != http.StatusForbidden {
		t.Fatalf("expected tenant PUT /api/v1/admin/branding-assets to return 403, got %d", bTenRec.Code)
	}
	bXssRec := doReq(http.MethodPut, "/api/v1/admin/branding-assets", `{"favicon_svg":"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"><script>alert(1)</script></svg>"}`, ownerSess)
	if bXssRec.Code != http.StatusBadRequest {
		t.Fatalf("expected XSS SVG to be rejected with 400, got %d: %s", bXssRec.Code, bXssRec.Body.String())
	}
	bOkRec := doReq(http.MethodPut, "/api/v1/admin/branding-assets", `{"favicon_svg":"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/></svg>"}`, ownerSess)
	if bOkRec.Code != http.StatusOK || !strings.Contains(bOkRec.Body.String(), `"has_custom_favicon":true`) {
		t.Fatalf("expected safe custom favicon upload to succeed, got %d: %s", bOkRec.Code, bOkRec.Body.String())
	}
	getFav := doReq(http.MethodGet, "/api/v1/branding/favicon.svg", "", "")
	if getFav.Code != http.StatusOK || !strings.Contains(getFav.Body.String(), `<circle cx="12" cy="12" r="10"/>`) || !strings.Contains(getFav.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected custom favicon served with image/svg+xml, got %d (%q): %s", getFav.Code, getFav.Header().Get("Content-Type"), getFav.Body.String())
	}
	if !strings.Contains(getFav.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected sandbox CSP header on /api/v1/branding/favicon.svg, got %q", getFav.Header().Get("Content-Security-Policy"))
	}
	bResetRec := doReq(http.MethodPut, "/api/v1/admin/branding-assets", `{"reset_favicon":true}`, ownerSess)
	if bResetRec.Code != http.StatusOK || !strings.Contains(bResetRec.Body.String(), `"has_custom_favicon":false`) {
		t.Fatalf("expected reset_favicon to restore default, got %d: %s", bResetRec.Code, bResetRec.Body.String())
	}

	// 9. Public landing page (/), webmail link (/mail/), and configurable admin panel path (/manekpanel -> /console-99).
	rootRec := doReq(http.MethodGet, "/", "", "")
	if rootRec.Code != http.StatusOK || !strings.Contains(rootRec.Body.String(), "Fast, reliable mail") || !strings.Contains(rootRec.Body.String(), `href="/mail/"`) {
		t.Fatalf("expected public landing page with hero copy & /mail/ link at GET /, got %d:\n%s", rootRec.Code, rootRec.Body.String())
	}
	if !strings.Contains(rootRec.Header().Get("X-Robots-Tag"), "index, follow") {
		t.Fatalf("expected X-Robots-Tag index, follow on /, got %q", rootRec.Header().Get("X-Robots-Tag"))
	}
	sanitizedRoot := strings.ReplaceAll(rootRec.Body.String(), "https://github.com/rahulmanek/manekpanel", "")
	if strings.Contains(sanitizedRoot, "/manekpanel") {
		t.Fatalf("public landing page must NOT expose panel_base_path")
	}
	if !strings.Contains(st2Rec.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("expected X-Robots-Tag noindex on API endpoints, got %q", st2Rec.Header().Get("X-Robots-Tag"))
	}
	if strings.Contains(st2Rec.Body.String(), "panel_base_path") || !strings.Contains(st2Rec.Body.String(), `"webmail_base_path":"/mail"`) {
		t.Fatalf("unauthenticated /api/v1/auth/status must return webmail_base_path and hide panel_base_path: %s", st2Rec.Body.String())
	}

	redirRec := doReq(http.MethodGet, "/manekpanel", "", "")
	if redirRec.Code != http.StatusFound || redirRec.Header().Get("Location") != "/manekpanel/" || !strings.Contains(redirRec.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("expected 302 noindex /manekpanel -> /manekpanel/, got %d Location=%q X-Robots-Tag=%q", redirRec.Code, redirRec.Header().Get("Location"), redirRec.Header().Get("X-Robots-Tag"))
	}
	spaRec := doReq(http.MethodGet, "/manekpanel/", "", "")
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "root") || !strings.Contains(spaRec.Header().Get("X-Robots-Tag"), "noindex") || !strings.Contains(spaRec.Body.String(), `name="robots" content="noindex`) {
		t.Fatalf("expected embedded noindex React SPA HTML at /manekpanel/, got %d X-Robots-Tag=%q", spaRec.Code, spaRec.Header().Get("X-Robots-Tag"))
	}
	if !strings.Contains(spaRec.Body.String(), `<base href="/manekpanel/" />`) {
		t.Fatalf("expected dynamic <base href=\"/manekpanel/\" /> on /manekpanel/, got:\n%s", spaRec.Body.String())
	}
	nestedRec := doReq(http.MethodGet, "/manekpanel/settings/delivery", "", "")
	if nestedRec.Code != http.StatusOK || !strings.Contains(nestedRec.Header().Get("X-Robots-Tag"), "noindex") || !strings.Contains(nestedRec.Body.String(), `<base href="/manekpanel/" />`) {
		t.Fatalf("expected nested SPA route /manekpanel/settings/delivery to return 200 noindex with base href, got %d", nestedRec.Code)
	}

	badPortalRec := doReq(http.MethodPut, "/api/v1/admin/portal-settings", `{"panel_base_path":"/mail"}`, ownerSess)
	if badPortalRec.Code != http.StatusBadRequest {
		t.Fatalf("expected reserved /mail panel_base_path to return 400, got %d: %s", badPortalRec.Code, badPortalRec.Body.String())
	}
	okPortalRec := doReq(http.MethodPut, "/api/v1/admin/portal-settings", `{"panel_base_path":"/console-99"}`, ownerSess)
	if okPortalRec.Code != http.StatusOK || !strings.Contains(okPortalRec.Body.String(), `"panel_base_path":"/console-99"`) {
		t.Fatalf("expected custom portal-settings update to return /console-99, got %d: %s", okPortalRec.Code, okPortalRec.Body.String())
	}
	oldPanelRec := doReq(http.MethodGet, "/manekpanel/", "", "")
	if oldPanelRec.Code != http.StatusNotFound {
		t.Fatalf("expected old /manekpanel/ to return 404 after switching to /console-99, got %d", oldPanelRec.Code)
	}
	newPanelRec := doReq(http.MethodGet, "/console-99/", "", "")
	if newPanelRec.Code != http.StatusOK || !strings.Contains(newPanelRec.Body.String(), "root") || !strings.Contains(newPanelRec.Body.String(), `<base href="/console-99/" />`) {
		t.Fatalf("expected new /console-99/ SPA mount with dynamic base href to return 200, got %d", newPanelRec.Code)
	}
	newNestedRec := doReq(http.MethodGet, "/console-99/settings/delivery", "", "")
	if newNestedRec.Code != http.StatusOK || !strings.Contains(newNestedRec.Body.String(), `<base href="/console-99/" />`) {
		t.Fatalf("expected nested /console-99/settings/delivery SPA fallback with dynamic base href, got %d", newNestedRec.Code)
	}
	rootUpdated := doReq(http.MethodGet, "/", "", "")
	if rootUpdated.Code != http.StatusOK || !strings.Contains(rootUpdated.Body.String(), "Fast, reliable mail") || !strings.Contains(rootUpdated.Body.String(), "Open Webmail") || !strings.Contains(rootUpdated.Body.String(), `rel="canonical"`) || !strings.Contains(rootUpdated.Body.String(), `property="og:title"`) {
		t.Fatalf("expected static portal landing copy on GET /, got %d: %s", rootUpdated.Code, rootUpdated.Body.String())
	}
	if strings.Contains(rootUpdated.Body.String(), "/console-99") {
		t.Fatalf("public landing page must NOT expose /console-99")
	}
	robotsRec := doReq(http.MethodGet, "/robots.txt", "", "")
	if robotsRec.Code != http.StatusOK || !strings.Contains(robotsRec.Body.String(), "Sitemap:") || strings.Contains(robotsRec.Body.String(), "/console-99") || strings.Contains(robotsRec.Body.String(), "/manekpanel") {
		t.Fatalf("unexpected /robots.txt output (%d): %s", robotsRec.Code, robotsRec.Body.String())
	}
	sitemapRec := doReq(http.MethodGet, "/sitemap.xml", "", "")
	if sitemapRec.Code != http.StatusOK || !strings.Contains(sitemapRec.Body.String(), "/mail/</loc>") {
		t.Fatalf("unexpected /sitemap.xml output (%d): %s", sitemapRec.Code, sitemapRec.Body.String())
	}

	// 10. ManekPanel self-update API enforces auth, owner-only execution, and valid channels.
	updUnauth := doReq(http.MethodGet, "/api/v1/admin/system/update-status", "", "")
	if updUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on GET /api/v1/admin/system/update-status without auth, got %d", updUnauth.Code)
	}
	updStatusOwner := doReq(http.MethodGet, "/api/v1/admin/system/update-status", "", ownerSess)
	if updStatusOwner.Code != http.StatusOK || !strings.Contains(updStatusOwner.Body.String(), `"current_version"`) {
		t.Fatalf("expected 200 with version metadata on GET /api/v1/admin/system/update-status, got %d: %s", updStatusOwner.Code, updStatusOwner.Body.String())
	}
	updTenantPost := doReq(http.MethodPost, "/api/v1/admin/system/update", `{"channel":"stable"}`, tenantSess)
	if updTenantPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tenant on POST /api/v1/admin/system/update, got %d", updTenantPost.Code)
	}
	updBadChan := doReq(http.MethodPost, "/api/v1/admin/system/update", `{"channel":"nightly-evil"}`, ownerSess)
	if updBadChan.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid update channel, got %d: %s", updBadChan.Code, updBadChan.Body.String())
	}
}

type qaSliceRows struct {
	pgx.Rows
	items []func(dest ...any) error
	idx   int
}

func (r *qaSliceRows) Close()     {}
func (r *qaSliceRows) Err() error { return nil }
func (r *qaSliceRows) Next() bool {
	if r.idx >= len(r.items) {
		return false
	}
	r.idx++
	return true
}
func (r *qaSliceRows) Scan(dest ...any) error {
	return r.items[r.idx-1](dest...)
}

type qaRegressionDB struct {
	*qaDynamicDB
	website    db.Website
	nodes      map[uuid.UUID]db.ServerNode
	domain     db.GetDomainRow
	migration  *db.MigrationRun
	failingDNS []db.ListFailingDNSChecksRow
}

func scanWebsiteRow(w db.Website) func(dest ...any) error {
	return func(dest ...any) error {
		*(dest[0].(*uuid.UUID)) = w.ID
		*(dest[1].(*uuid.UUID)) = w.TenantID
		*(dest[2].(*pgtype.UUID)) = w.DomainID
		*(dest[3].(*string)) = w.Domain
		*(dest[4].(*[]string)) = w.Aliases
		*(dest[5].(*string)) = w.DocRoot
		*(dest[6].(*string)) = w.RuntimeType
		*(dest[7].(*string)) = w.PhpVersion
		*(dest[8].(*int32)) = w.UpstreamPort
		*(dest[9].(*bool)) = w.SslEnabled
		*(dest[10].(*pgtype.Timestamptz)) = w.SslExpiresAt
		*(dest[11].(*string)) = w.Status
		*(dest[12].(*time.Time)) = w.CreatedAt
		*(dest[13].(*time.Time)) = w.UpdatedAt
		return nil
	}
}

func (q *qaRegressionDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case strings.Contains(sql, "name: ListServerNodes"):
		var rows []func(dest ...any) error
		for _, n := range q.nodes {
			node := n
			rows = append(rows, func(dest ...any) error {
				*(dest[0].(*uuid.UUID)) = node.ID
				*(dest[1].(*string)) = node.Name
				*(dest[2].(*string)) = node.EndpointUrl
				*(dest[3].(*[]byte)) = node.TokenEnc
				*(dest[4].(*string)) = node.Status
				*(dest[5].(*pgtype.Timestamptz)) = node.LastSeenAt
				*(dest[6].(*time.Time)) = node.CreatedAt
				*(dest[7].(*time.Time)) = node.UpdatedAt
				return nil
			})
		}
		return &qaSliceRows{items: rows}, nil
	case strings.Contains(sql, "name: ListMigrationRuns"):
		var rows []func(dest ...any) error
		if q.migration != nil {
			m := *q.migration
			rows = append(rows, func(dest ...any) error {
				*(dest[0].(*uuid.UUID)) = m.ID
				*(dest[1].(*uuid.UUID)) = m.TenantID
				*(dest[2].(*string)) = m.SourceHost
				*(dest[3].(*int32)) = m.SourcePort
				*(dest[4].(*string)) = m.SourceUser
				*(dest[5].(*string)) = m.AuthType
				*(dest[6].(*[]byte)) = m.SshSecretEnc
				*(dest[7].(*[]byte)) = m.SshPassphraseEnc
				*(dest[8].(*string)) = m.RoundcubeMode
				*(dest[9].(*string)) = m.Status
				*(dest[10].(*string)) = m.CurrentStep
				*(dest[11].(*int32)) = m.TotalDomains
				*(dest[12].(*int32)) = m.SelectedDomains
				*(dest[13].(*int32)) = m.TotalMailboxes
				*(dest[14].(*int32)) = m.SelectedMailboxes
				*(dest[15].(*int32)) = m.CompletedMailboxes
				*(dest[16].(*int32)) = m.FailedMailboxes
				*(dest[17].(*int64)) = m.TotalSourceMessages
				*(dest[18].(*int64)) = m.SyncedMessages
				*(dest[19].(*int64)) = m.TotalSourceBytes
				*(dest[20].(*json.RawMessage)) = m.DiscoverySummaryJson
				*(dest[21].(*string)) = m.ErrorText
				*(dest[22].(*pgtype.Timestamptz)) = m.StartedAt
				*(dest[23].(*pgtype.Timestamptz)) = m.FinishedAt
				*(dest[24].(*pgtype.Timestamptz)) = m.FinalizedAt
				*(dest[25].(*time.Time)) = m.CreatedAt
				*(dest[26].(*time.Time)) = m.UpdatedAt
				return nil
			})
		}
		return &qaSliceRows{items: rows}, nil
	case strings.Contains(sql, "name: ListFailingDNSChecks"):
		var rows []func(dest ...any) error
		for _, item := range q.failingDNS {
			it := item
			rows = append(rows, func(dest ...any) error {
				*(dest[0].(*uuid.UUID)) = it.DomainID
				*(dest[1].(*string)) = it.DomainName
				*(dest[2].(*string)) = it.RecordType
				*(dest[3].(*string)) = it.RecordName
				*(dest[4].(*string)) = it.Expected
				*(dest[5].(*string)) = it.Actual
				*(dest[6].(*time.Time)) = it.CheckedAt
				return nil
			})
		}
		return &qaSliceRows{items: rows}, nil
	default:
		return q.qaDynamicDB.Query(ctx, sql, args...)
	}
}

func (q *qaRegressionDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	q.mu.Lock()
	switch {
	case strings.Contains(sql, "name: GetFlightDeckCounts"):
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			for i := 0; i < 14; i++ {
				*(dest[i].(*int32)) = 1
			}
			*(dest[14].(*int64)) = 1024
			return nil
		})
	case strings.Contains(sql, "name: GetMailStats24h"):
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			// total_24h, delivered_24h, blocked_24h, spam_blocked_24h, rule_blocked_24h, bounced_24h, relayed_24h, deferred_24h
			vals := []int32{6, 4, 2, 0, 2, 0, 0, 0}
			for i := 0; i < len(vals) && i < len(dest); i++ {
				*(dest[i].(*int32)) = vals[i]
			}
			return nil
		})
	case strings.Contains(sql, "name: GetWebsite"):
		w := q.website
		q.mu.Unlock()
		return qaFnRow(scanWebsiteRow(w))
	case strings.Contains(sql, "name: UpdateWebsite"):
		q.website.Aliases = args[1].([]string)
		q.website.DocRoot = args[2].(string)
		q.website.RuntimeType = args[3].(string)
		q.website.PhpVersion = args[4].(string)
		q.website.UpstreamPort = args[5].(int32)
		q.website.Status = args[6].(string)
		w := q.website
		q.mu.Unlock()
		return qaFnRow(scanWebsiteRow(w))
	case strings.Contains(sql, "name: GetDomain :one"):
		d := q.domain
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = d.ID
			*(dest[1].(*uuid.UUID)) = d.TenantID
			*(dest[2].(*string)) = d.Name
			*(dest[3].(*string)) = d.Status
			*(dest[4].(*pgtype.Timestamptz)) = d.DeletedAt
			*(dest[5].(*string)) = d.DeleteError
			*(dest[6].(*time.Time)) = d.CreatedAt
			*(dest[7].(*time.Time)) = d.UpdatedAt
			*(dest[8].(*bool)) = d.MailEnabled
			*(dest[9].(*string)) = d.MailRouting
			*(dest[10].(*string)) = d.DkimSelector
			*(dest[11].(*[]byte)) = d.DkimPrivateEnc
			*(dest[12].(*string)) = d.DkimPublic
			*(dest[13].(*string)) = d.CatchAllEmail
			*(dest[14].(*bool)) = d.MtaStsEnabled
			return nil
		})
	case strings.Contains(sql, "name: UpsertDNSCheck"):
		rt := args[1].(string)
		rn := args[2].(string)
		exp := args[3].(string)
		act := args[4].(string)
		val := args[5].(bool)
		did := q.domain.ID
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = uuid.New()
			*(dest[1].(*uuid.UUID)) = did
			*(dest[2].(*string)) = rt
			*(dest[3].(*string)) = rn
			*(dest[4].(*string)) = exp
			*(dest[5].(*string)) = act
			*(dest[6].(*bool)) = val
			*(dest[7].(*time.Time)) = time.Now()
			return nil
		})
	case strings.Contains(sql, "name: UpdateServerNodeStatus"):
		id := args[0].(uuid.UUID)
		status := args[1].(string)
		n, ok := q.nodes[id]
		if !ok {
			q.mu.Unlock()
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		n.Status = status
		q.nodes[id] = n
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = n.ID
			*(dest[1].(*string)) = n.Name
			*(dest[2].(*string)) = n.EndpointUrl
			*(dest[3].(*[]byte)) = n.TokenEnc
			*(dest[4].(*string)) = n.Status
			*(dest[5].(*pgtype.Timestamptz)) = n.LastSeenAt
			*(dest[6].(*time.Time)) = n.CreatedAt
			*(dest[7].(*time.Time)) = n.UpdatedAt
			return nil
		})
	}
	q.mu.Unlock()
	return q.qaDynamicDB.QueryRow(ctx, sql, args...)
}

func TestRegressionContractGuards(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix sock: %v", err)
	}
	defer ln.Close()

	var rpcMu sync.Mutex
	var capturedWebsiteConf string
	go func() {
		for {
			conn, cErr := ln.Accept()
			if cErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				var req rpc.Request
				_ = json.Unmarshal(sc.Bytes(), &req)
				switch req.Method {
				case "WriteWebsiteConfig":
					var p rpc.WebsiteConfigParams
					_ = json.Unmarshal(req.Params, &p)
					rpcMu.Lock()
					capturedWebsiteConf = p.Content
					rpcMu.Unlock()
					b, _ := json.Marshal(rpc.Response{ID: req.ID})
					_, _ = c.Write(append(b, '\n'))
				case "Fail2banStatus":
					res, _ := json.Marshal(rpc.Fail2banStatusResult{})
					b, _ := json.Marshal(rpc.Response{ID: req.ID, Result: res})
					_, _ = c.Write(append(b, '\n'))
				default:
					b, _ := json.Marshal(rpc.Response{ID: req.ID})
					_, _ = c.Write(append(b, '\n'))
				}
			}(conn)
		}
	}()

	healthyNodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthyNodeSrv.Close()

	downNodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer downNodeSrv.Close()

	swSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"methodResponses":[["x:Domain/get",{"list":[]},"0"]]}`))
	}))
	defer swSrv.Close()

	tenantID := db.DefaultTenantID
	ownerSess := "owner-reg-session"
	adminSess := "admin-reg-session"
	nodeOnlineID := uuid.New()
	nodeDownID := uuid.New()
	siteID := uuid.New()
	domID := uuid.New()

	fakeDB := &qaRegressionDB{
		qaDynamicDB: &qaDynamicDB{
			settings: db.SystemSetting{
				ID:                  1,
				PanelHostname:       "db-fallback.example.net",
				PanelAdminEmail:     "ops@example.net",
				PanelBrandName:      "ManekPanel",
				DefaultDkimSelector: "manekpanel",
			},
			sessions: map[string]db.GetSessionByTokenHashRow{
				crypto.HashSHA256Hex(ownerSess): {
					ID:           uuid.New(),
					UserID:       uuid.New(),
					UserEmail:    "owner@example.net",
					UserRole:     "owner",
					UserTenantID: db.ToPgUUID(&tenantID),
				},
				crypto.HashSHA256Hex(adminSess): {
					ID:           uuid.New(),
					UserID:       uuid.New(),
					UserEmail:    "admin@example.net",
					UserRole:     "admin",
					UserTenantID: db.ToPgUUID(&tenantID),
				},
			},
			domains: map[string]db.CreateDomainRow{},
		},
		website: db.Website{
			ID:          siteID,
			TenantID:    tenantID,
			Domain:      "site.example.net",
			Aliases:     []string{"www.site.example.net"},
			DocRoot:     "/var/www/site.example.net",
			RuntimeType: "static",
			SslEnabled:  true,
			Status:      "active",
		},
		domain: db.GetDomainRow{
			ID:           domID,
			TenantID:     tenantID,
			Name:         "mail.example.invalid",
			Status:       "active",
			MailEnabled:  true,
			MailRouting:  "local",
			DkimSelector: "manekpanel",
			DkimPublic:   "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
		},
		nodes: map[uuid.UUID]db.ServerNode{
			nodeOnlineID: {ID: nodeOnlineID, Name: "edge-eu", EndpointUrl: healthyNodeSrv.URL, Status: "enrolled"},
			nodeDownID:   {ID: nodeDownID, Name: "edge-down", EndpointUrl: downNodeSrv.URL, Status: "enrolled"},
		},
		migration: &db.MigrationRun{
			ID:         uuid.New(),
			TenantID:   tenantID,
			SourceHost: "198.51.100.10",
			Status:     "delta_running",
		},
	}

	cfg := config.Load()
	cfg.Hostname = "localhost" // Simulate default localhost config falling back to DB panel_hostname
	cfg.HookBearerSecret = "qa-hook-secret"
	store := &db.Store{Q: db.New(fakeDB)}
	srv := newServer(cfg, store, box, rpc.NewClient(sockPath), stalwart.NewClient(swSrv.URL, "u:p", "", ""), nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = fakeDB.settings.PanelHostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sess != "" {
			csrf := "csrf-" + sess
			req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
			if method != http.MethodGet {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin overview uses effectiveHostname fallback instead of stale localhost.
	ovRec := doReq(http.MethodGet, "/api/v1/admin/overview", "", ownerSess)
	if ovRec.Code != http.StatusOK || !strings.Contains(ovRec.Body.String(), `"panel_hostname":"db-fallback.example.net"`) {
		t.Fatalf("expected DB fallback hostname on /api/v1/admin/overview, got %d: %s", ovRec.Code, ovRec.Body.String())
	}

	// 2. Website PUT preserves ssl_enabled and applies suspended 503 block to Nginx.
	webRec := doReq(http.MethodPut, "/api/v1/hosting/websites/"+siteID.String(), `{"aliases":["www.site.example.net"],"doc_root":"/var/www/site.example.net","runtime_type":"static","status":"suspended"}`, ownerSess)
	if webRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on website PUT, got %d: %s", webRec.Code, webRec.Body.String())
	}
	rpcMu.Lock()
	conf := capturedWebsiteConf
	rpcMu.Unlock()
	if !strings.Contains(conf, "listen 443 ssl;") || !strings.Contains(conf, "return 503") {
		t.Fatalf("expected website PUT to preserve SSL and render suspended 503 vhost:\n%s", conf)
	}

	// 3. Domain DNS sync returns synced=true when verification checks are recorded.
	dnsRec := doReq(http.MethodPost, "/api/v1/mail/domains/"+domID.String()+"/dns/sync", `{"verify":false}`, ownerSess)
	if dnsRec.Code != http.StatusOK || !strings.Contains(dnsRec.Body.String(), `"synced":true`) {
		t.Fatalf("expected synced:true on POST dns/sync, got %d: %s", dnsRec.Code, dnsRec.Body.String())
	}

	// 4. System update rejects active delta_running migration with 409 Conflict.
	updRec := doReq(http.MethodPost, "/api/v1/admin/system/update", `{"channel":"stable","force":false}`, ownerSess)
	if updRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when delta_running migration is active, got %d: %s", updRec.Code, updRec.Body.String())
	}

	// 5. Node ping enforces owner-only RBAC (admin gets 403) and returns online/unreachable status.
	pingForbidden := doReq(http.MethodPost, "/api/v1/admin/nodes/"+nodeOnlineID.String()+"/ping", `{}`, adminSess)
	if pingForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner admin pinging node, got %d: %s", pingForbidden.Code, pingForbidden.Body.String())
	}
	pingOK := doReq(http.MethodPost, "/api/v1/admin/nodes/"+nodeOnlineID.String()+"/ping", `{}`, ownerSess)
	if pingOK.Code != http.StatusOK || !strings.Contains(pingOK.Body.String(), `"status":"online"`) {
		t.Fatalf("expected node ping to mark healthy endpoint online, got %d: %s", pingOK.Code, pingOK.Body.String())
	}
	pingDown := doReq(http.MethodPost, "/api/v1/admin/nodes/"+nodeDownID.String()+"/ping", `{}`, ownerSess)
	if pingDown.Code != http.StatusOK || !strings.Contains(pingDown.Body.String(), `"status":"unreachable"`) {
		t.Fatalf("expected node ping to mark failing endpoint unreachable, got %d: %s", pingDown.Code, pingDown.Body.String())
	}

	// 6. Overview failing_dns suppresses optional SRV/autoconfig/MTA-STS records while surfacing core MX failures.
	fakeDB.mu.Lock()
	fakeDB.failingDNS = []db.ListFailingDNSChecksRow{
		{DomainID: uuid.New(), DomainName: "example.com", RecordType: "SRV", RecordName: "_autodiscover._tcp.example.com", Expected: "0 1 443 post.example.com", CheckedAt: time.Now()},
		{DomainID: uuid.New(), DomainName: "example.com", RecordType: "CNAME", RecordName: "mta-sts.example.com", Expected: "post.example.com", CheckedAt: time.Now()},
		{DomainID: uuid.New(), DomainName: "example.com", RecordType: "MX", RecordName: "example.com", Expected: "post.example.com", CheckedAt: time.Now()},
	}
	fakeDB.mu.Unlock()
	ovDNSRec := doReq(http.MethodGet, "/api/v1/admin/overview", "", ownerSess)
	if ovDNSRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on overview, got %d: %s", ovDNSRec.Code, ovDNSRec.Body.String())
	}
	ovDNSBody := ovDNSRec.Body.String()
	if strings.Contains(ovDNSBody, "_autodiscover._tcp.example.com") || strings.Contains(ovDNSBody, "mta-sts.example.com") {
		t.Fatalf("overview failing_dns leaked optional DNS records: %s", ovDNSBody)
	}
	if !strings.Contains(ovDNSBody, `"record_type":"MX"`) {
		t.Fatalf("expected core MX failure in overview failing_dns, got: %s", ovDNSBody)
	}
	if !strings.Contains(ovDNSBody, `"spam_blocked_24h":0`) || !strings.Contains(ovDNSBody, `"rule_blocked_24h":2`) {
		t.Fatalf("expected overview mail_24h to separate rule_blocked_24h=2 from spam_blocked_24h=0, got: %s", ovDNSBody)
	}
	if !strings.Contains(ovDNSBody, `"deliverability_pct":100`) {
		t.Fatalf("expected deliverability_pct=100 when blocked messages are rule/spam filters, got: %s", ovDNSBody)
	}
}

type qaWebmailSSODB struct {
	*qaDynamicDB
	domain    db.GetDomainRow
	mailboxes map[uuid.UUID]db.Mailbox
}

func (q *qaWebmailSSODB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	q.mu.Lock()
	switch {
	case strings.Contains(sql, "name: GetMailbox :one"):
		id := args[0].(uuid.UUID)
		mb, ok := q.mailboxes[id]
		q.mu.Unlock()
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = mb.ID
			*(dest[1].(*uuid.UUID)) = mb.DomainID
			*(dest[2].(*string)) = mb.LocalPart
			*(dest[3].(*string)) = mb.Email
			*(dest[4].(*string)) = mb.PasswordHash
			*(dest[5].(*int64)) = mb.QuotaBytes
			*(dest[6].(*string)) = mb.OutboundMode
			*(dest[7].(*pgtype.UUID)) = mb.RelayProfileID
			*(dest[8].(*int32)) = mb.MaxSendsPerHour
			*(dest[9].(*bool)) = mb.AutoresponderEnabled
			*(dest[10].(*string)) = mb.AutoresponderSubject
			*(dest[11].(*string)) = mb.AutoresponderBody
			*(dest[12].(*bool)) = mb.IsActive
			*(dest[13].(*time.Time)) = mb.CreatedAt
			*(dest[14].(*time.Time)) = mb.UpdatedAt
			return nil
		})
	case strings.Contains(sql, "name: GetDomain :one"):
		d := q.domain
		q.mu.Unlock()
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = d.ID
			*(dest[1].(*uuid.UUID)) = d.TenantID
			*(dest[2].(*string)) = d.Name
			*(dest[3].(*string)) = d.Status
			*(dest[4].(*pgtype.Timestamptz)) = d.DeletedAt
			*(dest[5].(*string)) = d.DeleteError
			*(dest[6].(*time.Time)) = d.CreatedAt
			*(dest[7].(*time.Time)) = d.UpdatedAt
			*(dest[8].(*bool)) = d.MailEnabled
			*(dest[9].(*string)) = d.MailRouting
			*(dest[10].(*string)) = d.DkimSelector
			*(dest[11].(*[]byte)) = d.DkimPrivateEnc
			*(dest[12].(*string)) = d.DkimPublic
			*(dest[13].(*string)) = d.CatchAllEmail
			*(dest[14].(*bool)) = d.MtaStsEnabled
			return nil
		})
	}
	q.mu.Unlock()
	return q.qaDynamicDB.QueryRow(ctx, sql, args...)
}

func TestWebmailSSOAndImpersonationProxy(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	var seenMu sync.Mutex
	var capturedAuthHeader, capturedCookieHeader, capturedMethod, capturedPath, capturedBody string
	mockStalwart := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyB, _ := io.ReadAll(r.Body)
		seenMu.Lock()
		capturedAuthHeader = r.Header.Get("Authorization")
		capturedCookieHeader = r.Header.Get("Cookie")
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		capturedBody = string(bodyB)
		seenMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"username":"sales@example.invalid"}`))
	}))
	defer mockStalwart.Close()

	tenantA := uuid.New()
	tenantB := uuid.New()
	domID := uuid.New()
	activeMbID := uuid.New()
	suspendedMbID := uuid.New()

	ownerSess := "owner-sso-sess"
	tenantASess := "tenanta-sso-sess"
	tenantBSess := "tenantb-sso-sess"
	readonlySess := "ro-sso-sess"

	fakeDB := &qaWebmailSSODB{
		qaDynamicDB: &qaDynamicDB{
			settings: db.SystemSetting{
				ID:              1,
				PanelHostname:   "panel.example.invalid",
				WebmailBasePath: "/mail",
			},
			sessions: map[string]db.GetSessionByTokenHashRow{
				crypto.HashSHA256Hex(ownerSess): {
					ID: uuid.New(), UserID: uuid.New(), UserEmail: "owner@example.invalid", UserRole: "owner",
					UserTenantID: db.ToPgUUID(&tenantA),
				},
				crypto.HashSHA256Hex(tenantASess): {
					ID: uuid.New(), UserID: uuid.New(), UserEmail: "tenanta@example.invalid", UserRole: "tenant",
					UserTenantID: db.ToPgUUID(&tenantA),
				},
				crypto.HashSHA256Hex(tenantBSess): {
					ID: uuid.New(), UserID: uuid.New(), UserEmail: "tenantb@example.invalid", UserRole: "tenant",
					UserTenantID: db.ToPgUUID(&tenantB),
				},
				crypto.HashSHA256Hex(readonlySess): {
					ID: uuid.New(), UserID: uuid.New(), UserEmail: "ro@example.invalid", UserRole: "readonly",
					UserTenantID: db.ToPgUUID(&tenantA),
				},
			},
			domains: map[string]db.CreateDomainRow{},
		},
		domain: db.GetDomainRow{ID: domID, TenantID: tenantA, Name: "example.invalid", Status: "active"},
		mailboxes: map[uuid.UUID]db.Mailbox{
			activeMbID:    {ID: activeMbID, DomainID: domID, LocalPart: "sales", Email: "sales@example.invalid", IsActive: true},
			suspendedMbID: {ID: suspendedMbID, DomainID: domID, LocalPart: "paused", Email: "paused@example.invalid", IsActive: false},
		},
	}

	cfg := config.Load()
	cfg.Hostname = "panel.example.invalid"
	cfg.StalwartBaseURL = mockStalwart.URL
	cfg.StalwartAdminKey = "admin:super-secret-impersonator"
	store := &db.Store{Q: db.New(fakeDB)}
	srv := newServer(cfg, store, box, nil, stalwart.NewClient(mockStalwart.URL, cfg.StalwartAdminKey, "", ""), nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = cfg.Hostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sess != "" {
			csrf := "csrf-" + sess
			req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
			if method != http.MethodGet {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. RBAC, tenant isolation & suspended guard on SSO launch.
	if rec := doReq(http.MethodPost, "/api/v1/mail/mailboxes/"+activeMbID.String()+"/webmail-sso", `{}`, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated SSO launch, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/mail/mailboxes/"+activeMbID.String()+"/webmail-sso", `{}`, readonlySess); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for readonly SSO launch, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/mail/mailboxes/"+activeMbID.String()+"/webmail-sso", `{}`, tenantBSess); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant SSO launch, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/mail/mailboxes/"+suspendedMbID.String()+"/webmail-sso", `{}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for suspended mailbox SSO launch, got %d", rec.Code)
	}

	// 2. Owning tenant & owner succeed and get a single-use launch URL.
	launchRec := doReq(http.MethodPost, "/api/v1/mail/mailboxes/"+activeMbID.String()+"/webmail-sso", `{}`, tenantASess)
	if launchRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on owning-tenant SSO launch, got %d: %s", launchRec.Code, launchRec.Body.String())
	}
	var launchOut struct {
		LaunchURL string `json:"launch_url"`
		Email     string `json:"email"`
	}
	_ = json.Unmarshal(launchRec.Body.Bytes(), &launchOut)
	if !strings.HasPrefix(launchOut.LaunchURL, "/mail/en/login?sso_code=mp_code_") || launchOut.Email != "sales@example.invalid" {
		t.Fatalf("unexpected SSO launch payload: %+v", launchOut)
	}
	ssoCode := strings.Split(launchOut.LaunchURL, "sso_code=")[1]

	// 3. Exchange works same-origin even when panel_session cookie is present without X-CSRF-Token.
	exReq := httptest.NewRequest(http.MethodPost, "/api/v1/mail/webmail-sso/exchange", strings.NewReader(`{"code":"`+ssoCode+`"}`))
	exReq.Host = cfg.Hostname
	exReq.Header.Set("Content-Type", "application/json")
	exReq.Header.Set("Cookie", "panel_session="+tenantASess)
	exRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(exRec, exReq)
	if exRec.Code != http.StatusOK {
		t.Fatalf("expected 200 exchanging single-use sso_code, got %d: %s", exRec.Code, exRec.Body.String())
	}
	var exOut struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Email       string `json:"email"`
	}
	_ = json.Unmarshal(exRec.Body.Bytes(), &exOut)
	if !strings.HasPrefix(exOut.AccessToken, "mp_wm_") || exOut.ExpiresIn != 7200 {
		t.Fatalf("unexpected exchange output: %+v", exOut)
	}

	// Replaying the same sso_code MUST fail cleanly with 401.
	replayRec := doReq(http.MethodPost, "/api/v1/mail/webmail-sso/exchange", `{"code":"`+ssoCode+`"}`, "")
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 replaying single-use sso_code, got %d", replayRec.Code)
	}

	// 4. Reverse proxy strips browser cookies, swaps mp_wm_ bearer -> target%impersonator Basic Auth, and preserves POST.
	if unauthJmap := doReq(http.MethodGet, "/jmap/session", "", ""); unauthJmap.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without mp_wm_ bearer on /jmap/session, got %d", unauthJmap.Code)
	}
	wkReq := httptest.NewRequest(http.MethodGet, "/.well-known/jmap", nil)
	wkReq.Header.Set("Authorization", "Bearer "+exOut.AccessToken)
	wkReq.Header.Set("Cookie", "panel_session="+ownerSess)
	wkRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(wkRec, wkReq)
	if wkRec.Code != http.StatusOK {
		t.Fatalf("expected 200 proxying SSO /.well-known/jmap, got %d: %s", wkRec.Code, wkRec.Body.String())
	}
	seenMu.Lock()
	wkPath, wkAuth := capturedPath, capturedAuthHeader
	seenMu.Unlock()
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("sales@example.invalid%admin:super-secret-impersonator"))
	if wkPath != "/.well-known/jmap" || wkAuth != wantBasic {
		t.Fatalf("unexpected /.well-known/jmap proxy: path=%s auth=%q", wkPath, wkAuth)
	}
	jmapReq := httptest.NewRequest(http.MethodPost, "/jmap/", strings.NewReader(`{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}`))
	jmapReq.Header.Set("Authorization", "Bearer "+exOut.AccessToken)
	jmapReq.Header.Set("Cookie", "panel_session="+ownerSess)
	jmapReq.Header.Set("Content-Type", "application/json")
	jmapRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(jmapRec, jmapReq)
	if jmapRec.Code != http.StatusOK {
		t.Fatalf("expected 200 proxying SSO JMAP POST, got %d: %s", jmapRec.Code, jmapRec.Body.String())
	}
	seenMu.Lock()
	gotAuth, gotCookie, gotMethod, gotPath, gotBody := capturedAuthHeader, capturedCookieHeader, capturedMethod, capturedPath, capturedBody
	seenMu.Unlock()
	if gotAuth != wantBasic || gotCookie != "" || gotMethod != http.MethodPost || gotPath != "/jmap/" || !strings.Contains(gotBody, "methodCalls") {
		t.Fatalf("unexpected upstream Stalwart request: auth=%q (want %q), cookie=%q, method=%s path=%s body=%s", gotAuth, wantBasic, gotCookie, gotMethod, gotPath, gotBody)
	}

	// Suspending the mailbox immediately invalidates an active SSO Bearer token.
	fakeDB.mu.Lock()
	mb := fakeDB.mailboxes[activeMbID]
	mb.IsActive = false
	fakeDB.mailboxes[activeMbID] = mb
	fakeDB.mu.Unlock()
	suspReq := httptest.NewRequest(http.MethodGet, "/jmap/session", nil)
	suspReq.Header.Set("Authorization", "Bearer "+exOut.AccessToken)
	suspRec := httptest.NewRecorder()
	srv.handler().ServeHTTP(suspRec, suspReq)
	if suspRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 once target mailbox is suspended, got %d", suspRec.Code)
	}
}

func TestBackupRestoreAndCapsuleRBACContracts(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	tenantID := uuid.New()
	ownerSess := "backup-owner-sess"
	adminSess := "backup-admin-sess"
	tenantSess := "backup-tenant-sess"

	fakeDB := &qaDynamicDB{
		settings: db.SystemSetting{ID: 1, PanelHostname: "panel.example.invalid"},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(ownerSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "owner@example.invalid", UserRole: "owner",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
			crypto.HashSHA256Hex(adminSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "admin@example.invalid", UserRole: "admin",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
			crypto.HashSHA256Hex(tenantSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "tenant@example.invalid", UserRole: "tenant",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
		},
		domains: map[string]db.CreateDomainRow{},
	}

	cfg := config.Load()
	cfg.Hostname = "panel.example.invalid"
	srv := newServer(cfg, &db.Store{Q: db.New(fakeDB)}, box, rpc.NewClient("/nonexistent/agent.sock"), nil, nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = cfg.Hostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sess != "" {
			csrf := "csrf-" + sess
			req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
			if method != http.MethodGet {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated requests must be rejected cleanly with 401.
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodGet, "/api/v1/admin/backups", ""},
		{http.MethodGet, "/api/v1/admin/backups/disk-status", ""},
		{http.MethodPost, "/api/v1/admin/backup-capsules/export", `{"scope":"full"}`},
		{http.MethodGet, "/api/v1/admin/backup-capsules/files/test.mpbak", ""},
	} {
		if rec := doReq(ep.m, ep.p, ep.b, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauthenticated for %s %s, got %d", ep.m, ep.p, rec.Code)
		}
	}

	// 2. Non-owner (admin and tenant) must receive 403 across all backup, restore, verify & capsule routes.
	sampleID := uuid.New().String()
	for _, sess := range []string{adminSess, tenantSess} {
		for _, ep := range []struct{ m, p, b string }{
			{http.MethodGet, "/api/v1/admin/backups", ""},
			{http.MethodGet, "/api/v1/admin/backups/disk-status", ""},
			{http.MethodGet, "/api/v1/admin/backups/" + sampleID + "/snapshots", ""},
			{http.MethodPost, "/api/v1/admin/backups/" + sampleID + "/verify", ""},
			{http.MethodPost, "/api/v1/admin/backups/" + sampleID + "/restore", `{"snapshot_id":"a1b2c3d4","scope":"full"}`},
			{http.MethodPost, "/api/v1/admin/backup-capsules/export", `{"scope":"full"}`},
			{http.MethodPost, "/api/v1/admin/backup-capsules/import", `{"input_path":"/var/backups/manekpanel/a.mpbak","scope":"full"}`},
			{http.MethodGet, "/api/v1/admin/backup-capsules/files/test.mpbak", ""},
			{http.MethodPost, "/api/v1/admin/backup-capsules/import/upload", ""},
		} {
			if rec := doReq(ep.m, ep.p, ep.b, sess); rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for non-owner on %s %s, got %d: %s", ep.m, ep.p, rec.Code, rec.Body.String())
			}
		}
	}

	// 3. Input validation & path-traversal rejection for owner.
	if rec := doReq(http.MethodPost, "/api/v1/admin/backups", `{"name":"t","provider":"local","repository":"/var/backups/manekpanel","repo_password":"strongpass","schedule_cron":"0 2 * * *","retention_days":14,"verify_data_pct":150}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on verify_data_pct>100, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/admin/backups", `{"name":"t","provider":"local","repository":"/var/backups/manekpanel","repo_password":"strongpass","schedule_cron":"0 2 * * *","retention_days":14,"verify_data_pct":2,"exclude_globs":"--flag-inject"}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on flag exclude_globs, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/admin/backup-capsules/import", `{"input_path":"/etc/passwd.mpbak","scope":"full"}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsafe import path, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/admin/backup-capsules/files/..evil.mpbak", "", ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsafe capsule download name, got %d", rec.Code)
	}
}

func TestAutoDNSVerificationHelperPopulatesChecks(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	domID := uuid.New()
	fakeDB := &qaRegressionDB{
		qaDynamicDB: &qaDynamicDB{
			settings: db.SystemSetting{ID: 1, PanelHostname: "panel.example.invalid"},
			domains:  map[string]db.CreateDomainRow{},
		},
		domain: db.GetDomainRow{ID: domID, Name: "nonexistent-auto-dns.invalid"},
	}
	cfg := config.Load()
	cfg.Hostname = "panel.example.invalid"
	srv := newServer(cfg, &db.Store{Q: db.New(fakeDB)}, box, nil, nil, nil)

	_, pubTXT, err := cloudflare.GenerateDKIMKeypair()
	if err != nil {
		t.Fatalf("GenerateDKIMKeypair: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Verify active domain populates DNS check rows (missing MX/SPF/DKIM/DMARC on .invalid).
	saved := srv.verifyAndSaveDomainDNS(ctx, db.GetDomainRow{
		ID:           domID,
		Name:         "nonexistent-auto-dns.invalid",
		DkimSelector: "manekpanel",
		DkimPublic:   pubTXT,
	}, "203.0.113.10")
	if len(saved) < 4 {
		t.Fatalf("expected >=4 DNS check rows recorded for newly verified domain, got %d", len(saved))
	}

	// Soft-deleted domain must be skipped cleanly without writing stale DNS checks.
	deletedAt := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	if skipped := srv.verifyAndSaveDomainDNS(ctx, db.GetDomainRow{
		ID:        domID,
		Name:      "deleted.invalid",
		DeletedAt: deletedAt,
	}, "203.0.113.10"); len(skipped) != 0 {
		t.Fatalf("expected 0 checks for soft-deleted domain, got %d", len(skipped))
	}
}

func TestSystemTelemetryClassification(t *testing.T) {
	dmarcEv := telemetry.RawEvent{Type: "queue.report-queued", QueueName: "report", From: "noreply-dmarc@post.example.invalid"}
	if !isSystemTelemetryEvent(dmarcEv) {
		t.Fatalf("expected DMARC report event to classify as system telemetry")
	}
	if got := systemTelemetrySubject(dmarcEv, dmarcEv.From); got != "DMARC Aggregate Report" {
		t.Fatalf("unexpected DMARC subject: %q", got)
	}

	tlsEv := telemetry.RawEvent{Type: "delivery.connect-error", QueueName: "report", From: "noreply-tls@post.example.invalid"}
	if !isSystemTelemetryEvent(tlsEv) {
		t.Fatalf("expected TLS report retry event to classify as system telemetry")
	}
	if got := systemTelemetrySubject(tlsEv, tlsEv.From); got != "TLS-RPT Compliance Report" {
		t.Fatalf("unexpected TLS subject: %q", got)
	}

	dsnEv := telemetry.RawEvent{Type: "queue.dsn-queued", From: "mailer-daemon@post.example.invalid"}
	if !isSystemTelemetryEvent(dsnEv) || systemTelemetrySubject(dsnEv, dsnEv.From) != "Delivery Status Notice (Bounce)" {
		t.Fatalf("expected DSN bounce event to classify as system telemetry")
	}

	userEv := telemetry.RawEvent{Type: "delivery.delivered", From: "alice@clientdomain.invalid"}
	if isSystemTelemetryEvent(userEv) {
		t.Fatalf("regular user mailbox event must not classify as system telemetry")
	}
}

type retentionTestDB struct {
	mu       sync.Mutex
	settings db.SystemSetting
	sqlLog   []string
}

func (r *retentionTestDB) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	r.mu.Lock()
	r.sqlLog = append(r.sqlLog, sql)
	r.mu.Unlock()
	return pgconn.CommandTag{}, nil
}

func (r *retentionTestDB) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	r.mu.Lock()
	r.sqlLog = append(r.sqlLog, sql)
	r.mu.Unlock()
	return qaEmptyRows{}, nil
}

func (r *retentionTestDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sqlLog = append(r.sqlLog, sql)
	switch {
	case strings.Contains(sql, "name: CountLedgerEntries"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 137
			return nil
		})
	case strings.Contains(sql, "name: CountQuarantineItems"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 12
			return nil
		})
	case strings.Contains(sql, "name: GetLedgerSummaryCounts"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 137
			*(dest[1].(*int64)) = 120
			*(dest[2].(*int64)) = 10
			*(dest[3].(*int64)) = 2
			*(dest[4].(*int64)) = 4
			*(dest[5].(*int64)) = 1
			return nil
		})
	case strings.Contains(sql, "name: UpsertRetentionSettings"):
		r.settings.LedgerRetentionDays = args[0].(int32)
		r.settings.AuditRetentionDays = args[1].(int32)
		r.settings.JobRetentionDays = args[2].(int32)
		r.settings.DomainTrashDays = args[3].(int32)
		return qaFnRow(r.scanSettings)
	case strings.Contains(sql, "name: GetSystemSettings"):
		return qaFnRow(r.scanSettings)
	default:
		return qaFnRow(func(...any) error { return pgx.ErrNoRows })
	}
}

func (r *retentionTestDB) scanSettings(dest ...any) error {
	*(dest[0].(*int32)) = r.settings.ID
	*(dest[1].(*string)) = r.settings.PanelHostname
	*(dest[2].(*string)) = r.settings.PanelAdminEmail
	*(dest[3].(*int32)) = r.settings.LoginMaxAttempts
	*(dest[4].(*int32)) = r.settings.LoginWindowMinutes
	*(dest[5].(*int32)) = r.settings.Fail2banMaxretry
	*(dest[6].(*int32)) = r.settings.Fail2banFindtimeMinutes
	*(dest[7].(*int32)) = r.settings.Fail2banBantimeMinutes
	*(dest[8].(*bool)) = r.settings.SpamEnabled
	*(dest[9].(*float64)) = r.settings.SpamThreshold
	*(dest[10].(*float64)) = r.settings.RejectThreshold
	*(dest[11].(*float64)) = r.settings.DiscardThreshold
	*(dest[12].(*bool)) = r.settings.SpamTrustContacts
	*(dest[13].(*bool)) = r.settings.SpamTrustReplies
	*(dest[14].(*int32)) = r.settings.LedgerRetentionDays
	*(dest[15].(*int32)) = r.settings.AuditRetentionDays
	*(dest[16].(*int32)) = r.settings.JobRetentionDays
	*(dest[17].(*int32)) = r.settings.DomainTrashDays
	*(dest[18].(*time.Time)) = r.settings.UpdatedAt
	*(dest[19].(*string)) = r.settings.OutboundIpMode
	*(dest[20].(*bool)) = r.settings.Ipv4OnlyActive
	*(dest[21].(*string)) = r.settings.PanelBrandName
	*(dest[22].(*string)) = r.settings.DefaultDkimSelector
	*(dest[23].(*string)) = r.settings.BrandFaviconSvg
	*(dest[24].(*string)) = r.settings.BrandLogoLightSvg
	*(dest[25].(*string)) = r.settings.BrandLogoDarkSvg
	*(dest[26].(*string)) = r.settings.PanelBasePath
	*(dest[27].(*string)) = r.settings.WebmailBasePath
	*(dest[28].(*string)) = r.settings.LandingBadge
	*(dest[29].(*string)) = r.settings.LandingHeadline
	*(dest[30].(*string)) = r.settings.LandingSubheadline
	*(dest[31].(*string)) = r.settings.LandingCtaLabel
	*(dest[32].(*pgtype.UUID)) = r.settings.SystemMailRelayProfileID
	return nil
}

func TestLedgerPaginationAndZeroRetention(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	mockDB := &retentionTestDB{
		settings: db.SystemSetting{
			ID:                  1,
			LedgerRetentionDays: 0,
			AuditRetentionDays:  0,
			JobRetentionDays:    0,
			DomainTrashDays:     0,
			OutboundIpMode:      "auto",
			PanelBrandName:      "ManekPanel",
			DefaultDkimSelector: "manekpanel",
			PanelBasePath:       "/manekpanel",
			WebmailBasePath:     "/mail",
		},
	}
	sessions := &qaDynamicDB{
		settings: mockDB.settings,
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex("owner-tok"): {
				ID:        uuid.New(),
				UserID:    uuid.New(),
				TokenHash: crypto.HashSHA256Hex("owner-tok"),
				UserEmail: "owner@example.com",
				UserRole:  "owner",
				ExpiresAt: time.Now().Add(time.Hour),
			},
		},
		domains: map[string]db.CreateDomainRow{},
	}

	cfg := config.Load()
	cfg.Hostname = "panel.example.test"
	cfg.AllowDevDefaults = true

	// 1. Scheduled maintenance with all 0s must NOT run any PruneOldLedger / Audit / Jobs / Trash queries.
	srv := newServer(cfg, &db.Store{Q: db.New(mockDB)}, box, nil, nil, nil)
	srv.runScheduledMaintenance(context.Background())

	joinedZero := strings.Join(mockDB.sqlLog, "\n")
	for _, forbidden := range []string{
		"PruneOldLedger",
		"PruneOldAuditLogs",
		"PruneOldBackgroundJobs",
		"PruneOldBackupRuns",
		"ListExpiredTrashedDomains",
		"ListExpiredQuarantineItems",
	} {
		if strings.Contains(joinedZero, forbidden) {
			t.Fatalf("expected 0-day retention to skip %s, but SQL was executed", forbidden)
		}
	}

	// 2. Enabling only LedgerRetentionDays=45 prunes ledger while still skipping audit/jobs/trash.
	mockDB.sqlLog = nil
	mockDB.settings.LedgerRetentionDays = 45
	srv.runScheduledMaintenance(context.Background())
	joined45 := strings.Join(mockDB.sqlLog, "\n")
	if !strings.Contains(joined45, "PruneOldLedger") {
		t.Fatalf("expected LedgerRetentionDays=45 to invoke PruneOldLedger")
	}
	if strings.Contains(joined45, "PruneOldAuditLogs") || strings.Contains(joined45, "ListExpiredTrashedDomains") {
		t.Fatalf("expected 0-day audit/trash to remain skipped when only ledger=45")
	}

	// 3. Test PUT /api/v1/admin/retention-settings accepts 0 and rejects negative, and GET /mail/ledger returns total/limit/offset.
	srvAPI := newServer(cfg, &db.Store{Q: db.New(&combinedLedgerRetentionDB{retentionTestDB: mockDB, sessions: sessions.sessions})}, box, nil, nil, nil)

	reqZero := httptest.NewRequest(http.MethodPut, "/api/v1/admin/retention-settings", strings.NewReader(`{"ledger_retention_days":0,"audit_retention_days":0,"job_retention_days":0,"domain_trash_days":0}`))
	reqZero.Host = cfg.Hostname
	reqZero.Header.Set("Content-Type", "application/json")
	reqZero.Header.Set("Cookie", "panel_session=owner-tok; panel_csrf=csrf1")
	reqZero.Header.Set("X-CSRF-Token", "csrf1")
	recZero := httptest.NewRecorder()
	srvAPI.handler().ServeHTTP(recZero, reqZero)
	if recZero.Code != http.StatusOK || !strings.Contains(recZero.Body.String(), `"ledger_retention_days":0`) {
		t.Fatalf("expected retention=0 update 200 OK, got %d: %s", recZero.Code, recZero.Body.String())
	}

	reqNeg := httptest.NewRequest(http.MethodPut, "/api/v1/admin/retention-settings", strings.NewReader(`{"ledger_retention_days":-1,"audit_retention_days":0,"job_retention_days":0,"domain_trash_days":0}`))
	reqNeg.Host = cfg.Hostname
	reqNeg.Header.Set("Content-Type", "application/json")
	reqNeg.Header.Set("Cookie", "panel_session=owner-tok; panel_csrf=csrf1")
	reqNeg.Header.Set("X-CSRF-Token", "csrf1")
	recNeg := httptest.NewRecorder()
	srvAPI.handler().ServeHTTP(recNeg, reqNeg)
	if recNeg.Code == http.StatusOK {
		t.Fatalf("expected negative retention_days to be rejected, got 200")
	}

	reqPage := httptest.NewRequest(http.MethodGet, "/api/v1/mail/ledger?limit=25&offset=50&domain=acme.test&route=direct&from=2026-12-17T00:00:00Z&to=2026-12-24T23:59:59Z", nil)
	reqPage.Host = cfg.Hostname
	reqPage.Header.Set("Cookie", "panel_session=owner-tok")
	recPage := httptest.NewRecorder()
	srvAPI.handler().ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/mail/ledger 200, got %d: %s", recPage.Code, recPage.Body.String())
	}
	bodyStr := recPage.Body.String()
	if !strings.Contains(bodyStr, `"total":137`) || !strings.Contains(bodyStr, `"limit":25`) || !strings.Contains(bodyStr, `"offset":50`) || !strings.Contains(bodyStr, `"delivered":120`) {
		t.Fatalf("expected paginated response with total=137, limit=25, offset=50, summary, got: %s", bodyStr)
	}

	reqQ := httptest.NewRequest(http.MethodGet, "/api/v1/mail/quarantine?status=pending&direction=inbound&limit=25&offset=0", nil)
	reqQ.Host = cfg.Hostname
	reqQ.Header.Set("Cookie", "panel_session=owner-tok")
	recQ := httptest.NewRecorder()
	srvAPI.handler().ServeHTTP(recQ, reqQ)
	if recQ.Code != http.StatusOK || !strings.Contains(recQ.Body.String(), `"total":12`) || !strings.Contains(recQ.Body.String(), `"limit":25`) {
		t.Fatalf("expected paginated quarantine response with total=12, limit=25, got %d: %s", recQ.Code, recQ.Body.String())
	}
}

type combinedLedgerRetentionDB struct {
	*retentionTestDB
	sessions map[string]db.GetSessionByTokenHashRow
}

func (c *combinedLedgerRetentionDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "FROM sessions s") {
		tokHash := args[0].(string)
		sess, ok := c.sessions[tokHash]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = sess.ID
			*(dest[1].(*uuid.UUID)) = sess.UserID
			*(dest[2].(*string)) = sess.TokenHash
			*(dest[3].(*string)) = sess.IpAddr
			*(dest[4].(*string)) = sess.UserAgent
			*(dest[5].(*time.Time)) = sess.ExpiresAt
			*(dest[6].(*time.Time)) = sess.CreatedAt
			*(dest[7].(*string)) = sess.UserEmail
			*(dest[8].(*string)) = sess.UserRole
			*(dest[9].(*bool)) = sess.TotpEnabled
			*(dest[10].(*pgtype.UUID)) = sess.UserTenantID
			*(dest[11].(*string)) = sess.UserDisplayName
			*(dest[12].(*string)) = sess.UserDefaultLandingTab
			*(dest[13].(*string)) = sess.UserUiDensity
			return nil
		})
	}
	return c.retentionTestDB.QueryRow(ctx, sql, args...)
}

func TestInboundSpamIngestTelemetryMapping(t *testing.T) {
	if st, ss, rs, reason := mapTelemetryEvent(telemetry.RawEvent{Type: "message-ingest.ham"}, "direct", false); st != "local_ingest" || ss != "delivered" || rs != "delivered" || reason == "" {
		t.Fatalf("expected message-ingest.ham -> local_ingest delivered, got stage=%q status=%q rcpt=%q reason=%q", st, ss, rs, reason)
	}
	if st, ss, rs, reason := mapTelemetryEvent(telemetry.RawEvent{Type: "message-ingest.spam"}, "direct", false); st != "local_ingest" || ss != "delivered" || rs != "delivered" || reason == "" {
		t.Fatalf("expected message-ingest.spam -> local_ingest delivered, got stage=%q status=%q rcpt=%q reason=%q", st, ss, rs, reason)
	}
	if st, ss, rs, reason := mapTelemetryEvent(telemetry.RawEvent{Type: "message-ingest.duplicate"}, "direct", false); st != "local_ingest" || ss != "delivered" || rs != "delivered" || !strings.Contains(reason, "Duplicate") {
		t.Fatalf("expected message-ingest.duplicate -> local_ingest delivered duplicate, got stage=%q status=%q rcpt=%q reason=%q", st, ss, rs, reason)
	}
	if st, ss, rs, reason := mapTelemetryEvent(telemetry.RawEvent{Type: "message-ingest.error"}, "direct", false); st != "local_ingest" || ss != "bounced" || rs != "bounced" || reason == "" {
		t.Fatalf("expected message-ingest.error -> local_ingest bounced, got stage=%q status=%q rcpt=%q reason=%q", st, ss, rs, reason)
	}
}

type systemRelayTestDB struct {
	*retentionTestDB
	relayID           uuid.UUID
	settingsWithRelay bool
}

func (d *systemRelayTestDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "FROM system_settings WHERE id = 1"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int32)) = 1
			*(dest[1].(*string)) = "post.example.test"
			*(dest[2].(*string)) = "admin@example.test"
			if d.settingsWithRelay {
				*(dest[len(dest)-1].(*pgtype.UUID)) = db.ToPgUUID(&d.relayID)
			}
			return nil
		})
	case strings.Contains(sql, "name: GetRelayProfile :one"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = d.relayID
			*(dest[2].(*string)) = "server mails brevo"
			*(dest[3].(*string)) = "brevo"
			*(dest[4].(*string)) = "smtp-relay.brevo.com"
			*(dest[5].(*int32)) = 587
			*(dest[6].(*string)) = "user"
			*(dest[9].(*string)) = "starttls"
			*(dest[11].(*bool)) = true // is_active
			return nil
		})
	default:
		return qaFnRow(func(...any) error { return pgx.ErrNoRows })
	}
}

func TestSystemTelemetryResolvesConfiguredSystemRelay(t *testing.T) {
	relayID := uuid.New()
	mockDB := &systemRelayTestDB{
		retentionTestDB:   &retentionTestDB{},
		relayID:           relayID,
		settingsWithRelay: true,
	}
	srv := &server{
		cfg:   config.Config{Hostname: "post.example.test"},
		store: &db.Store{Q: db.New(mockDB)},
	}
	route, pid := srv.systemMailRoute(context.Background())
	if route != "brevo:server mails brevo" || !pid.Valid || uuid.UUID(pid.Bytes) != relayID {
		t.Fatalf("expected active system relay route, got route=%q pid=%+v", route, pid)
	}

	mockDB.settingsWithRelay = false
	routeFallback, pidFallback := srv.systemMailRoute(context.Background())
	if routeFallback != "direct" || pidFallback.Valid {
		t.Fatalf("expected fallback direct when no system relay set, got route=%q pid=%+v", routeFallback, pidFallback)
	}
}

type migrationReinspectTestDB struct {
	*retentionTestDB
	runID     uuid.UUID
	dom       db.MigrationDomain
	mailboxes map[string]db.MigrationMailbox
}

func (d *migrationReinspectTestDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.Contains(sql, "name: UpdateMigrationDomainScanned :exec"):
		d.dom.Scanned = true
		d.dom.MailboxCount = args[5].(int32)
		d.dom.AliasCount = args[6].(int32)
	case strings.Contains(sql, "name: DeleteRemovedMigrationMailboxesByDomain :exec"):
		domID := args[0].(uuid.UUID)
		kept := args[1].([]string)
		if kept == nil {
			return pgconn.CommandTag{}, fmt.Errorf("kept_emails must be non-nil slice so PostgreSQL prunes empty lists cleanly")
		}
		keepSet := make(map[string]bool, len(kept))
		for _, e := range kept {
			keepSet[e] = true
		}
		for email, mb := range d.mailboxes {
			if mb.MigrationDomainID == domID && !keepSet[email] {
				delete(d.mailboxes, email)
			}
		}
	}
	return pgconn.CommandTag{}, nil
}

func (d *migrationReinspectTestDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "name: UpsertMigrationMailboxScan :one") {
		email := args[2].(string)
		mb := db.MigrationMailbox{
			ID:                uuid.New(),
			RunID:             d.runID,
			MigrationDomainID: args[1].(uuid.UUID),
			Email:             email,
			LocalPart:         args[3].(string),
			DomainName:        args[4].(string),
			SourceMsgCount:    args[18].(int32),
			SourceSizeBytes:   args[19].(int64),
			Selected:          args[9].(bool),
			Status:            "pending",
		}
		if prev, ok := d.mailboxes[email]; ok {
			mb.ID = prev.ID
		}
		d.mailboxes[email] = mb
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = mb.ID
			*(dest[1].(*uuid.UUID)) = mb.RunID
			*(dest[2].(*uuid.UUID)) = mb.MigrationDomainID
			*(dest[3].(*string)) = mb.Email
			*(dest[31].(*string)) = mb.Status
			return nil
		})
	}
	return qaFnRow(func(...any) error { return pgx.ErrNoRows })
}

func TestMigrationReinspectPrunesRemovedMailboxes(t *testing.T) {
	runID := uuid.New()
	domID := uuid.New()
	mockDB := &migrationReinspectTestDB{
		retentionTestDB: &retentionTestDB{},
		runID:           runID,
		dom: db.MigrationDomain{
			ID:           domID,
			RunID:        runID,
			DomainName:   "asthaassociates.in",
			Selected:     true,
			OutboundMode:   "direct",
			DkimSelector:   "manekpanel",
			DkimPublic:     "v=DKIM1; k=rsa; p=dummy",
			DkimPrivateEnc: []byte("dummy-present"),
		},
		mailboxes: map[string]db.MigrationMailbox{},
	}
	srv := &server{store: &db.Store{Q: db.New(mockDB)}}

	// Initial inspect discovers 3 mailboxes.
	srv.persistScannedMigrationDomain(context.Background(), runID, &mockDB.dom, cpanel.DiscoveredDomain{
		DomainName: "asthaassociates.in",
		Mailboxes: []cpanel.DiscoveredMailbox{
			{Email: "admin@asthaassociates.in", LocalPart: "admin", DomainName: "asthaassociates.in", SourceMsgs: 100, SourceBytes: 1024},
			{Email: "ass10@asthaassociates.in", LocalPart: "ass10", DomainName: "asthaassociates.in", SourceMsgs: 27, SourceBytes: 2048},
			{Email: "ass11@asthaassociates.in", LocalPart: "ass11", DomainName: "asthaassociates.in", SourceMsgs: 8, SourceBytes: 512},
		},
	}, true)
	if len(mockDB.mailboxes) != 3 || mockDB.dom.MailboxCount != 3 {
		t.Fatalf("expected 3 mailboxes after initial inspect, got len=%d count=%d", len(mockDB.mailboxes), mockDB.dom.MailboxCount)
	}

	// Re-inspect after ass10 & ass11 were deleted on cPanel must prune removed rows immediately.
	srv.persistScannedMigrationDomain(context.Background(), runID, &mockDB.dom, cpanel.DiscoveredDomain{
		DomainName: "asthaassociates.in",
		Mailboxes: []cpanel.DiscoveredMailbox{
			{Email: "admin@asthaassociates.in", LocalPart: "admin", DomainName: "asthaassociates.in", SourceMsgs: 102, SourceBytes: 1100},
		},
	}, true)
	if len(mockDB.mailboxes) != 1 || mockDB.dom.MailboxCount != 1 {
		t.Fatalf("expected 1 mailbox after pruning removed accounts, got len=%d count=%d (%v)", len(mockDB.mailboxes), mockDB.dom.MailboxCount, mockDB.mailboxes)
	}
	if _, ok := mockDB.mailboxes["admin@asthaassociates.in"]; !ok {
		t.Fatalf("expected remaining mailbox admin@asthaassociates.in to be retained")
	}

	// Cancelled inspect context must never prune existing rows.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.persistScannedMigrationDomain(cancelCtx, runID, &mockDB.dom, cpanel.DiscoveredDomain{
		DomainName: "asthaassociates.in",
	}, true)
	if len(mockDB.mailboxes) != 1 {
		t.Fatalf("expected cancelled inspect to leave 1 mailbox untouched, got %d", len(mockDB.mailboxes))
	}

	// Re-inspect returning 0 mailboxes must still send a non-nil slice and prune the last account cleanly.
	srv.persistScannedMigrationDomain(context.Background(), runID, &mockDB.dom, cpanel.DiscoveredDomain{
		DomainName: "asthaassociates.in",
	}, true)
	if len(mockDB.mailboxes) != 0 || mockDB.dom.MailboxCount != 0 {
		t.Fatalf("expected 0 mailboxes after re-inspecting empty domain, got len=%d count=%d", len(mockDB.mailboxes), mockDB.dom.MailboxCount)
	}
}

func TestHostSecurityRBACAndAntiLockoutContracts(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	tenantID := uuid.New()
	ownerSess := "hostsec-owner"
	adminSess := "hostsec-admin"
	tenantSess := "hostsec-tenant"

	fakeDB := &qaDynamicDB{
		settings: db.SystemSetting{
			ID:                     1,
			PanelHostname:          "post.example.invalid",
			LoginMaxAttempts:       10,
			LoginWindowMinutes:     5,
			Fail2banMaxretry:       5,
			Fail2banFindtimeMinutes: 10,
			Fail2banBantimeMinutes: 60,
		},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(ownerSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "owner@example.invalid", UserRole: "owner",
				UserTenantID: db.ToPgUUID(&tenantID), TotpEnabled: true,
			},
			crypto.HashSHA256Hex(adminSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "admin@example.invalid", UserRole: "admin",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
			crypto.HashSHA256Hex(tenantSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "tenant@example.invalid", UserRole: "tenant",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
		},
		domains: map[string]db.CreateDomainRow{},
	}

	// Stateful in-memory Unix-socket agent simulating live host OS SSH + keys + sysctl.
	var mu sync.Mutex
	authKeysContent := ""
	hostState := rpc.HostSecurityStatusResult{
		SSHDActive:          true,
		SSHDUnit:            "ssh",
		SSHDConfigValid:     true,
		ManagedDropInActive: true,
		SSHDirPermOK:        true,
		AuthKeysPermOK:      true,
		AuthorizedKeysPath:  "/root/.ssh/authorized_keys",
		Fail2banSSHDActive:  true,
		SSH: host.SSHPolicy{
			Port:                   22,
			PasswordAuthentication: true,
			PubkeyAuthentication:   true,
			PermitRootLogin:        "prohibit-password",
			MaxAuthTries:           6,
			LoginGraceTimeSec:      120,
			AllowTcpForwarding:     true,
		},
	}

	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix sock: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				var req rpc.Request
				if jErr := json.Unmarshal(sc.Bytes(), &req); jErr != nil {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				resp := rpc.Response{ID: req.ID}
				snapshot := func() rpc.HostSecurityStatusResult {
					keys, _ := host.ParseAuthorizedKeysFile(authKeysContent)
					cp := hostState
					cp.AuthorizedKeys = keys
					cp.ActiveFirewallSSHPort = cp.SSH.Port
					return cp
				}
				switch req.Method {
				case "GetHostSecurityStatus":
					b, _ := json.Marshal(snapshot())
					resp.Result = b
				case "ApplySSHPolicy":
					var p rpc.ApplySSHPolicyParams
					_ = json.Unmarshal(req.Params, &p)
					keys, _ := host.ParseAuthorizedKeysFile(authKeysContent)
					if vErr := host.ValidateSSHPolicy(p.Policy, len(keys)); vErr != nil {
						resp.Error = vErr.Error()
					} else {
						hostState.SSH = p.Policy
						b, _ := json.Marshal(snapshot())
						resp.Result = b
					}
				case "GenerateSSHKey":
					var p rpc.GenerateSSHKeyParams
					_ = json.Unmarshal(req.Params, &p)
					line, pemTxt, info, gErr := host.GenerateEd25519Keypair(p.Comment)
					if gErr != nil {
						resp.Error = gErr.Error()
					} else {
						updated, added, aErr := host.AddAuthorizedKey(authKeysContent, line, info.Comment)
						if aErr != nil {
							resp.Error = aErr.Error()
						} else {
							authKeysContent = updated
							st := snapshot()
							b, _ := json.Marshal(rpc.SSHKeyGenerateResult{Status: &st, Key: added, PrivateKeyPEM: pemTxt})
							resp.Result = b
						}
					}
				case "AddSSHKey":
					var p rpc.AddSSHKeyParams
					_ = json.Unmarshal(req.Params, &p)
					updated, added, aErr := host.AddAuthorizedKey(authKeysContent, p.PublicKey, p.Comment)
					if aErr != nil {
						resp.Error = aErr.Error()
					} else {
						authKeysContent = updated
						st := snapshot()
						b, _ := json.Marshal(rpc.SSHKeyManageResult{Status: &st, Key: added})
						resp.Result = b
					}
				case "RemoveSSHKey":
					var p rpc.RemoveSSHKeyParams
					_ = json.Unmarshal(req.Params, &p)
					updated, _, _, rErr := host.RemoveAuthorizedKey(authKeysContent, p.Fingerprint, hostState.SSH.PasswordAuthentication)
					if rErr != nil {
						resp.Error = rErr.Error()
					} else {
						authKeysContent = updated
						st := snapshot()
						b, _ := json.Marshal(rpc.SSHKeyManageResult{Status: &st})
						resp.Result = b
					}
				case "ApplySysctlHardening":
					var p rpc.SysctlHardeningParams
					_ = json.Unmarshal(req.Params, &p)
					hostState.Sysctl = p.Sysctl
					b, _ := json.Marshal(snapshot())
					resp.Result = b
				case "ApplyFirewall":
					resp.Result = json.RawMessage(`{}`)
				default:
					resp.Error = "unknown method " + req.Method
				}
				out, _ := json.Marshal(resp)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	cfg := config.Load()
	cfg.Hostname = "post.example.invalid"
	srv := newServer(cfg, &db.Store{Q: db.New(fakeDB)}, box, rpc.NewClient(sockPath), nil, nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = cfg.Hostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sess != "" {
			csrf := "csrf-" + sess
			req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
			if method != http.MethodGet {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin can view read-only posture (can_manage=false), tenant blocked (403).
	if rec := doReq(http.MethodGet, "/api/v1/admin/host-security", "", tenantSess); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tenant GET host-security, got %d", rec.Code)
	}
	adminGet := doReq(http.MethodGet, "/api/v1/admin/host-security", "", adminSess)
	if adminGet.Code != http.StatusOK || strings.Contains(adminGet.Body.String(), `"can_manage":true`) {
		t.Fatalf("expected read-only 200 for admin GET host-security, got %d: %s", adminGet.Code, adminGet.Body.String())
	}

	// 2. Non-owners (admin & tenant) must get 403 on ALL mutating host-security endpoints.
	for _, sess := range []string{adminSess, tenantSess} {
		for _, ep := range []struct{ m, p, b string }{
			{http.MethodPut, "/api/v1/admin/host-security/ssh", `{"port":22,"password_authentication":true,"pubkey_authentication":true,"permit_root_login":"prohibit-password","max_auth_tries":3,"login_grace_time_sec":30,"x11_forwarding":false,"allow_tcp_forwarding":true}`},
			{http.MethodPost, "/api/v1/admin/host-security/ssh-keys", `{"public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataShouldFailOrRBAC first"}`},
			{http.MethodPost, "/api/v1/admin/host-security/ssh-keys/generate", `{"comment":"laptop"}`},
			{http.MethodPost, "/api/v1/admin/host-security/ssh-keys/revoke", `{"fingerprint":"SHA256:dummy"}`},
			{http.MethodPut, "/api/v1/admin/host-security/sysctl", `{"syncookies":true,"disable_redirects":true,"reverse_path_filter":true,"restrict_kernel_logs":true}`},
		} {
			if rec := doReq(ep.m, ep.p, ep.b, sess); rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for non-owner %s on %s %s, got %d: %s", sess, ep.m, ep.p, rec.Code, rec.Body.String())
			}
		}
	}

	// 3. Anti-lockout: owner cannot turn OFF SSH password auth when 0 keys are installed.
	if rec := doReq(http.MethodPut, "/api/v1/admin/host-security/ssh", `{"port":22,"password_authentication":false,"pubkey_authentication":true,"permit_root_login":"prohibit-password","max_auth_tries":3,"login_grace_time_sec":30,"x11_forwarding":false,"allow_tcp_forwarding":true}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 anti-lockout when disabling password auth with 0 keys, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Reject reserved port collision (443) and private key accidental upload.
	if rec := doReq(http.MethodPut, "/api/v1/admin/host-security/ssh", `{"port":443,"password_authentication":true,"pubkey_authentication":true,"permit_root_login":"prohibit-password","max_auth_tries":3,"login_grace_time_sec":30,"x11_forwarding":false,"allow_tcp_forwarding":true}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when setting SSH port 443, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/admin/host-security/ssh-keys", `{"public_key":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}`, ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when pasting PRIVATE key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Generate Ed25519 keypair, lock SSH password auth, verify last-key anti-lockout, and apply sysctl hardening.
	genRec := doReq(http.MethodPost, "/api/v1/admin/host-security/ssh-keys/generate", `{"comment":"ceo-laptop"}`, ownerSess)
	if genRec.Code != http.StatusOK {
		t.Fatalf("expected 200 generating keypair, got %d: %s", genRec.Code, genRec.Body.String())
	}
	var genDTO SSHKeyGeneratedDTO
	if err := json.Unmarshal(genRec.Body.Bytes(), &genDTO); err != nil {
		t.Fatalf("decode generate resp: %v", err)
	}
	if !strings.Contains(genDTO.PrivateKeyPEM, "BEGIN OPENSSH PRIVATE KEY") || genDTO.Key.Fingerprint == "" {
		t.Fatalf("unexpected generated DTO: %+v", genDTO)
	}

	lockRec := doReq(http.MethodPut, "/api/v1/admin/host-security/ssh", `{"port":2222,"password_authentication":false,"pubkey_authentication":true,"permit_root_login":"prohibit-password","max_auth_tries":3,"login_grace_time_sec":30,"x11_forwarding":false,"allow_tcp_forwarding":true}`, ownerSess)
	if lockRec.Code != http.StatusOK {
		t.Fatalf("expected 200 locking SSH password auth with key installed, got %d: %s", lockRec.Code, lockRec.Body.String())
	}

	revBody, _ := json.Marshal(map[string]string{"fingerprint": genDTO.Key.Fingerprint})
	if rec := doReq(http.MethodPost, "/api/v1/admin/host-security/ssh-keys/revoke", string(revBody), ownerSess); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing to delete last key while password auth is OFF, got %d: %s", rec.Code, rec.Body.String())
	}

	sysRec := doReq(http.MethodPut, "/api/v1/admin/host-security/sysctl", `{"syncookies":true,"disable_redirects":true,"reverse_path_filter":true,"restrict_kernel_logs":true}`, ownerSess)
	if sysRec.Code != http.StatusOK {
		t.Fatalf("expected 200 applying sysctl hardening, got %d: %s", sysRec.Code, sysRec.Body.String())
	}
	var finalDTO HostSecurityStateDTO
	if err := json.Unmarshal(sysRec.Body.Bytes(), &finalDTO); err != nil {
		t.Fatalf("decode sysctl resp: %v", err)
	}
	if finalDTO.SecurityScore != 100 || finalDTO.Host == nil || finalDTO.Host.SSH.Port != 2222 || finalDTO.Host.SSH.PasswordAuthentication {
		t.Fatalf("expected 100%% hardened state on port 2222, got score=%d host=%+v", finalDTO.SecurityScore, finalDTO.Host)
	}
}

func TestHostnameReservationAndSubdomainIsolation(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	tenantID := uuid.New()
	ownerSess := "hostiso-owner"
	fakeDB := &qaDynamicDB{
		settings: db.SystemSetting{
			ID:            1,
			PanelHostname: "post.idevelop.pro",
		},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(ownerSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "owner@idevelop.pro", UserRole: "owner",
				UserTenantID: db.ToPgUUID(&tenantID),
			},
		},
		domains: map[string]db.CreateDomainRow{},
	}

	cfg := config.Load()
	cfg.Hostname = "post.idevelop.pro"
	srv := newServer(cfg, &db.Store{Q: db.New(fakeDB)}, box, nil, nil, nil)

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = cfg.Hostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		csrf := "csrf-" + ownerSess
		req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", ownerSess, csrf))
		if method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Adding the server's primary hostname as a mail domain or website (or alias) must be rejected.
	if rec := doReq(http.MethodPost, "/api/v1/mail/domains", `{"name":"post.idevelop.pro","mail_routing":"local"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when adding server hostname as mail domain, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/hosting/websites", `{"domain":"post.idevelop.pro","runtime_type":"static"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when adding server hostname as website, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/hosting/websites", `{"domain":"blogs.idevelop.pro","aliases":["post.idevelop.pro"],"runtime_type":"static"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when alias matches server hostname, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Parent domain (idevelop.pro) and sibling subdomain (blogs.idevelop.pro) are both allowed.
	if rec := doReq(http.MethodPost, "/api/v1/mail/domains", `{"name":"idevelop.pro","mail_routing":"local"}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 adding parent domain idevelop.pro, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/mail/domains", `{"name":"blogs.idevelop.pro","mail_routing":"local"}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 adding subdomain blogs.idevelop.pro, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Longest-match domain linking prefers shop.idevelop.pro over idevelop.pro regardless of alphabetical order.
	idRoot := uuid.New()
	idBlogs := uuid.New()
	idShop := uuid.New()
	doms := []db.ListDomainsRow{
		{ID: idBlogs, Name: "blogs.idevelop.pro"},
		{ID: idRoot, Name: "idevelop.pro"},
		{ID: idShop, Name: "shop.idevelop.pro"},
	}
	if got := matchLongestDomainID(doms, "shop.idevelop.pro"); !got.Valid || uuid.UUID(got.Bytes) != idShop {
		t.Fatalf("expected shop.idevelop.pro to match idShop, got %v", got)
	}
	if got := matchLongestDomainID(doms, "cdn.shop.idevelop.pro"); !got.Valid || uuid.UUID(got.Bytes) != idShop {
		t.Fatalf("expected cdn.shop.idevelop.pro to match idShop, got %v", got)
	}
	if got := matchLongestDomainID(doms, "api.idevelop.pro"); !got.Valid || uuid.UUID(got.Bytes) != idRoot {
		t.Fatalf("expected api.idevelop.pro to fall back to idevelop.pro, got %v", got)
	}
	if got := matchLongestDomainID(doms, "myidevelop.pro"); got.Valid {
		t.Fatalf("expected unrelated myidevelop.pro not to match, got %v", got)
	}

	// 4. SQL query contracts guarantee sibling/other-domain isolation (no unguarded wildcard sweeps).
	hostingSQL, err := os.ReadFile(filepath.Join("..", "..", "internal", "db", "queries", "hosting.sql"))
	if err != nil {
		t.Fatalf("read hosting.sql: %v", err)
	}
	hs := string(hostingSQL)
	if strings.Contains(hs, "LIKE '%.'") || strings.Contains(hs, "LIKE '/var/www/%.'") {
		t.Fatalf("hosting.sql must not use unguarded LIKE subdomain wildcards")
	}
	if !strings.Contains(hs, "domain_id IS NULL") || !strings.Contains(hs, "other.id IS DISTINCT FROM $1") {
		t.Fatalf("hosting.sql must enforce domain_id IS NULL and specific-domain exclusion")
	}

	ledgerSQL, err := os.ReadFile(filepath.Join("..", "..", "internal", "db", "queries", "ledger.sql"))
	if err != nil {
		t.Fatalf("read ledger.sql: %v", err)
	}
	ls := string(ledgerSQL)
	if strings.Contains(ls, "LIKE '%@'") {
		t.Fatalf("ledger.sql must use exact @domain extraction rather than LIKE '%%@'")
	}
	if !strings.Contains(ls, "l.domain_id IS NULL") {
		t.Fatalf("ledger.sql quarantine/ledger match must scope name fallback to unlinked domain_id IS NULL rows")
	}
}

type growingPaginationTestDB struct {
	*qaDynamicDB
	lastArgs map[string][]any
}

func (g *growingPaginationTestDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	g.mu.Lock()
	if g.lastArgs == nil {
		g.lastArgs = map[string][]any{}
	}
	switch {
	case strings.Contains(sql, "name: ListAuditLogs"):
		g.lastArgs["ListAuditLogs"] = append([]any(nil), args...)
	case strings.Contains(sql, "name: ListUserAuditLogs"):
		g.lastArgs["ListUserAuditLogs"] = append([]any(nil), args...)
	case strings.Contains(sql, "name: ListBackgroundJobs"):
		g.lastArgs["ListBackgroundJobs"] = append([]any(nil), args...)
	case strings.Contains(sql, "name: ListBackupRuns"):
		g.lastArgs["ListBackupRuns"] = append([]any(nil), args...)
	case strings.Contains(sql, "name: ListRecentRelayWebhookEvents"):
		g.lastArgs["ListRecentRelayWebhookEvents"] = append([]any(nil), args...)
	}
	g.mu.Unlock()
	return g.qaDynamicDB.Query(ctx, sql, args...)
}

func (g *growingPaginationTestDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "name: CountAuditLogs"):
		return qaFnRow(func(dest ...any) error { *(dest[0].(*int64)) = 184; return nil })
	case strings.Contains(sql, "name: CountUserAuditLogs"):
		return qaFnRow(func(dest ...any) error { *(dest[0].(*int64)) = 42; return nil })
	case strings.Contains(sql, "name: CountBackgroundJobs"):
		return qaFnRow(func(dest ...any) error { *(dest[0].(*int64)) = 63; return nil })
	case strings.Contains(sql, "name: CountBackupRuns"):
		return qaFnRow(func(dest ...any) error { *(dest[0].(*int64)) = 91; return nil })
	case strings.Contains(sql, "name: CountRecentRelayWebhookEvents"):
		return qaFnRow(func(dest ...any) error { *(dest[0].(*int64)) = 215; return nil })
	}
	return g.qaDynamicDB.QueryRow(ctx, sql, args...)
}

func TestGrowingTablesPaginationContracts(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	tenantID := uuid.New()
	ownerSess := "pg-owner-sess"
	mockDB := &growingPaginationTestDB{
		qaDynamicDB: &qaDynamicDB{
			settings: db.SystemSetting{ID: 1, PanelHostname: "panel.example.invalid"},
			sessions: map[string]db.GetSessionByTokenHashRow{
				crypto.HashSHA256Hex(ownerSess): {
					ID: uuid.New(), UserID: uuid.New(), UserEmail: "owner@example.invalid", UserRole: "owner",
					UserTenantID: db.ToPgUUID(&tenantID),
				},
			},
			domains: map[string]db.CreateDomainRow{},
		},
	}

	cfg := config.Load()
	cfg.Hostname = "panel.example.invalid"
	srv := newServer(cfg, &db.Store{Q: db.New(mockDB)}, box, nil, nil, nil)

	doGet := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = cfg.Hostname
		req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=csrf-%s", ownerSess, ownerSess))
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		path   string
		expect []string
	}{
		{"/api/v1/admin/audit?limit=25&offset=50", []string{`"total":184`, `"limit":25`, `"offset":50`}},
		{"/api/v1/admin/audit?limit=9999&offset=-5", []string{`"total":184`, `"limit":200`, `"offset":0`}},
		{"/api/v1/admin/jobs?limit=25&offset=25", []string{`"total":63`, `"limit":25`, `"offset":25`}},
		{"/api/v1/admin/backups?runs_limit=50&runs_offset=50", []string{`"runs_total":91`, `"runs_limit":50`, `"runs_offset":50`}},
		{"/api/v1/admin/relays/webhook-events?limit=25&offset=75", []string{`"total":215`, `"limit":25`, `"offset":75`}},
		{"/api/v1/profile/activity?limit=25&offset=25", []string{`"total":42`, `"limit":25`, `"offset":25`}},
	} {
		rec := doGet(tc.path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s expected 200, got %d: %s", tc.path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, sub := range tc.expect {
			if !strings.Contains(body, sub) {
				t.Fatalf("%s expected body containing %s, got: %s", tc.path, sub, body)
			}
		}
	}

	if got := mockDB.lastArgs["ListBackupRuns"]; len(got) != 2 || got[0].(int32) != 50 || got[1].(int32) != 50 {
		t.Fatalf("expected ListBackupRuns params (50, 50), got %v", got)
	}
	if got := mockDB.lastArgs["ListBackgroundJobs"]; len(got) != 2 || got[0].(int32) != 25 || got[1].(int32) != 25 {
		t.Fatalf("expected ListBackgroundJobs params (25, 25), got %v", got)
	}
}
