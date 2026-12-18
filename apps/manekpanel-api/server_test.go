package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/mail/relay"
)

func TestOpenAPIAndStaticUIServing(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	srv := newServer(config.Load(), nil, box, nil, nil, nil)

	// 1. OpenAPI schema should require authentication by default when dev defaults are off,
	// and be accessible in dev mode / authenticated sessions.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	recUnauth := httptest.NewRecorder()
	srv.handler().ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated OpenAPI 401 when AllowDevDefaults=false, got %d", recUnauth.Code)
	}

	devCfg := config.Load()
	devCfg.AllowDevDefaults = true
	devSrv := newServer(devCfg, nil, box, nil, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	rec := httptest.NewRecorder()
	devSrv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() < 1000 {
		t.Fatalf("expected OpenAPI 200 OK with AllowDevDefaults=true, got %d len=%d", rec.Code, rec.Body.Len())
	}

	// 2. Root serves public landing page, /manekpanel/ serves embedded React SPA, and unknown root paths 404.
	reqLand := httptest.NewRequest(http.MethodGet, "/", nil)
	recLand := httptest.NewRecorder()
	srv.handler().ServeHTTP(recLand, reqLand)
	if recLand.Code != http.StatusOK || !strings.Contains(recLand.Body.String(), "Open Webmail") {
		t.Fatalf("expected landing page 200 OK at /, got %d", recLand.Code)
	}

	reqUI := httptest.NewRequest(http.MethodGet, "/manekpanel/", nil)
	recUI := httptest.NewRecorder()
	srv.handler().ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), "id=\"root\"") {
		t.Fatalf("expected embedded SPA 200 OK at /manekpanel/, got %d", recUI.Code)
	}

	reqMiss := httptest.NewRequest(http.MethodGet, "/unknown-path", nil)
	recMiss := httptest.NewRecorder()
	srv.handler().ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown root path, got %d", recMiss.Code)
	}
}

func TestRelayWebhookStatusGuards(t *testing.T) {
	if isRelayDeliveryOutcome("click") || isRelayDeliveryOutcome("opened") || isRelayDeliveryOutcome("proxy_open") || isRelayDeliveryOutcome("unsubscribed") {
		t.Fatal("engagement events must not mutate delivery outcome")
	}
	for _, st := range []string{"relayed", "deferred", "delivered", "bounced", "spam_complaint"} {
		if !isRelayDeliveryOutcome(st) {
			t.Fatalf("expected %q to be a delivery outcome", st)
		}
	}
	if shouldAdvanceRelayStatus("delivered", "relayed") {
		t.Fatal("late Sent (relayed) must not downgrade delivered")
	}
	if shouldAdvanceRelayStatus("delivered", "deferred") {
		t.Fatal("late deferred must not downgrade delivered")
	}
	if !shouldAdvanceRelayStatus("relayed", "delivered") {
		t.Fatal("delivered must advance relayed")
	}
	if !shouldAdvanceRelayStatus("deferred", "bounced") {
		t.Fatal("bounced must advance deferred")
	}
}

func TestSecurityMiddlewareHeadersCSRFAndStartupConfig(t *testing.T) {
	// 1. Fail-closed startup validation unless PANEL_ALLOW_DEV_DEFAULTS=1.
	if err := validateStartupConfig(config.Config{}); err == nil {
		t.Fatal("expected validateStartupConfig to reject empty config when AllowDevDefaults=false")
	}
	if err := validateStartupConfig(config.Config{MasterKeyHex: "ab", HookBearerSecret: "cd", HasExplicitDatabaseURL: false}); err == nil {
		t.Fatal("expected validateStartupConfig to reject missing explicit DB URL")
	}
	if err := validateStartupConfig(config.Config{AllowDevDefaults: true}); err != nil {
		t.Fatalf("expected AllowDevDefaults=true to pass: %v", err)
	}
	if err := validateStartupConfig(config.Config{MasterKeyHex: "ab", HookBearerSecret: "cd", HasExplicitDatabaseURL: true}); err != nil {
		t.Fatalf("expected explicit secrets+DB config to pass: %v", err)
	}

	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	srv := newServer(config.Load(), nil, box, nil, nil, nil)
	h := srv.handler()

	// 2. Security headers + strict CSP with zero Google Fonts CDN.
	reqUI := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUI.Header.Set("X-Forwarded-Proto", "https")
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	if recUI.Header().Get("X-Frame-Options") != "DENY" || recUI.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing required clickjacking/MIME headers: %+v", recUI.Header())
	}
	csp := recUI.Header().Get("Content-Security-Policy")
	if csp == "" || strings.Contains(csp, "fonts.googleapis.com") || strings.Contains(csp, "fonts.gstatic.com") {
		t.Fatalf("CSP must be strict without Google Fonts domains, got %q", csp)
	}
	if recUI.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS header on HTTPS request")
	}

	// 3. CSRF double-submit & Origin / Sec-Fetch-Site enforcement on state-changing routes.
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/relays", strings.NewReader(`{}`))
	csrfReq.Host = "panel.example.com"
	csrfReq.Header.Set("Cookie", "panel_session=sess1; panel_csrf=token123")
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when X-CSRF-Token missing with session cookie, got %d", csrfRec.Code)
	}

	originReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/relays", strings.NewReader(`{}`))
	originReq.Host = "panel.example.com"
	originReq.Header.Set("Origin", "https://attacker.test")
	originReq.Header.Set("Cookie", "panel_session=sess1; panel_csrf=token123")
	originReq.Header.Set("X-CSRF-Token", "token123")
	originRec := httptest.NewRecorder()
	h.ServeHTTP(originRec, originReq)
	if originRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-origin POST, got %d", originRec.Code)
	}

	sfsReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/relays", strings.NewReader(`{}`))
	sfsReq.Host = "panel.example.com"
	sfsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsReq.Header.Set("Cookie", "panel_session=sess1; panel_csrf=token123")
	sfsReq.Header.Set("X-CSRF-Token", "token123")
	sfsRec := httptest.NewRecorder()
	h.ServeHTTP(sfsRec, sfsReq)
	if sfsRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on Sec-Fetch-Site: cross-site, got %d", sfsRec.Code)
	}

	// 4. Brevo webhook (?secret=) stays exempt from browser CSRF/Origin checks.
	brevoReq := httptest.NewRequest(http.MethodPost, "/webhooks/relay/brevo?secret=live-brevo-sec", strings.NewReader(`{"event":"delivered"}`))
	brevoReq.Header.Set("Origin", "https://api.brevo.com")
	brevoRec := httptest.NewRecorder()
	h.ServeHTTP(brevoRec, brevoReq)
	if brevoRec.Code == http.StatusForbidden {
		t.Fatalf("Brevo webhook must NOT be blocked by CSRF/Origin middleware, got %d", brevoRec.Code)
	}
	ad, ok := relay.Adapter("brevo")
	if !ok || !ad.VerifyAuth(brevoReq, "live-brevo-sec") || ad.VerifyAuth(brevoReq, "wrong") {
		t.Fatal("Brevo ?secret= webhook adapter verification regression")
	}

	// 5. Empty rate-limit key must fallback to "unknown" (never bypass brute-force limit).
	srv.setSecurityLimits(2, 5)
	srv.recordLoginFailure("")
	srv.recordLoginFailure("")
	if !srv.isLoginRateLimited("") {
		t.Fatal("empty client IP key must still be rate-limited after threshold failures")
	}
}

func TestRBACTenantScopingAndInputValidators(t *testing.T) {
	srv := &server{}
	t1 := uuid.New()
	t2 := uuid.New()

	owner := &authUser{ID: uuid.New(), TenantID: t1, Role: "owner"}
	admin := &authUser{ID: uuid.New(), TenantID: t1, Role: "admin"}
	tenant := &authUser{ID: uuid.New(), TenantID: t1, Role: "tenant"}
	readonly := &authUser{ID: uuid.New(), TenantID: t1, Role: "readonly"}

	// Owner keeps unrestricted admin and cross-tenant access (zero side effects).
	if !owner.isOwner() || !owner.isGlobalAdmin() || !owner.canAccessTenant(t1) || !owner.canAccessTenant(t2) {
		t.Fatal("owner must have full global and cross-tenant access")
	}
	if err := srv.requireTenantAccess(owner, t2); err != nil {
		t.Fatalf("owner must access any tenant, got %v", err)
	}
	// Admin has cross-tenant access but is NOT owner.
	if admin.isOwner() || !admin.isGlobalAdmin() || !admin.canAccessTenant(t2) {
		t.Fatal("admin access invariant failed")
	}
	// Tenant and readonly are strictly confined to their own tenant.
	if tenant.isGlobalAdmin() || !tenant.canAccessTenant(t1) || tenant.canAccessTenant(t2) {
		t.Fatal("tenant must only access own tenant")
	}
	if err := srv.requireTenantAccess(tenant, t2); err == nil {
		t.Fatal("tenant cross-tenant access must return forbidden error")
	}
	if readonly.isGlobalAdmin() || !readonly.canAccessTenant(t1) || readonly.canAccessTenant(t2) {
		t.Fatal("readonly must only access own tenant")
	}

	// Webroot path canonicalization & hosting DB validation.
	if _, err := canonicalWebTarget("../../etc/passwd"); err == nil {
		t.Fatal("expected relative traversal outside /var/www to fail")
	}
	if !pathWithinRoots("/var/www/acme.test/public/index.html", []string{"/var/www/acme.test"}) {
		t.Fatal("expected valid tenant subpath to be allowed")
	}
	if pathWithinRoots("/var/www_evil/acme.test", []string{"/var/www"}) {
		t.Fatal("sibling prefix /var/www_evil must never match /var/www")
	}
	if err := validateHostingDBIdentifier("postgres"); err == nil {
		t.Fatal("expected reserved DB name postgres to fail")
	}
	if err := validateCronInput("0 2 * * *", "root\nEVIL=1", "/bin/true"); err == nil {
		t.Fatal("expected cron newline injection to fail")
	}

	// Outbound SMTP relay tester must block SSRF to loopback when AllowPrivateRelays=false.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	okDial, _, _, msg := testRelaySMTP(context.Background(), "127.0.0.1", port, "plain", "", "", false)
	if okDial {
		t.Fatalf("testRelaySMTP must block loopback SSRF by default, got msg=%q", msg)
	}
}

func TestProfileValidatorsAndUserAgentParsing(t *testing.T) {
	for _, bad := range []string{"", "not-an-email", "a@localhost", "Alice <a@example.com>", "a@example.com\r\n"} {
		if _, err := normalizeProfileEmail(bad); err == nil {
			t.Fatalf("expected normalizeProfileEmail(%q) to fail", bad)
		}
	}
	gotEmail, err := normalizeProfileEmail("  Admin@Example.COM  ")
	if err != nil || gotEmail != "admin@example.com" {
		t.Fatalf("expected normalized admin@example.com, got %q (err=%v)", gotEmail, err)
	}

	if !isAllowedLandingTab("ops", "owner") || !isAllowedLandingTab("profile", "readonly") {
		t.Fatal("expected owner->ops and readonly->profile landing tabs allowed")
	}
	if isAllowedLandingTab("ops", "admin") || isAllowedLandingTab("settings", "tenant") || isAllowedLandingTab("files", "readonly") {
		t.Fatal("expected role-restricted landing tabs to be rejected")
	}

	lbl, browser, osName := parseUserAgentSummary("Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36")
	if browser != "Chrome" || osName != "Linux" || !strings.Contains(lbl, "Chrome on Linux") {
		t.Fatalf("unexpected Chrome/Linux UA parse: %q %q %q", lbl, browser, osName)
	}
	lblMob, browserMob, osMob := parseUserAgentSummary("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile Safari/604.1")
	if browserMob != "Safari" || osMob != "iOS" || !strings.Contains(lblMob, "Mobile") {
		t.Fatalf("unexpected iOS Safari UA parse: %q %q %q", lblMob, browserMob, osMob)
	}
}

func TestPublicLandingInteractivePortalAndAssets(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	srv := newServer(config.Load(), nil, box, nil, nil, nil)
	h := srv.handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Fast, reliable mail",
		"Open Webmail",
		`href="/mail/"`,
		`rel="canonical"`,
		`property="og:title"`,
		`application/ld+json`,
		`FAQPage`,
		`Rahul Manek`,
		`iDevelop Pro`,
		`https://idevelop.pro`,
		`https://github.com/rahulmanek/manekpanel`,
		`id="features"`,
		`id="access"`,
		`id="faq"`,
		`id="about"`,
		`id="stage-body"`,
		`/assets/portal.js?v=`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET / missing expected interactive/SEO marker %q", want)
		}
	}
	sanitizedBody := strings.ReplaceAll(body, "https://github.com/rahulmanek/manekpanel", "")
	for _, secretTerm := range []string{"/manekpanel", "Stalwart", "Restic", "hardlink", "cgroup", "$6$", "host-pill", "host-tag", "breathe", "—", "&mdash;", "Crafted", "effortless"} {
		if strings.Contains(sanitizedBody, secretTerm) {
			t.Fatalf("GET / must not disclose internal implementation/cliche term %q", secretTerm)
		}
	}
	if !strings.Contains(rec.Header().Get("X-Robots-Tag"), "index, follow") {
		t.Fatalf("GET / expected X-Robots-Tag index, follow, got %q", rec.Header().Get("X-Robots-Tag"))
	}

	jsReq := httptest.NewRequest(http.MethodGet, "/assets/portal.js", nil)
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /assets/portal.js expected 200, got %d", jsRec.Code)
	}
	if ct := jsRec.Header().Get("Content-Type"); !strings.Contains(ct, "application/javascript") {
		t.Fatalf("GET /assets/portal.js unexpected Content-Type %q", ct)
	}
	jsBody := jsRec.Body.String()
	if !strings.Contains(jsBody, "stage-body") || !strings.Contains(jsBody, "proto-grid") {
		t.Fatalf("GET /assets/portal.js missing interactive modules")
	}
	if strings.Contains(jsBody, "/manekpanel") {
		t.Fatalf("GET /assets/portal.js leaked private panel_base_path /manekpanel")
	}
}

func TestRelayWebhookURLBuilderAndAuthBoundary(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}
	cfg := config.Load()
	cfg.Hostname = "post.example.com"
	srv := newServer(cfg, nil, box, nil, nil, nil)

	path, full := srv.buildRelayWebhookURL(context.Background(), "", "/webhooks/relay/brevo", "ab+cd")
	if path != "/webhooks/relay/brevo?secret=ab%2Bcd" {
		t.Fatalf("unexpected encoded path: %q", path)
	}
	if full != "https://post.example.com/webhooks/relay/brevo?secret=ab%2Bcd" {
		t.Fatalf("unexpected full URL: %q", full)
	}

	_, localURL := srv.buildRelayWebhookURL(context.Background(), "127.0.0.1:8080", "/webhooks/relay/brevo", "s1")
	if localURL != "http://127.0.0.1:8080/webhooks/relay/brevo?secret=s1" {
		t.Fatalf("unexpected localhost URL: %q", localURL)
	}

	h := srv.handler()
	id := uuid.New().String()
	for _, ep := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/admin/relays/" + id + "/webhook-url"},
		{http.MethodPost, "/api/v1/admin/relays/" + id + "/webhook-secret"},
	} {
		req := httptest.NewRequest(ep.m, ep.p, nil)
		req.Host = "post.example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 401/503 unauthenticated, got %d", ep.m, ep.p, rec.Code)
		}
	}

	// Unknown external host headers (e.g. stale domain pointing at server IP) must be rejected cleanly with 421 + noindex.
	for _, p := range []string{"/", "/robots.txt", "/sitemap.xml", "/manekpanel/", "/api/v1/auth/status"} {
		badReq := httptest.NewRequest(http.MethodGet, p, nil)
		badReq.Host = "rogue-domain.shop"
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusMisdirectedRequest {
			t.Fatalf("GET %s with unrecognized Host expected 421, got %d", p, badRec.Code)
		}
		if !strings.Contains(badRec.Header().Get("X-Robots-Tag"), "noindex") {
			t.Fatalf("GET %s with unrecognized Host must set noindex, got %q", p, badRec.Header().Get("X-Robots-Tag"))
		}
	}

	// Client mail autodiscovery / MTA-STS on hosted domains remains allowed.
	mtaReq := httptest.NewRequest(http.MethodGet, "/.well-known/mta-sts.txt", nil)
	mtaReq.Host = "mta-sts.client.example"
	mtaRec := httptest.NewRecorder()
	h.ServeHTTP(mtaRec, mtaReq)
	if mtaRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/mta-sts.txt on client mail host expected 200, got %d", mtaRec.Code)
	}
}
