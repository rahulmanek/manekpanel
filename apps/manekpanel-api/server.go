package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/migrate/cpanel"
)

//go:embed all:webdist
var embeddedWeb embed.FS

type ctxKey string

const (
	userCtxKey      ctxKey = "authUser"
	peerIPCtxKey    ctxKey = "peerIP"
	userAgentCtxKey ctxKey = "userAgent"
)

type authUser struct {
	ID                uuid.UUID
	TenantID          uuid.UUID
	SessionID         uuid.UUID
	Email             string
	Role              string
	DisplayName       string
	DefaultLandingTab string
	UIDensity         string
	TOTPEnabled       bool
}

type server struct {
	cfg              config.Config
	store            *db.Store
	box              *crypto.Box
	agent            *rpc.Client
	stalwart         *stalwart.Client
	cf               *cloudflare.Client
	hookProc         *hooks.Processor
	mux              *http.ServeMux
	api              huma.API
	sseMu            sync.RWMutex
	sseSubs          map[chan string]struct{}
	jobKick          chan struct{}
	loginMu          sync.Mutex
	loginFail        map[string][]time.Time
	secMu            sync.RWMutex
	loginMaxAttempts int
	loginWindow      time.Duration
	appCtx           context.Context
	migMu            sync.Mutex
	migActive        map[uuid.UUID]context.CancelFunc
	migTelemetry     *cpanel.TelemetryStore
	idCacheMu        sync.Mutex
	idCacheHost      string
	idCacheVal       cloudflare.ServerMailIdentity
	idCacheAt        time.Time
	updCacheMu       sync.Mutex
	updCache         map[string]panelReleaseCache
	ssoMu            sync.Mutex
	ssoCodes         map[string]webmailSSOCode
	tzMu             sync.RWMutex
	serverTimezone   string
}

func newServer(
	cfg config.Config,
	store *db.Store,
	box *crypto.Box,
	agent *rpc.Client,
	sw *stalwart.Client,
	cf *cloudflare.Client,
) *server {
	mux := http.NewServeMux()
	hcfg := huma.DefaultConfig("ManekPanel Control Plane API", "1.0.0")
	hcfg.Info.Description = "ManekPanel by iDevelop Pro — Linux Hosting & JMAP Mail Control Panel (built by Rahul Manek)"
	hcfg.Info.Contact = &huma.Contact{
		Name: "Rahul Manek — iDevelop Pro",
		URL:  "https://idevelop.pro",
	}
	hcfg.OpenAPIPath = "/openapi"
	hcfg.DocsPath = "/docs"
	api := humago.New(mux, hcfg)

	var hookProc *hooks.Processor
	if store != nil {
		hookProc = hooks.NewProcessor(store, box, cfg.HookBearerSecret)
		if sw != nil {
			hookProc.SetAutoReplySender(sw.SendAutoReply)
		}
	}

	s := &server{
		cfg:              cfg,
		store:            store,
		box:              box,
		agent:            agent,
		stalwart:         sw,
		cf:               cf,
		hookProc:         hookProc,
		mux:              mux,
		api:              api,
		sseSubs:          make(map[chan string]struct{}),
		jobKick:          make(chan struct{}, 8),
		loginFail:        make(map[string][]time.Time),
		loginMaxAttempts: 10,
		loginWindow:      5 * time.Minute,
		migActive:        make(map[uuid.UUID]context.CancelFunc),
		migTelemetry:     cpanel.NewTelemetryStore(),
	}
	s.syncRuntimeSettingsFromDB(context.Background())

	s.registerAuthRoutes()
	s.registerAdminRoutes()
	s.registerAnalyticsRoutes()
	s.registerAdminOpsRoutes()
	s.registerHostSecurityRoutes()
	s.registerServerSettingsRoutes()
	s.registerJobRoutes()
	s.registerMailDomainRoutes()
	s.registerMailAccountRoutes()
	s.registerMailSSORoutes()
	s.registerMailRuleRoutes()
	s.registerMailQueueLedgerRoutes()
	s.registerMigrationRoutes()
	s.registerHostingRoutes()
	s.registerProfileRoutes()
	s.registerBrandingRoutes()
	s.registerHookAndClientRoutes()
	s.registerStaticUI()
	return s
}

func (s *server) handler() http.Handler {
	return s.securityMiddleware(s.mux)
}

func (s *server) securityMiddleware(next http.Handler) http.Handler {
	const spaCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	const jmapCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
	const docsCSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self'; connect-src 'self'"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerIP := trustedClientIP(r, s.cfg.TrustedProxies)
		ctx := context.WithValue(r.Context(), peerIPCtxKey, peerIP)
		ctx = context.WithValue(ctx, userAgentCtxKey, r.UserAgent())
		r = r.WithContext(ctx)

		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(r.URL.Path, "/jmap/") || strings.HasPrefix(r.URL.Path, "/dav/") {
			h.Set("X-Frame-Options", "SAMEORIGIN")
		} else {
			h.Set("X-Frame-Options", "DENY")
		}
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if strings.HasPrefix(r.URL.Path, "/docs") {
			h.Set("Content-Security-Policy", docsCSP)
		} else if strings.HasPrefix(r.URL.Path, "/jmap/") || strings.HasPrefix(r.URL.Path, "/dav/") {
			h.Set("Content-Security-Policy", jmapCSP)
		} else {
			h.Set("Content-Security-Policy", spaCSP)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, "/internal/") ||
			strings.HasPrefix(r.URL.Path, "/webhooks/") ||
			strings.HasPrefix(r.URL.Path, "/docs") ||
			strings.HasPrefix(r.URL.Path, "/openapi") ||
			strings.HasPrefix(r.URL.Path, "/autodiscover") {
			h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		}
		if !s.isAllowedRequestHost(r) {
			h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
			http.Error(w, "misdirected host", http.StatusMisdirectedRequest)
			return
		}
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Gate Swagger/OpenAPI discovery behind authentication in non-dev mode.
		if !s.cfg.AllowDevDefaults && (strings.HasPrefix(r.URL.Path, "/docs") || strings.HasPrefix(r.URL.Path, "/openapi")) {
			if _, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner", "admin"); err != nil {
				status := http.StatusUnauthorized
				msg := "authentication required"
				if hErr, ok := err.(huma.StatusError); ok {
					status = hErr.GetStatus()
					msg = err.Error()
				}
				http.Error(w, msg, status)
				return
			}
		}

		// CSRF & Origin enforcement on state-changing HTTP methods.
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete ||
			r.Method == "PROPFIND" || r.Method == "PROPPATCH" || r.Method == "MKCOL" || r.Method == "REPORT" {
			isExempt := strings.HasPrefix(r.URL.Path, "/internal/") ||
				strings.HasPrefix(r.URL.Path, "/webhooks/") ||
				strings.HasPrefix(r.URL.Path, "/autodiscover/")
			if !isExempt {
				if !s.isAllowedOrigin(r) {
					http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
					return
				}
				cookieHdr := r.Header.Get("Cookie")
				csrfSkippedPath := r.URL.Path == "/api/v1/auth/login" ||
					r.URL.Path == "/api/v1/mail/webmail-sso/exchange" ||
					strings.HasPrefix(r.URL.Path, "/jmap/") ||
					strings.HasPrefix(r.URL.Path, "/dav/")
				if extractCookie(cookieHdr, "panel_session") != "" && !csrfSkippedPath {
					csrfCookie := extractCookie(cookieHdr, "panel_csrf")
					csrfHdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
					if csrfCookie == "" || csrfHdr == "" || subtle.ConstantTimeCompare([]byte(csrfCookie), []byte(csrfHdr)) != 1 {
						http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
						return
					}
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *server) isAllowedOrigin(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	effHost := s.effectiveHostname(r.Context())
	return effHost != "" && strings.EqualFold(u.Hostname(), effHost)
}

func normalizeHostOnly(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func (s *server) isAllowedRequestHost(r *http.Request) bool {
	// Mail client autodiscovery, MTA-STS, JMAP/DAV proxy, and internal hooks can be addressed via tenant mail subdomains or loopback.
	p := r.URL.Path
	if p == "/.well-known/mta-sts.txt" ||
		p == "/.well-known/autoconfig/mail/config-v1.1.xml" ||
		p == "/.well-known/jmap" ||
		strings.EqualFold(p, "/autodiscover/autodiscover.xml") ||
		p == "/email.mobileconfig" ||
		strings.HasPrefix(p, "/jmap/") ||
		strings.HasPrefix(p, "/dav/") ||
		strings.HasPrefix(p, "/internal/") {
		return true
	}
	reqHost := normalizeHostOnly(r.Host)
	if reqHost == "127.0.0.1" || reqHost == "localhost" || reqHost == "mail.localhost" || reqHost == "::1" {
		return true
	}
	expected := normalizeHostOnly(s.effectiveHostname(r.Context()))
	if expected == "" || expected == "localhost" || expected == "mail.localhost" || expected == "127.0.0.1" || expected == "::1" {
		return true
	}
	return reqHost != "" && strings.EqualFold(reqHost, expected)
}

func (u *authUser) isGlobalAdmin() bool {
	return u != nil && (u.Role == "owner" || u.Role == "admin")
}

func (u *authUser) isOwner() bool {
	return u != nil && u.Role == "owner"
}

func (u *authUser) canAccessTenant(tid uuid.UUID) bool {
	if u == nil {
		return false
	}
	return u.isGlobalAdmin() || u.TenantID == tid
}

func (s *server) requireRole(ctx context.Context, cookieHeader string, allowedRoles ...string) (*authUser, error) {
	u, err := s.requireAuth(ctx, cookieHeader)
	if err != nil {
		return nil, err
	}
	if len(allowedRoles) == 0 {
		return u, nil
	}
	for _, role := range allowedRoles {
		if strings.EqualFold(u.Role, role) {
			return u, nil
		}
	}
	return nil, huma.Error403Forbidden("insufficient role permissions")
}

func (s *server) requireTenantAccess(u *authUser, tid uuid.UUID) error {
	if u == nil {
		return huma.Error401Unauthorized("authentication required")
	}
	if !u.canAccessTenant(tid) {
		return huma.Error403Forbidden("forbidden: resource belongs to another tenant")
	}
	return nil
}

func clientIPFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(peerIPCtxKey).(string); ok && v != "" {
		return v
	}
	return ""
}

func userAgentFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(userAgentCtxKey).(string); ok {
		return v
	}
	return ""
}

func (s *server) requireAuth(ctx context.Context, cookieHeader string) (*authUser, error) {
	token := extractCookie(cookieHeader, "panel_session")
	if token == "" {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	if s.store == nil {
		return nil, huma.Error503ServiceUnavailable("database unavailable")
	}
	sess, err := s.store.Q.GetSessionByTokenHash(ctx, crypto.HashSHA256Hex(token))
	if err != nil {
		return nil, huma.Error401Unauthorized("invalid or expired session")
	}
	tenantID := db.DefaultTenantID
	if t := db.FromPgUUID(sess.UserTenantID); t != nil {
		tenantID = *t
	}
	return &authUser{
		ID:                sess.UserID,
		TenantID:          tenantID,
		SessionID:         sess.ID,
		Email:             sess.UserEmail,
		Role:              sess.UserRole,
		DisplayName:       sess.UserDisplayName,
		DefaultLandingTab: sess.UserDefaultLandingTab,
		UIDensity:         sess.UserUiDensity,
		TOTPEnabled:       sess.TotpEnabled,
	}, nil
}

func (s *server) audit(ctx context.Context, userID *uuid.UUID, action, targetType, targetID string, detail any) {
	if s.store == nil {
		return
	}
	b, _ := json.Marshal(detail)
	if len(b) == 0 || string(b) == "null" {
		b = []byte("{}")
	}
	var uid pgtype.UUID
	tenantID := db.DefaultTenantID
	if userID != nil {
		uid = pgtype.UUID{Bytes: *userID, Valid: true}
		if dbU, err := s.store.Q.GetUserByID(ctx, *userID); err == nil {
			if t := db.FromPgUUID(dbU.TenantID); t != nil {
				tenantID = *t
			}
		}
	}
	_, _ = s.store.Q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		TenantID:   db.ToPgUUID(&tenantID),
		UserID:     uid,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		DetailJson: b,
		IpAddr:     clientIPFromCtx(ctx),
	})
}

func clampPagination(limit, offset, defLimit, maxLimit int32) (int32, int32) {
	if limit < 1 {
		limit = defLimit
	} else if maxLimit > 0 && limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func (s *server) broadcastLedgerEvent(payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := string(b)
	s.sseMu.RLock()
	defer s.sseMu.RUnlock()
	for ch := range s.sseSubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *server) broadcastEvent(kind string, data map[string]any) {
	msg := make(map[string]any, len(data)+1)
	for k, v := range data {
		msg[k] = v
	}
	msg["event"] = kind
	s.broadcastLedgerEvent(msg)
}

func (s *server) registerStaticUI() {
	sub, err := fs.Sub(embeddedWeb, "webdist")
	if err != nil {
		return
	}
	fileServer := http.FileServer(http.FS(sub))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, "/internal/") ||
			strings.HasPrefix(r.URL.Path, "/webhooks/") ||
			(r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" {
			s.renderPublicLanding(w, r)
			return
		}
		if r.URL.Path == "/robots.txt" {
			s.renderRobotsTxt(w, r)
			return
		}
		if r.URL.Path == "/sitemap.xml" {
			s.renderSitemapXML(w, r)
			return
		}
		if r.URL.Path == "/assets/portal.js" {
			s.renderPortalJS(w, r)
			return
		}
		panelBase := s.effectivePortalSettings(r.Context()).PanelBasePath
		if r.URL.Path == panelBase {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
			http.Redirect(w, r, panelBase+"/", http.StatusFound)
			return
		}
		if !strings.HasPrefix(r.URL.Path, panelBase+"/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		rel := strings.TrimPrefix(r.URL.Path, panelBase)
		p := strings.TrimPrefix(rel, "/")
		if p == "" {
			p = "index.html"
		}
		if p != "index.html" {
			if _, statErr := fs.Stat(sub, p); statErr == nil {
				u2 := *r.URL
				u2.Path = "/" + p
				r2 := r.Clone(r.Context())
				r2.URL = &u2
				fileServer.ServeHTTP(w, r2)
				return
			}
		}
		// SPA fallback for client-side routes mounted under panelBase
		raw, readErr := fs.ReadFile(sub, "index.html")
		if readErr != nil {
			http.NotFound(w, r)
			return
		}
		htmlDoc := string(raw)
		if !strings.Contains(htmlDoc, "<base ") && strings.Contains(htmlDoc, "<head>") {
			htmlDoc = strings.Replace(htmlDoc, "<head>", "<head>\n    <base href=\""+panelBase+"/\" />", 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(htmlDoc))
	})
}

func extractCookie(rawHeader, name string) string {
	for _, part := range strings.Split(rawHeader, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

func isTrustedProxyAddr(ip netip.Addr, trusted []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func trustedClientIP(r *http.Request, trusted []netip.Prefix) string {
	remoteHost := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = h
	}
	peerAddr, peerErr := netip.ParseAddr(remoteHost)
	if peerErr == nil {
		peerAddr = peerAddr.Unmap()
	}
	if peerErr == nil && isTrustedProxyAddr(peerAddr, trusted) {
		if xri, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
			return xri.Unmap().String()
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
				if err != nil {
					break
				}
				cand = cand.Unmap()
				if !isTrustedProxyAddr(cand, trusted) {
					return cand.String()
				}
			}
		}
	}
	if peerErr == nil {
		return peerAddr.String()
	}
	return remoteHost
}

func clientIPFromHeaders(realIP, fwdFor, remoteAddr string) string {
	if remoteAddr != "" {
		if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
			remoteAddr = h
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(remoteAddr)); err == nil {
			addr = addr.Unmap()
			if !addr.IsLoopback() {
				return addr.String()
			}
		}
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(realIP)); err == nil {
		return ip.Unmap().String()
	}
	if fwdFor != "" {
		if first, _, _ := strings.Cut(fwdFor, ","); strings.TrimSpace(first) != "" {
			if ip, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	return remoteAddr
}

func (s *server) syncRuntimeSettingsFromDB(ctx context.Context) {
	if s.store == nil {
		return
	}
	st, err := s.store.Q.GetSystemSettings(ctx)
	if err != nil {
		return
	}
	s.setSecurityLimits(int(st.LoginMaxAttempts), int(st.LoginWindowMinutes))
	if h := strings.TrimSpace(st.PanelHostname); h != "" {
		s.secMu.Lock()
		s.cfg.Hostname = h
		s.secMu.Unlock()
	}
}

func (s *server) setSecurityLimits(maxAttempts, windowMinutes int) {
	if maxAttempts < 1 {
		maxAttempts = 10
	}
	if windowMinutes < 1 {
		windowMinutes = 5
	}
	s.secMu.Lock()
	s.loginMaxAttempts = maxAttempts
	s.loginWindow = time.Duration(windowMinutes) * time.Minute
	s.secMu.Unlock()
}

func (s *server) getSecurityLimits() (int, time.Duration) {
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	maxA := s.loginMaxAttempts
	if maxA < 1 {
		maxA = 10
	}
	win := s.loginWindow
	if win <= 0 {
		win = 5 * time.Minute
	}
	return maxA, win
}

func (s *server) setEffectiveHostname(host string) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return
	}
	s.secMu.Lock()
	s.cfg.Hostname = h
	s.secMu.Unlock()
}

func (s *server) effectiveHostname(ctx context.Context) string {
	if s.store != nil {
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil && strings.TrimSpace(st.PanelHostname) != "" {
			return strings.TrimSpace(st.PanelHostname)
		}
	}
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	return s.cfg.Hostname
}

func (s *server) effectiveBrandName(ctx context.Context) string {
	if s.store != nil {
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil && strings.TrimSpace(st.PanelBrandName) != "" {
			return strings.TrimSpace(st.PanelBrandName)
		}
	}
	return "ManekPanel"
}

func (s *server) effectiveDKIMSelector(ctx context.Context) string {
	if s.store != nil {
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil && strings.TrimSpace(st.DefaultDkimSelector) != "" {
			return strings.TrimSpace(st.DefaultDkimSelector)
		}
	}
	return "manekpanel"
}

func (s *server) effectiveServerIP(ctx context.Context, mailHost string) string {
	return cloudflare.ResolveServerIPv4(ctx, mailHost)
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func normalizeRateKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return "unknown-peer"
	}
	return k
}

func (s *server) isLoginRateLimited(ip string) bool {
	key := normalizeRateKey(ip)
	maxAttempts, window := s.getSecurityLimits()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	cutoff := time.Now().Add(-window)
	tsList := s.loginFail[key]
	if len(tsList) == 0 {
		return false
	}
	recent := tsList[:0]
	for _, ts := range tsList {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(s.loginFail, key)
		return false
	}
	s.loginFail[key] = recent
	return len(recent) >= maxAttempts
}

func (s *server) recordLoginFailure(ip string) {
	key := normalizeRateKey(ip)
	_, window := s.getSecurityLimits()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	if len(s.loginFail) >= 1024 {
		cutoff := now.Add(-window)
		for k, list := range s.loginFail {
			kept := list[:0]
			for _, ts := range list {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(s.loginFail, k)
			} else {
				s.loginFail[k] = kept
			}
		}
		if len(s.loginFail) >= 10000 {
			s.loginFail = make(map[string][]time.Time)
		}
	}
	s.loginFail[key] = append(s.loginFail[key], now)
}

func (s *server) clearLoginFailures(ip string) {
	key := normalizeRateKey(ip)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFail, key)
}
