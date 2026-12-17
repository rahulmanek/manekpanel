package main

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"
)

//go:embed landing_assets/landing.html landing_assets/portal.js
var landingAssets embed.FS

var publicLandingTmpl = template.Must(template.ParseFS(landingAssets, "landing_assets/landing.html"))

var validPortalSlugRe = regexp.MustCompile(`^/[a-z0-9][a-z0-9_-]{1,31}$`)

var reservedPortalSlugs = map[string]bool{
	"/api":          true,
	"/internal":     true,
	"/webhooks":     true,
	"/mail":         true,
	"/jmap":         true,
	"/dav":          true,
	"/auth":         true,
	"/docs":         true,
	"/openapi":      true,
	"/metrics":      true,
	"/assets":       true,
	"/branding":     true,
	"/autodiscover": true,
	"/robots.txt":   true,
	"/sitemap.xml":  true,
	"/.well-known":  true,
}

const (
	defaultPanelBasePath   = "/manekpanel"
	defaultWebmailBasePath = "/mail"
	defaultLandingBadge    = "MAIL & HOSTING PANEL"
	defaultLandingHeadline = "Fast, reliable mail & hosting."
	defaultLandingSubhead  = "JMAP webmail, automated DNS and DKIM setup, server migrations, and web hosting in one place."
	defaultLandingCTALabel = "Open Webmail"
)

// NormalizePortalSlug validates and normalizes a configurable panel or webmail mount path.
func NormalizePortalSlug(raw string, allowMailPath bool) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", fmt.Errorf("path cannot be empty")
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if !validPortalSlugRe.MatchString(s) {
		return "", fmt.Errorf("path must be a single lowercase slug (/manekpanel, /admin-desk, 2-32 chars [a-z0-9_-])")
	}
	if reservedPortalSlugs[s] && !(allowMailPath && s == "/mail") {
		return "", fmt.Errorf("path %q is reserved by mail/API services", s)
	}
	return s, nil
}

type portalSettings struct {
	PanelBasePath   string
	WebmailBasePath string
	Badge           string
	Headline        string
	Subheadline     string
	CTALabel        string
}

func (s *server) effectivePortalSettings(ctx context.Context) portalSettings {
	out := portalSettings{
		PanelBasePath:   defaultPanelBasePath,
		WebmailBasePath: defaultWebmailBasePath,
		Badge:           defaultLandingBadge,
		Headline:        defaultLandingHeadline,
		Subheadline:     defaultLandingSubhead,
		CTALabel:        defaultLandingCTALabel,
	}
	if s.store == nil {
		return out
	}
	st, err := s.store.Q.GetSystemSettings(ctx)
	if err != nil {
		return out
	}
	if p, err := NormalizePortalSlug(st.PanelBasePath, false); err == nil {
		out.PanelBasePath = p
	}
	if wm, err := NormalizePortalSlug(st.WebmailBasePath, true); err == nil {
		out.WebmailBasePath = wm
	}
	return out
}

type landingViewData struct {
	BrandName       string
	Hostname        string
	BaseURL         string
	Badge           string
	Headline        string
	Subheadline     string
	CTALabel        string
	WebmailURL      string
	FaviconURL      string
	LogoDarkURL     string
	BrandingVersion string
}

func requestOrigin(r *http.Request, fallbackHost string) (string, string) {
	host := strings.TrimSpace(fallbackHost)
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = "localhost"
	}
	scheme := "https"
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		if strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost") {
			scheme = "http"
		}
	}
	return host, scheme + "://" + host
}

func (s *server) renderPortalJS(w http.ResponseWriter, r *http.Request) {
	raw, err := landingAssets.ReadFile("landing_assets/portal.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	_, _ = w.Write(raw)
}

func (s *server) renderPublicLanding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	brand := s.effectiveBrandName(ctx)
	host, baseURL := requestOrigin(r, s.effectiveHostname(ctx))
	portal := s.effectivePortalSettings(ctx)
	assets := s.resolveBrandingAssets(ctx)
	ver := assets.VersionHash
	if ver == "" {
		ver = "v1"
	}

	data := landingViewData{
		BrandName:       brand,
		Hostname:        host,
		BaseURL:         baseURL,
		Badge:           portal.Badge,
		Headline:        portal.Headline,
		Subheadline:     portal.Subheadline,
		CTALabel:        portal.CTALabel,
		WebmailURL:      strings.TrimRight(portal.WebmailBasePath, "/") + "/",
		FaviconURL:      "/api/v1/branding/favicon.svg?v=" + ver,
		LogoDarkURL:     "/api/v1/branding/logo-dark.svg?v=" + ver,
		BrandingVersion: ver,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "index, follow, max-image-preview:large, max-snippet:-1")
	if err := publicLandingTmpl.Execute(w, data); err != nil {
		http.Error(w, "failed to render landing page", http.StatusInternalServerError)
	}
}

func (s *server) renderRobotsTxt(w http.ResponseWriter, r *http.Request) {
	_, baseURL := requestOrigin(r, s.effectiveHostname(r.Context()))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	// Never list the custom panel_base_path in robots.txt.
	_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /internal/\nSitemap: %s/sitemap.xml\n", baseURL)
}

func (s *server) renderSitemapXML(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, baseURL := requestOrigin(r, s.effectiveHostname(ctx))
	webmail := strings.TrimRight(s.effectivePortalSettings(ctx).WebmailBasePath, "/") + "/"
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>%s/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>%s%s</loc>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
  </url>
</urlset>
`, baseURL, baseURL, webmail)
}
