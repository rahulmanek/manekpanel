package main

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"
)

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

var publicLandingTmpl = template.Must(template.New("landing").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{{.BrandName}} — JMAP Mail Server &amp; Hosting Panel</title>
  <meta name="description" content="{{.Subheadline}} Built with Go services and Stalwart JMAP/SMTP for responsive mail delivery and automated DNS and DKIM setup." />
  <meta name="keywords" content="{{.BrandName}}, JMAP mail server, webmail, DKIM SPF DMARC, email hosting, Linux hosting panel" />
  <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1" />
  <link rel="canonical" href="{{.BaseURL}}/" />
  <link rel="icon" type="image/svg+xml" href="{{.FaviconURL}}" />
  <meta name="theme-color" content="#07080B" />

  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="{{.BrandName}}" />
  <meta property="og:title" content="{{.BrandName}} — {{.Headline}}" />
  <meta property="og:description" content="{{.Subheadline}}" />
  <meta property="og:url" content="{{.BaseURL}}/" />

  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="{{.BrandName}} — {{.Headline}}" />
  <meta name="twitter:description" content="{{.Subheadline}}" />

  <style>
    :root {
      --bg: #07080B;
      --surface: #0F1117;
      --surface-2: #151822;
      --border: rgba(255, 255, 255, 0.08);
      --border-strong: rgba(250, 201, 33, 0.30);
      --text: #F4F5F8;
      --muted: #98A0B3;
      --gold: #FAC921;
      --gold-dim: rgba(250, 201, 33, 0.13);
      --emerald: #22C55E;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html { scroll-behavior: smooth; }
    html, body { min-height: 100%; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; -webkit-font-smoothing: antialiased; }
    body {
      overflow-x: hidden;
      background-image:
        radial-gradient(64% 44% at 50% -6%, rgba(250, 201, 33, 0.16) 0%, rgba(250, 201, 33, 0.025) 48%, transparent 74%),
        linear-gradient(to right, rgba(255,255,255,0.024) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(255,255,255,0.024) 1px, transparent 1px);
      background-size: 100% 100%, 48px 48px, 48px 48px;
      display: flex; flex-direction: column;
    }
    .wrap { width: 100%; max-width: 1180px; margin: 0 auto; padding: 0 24px; }
    header {
      position: sticky; top: 0; z-index: 20;
      backdrop-filter: blur(14px);
      background: rgba(7, 8, 11, 0.78);
      border-bottom: 1px solid var(--border);
    }
    .nav { display: flex; align-items: center; justify-content: space-between; height: 68px; gap: 16px; }
    .brand {
      display: inline-flex; align-items: center; gap: 12px;
      text-decoration: none; color: var(--text); font-weight: 800; letter-spacing: -0.02em; font-size: 16px;
    }
    .brand img { height: 28px; width: auto; max-width: 160px; object-fit: contain; }
    .nav-links { display: flex; align-items: center; gap: 22px; }
    .nav-links a { color: var(--muted); text-decoration: none; font-size: 13.5px; font-weight: 500; transition: color .15s; }
    .nav-links a:hover { color: var(--text); }
    .nav-right { display: flex; align-items: center; gap: 12px; }
    .node-pill {
      display: inline-flex; align-items: center; gap: 7px;
      padding: 6px 12px; border-radius: 999px;
      background: var(--surface); border: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px; color: var(--muted);
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--emerald); box-shadow: 0 0 10px var(--emerald); }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 9px;
      padding: 10px 18px; border-radius: 10px; font-weight: 700; font-size: 13.5px;
      text-decoration: none; transition: transform .15s ease, box-shadow .15s ease, background .15s ease;
    }
    .btn-primary { background: var(--gold); color: #090A0D; box-shadow: 0 8px 28px rgba(250, 201, 33, 0.24); }
    .btn-primary:hover { transform: translateY(-1px); background: #ffd43b; box-shadow: 0 12px 34px rgba(250, 201, 33, 0.36); }
    .btn-lg { padding: 15px 28px; font-size: 15.5px; border-radius: 12px; }
    .btn-ghost { background: var(--surface); color: var(--text); border: 1px solid var(--border); }
    .btn-ghost:hover { border-color: var(--border-strong); background: var(--surface-2); }

    main { flex: 1; }
    .hero { text-align: center; max-width: 980px; margin: 0 auto; padding: 72px 0 56px; }
    .eyebrow {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 6px 14px; border-radius: 999px;
      background: var(--gold-dim); border: 1px solid var(--border-strong);
      color: var(--gold); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11.5px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase;
      margin-bottom: 24px;
    }
    h1 {
      font-size: clamp(2.85rem, 7.8vw, 6.2rem);
      font-weight: 900;
      line-height: 0.94;
      letter-spacing: -0.045em;
      text-transform: uppercase;
      background: linear-gradient(180deg, #FFFFFF 0%, #D9DDE8 62%, #FAC921 115%);
      -webkit-background-clip: text; background-clip: text; color: transparent;
      margin-bottom: 22px; word-break: break-word;
    }
    .sub { font-size: clamp(1.02rem, 2vw, 1.26rem); line-height: 1.6; color: var(--muted); max-width: 700px; margin: 0 auto 34px; }
    .cta-row { display: flex; align-items: center; justify-content: center; gap: 14px; flex-wrap: wrap; margin-bottom: 34px; }
    .proto-strip { display: flex; align-items: center; justify-content: center; flex-wrap: wrap; gap: 9px; margin-bottom: 44px; }
    .proto-chip {
      padding: 5px 11px; border-radius: 6px;
      background: rgba(255,255,255,0.03); border: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px; color: var(--muted); letter-spacing: 0.04em;
    }

    .metrics {
      display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px;
      padding: 18px; border-radius: 16px; background: rgba(15, 17, 23, 0.85); border: 1px solid var(--border);
      text-align: center;
    }
    .metric-val { font-size: 24px; font-weight: 800; letter-spacing: -0.03em; color: var(--gold); }
    .metric-lbl { font-size: 12px; color: var(--muted); margin-top: 3px; }

    section.band { padding: 56px 0; border-top: 1px solid var(--border); }
    .sec-head { max-width: 700px; margin-bottom: 30px; }
    .sec-k {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase;
      color: var(--gold); margin-bottom: 8px;
    }
    h2 { font-size: clamp(1.65rem, 3.4vw, 2.35rem); font-weight: 800; letter-spacing: -0.03em; line-height: 1.12; margin-bottom: 10px; }
    .sec-sub { color: var(--muted); font-size: 15px; line-height: 1.6; }

    .grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
    .card {
      padding: 22px; border-radius: 14px;
      background: linear-gradient(180deg, rgba(21,24,34,0.86) 0%, rgba(15,17,23,0.92) 100%);
      border: 1px solid var(--border);
    }
    .card-k { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--gold); margin-bottom: 8px; }
    .card h3 { font-size: 16px; font-weight: 700; margin-bottom: 7px; color: var(--text); }
    .card p { font-size: 13.5px; line-height: 1.55; color: var(--muted); }

    .faq { display: grid; gap: 10px; max-width: 860px; }
    details {
      border-radius: 12px; background: var(--surface); border: 1px solid var(--border);
      padding: 16px 20px;
    }
    summary { cursor: pointer; font-weight: 600; font-size: 14.5px; color: var(--text); list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    summary::after { content: "+"; color: var(--gold); font-weight: 700; font-size: 18px; line-height: 1; }
    details[open] summary::after { content: "−"; }
    details p { margin-top: 10px; font-size: 13.5px; line-height: 1.6; color: var(--muted); }

    footer { border-top: 1px solid var(--border); padding: 24px 0; font-size: 12.5px; color: var(--muted); }
    .foot { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .foot a { color: var(--muted); text-decoration: none; }
    .foot a:hover { color: var(--gold); }
    @media (max-width: 920px) {
      .nav-links { display: none; }
      .grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media (max-width: 560px) {
      .node-pill { display: none; }
      .grid-3, .metrics { grid-template-columns: 1fr; }
      .hero { padding: 48px 0 40px; }
    }
  </style>
</head>
<body itemscope itemtype="https://schema.org/SoftwareApplication">
  <meta itemprop="name" content="{{.BrandName}}" />
  <meta itemprop="applicationCategory" content="BusinessApplication" />
  <meta itemprop="operatingSystem" content="Linux" />
  <meta itemprop="url" content="{{.BaseURL}}/" />
  <header>
    <div class="wrap nav">
      <a class="brand" href="/">
        <img src="{{.LogoDarkURL}}" alt="{{.BrandName}} logo" width="28" height="28" />
        <span>{{.BrandName}}</span>
      </a>
      <div class="nav-right">
        <span class="node-pill"><span class="dot" aria-hidden="true"></span>{{.Hostname}}</span>
        <a class="btn btn-primary" href="{{.WebmailURL}}">{{.CTALabel}} &rarr;</a>
      </div>
    </div>
  </header>

  <main>
    <div class="wrap hero">
      <div class="eyebrow">{{.Badge}}</div>
      <h1>{{.Headline}}</h1>
      <p class="sub" itemprop="description">{{.Subheadline}}</p>

      <div class="cta-row">
        <a class="btn btn-primary btn-lg" href="{{.WebmailURL}}">{{.CTALabel}} &rarr;</a>
      </div>

      <div class="proto-strip" aria-label="Supported protocols">
        <span class="proto-chip">JMAP Webmail</span>
        <span class="proto-chip">IMAP :993</span>
        <span class="proto-chip">SMTP :465 / :587</span>
        <span class="proto-chip">CalDAV &amp; CardDAV</span>
      </div>
    </div>

    <section class="band" id="access">
      <div class="wrap">
        <div class="grid-3">
          <article class="card">
            <div class="card-k">WEBMAIL</div>
            <h3>Sign In Online</h3>
            <p>Access your inbox, contacts, and calendar directly from your browser at <a href="{{.WebmailURL}}" style="color:var(--gold);text-decoration:none">{{.WebmailURL}}</a>.</p>
          </article>
          <article class="card">
            <div class="card-k">MAIL APPS</div>
            <h3>IMAP &amp; SMTP Ports</h3>
            <p>Connect desktop or mobile mail apps using <strong>{{.Hostname}}</strong> — IMAP TLS on port <strong>993</strong> and SMTP on port <strong>465</strong> or <strong>587</strong>.</p>
          </article>
          <article class="card">
            <div class="card-k">AUTO SETUP</div>
            <h3>Calendars, Contacts &amp; Discovery</h3>
            <p>CalDAV/CardDAV endpoint at <code>/dav/</code>, plus automatic Thunderbird, Outlook, and Apple Mail setup files.</p>
          </article>
        </div>
      </div>
    </section>
  </main>

  <footer>
    <div class="wrap foot">
      <span>{{.BrandName}} &middot; {{.Hostname}}</span>
      <span>
        <a href="{{.WebmailURL}}">Webmail</a> &middot;
        <a href="/.well-known/autoconfig/mail/config-v1.1.xml">Autoconfig</a> &middot;
        <a href="/.well-known/mta-sts.txt">MTA-STS</a>
      </span>
    </div>
  </footer>
</body>
</html>
`))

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
