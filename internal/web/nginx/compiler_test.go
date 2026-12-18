package nginx

import (
	"strings"
	"testing"
)

func TestRenderSiteVariants(t *testing.T) {
	staticConf, err := RenderSite(SiteSpec{
		Domain:      "app.example.com",
		DocRoot:     "/var/www/app.example.com/public",
		RuntimeType: "static",
	})
	if err != nil {
		t.Fatalf("static RenderSite: %v", err)
	}
	if !strings.Contains(staticConf, "/.well-known/acme-challenge/") || !strings.Contains(staticConf, "try_files $uri $uri/ =404;") {
		t.Fatalf("unexpected static conf:\n%s", staticConf)
	}

	phpConf, err := RenderSite(SiteSpec{
		Domain:      "blog.example.com",
		Aliases:     []string{"www.blog.example.com"},
		DocRoot:     "/var/www/blog.example.com/public",
		RuntimeType: "php",
		PHPVersion:  "8.4",
		SSLEnabled:  true,
	})
	if err != nil {
		t.Fatalf("php RenderSite: %v", err)
	}
	if !strings.Contains(phpConf, "php8.4-fpm.sock") || !strings.Contains(phpConf, "listen 443 ssl;") || !strings.Contains(phpConf, "http2 on;") {
		t.Fatalf("unexpected php ssl conf:\n%s", phpConf)
	}

	proxyConf, err := RenderSite(SiteSpec{
		Domain:       "api.example.com",
		DocRoot:      "/var/www/api.example.com",
		RuntimeType:  "proxy",
		UpstreamPort: 3000,
	})
	if err != nil {
		t.Fatalf("proxy RenderSite: %v", err)
	}
	if !strings.Contains(proxyConf, "proxy_pass http://127.0.0.1:3000;") {
		t.Fatalf("unexpected proxy conf:\n%s", proxyConf)
	}

	if _, err := RenderSite(SiteSpec{Domain: "bad..domain", DocRoot: "/var/www/x", RuntimeType: "static"}); err == nil {
		t.Fatal("expected invalid domain error")
	}
	if _, err := RenderSite(SiteSpec{Domain: "ok.example.com", DocRoot: "/etc/passwd", RuntimeType: "static"}); err == nil {
		t.Fatal("expected doc_root outside /var/www error")
	}

	panelConf, err := RenderPanelHost("panel.example.com", true)
	if err != nil {
		t.Fatalf("RenderPanelHost: %v", err)
	}
	for _, want := range []string{
		"listen 80 default_server;",
		"listen 443 ssl default_server;",
		"return 444;",
		"server_name panel.example.com;",
		"/etc/manekpanel/certs/panel.example.com/fullchain.pem",
		"/.well-known/acme-challenge/",
		"/dav/",
		"/.well-known/jmap",
		"$manekpanel_wk_jmap_upstream",
		"Bearer mp_wm_",
		"/jmap/ws",
		"/jmap/",
		"/auth/",
		"/api/auth",
		"/mail/",
		`X-Robots-Tag "index, follow`,
		"/api/v1/admin/terminal/ws",
		"/api/v1/admin/backup-capsules/import/upload",
		"/api/v1/admin/backup-capsules/files/",
		"client_max_body_size 4G;",
		`X-Robots-Tag "noindex, nofollow, noarchive"`,
		"/var/www/bulwark-webmail",
	} {
		if !strings.Contains(panelConf, want) {
			t.Fatalf("RenderPanelHost missing %q:\n%s", want, panelConf)
		}
	}
	if strings.Contains(panelConf, "snappymail") || strings.Contains(panelConf, "php8.5-fpm") {
		t.Fatalf("RenderPanelHost must not contain legacy SnappyMail/PHP directives:\n%s", panelConf)
	}

	subConf, err := RenderMailSubdomainProxy("mta-sts.acme.test", true)
	if err != nil || !strings.Contains(subConf, "server_name mta-sts.acme.test;") {
		t.Fatalf("RenderMailSubdomainProxy failed: %v", err)
	}
	for _, want := range []string{
		"/.well-known/mta-sts.txt",
		"/.well-known/autoconfig/mail/config-v1.1.xml",
		"/autodiscover/autodiscover.xml",
		"/.well-known/acme-challenge/",
		"return 404;",
	} {
		if !strings.Contains(subConf, want) {
			t.Fatalf("RenderMailSubdomainProxy missing expected %q:\n%s", want, subConf)
		}
	}

	if !strings.Contains(panelConf, "location ^~ /internal/") || !strings.Contains(panelConf, "return 403;") {
		t.Fatalf("RenderPanelHost must block /internal/ externally:\n%s", panelConf)
	}
	for _, hdr := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if !strings.Contains(panelConf, hdr) {
			t.Fatalf("RenderPanelHost missing security header %q", hdr)
		}
	}

	if _, err := RenderSite(SiteSpec{Domain: "php.example.com", DocRoot: "/var/www/php.example.com", RuntimeType: "php", PHPVersion: "8.3; id"}); err == nil {
		t.Fatal("expected invalid php_version to be rejected")
	}
	if _, err := RenderSite(SiteSpec{Domain: "php.example.com", DocRoot: "/var/www/php.example.com\nreturn 200;", RuntimeType: "static"}); err == nil {
		t.Fatal("expected doc_root containing newline to be rejected")
	}
}

func TestRenderPanelHostWithOptsDynamicAndSecurity(t *testing.T) {
	httpOnlyConf, err := RenderPanelHostWithOpts(PanelHostOpts{
		Hostname:         "panel.example.net",
		SSLEnabled:       false,
		PanelUpstream:    "127.0.0.1:8080",
		StalwartUpstream: "http://127.0.0.1:8580",
	})
	if err != nil {
		t.Fatalf("RenderPanelHostWithOpts httpOnly: %v", err)
	}
	if strings.Contains(httpOnlyConf, "Strict-Transport-Security") {
		t.Fatalf("HTTP-only vhost must not emit Strict-Transport-Security:\n%s", httpOnlyConf)
	}
	for _, want := range []string{
		"server_tokens off;",
		"proxy_pass http://127.0.0.1:8080;",
		"location = /api/v1/mail/ledger/stream",
		"proxy_buffering off;",
		"location = /api/v1/admin/terminal/ws",
		"proxy_set_header Upgrade $http_upgrade;",
		"location ^~ /internal/",
	} {
		if !strings.Contains(httpOnlyConf, want) {
			t.Fatalf("HTTP RenderPanelHostWithOpts missing %q:\n%s", want, httpOnlyConf)
		}
	}

	tlsConf, err := RenderPanelHostWithOpts(PanelHostOpts{
		Hostname:           "panel.example.net",
		SSLEnabled:         true,
		SSLRejectHandshake: true,
		PanelUpstream:      "127.0.0.1:9090",
		StalwartUpstream:   "http://127.0.0.1:8680",
	})
	if err != nil {
		t.Fatalf("RenderPanelHostWithOpts tls: %v", err)
	}
	for _, want := range []string{
		"listen 443 ssl default_server;",
		"ssl_reject_handshake on;",
		"listen 443 ssl;",
		"http2 on;",
		"Strict-Transport-Security",
		"proxy_pass http://127.0.0.1:9090;",
		`set $manekpanel_jmap_upstream "127.0.0.1:8680";`,
		`set $manekpanel_jmap_upstream "127.0.0.1:9090";`,
		`if ($http_authorization ~* "^Bearer mp_wm_")`,
		"proxy_pass http://$manekpanel_jmap_upstream;",
		"location ^~ /.well-known/acme-challenge/",
	} {
		if !strings.Contains(tlsConf, want) {
			t.Fatalf("HTTPS RenderPanelHostWithOpts missing %q:\n%s", want, tlsConf)
		}
	}
}

func TestRenderSiteSuspendedAndIPv6(t *testing.T) {
	suspConf, err := RenderSite(SiteSpec{
		Domain:      "suspended.example.com",
		DocRoot:     "/var/www/suspended.example.com",
		RuntimeType: "php",
		PHPVersion:  "8.4",
		SSLEnabled:  true,
		Suspended:   true,
	})
	if err != nil {
		t.Fatalf("RenderSite suspended: %v", err)
	}
	for _, want := range []string{
		"listen 443 ssl;",
		"return 503",
		"temporarily suspended",
		"location /.well-known/acme-challenge/",
	} {
		if !strings.Contains(suspConf, want) {
			t.Fatalf("Suspended SSL site missing %q:\n%s", want, suspConf)
		}
	}

	v6Conf, err := RenderPanelHostWithOpts(PanelHostOpts{
		Hostname:   "panel6.example.net",
		SSLEnabled: true,
		ListenIPv6: true,
	})
	if err != nil {
		t.Fatalf("RenderPanelHostWithOpts IPv6: %v", err)
	}
	if !strings.Contains(v6Conf, "listen [::]:80;") || !strings.Contains(v6Conf, "listen [::]:443 ssl;") {
		t.Fatalf("expected IPv6 listen directives in panel vhost:\n%s", v6Conf)
	}
}
