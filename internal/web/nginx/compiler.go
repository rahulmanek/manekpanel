package nginx

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	validDomainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	validPHPVersRe = regexp.MustCompile(`^(?:7\.[0-4]|8\.[0-9])$`)
	nginxVersionRe = regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)
)

// SupportsSSLRejectHandshake reports whether the local Nginx binary supports ssl_reject_handshake (>= 1.19.4).
func SupportsSSLRejectHandshake() bool {
	out, err := exec.Command("nginx", "-v").CombinedOutput()
	if err != nil {
		return false
	}
	return parseNginxSupportsSSLRejectHandshake(string(out))
}

func parseNginxSupportsSSLRejectHandshake(versionText string) bool {
	m := nginxVersionRe.FindStringSubmatch(versionText)
	if len(m) != 4 {
		return false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	if maj != 1 {
		return maj > 1
	}
	if min != 19 {
		return min > 19
	}
	return patch >= 4
}

// IsValidDomain reports whether dom is a normalized valid multi-label DNS domain name.
func IsValidDomain(dom string) bool {
	return validDomainRe.MatchString(strings.ToLower(strings.TrimSpace(dom)))
}

func validateNginxArgPath(p, field string) error {
	if strings.ContainsAny(p, " \t\r\n;{}#\"'") {
		return fmt.Errorf("%s contains forbidden characters", field)
	}
	return nil
}

// SiteSpec defines a declarative website vhost rendered by the Nginx compiler.
type SiteSpec struct {
	Domain       string
	Aliases      []string
	DocRoot      string
	RuntimeType  string // static | php | proxy
	PHPVersion   string
	UpstreamPort int
	SSLEnabled   bool
	Suspended    bool
	CertPath     string
	KeyPath      string
}

// RenderSite validates spec and returns a deterministic Nginx server block configuration.
func RenderSite(spec SiteSpec) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(spec.Domain))
	if !validDomainRe.MatchString(dom) {
		return "", fmt.Errorf("invalid domain %q", spec.Domain)
	}
	cleanRoot := filepath.Clean(spec.DocRoot)
	if !strings.HasPrefix(cleanRoot, "/var/www/") {
		return "", fmt.Errorf("doc_root must be inside /var/www/")
	}
	if err := validateNginxArgPath(cleanRoot, "doc_root"); err != nil {
		return "", err
	}
	names := []string{dom}
	for _, a := range spec.Aliases {
		al := strings.ToLower(strings.TrimSpace(a))
		if al != "" {
			if !validDomainRe.MatchString(al) {
				return "", fmt.Errorf("invalid alias %q", a)
			}
			names = append(names, al)
		}
	}
	serverNames := strings.Join(names, " ")

	var runtimeBlock string
	if spec.Suspended {
		runtimeBlock = `    location / {
        default_type text/html;
        return 503 '<!doctype html><html><body style="font-family:sans-serif;text-align:center;padding:64px"><h2>503 Service Unavailable</h2><p>This website is temporarily suspended.</p></body></html>';
    }`
	} else {
		switch spec.RuntimeType {
		case "static", "":
			runtimeBlock = fmt.Sprintf(`    root %s;
    index index.html index.htm;

    location / {
        try_files $uri $uri/ =404;
    }`, cleanRoot)
		case "php":
			ver := strings.TrimSpace(spec.PHPVersion)
			if ver == "" {
				ver = "8.3"
			}
			if !validPHPVersRe.MatchString(ver) {
				return "", fmt.Errorf("invalid php_version %q", spec.PHPVersion)
			}
			runtimeBlock = fmt.Sprintf(`    root %s;
    index index.php index.html;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php%s-fpm.sock;
    }`, cleanRoot, ver)
		case "proxy":
			if spec.UpstreamPort < 1 || spec.UpstreamPort > 65535 {
				return "", fmt.Errorf("invalid upstream_port %d", spec.UpstreamPort)
			}
			runtimeBlock = fmt.Sprintf(`    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }`, spec.UpstreamPort)
		default:
			return "", fmt.Errorf("unsupported runtime_type %q", spec.RuntimeType)
		}
	}

	if !spec.SSLEnabled {
		return fmt.Sprintf(`server {
    listen 80;
    server_name %s;

    location /.well-known/acme-challenge/ {
        root /var/www/_acme;
    }

%s
}
`, serverNames, runtimeBlock), nil
	}

	certPath := spec.CertPath
	if certPath == "" {
		certPath = fmt.Sprintf("/etc/manekpanel/certs/%s/fullchain.pem", dom)
	} else if err := validateNginxArgPath(certPath, "cert_path"); err != nil {
		return "", err
	}
	keyPath := spec.KeyPath
	if keyPath == "" {
		keyPath = fmt.Sprintf("/etc/manekpanel/certs/%s/privkey.pem", dom)
	} else if err := validateNginxArgPath(keyPath, "key_path"); err != nil {
		return "", err
	}

	return fmt.Sprintf(`server {
    listen 80;
    server_name %s;

    location /.well-known/acme-challenge/ {
        root /var/www/_acme;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    http2 on;
    server_name %s;

    ssl_certificate %s;
    ssl_certificate_key %s;

%s
}
`, serverNames, serverNames, certPath, keyPath, runtimeBlock), nil
}

// PanelHostOpts configures dynamic Nginx host rendering for the control plane and same-origin JMAP/Webmail proxy.
type PanelHostOpts struct {
	Hostname           string
	SSLEnabled         bool
	SSLRejectHandshake bool
	ListenIPv6         bool
	PanelUpstream      string
	StalwartUpstream   string
}

// RenderPanelHost renders the main control plane Nginx vhost dynamically for hostname using default local upstreams.
func RenderPanelHost(hostname string, sslEnabled bool) (string, error) {
	return RenderPanelHostWithOpts(PanelHostOpts{
		Hostname:   hostname,
		SSLEnabled: sslEnabled,
	})
}

func normalizeNginxUpstream(raw, fallback string) (string, error) {
	u := strings.TrimSpace(raw)
	u = strings.TrimPrefix(u, "http://")
	u = strings.TrimPrefix(u, "https://")
	if idx := strings.IndexByte(u, '/'); idx >= 0 {
		u = u[:idx]
	}
	if strings.HasPrefix(u, ":") {
		u = "127.0.0.1" + u
	}
	if u == "" {
		u = fallback
	}
	if err := validateNginxArgPath(u, "upstream"); err != nil {
		return "", err
	}
	return u, nil
}

// RenderPanelHostWithOpts renders the main control plane Nginx vhost dynamically with configurable upstreams.
func RenderPanelHostWithOpts(opts PanelHostOpts) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(opts.Hostname))
	if !validDomainRe.MatchString(dom) {
		return "", fmt.Errorf("invalid panel hostname %q", opts.Hostname)
	}
	panelUp, err := normalizeNginxUpstream(opts.PanelUpstream, "127.0.0.1:8080")
	if err != nil {
		return "", err
	}
	swUp, err := normalizeNginxUpstream(opts.StalwartUpstream, "127.0.0.1:8085")
	if err != nil {
		return "", err
	}
	acmeLoc := `    location ^~ /.well-known/acme-challenge/ {
        root /var/www/_acme;
        default_type "text/plain";
        try_files $uri =404;
    }`
	sharedAppLocs := fmt.Sprintf(`    location = /.well-known/caldav {
        return 301 /dav/;
    }

    location = /.well-known/carddav {
        return 301 /dav/;
    }

    location /dav/ {
        set $manekpanel_dav_upstream "%s";
        if ($http_authorization ~* "^Bearer mp_wm_") {
            set $manekpanel_dav_upstream "%s";
        }
        proxy_pass http://$manekpanel_dav_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Same-origin Stalwart JMAP and OAuth endpoints for Bulwark Lite Webmail (no CORS needed)
    location = /.well-known/jmap {
        set $manekpanel_wk_jmap_upstream "%s";
        if ($http_authorization ~* "^Bearer mp_wm_") {
            set $manekpanel_wk_jmap_upstream "%s";
        }
        proxy_pass http://$manekpanel_wk_jmap_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /.well-known/oauth-authorization-server {
        proxy_pass http://%s/.well-known/oauth-authorization-server;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /jmap/ws {
        set $manekpanel_ws_upstream "%s";
        if ($http_authorization ~* "^Bearer mp_wm_") {
            set $manekpanel_ws_upstream "%s";
        }
        proxy_pass http://$manekpanel_ws_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }

    location ^~ /jmap/ {
        set $manekpanel_jmap_upstream "%s";
        if ($http_authorization ~* "^Bearer mp_wm_") {
            set $manekpanel_jmap_upstream "%s";
        }
        proxy_pass http://$manekpanel_jmap_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 300s;
    }

    location = /api/auth {
        proxy_pass http://%s/api/auth;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /api/discover {
        proxy_pass http://%s/api/discover;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location ^~ /auth/ {
        proxy_pass http://%s/auth/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Bulwark Lite Static JMAP Webmail (/mail/) — root maps /mail/* to /var/www/bulwark-webmail/mail/*
    location = /mail {
        return 301 /mail/;
    }

    location ^~ /mail/_next/static/ {
        root /var/www/bulwark-webmail;
        add_header Cache-Control "public, max-age=31536000, immutable" always;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options SAMEORIGIN always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
    }

    location = /mail/manifest.webmanifest {
        root /var/www/bulwark-webmail;
        types { }
        default_type application/manifest+json;
    }

    location = /mail/config.json {
        root /var/www/bulwark-webmail;
        add_header Cache-Control "no-cache" always;
        add_header X-Content-Type-Options nosniff always;
    }

    location = /mail/policy.json {
        root /var/www/bulwark-webmail;
        add_header Cache-Control "no-cache" always;
        add_header X-Content-Type-Options nosniff always;
    }

    location ~ ^/mail/(?<locale>[a-zA-Z-]+)/(?<surface>mail|calendar|tasks|contacts|files|settings|login|pro)(/.*)?$ {
        root /var/www/bulwark-webmail;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options SAMEORIGIN always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        add_header X-Robots-Tag "index, follow, max-image-preview:large, max-snippet:-1" always;
        try_files $uri $uri/ $uri/index.html /mail/$locale/$surface/index.html;
    }

    location /mail/ {
        root /var/www/bulwark-webmail;
        index index.html;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options SAMEORIGIN always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        add_header X-Robots-Tag "index, follow, max-image-preview:large, max-snippet:-1" always;
        try_files $uri $uri/ $uri/index.html =404;
        error_page 404 /mail/404.html;
    }

    location ^~ /internal/ {
        return 403;
    }

    location = /api/v1/mail/ledger/stream {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        chunked_transfer_encoding off;
        proxy_read_timeout 3600s;
    }

    location = /api/v1/admin/terminal/ws {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
    }

    location = /api/v1/admin/backup-capsules/import/upload {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        client_max_body_size 4G;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 1800s;
        proxy_send_timeout 1800s;
    }

    location ^~ /api/v1/admin/backup-capsules/files/ {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_read_timeout 1800s;
        proxy_send_timeout 1800s;
    }`, swUp, panelUp, swUp, panelUp, swUp, swUp, panelUp, swUp, panelUp, swUp, swUp, swUp, panelUp, panelUp, panelUp, panelUp)

	proxyHTTP := fmt.Sprintf(`    location / {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options DENY always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
    }`, panelUp)

	listen80 := "    listen 80;"
	listen443 := "    listen 443 ssl;"
	listen80Def := "    listen 80 default_server;"
	listen443Def := "    listen 443 ssl default_server;"
	if opts.ListenIPv6 {
		listen80 += "\n    listen [::]:80;"
		listen443 += "\n    listen [::]:443 ssl;"
		listen80Def += "\n    listen [::]:80 default_server;"
		listen443Def += "\n    listen [::]:443 ssl default_server;"
	}

	rejectHTTP := fmt.Sprintf(`server {
%s
    server_name _;
    server_tokens off;
    return 444;
}`, listen80Def)

	if !opts.SSLEnabled {
		return fmt.Sprintf(`%s

server {
%s
    server_name %s;

    server_tokens off;
    client_max_body_size 50M;

%s

%s

%s
}
`, rejectHTTP, listen80, dom, acmeLoc, sharedAppLocs, proxyHTTP), nil
	}

	proxyHTTPS := fmt.Sprintf(`    location / {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options DENY always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    }`, panelUp)

	certPath := fmt.Sprintf("/etc/manekpanel/certs/%s/fullchain.pem", dom)
	keyPath := fmt.Sprintf("/etc/manekpanel/certs/%s/privkey.pem", dom)
	rejectHTTPS := fmt.Sprintf(`server {
%s
    server_name _;
    ssl_certificate     %s;
    ssl_certificate_key %s;
    server_tokens off;
    return 444;
}`, listen443Def, certPath, keyPath)
	if opts.SSLRejectHandshake {
		rejectHTTPS = fmt.Sprintf(`server {
%s
    server_name _;
    ssl_reject_handshake on;
}`, listen443Def)
	}

	return fmt.Sprintf(`%s

%s

server {
%s
    server_name %s;

    server_tokens off;

%s

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
%s
    http2 on;
    server_name %s;

    server_tokens off;

    ssl_certificate     %s;
    ssl_certificate_key %s;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:PanelSSL:10m;
    ssl_session_timeout 10m;

    client_max_body_size 50M;

%s

%s

%s
}
`, rejectHTTP, rejectHTTPS, listen80, dom, acmeLoc, listen443, dom, certPath, keyPath, acmeLoc, sharedAppLocs, proxyHTTPS), nil
}

// RenderMailSubdomainProxy renders an Nginx virtual host for mta-sts.<domain> or autoconfig.<domain>
// exposing only mail autodiscovery/MTA-STS routes so the control plane API/UI is never exposed on client domains.
func RenderMailSubdomainProxy(subdomain string, sslEnabled bool) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(subdomain))
	if !validDomainRe.MatchString(dom) {
		return "", fmt.Errorf("invalid mail subdomain %q", subdomain)
	}
	mailLocs := `    location ^~ /.well-known/acme-challenge/ {
        root /var/www/_acme;
        default_type "text/plain";
        try_files $uri =404;
    }

    location = /.well-known/mta-sts.txt {
        proxy_pass http://127.0.0.1:8080/.well-known/mta-sts.txt;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /.well-known/autoconfig/mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8080/.well-known/autoconfig/mail/config-v1.1.xml;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /autodiscover/autodiscover.xml {
        proxy_pass http://127.0.0.1:8080/autodiscover/autodiscover.xml;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        return 404;
    }`
	if !sslEnabled {
		return fmt.Sprintf(`server {
    listen 80;
    server_name %s;

%s
}
`, dom, mailLocs), nil
	}
	certPath := fmt.Sprintf("/etc/manekpanel/certs/%s/fullchain.pem", dom)
	keyPath := fmt.Sprintf("/etc/manekpanel/certs/%s/privkey.pem", dom)
	return fmt.Sprintf(`server {
    listen 80;
    server_name %s;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/_acme;
        default_type "text/plain";
        try_files $uri =404;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    http2 on;
    server_name %s;

    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

%s
}
`, dom, dom, certPath, keyPath, mailLocs), nil
}
