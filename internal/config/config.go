package config

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
)

// Config holds runtime settings for manekpanel-api, manekpanel-agent, manekpanel-sftp, and manekpanel CLI.
type Config struct {
	ListenAddr             string
	DatabaseURL            string
	HasExplicitDatabaseURL bool
	RedisAddr              string
	MasterKeyHex           string
	AgentSocketPath        string
	StalwartBaseURL        string
	StalwartAdminKey       string
	StalwartSMTPHost       string
	StalwartLMTPHost       string
	HookBearerSecret       string
	QuarantineDir          string
	Hostname               string
	DevInsecureCookie      bool
	AllowDevDefaults       bool
	TrustedProxies         []netip.Prefix
	AllowPrivateRelays     bool
}

// Load reads configuration from environment variables (falling back to /etc/manekpanel/manekpanel.env if present).
func Load() Config {
	loadEnvDefaults("/etc/manekpanel/manekpanel.env")
	devCookie := os.Getenv("PANEL_DEV_INSECURE_COOKIE") == "1"
	allowDev := os.Getenv("PANEL_ALLOW_DEV_DEFAULTS") == "1"
	explicitDB := strings.TrimSpace(os.Getenv("PANEL_DATABASE_URL"))
	dbURL := explicitDB
	if dbURL == "" && allowDev {
		dbURL = "postgres://manekpanel:manekpanel@127.0.0.1:5432/manekpanel?sslmode=disable"
	}
	return Config{
		ListenAddr:             envOr("PANEL_LISTEN_ADDR", "127.0.0.1:8080"),
		DatabaseURL:            dbURL,
		HasExplicitDatabaseURL: explicitDB != "",
		RedisAddr:              envOr("PANEL_REDIS_ADDR", "127.0.0.1:6379"),
		MasterKeyHex:           strings.TrimSpace(os.Getenv("PANEL_MASTER_KEY")),
		AgentSocketPath:        envOr("PANEL_AGENT_SOCKET", "/run/manekpanel-agent/agent.sock"),
		StalwartBaseURL:        strings.TrimRight(envOr("STALWART_BASE_URL", "http://127.0.0.1:8085"), "/"),
		StalwartAdminKey:       strings.TrimSpace(os.Getenv("STALWART_ADMIN_KEY")),
		StalwartSMTPHost:       envOr("STALWART_SMTP_HOST", "127.0.0.1:587"),
		StalwartLMTPHost:       envOr("STALWART_LMTP_HOST", "127.0.0.1:24"),
		HookBearerSecret:       strings.TrimSpace(os.Getenv("PANEL_HOOK_SECRET")),
		QuarantineDir:          envOr("PANEL_QUARANTINE_DIR", "/var/lib/manekpanel/quarantine"),
		Hostname:               envOr("PANEL_HOSTNAME", "mail.localhost"),
		DevInsecureCookie:      devCookie,
		AllowDevDefaults:       allowDev,
		TrustedProxies:         parseTrustedProxies(envOr("PANEL_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")),
		AllowPrivateRelays:     os.Getenv("PANEL_ALLOW_PRIVATE_RELAY_TARGETS") == "1",
	}
}

// LoadFromEnvFile loads overrides from an alternate env file path before calling Load defaults.
func LoadFromEnvFile(path string) Config {
	loadEnvDefaults(path)
	return Load()
}

func parseTrustedProxies(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(addr.Unmap(), bits))
		}
	}
	return out
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func loadEnvDefaults(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}
