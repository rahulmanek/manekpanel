# ManekPanel (by iDevelop Pro) — Master Architecture & Engineering Spec

> **Status:** Locked Baseline (Lead Engineer Spec)  
> **Scope:** Unified **Multi-Tenant Mail and Web Hosting Control Panel** covering Mail Delivery, Domains & DNS, Websites, Databases, Files/SFTP, SSL, Firewall, Backups, and Server Health.

---

## 1. Non-Negotiable Engineering Invariants

Every future feature and PR **must** obey these rules:

1. **Zero Silent Drops ("No Blind Debugging"):**
   - Every inbound and outbound email hitting the server must be logged in `mail_ledger` + `mail_events`.
   - Even when a rule blocks, rejects, or quarantines an email (e.g. `Mailbox A <-> xyz.com`), the message/metadata and exact rule reason must be visible in the Quarantine Queue / Delivery Ledger.
2. **Canonical Mail Store (JMAP + IMAP/SMTP):**
   - **Stalwart Mail Server** is the single canonical RFC 5322 mail store.
   - **Bulwark Lite** webmail uses **JMAP** (JSON/HTTP) to talk to Stalwart.
   - Outlook / Apple Mail / Thunderbird connect directly over ports `993` (IMAPS) and `465`/`587` (SMTPS/Submission) with zero sync glue.
   - PostgreSQL stores **control-plane state, rules, relay profiles, quarantine metadata, and delivery tracking**—never duplicate raw MIME blobs in custom SQL tables.
3. **Single Backend Language (Go):**
   - **No Node/Bun/Python/PHP sidecars** for backend or OS tasks.
   - All backend services (`manekpanel-api`, `manekpanel-agent`, `manekpanel-sftp`, `manekpanel`) are written in **Go** inside one `go.work` monorepo.
4. **Strict Privilege Separation:**
   - `manekpanel-api` runs as an **unprivileged user** (serves UI, API, MTA Hooks, Brevo webhooks, JMAP proxy, River jobs).
   - `manekpanel-agent` runs as **root** behind a locked-down local Unix socket RPC (future: mTLS/gRPC for multi-node clustering). **Never** use raw shell string interpolation from web handlers.
5. **Cloudflare-First DNS:**
   - No local authoritative DNS daemon load. DNS records (MX, SPF, DKIM, DMARC, MTA-STS) are synced & verified via **Cloudflare DNS API** (with manual copy-paste fallback if a domain is not on Cloudflare).

---

## 2. Locked Tech Stack

| Layer | Technology | Notes |
| :--- | :--- | :--- |
| **Backend & Agent** | **Go 1.27+** (`go.work`) | `huma` (OpenAPI 3.1 + Router), `pgx/v5`, `sqlc`, `riverqueue/river`, `go:embed` for UI |
| **Mail Engine** | **Stalwart Mail Server** (Rust) | JMAP, IMAP4, POP3, SMTP, Sieve, Spam/Bayes, DKIM/SPF/DMARC/ARC, HTTP MTA Hooks |
| **Database & Queue** | **PostgreSQL 14+** | ACID source of truth, `pg_trgm` search, and River background job queue |
| **DNS & TLS** | **Cloudflare API** + **Go ACME (`lego`)** | Automated DNS records & SSL certs without `certbot` |
| **Web & Webmail** | **Nginx** + **PHP-FPM** + **Bulwark Lite** | Dynamic Nginx vhost compiler, multi-version PHP-FPM runtime detection, and static JMAP webmail (`/mail/`) |
| **Frontend** | **React + TypeScript + Vite + Tailwind + shadcn/ui** | TanStack Router & Query, typed SDK via `openapi-typescript` from Go OpenAPI spec |

---

## 3. Monorepo Layout

```text
manekpanel/
├── AGENTS.md                  # Mandatory rules for all AI coding sessions
├── ARCHITECTURE.md            # This master spec (keep updated on schema/module changes)
├── go.work
├── apps/
│   ├── manekpanel-api/          # Unprivileged API, MTA Hooks, Webhooks, JMAP proxy, River worker, embedded UI
│   ├── manekpanel-agent/        # Privileged host daemon (Unix socket RPC -> systemd, nginx, ACME, files, nftables)
│   ├── manekpanel-sftp/         # Unprivileged Go SFTP daemon (`manekpanel-sftp` user, jailed `/var/www`, `www-data` group)
│   └── manekpanel/              # Admin CLI for bootstrap, recovery & diagnostics
├── internal/
│   ├── config/                # Typed env/config loader
│   ├── backup/                # Full-stack backup manifest, disk headroom & .mpbak AEAD zstd capsules
│   ├── crypto/                # AES-256-GCM encryption & signed token verification
│   ├── db/                    # SQL migrations (goose) + sqlc generated queries
│   ├── mail/
│   │   ├── stalwart/          # Stalwart REST Admin + JMAP client + telemetry/IP guard sync
│   │   ├── rules/             # Separate Inbound & Outbound Rule Engine
│   │   ├── hooks/             # Stalwart HTTP MTA Hook handlers
│   │   ├── telemetry/         # Stalwart webhook delivery ingestion & timeline builder
│   │   ├── diag/              # Plain-English SMTP / IPv6 / DNS diagnostic translator
│   │   ├── relay/             # Provider-agnostic outbound relay adapter registry
│   │   └── brevo/             # Brevo SMTP/API & webhook ingestion
│   ├── migrate/cpanel/        # cPanel/Roundcube SSH/SFTP Maildir importer
│   ├── dns/cloudflare/        # Cloudflare DNS sync + MX/SPF/DKIM/DMARC/PTR/RBL verifier
│   ├── netguard/              # Safe outbound dialer & SSRF guard
│   ├── security/firewall/     # nftables ruleset compiler
│   ├── web/                   # Go ACME HTTP-01 + Nginx vhost compiler
│   ├── agent/rpc/             # Shared RPC contract between manekpanel-api and manekpanel-agent
│   └── auth/                  # Session auth, 2FA (TOTP), audit helpers
└── deploy/
    ├── install.sh             # Production one-command idempotent installer (Ubuntu/Debian)
    ├── README.md              # Deployment flags & environment guide
    ├── stalwart/              # Stalwart JSON config template (`config.json.tmpl`)
    ├── nginx/                 # Production Nginx panel reverse-proxy templates
    ├── nftables/              # Base nftables ruleset template (`manekpanel.nft.tmpl`)
    ├── bulwark/               # Bulwark Lite JMAP webmail build & config (`/mail/`)
    ├── fail2ban/              # sshd & stalwart jails
    └── systemd/               # Unit & timer files (`manekpanel-api`, `manekpanel-agent`, `manekpanel-sftp`, `stalwart-mail`, `manekpanel-cert-renew`)
```

---

## 4. Phase 1 Mail System Design

### 4.1 Per-Mailbox Outbound Routing (Strict Setting)
- Each mailbox has `outbound_mode`: `'direct' | 'relay'` and optional `relay_profile_id`.
- `relay_profiles` stores encrypted SMTP/API credentials (AES-256-GCM) for **Brevo**, **Amazon SES**, **Postmark**, or **Dev Smarthost** (when Port 25 is restricted).
- Routing changes sync to Stalwart `MtaRoute` + outbound strategy expressions so **Mailbox A sends Direct** while **Mailbox B sends via Brevo** with zero reloads.
- Cloudflare DNS checker ensures **both** server IP and Brevo (`include:spf.brevo.com` + Brevo DKIM selectors) are aligned under DMARC.

### 4.2 Separate Inbound & Outbound Rule Engines
- Stalwart calls `manekpanel-api` via **HTTP MTA Hooks** on `mail`, `rcpt`, `data`, and `delivery`.
- `mail_rules` are strictly scoped by `mailbox_id` + `direction` (`inbound` | `outbound`) + `priority`.
- **Supported Conditions:** Sender/Recipient exact or wildcard/domain (`@xyz.com`), Subject/Header regex, Attachment extension/MIME, Message size, Spam score.
- **Supported Actions:**
  - `allow` (continue delivery)
  - `block_logged` (reject/stop with SMTP reason + full ledger capture so nothing vanishes silently)
  - `quarantine` (hold in `quarantine_queue` until Admin clicks **Approve & Release** or **Delete**)
  - `tag_subject` / `rewrite_header`
  - `auto_bcc` / `forward` / `move_folder`
  - `webhook` (async HTTP POST via River)

### 4.3 Database Schema (`0001_v2_architecture.sql`)
Single relational schema with `set_updated_at()` triggers, `tenants` multi-tenant root (`00000000-0000-0000-0000-000000000001`), explicit `CASCADE`/`RESTRICT` foreign keys, and `pg_trgm` GIN search indexing:
1. **Tenancy, IAM & Settings:** `tenants`, `users` (including operator profile, UI preferences, notification subscriptions, TOTP 2FA anti-replay state), `sessions`, `audit_logs`, unified `system_settings` (dynamic `panel_hostname`, `panel_brand_name`, `default_dkim_selector`, `panel_base_path`, `webmail_base_path`, customizable public root landing page fields, SVG branding assets, Fail2ban/rate-limit thresholds, spam filtering, DB/Trash retention days), `relay_profiles`.
2. **Mail Core & Routing:** `domains` (hosting-level identity + `deleted_at` soft-delete trash), `domain_mail_configs` (1:1 DKIM keys, catch-all, MTA-STS, outbound routing), `mailboxes` (with typed `autoresponder_*` columns & per-mailbox rate/active state), `aliases`.
3. **Rule Engine & Tracking:** `mail_policies`, `mailbox_policies` (ordered M:N join), `mail_rules`, `mail_send_counters`, `autoresponder_logs`.
- **Telemetry, Quarantine & Analytics Rollups (`pg_trgm` Accelerated, `0008_advanced_mail_analytics.sql`):**
   - Raw & recipient layer: `mail_ledger` (extended with `tenant_id`, transport `tls_used`/`tls_version`, `client_ip`/`client_ptr`/`sasl_login`, `size_bytes`, `is_internal`, `spf_result`/`dkim_result`/`dmarc_result`, `recipient_count`), `mail_events` (partial unique idempotency index on `(source, external_event_id)` + `occurred_at`), `mail_ledger_recipients` (auto-extracted `recipient_domain`, `delivery_latency_ms` vs attempt `latency_ms`, cumulative `attempt_count`, monotonic out-of-order status protection), `quarantine_items`.
   - Durable 12+ month rollup layer: `mail_hourly_rollups` (UTC hourly buckets enabling exact `AT TIME ZONE` rendering across DST & half-hour timezones, separated `confirmed_delivered` vs `relayed_handoff`, first-attempt vs retried, latency histograms), `mail_daily_mailbox_rollups`, `mail_daily_provider_rollups`, `mail_daily_smtp_error_rollups`, `analytics_dirty_hours` & `analytics_rollup_state` (trigger + cursor incremental reconciliation preserving historical rollups across `ledger_retention_days` pruning).
   - Intelligence, Security & Infra: `mail_security_events` + `mail_security_daily_rollups` (`auth_failed`, `auth_success`, `auth_ban`, `smtp_connect`, isolated from `mail_ledger`), `server_metrics_samples` (1-minute host CPU/RAM/disk/net/queue/services via `manekpanel-agent`), `analytics_alerts` (explainable non-destructive baseline anomaly findings), `analytics_report_schedules`, and `analytics_settings` (`400` days default analytics retention).
5. **Hosting, Universal SSL & Admin Operations:** `websites`, universal `ssl_certificates` (`panel_host` / `mail_subdomain` / `website`), `managed_databases`, `sftp_accounts`, `firewall_rules`, `backup_targets`, `backup_runs`, `cron_jobs`, `server_nodes`, `background_jobs`.
6. **cPanel / Roundcube Mail Migration (`0001_v2_architecture.sql` + `internal/migrate/cpanel`):** `migration_runs`, `migration_domains`, `migration_mailboxes`, and `migration_synced_messages` supporting read-only SSH/SFTP Maildir discovery, dual Roundcube SQLite/MySQL extraction, native `$6$` SHA-512 hash import + Admin SASL PLAIN IMAP sync into Stalwart, incremental delta syncs, and direct Stalwart JMAP Contacts (`ContactCard/set`) & Identities/Signatures (`Identity/set`) provisioning for Bulwark Lite webmail (`/mail/`).

---

## 5. Implemented Modules & Future Roadmap

- **Implemented in `v1.0.0`:**
  - **Core & Auth:** `manekpanel-api`, `manekpanel-agent` (Unix RPC), Session Auth + TOTP 2FA, Audit Logs, White-label Branding.
  - **Mail Server:** Domains, Mailboxes, Quotas, Aliases, Autoresponders, Cloudflare DNS Sync, Separate Inbound/Outbound Rules, Per-Mailbox Direct vs. Relay Routing, Quarantine Queue, Unified Delivery Ledger, Bulwark JMAP Webmail (`/mail/`), Queue & IP Health, cPanel/Roundcube Migration.
  - **Web, Databases & Files:** Nginx vhost compiler + validation/rollback, PHP-FPM site hosting, Go ACME AutoSSL, MariaDB/PostgreSQL provisioning, Web File Manager, Jailed Go SFTP (`manekpanel-sftp`).
  - **Security & Ops:** `nftables` firewall, Fail2ban jails, full-stack Restic Local/S3/R2 backups (`PG + MariaDB + Stalwart Mail + Websites + Configs`) with cgroup caps, 1-click granular Restore & Verify, portable `.mpbak` export/import capsules, Web Terminal (`creack/pty` + `xterm.js`), Cron manager.
- **Future Roadmap:** Node/Docker app manager, CrowdSec integration, Multi-server `manekpanel-agent` clustering over mTLS/gRPC.

---

## 6. Deployment Target Notes

- **Production Installer & Migration:** Use `deploy/install.sh` (or `deploy/README.md`) for clean Ubuntu 22.04+/Debian 12+ installation with isolated env files (`/etc/manekpanel/{manekpanel,agent,sftp,stalwart,install}.env`) and `manekpanel migrate`. Dynamic platform identity (`panel_hostname`, `panel_brand_name`, `default_dkim_selector`, `panel_base_path`) is managed directly from **Server Settings** or installer flags.
- **Security:** Never commit VPS passwords, API keys, or DKIM private keys to the repository. All secrets live in `.env` / encrypted Postgres columns.
