# ManekPanel (by iDevelop Pro) — Production Deployment Guide

Single-command interactive & unattended installation and idempotent upgrade guide for Ubuntu 22.04+ / Debian 12+ hosts.

## Requirements

- **OS:** Fresh Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Ubuntu 26.04 LTS, or Debian 12+ (`x86_64` or `aarch64`) running `systemd` as PID 1.
- **Resources:** Minimum 1536 MB RAM recommended (aborts below 512 MB; adds a 2 GB `/swapfile` on disk when RAM < 2 GB and disk allows), minimum 5 GB free disk recommended (aborts below 2 GB). Build artifacts use disk-backed `/var/tmp` instead of RAM `tmpfs` `/tmp`.
- **Clean Server:** No conflicting MTA/IMAP/Web daemons (`postfix`, `exim4`, `dovecot`, `sendmail`, `apache2`, `caddy`) bound on ports `25, 80, 443, 465, 587, 993, 995, 2022, 4190, 8080, 8085`.
- **DNS:** An `A` record (plus optional `AAAA` on IPv6 hosts — Nginx binds dual-stack automatically when IPv6 is enabled) pointing your panel/mail FQDN (e.g. `post.example.com`) to the VPS IP for automated Let's Encrypt HTTP-01 TLS issuance.

## One-Command Installation

```bash
sudo bash deploy/install.sh --hostname post.example.com --email admin@example.com
```

### Interactive Wizard vs Unattended Flags

Run `sudo bash deploy/install.sh` with no arguments on a live SSH session to start the **4-step Setup Wizard** (system and network checks, interactive arrow-key Stack Profile and component checklist, and saved `[defaults]` reuse on Enter; detailed build output is saved to `/var/log/manekpanel-install.log`), or pass flags for automated provisioning:

| Flag | Description |
| :--- | :--- |
| `--hostname <fqdn>` | Primary panel and mail server FQDN (required if host lacks a valid FQDN). |
| `--email, --admin-email <email>` | Initial `owner` login email and Let's Encrypt ACME registration email. |
| `--admin-password <pass>` | Pin initial `owner` password (otherwise a random 22-char secret is generated). |
| `--brand <name>` | Customize panel & webmail brand title (default: `"ManekPanel"`). |
| `--panel-path <slug>` | Configure custom Admin Panel URL path leaving `/` as public landing page (default: `"/manekpanel"`). |
| `--dkim-selector <sel>` | Configure initial DKIM selector for server & new domains (default: `"manekpanel"`). |
| `--repo-url <url>` | Optional Git/tarball URL when running `install.sh` standalone without pre-copying source. |
| `--repo-branch <branch>` | Git branch to clone with `--repo-url` (default: `main`). |
| `--favicon <file.svg>` | Optional custom white-label Favicon SVG (`< 128 KB`). |
| `--logo-light <file.svg>` | Optional custom light-surface Logo SVG (`< 128 KB`). |
| `--logo-dark <file.svg>` | Optional custom dark-surface Logo SVG (`< 128 KB`). |
| `--db-pass <pass>` | Pin/update the PostgreSQL `manekpanel` password across DB and `.env` files. |
| `--stalwart-version <tag>` | Override pinned Stalwart GitHub release tag (default: `v1.3.0`). |
| `--bulwark-tag <tag>` | Override pinned Bulwark Webmail git tag (default: `1.22.2`). |
| `--no-ssl` | Skip Let's Encrypt HTTP-01 and serve HTTPS with a self-signed certificate. |
| `--strict-ssl` | Abort installation instead of falling back to self-signed TLS if ACME fails. |
| `--skip-php` | Skip auto-installing distro `php-fpm` runtime package. |
| `--skip-webmail` | Skip building/deploying Bulwark Lite JMAP Webmail (`/mail/`). |
| `--require-webmail` | Abort installation if Bulwark Webmail cannot be built/deployed. |
| `--skip-firewall` | Skip writing and applying `nftables` rules (`/etc/nftables.d/manekpanel.nft`). |
| `--build-from-source` | Recompile Go binaries and React UI even if `./bin/*` binaries exist. |
| `-y, --non-interactive` | Fail fast rather than prompting if required flags are missing (reuses saved defaults). |

### Pinned Release Stack (ManekPanel `1.0.0`)

`deploy/install.sh` pins exact verified upstream releases with SHA256 verification (`amd64`/`arm64`):
- **Stalwart Mail:** `v1.3.0` | **Bulwark Webmail:** `1.22.2` | **Go:** `go1.27.5` | **Node.js:** `v26.15.0` (Lithium LTS) | **`pnpm`:** `12.29.0`

## What the Installer Configures

1. **System Users & Privilege Boundaries**
   - `manekpanel` (`manekpanel-api.service`): unprivileged HTTP/UI API bound strictly to `127.0.0.1:8080` (`PANEL_ALLOW_DEV_DEFAULTS=0`), talks to `manekpanel-agent` over `/run/manekpanel-agent/agent.sock`.
   - `root:manekpanel` (`manekpanel-agent.service`): privileged host RPC agent managing Nginx, ACME, nftables, Fail2ban, backups, PostgreSQL (`root` peer superuser), MariaDB, PHP-FPM discovery, and `manekpanel-sftp:www-data` website ownership.
   - `manekpanel-sftp` (`manekpanel-sftp.service`): unprivileged Pure-Go SFTP daemon on port `2022` reading only `/etc/manekpanel/sftp.env`.
   - `stalwart-mail` (`stalwart-mail.service`): Stalwart Mail Server v1.x using RocksDB (`/var/lib/stalwart-mail/data`) and `/etc/stalwart-mail/config.json`, exposing JMAP/admin only on `127.0.0.1:8085` plus SMTP/IMAP/ManageSieve ports (`25, 465, 587, 993, 995, 4190`).
2. **Strict Secrets Isolation (`/etc/manekpanel/*.env`, mode `0600`)**
   - `/etc/manekpanel/manekpanel.env` (`manekpanel:manekpanel`)
   - `/etc/manekpanel/agent.env` (`root:root`, non-secret endpoints & DB socket DSNs only)
   - `/etc/manekpanel/sftp.env` (`manekpanel-sftp:www-data`)
   - `/etc/manekpanel/stalwart.env` (`stalwart-mail:stalwart-mail`, holds `PANEL_HOOK_SECRET` only after bootstrap)
   - `/etc/manekpanel/install.env` (`root:root`, non-secret ACME metadata for `manekpanel-cert-renew.timer`)
3. **Security Stack & TLS Automation**
   - Nginx (`deploy/nginx/panel.conf.tmpl`) terminates HTTPS, serves `/mail/` static assets, proxies JMAP same-origin, enables unbuffered SSE/WebSocket proxying, and returns `403` for external `/internal/*` requests.
   - `manekpanel-cert-renew.timer` checks host certificate expiration daily and renews via `manekpanel issue-ssl` + `manekpanel sync-stalwart-cert` when `< 30` days remain.
   - Fail2ban watches SSH (`sshd`) and Stalwart plain-text logs (`/var/log/stalwart/stalwart.log*` via `deploy/fail2ban/stalwart-{filter,jail}.conf`).
   - `nftables` applies `table inet manekpanel` with hard-pinned anti-lockout ports (`22`, active `SSH_PORT`, `2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190`).

## Upgrading an Existing Server (`manekpanel update`)

Use `manekpanel update` (not `install.sh`) to upgrade ManekPanel on a live server:

```bash
sudo manekpanel update --check             # Check latest stable build vs installed commit
sudo manekpanel update                     # Upgrade to latest stable release (default)
sudo manekpanel update --channel edge      # Upgrade to latest passing build from main
sudo manekpanel update --from-source       # Compile from git source in /opt/manekpanel
```

What `manekpanel update` preserves automatically:
- Backs up your previous 4 binaries into `/var/backups/manekpanel/prev-bin/` and takes a pre-migration PostgreSQL custom dump (`/var/backups/manekpanel/pre-update-db-*.dump`, retaining the latest 5 dumps) before running schema migrations.
- Keeps Stalwart Mail, Nginx, PostgreSQL, MariaDB, and PHP-FPM running (zero dropped mail).
- Preserves `/etc/manekpanel/*.env`, database data, Stalwart mail data (`/var/lib/stalwart-mail/data`), custom Nginx vhosts, and UI `system_settings`.
- Blocks cleanly if an active cPanel mail migration is running (`--force` to override), applies new SQL migrations via `manekpanel migrate`, restarts services in order, and verifies `/api/v1/auth/status` + `manekpanel doctor`.

> **Rollback Note (Schema Migrations):** Migrations `0008`–`0010` add analytics columns/triggers across `mail_ledger`, `mail_ledger_recipients`, and `mail_events`, and there are no automatic down-migrations. If reverting binaries after an upgrade, restore the paired pre-upgrade PostgreSQL snapshot alongside the previous binaries (`systemctl stop manekpanel-api manekpanel-sftp`, `source /etc/manekpanel/manekpanel.env && pg_restore --clean --if-exists -d "$PANEL_DATABASE_URL" /var/backups/manekpanel/pre-update-db-<timestamp>.dump`, restore `/var/backups/manekpanel/prev-bin/*`, then restart services).

If upgrading from an older v1.0.0 server where `/usr/local/bin/manekpanel-update` does not exist yet, bootstrap once with:
```bash
curl -fsSL https://raw.githubusercontent.com/rahulmanek/manekpanel/main/deploy/update.sh | sudo bash
```

## Idempotent Re-Runs of `install.sh`

Re-running `sudo bash deploy/install.sh` on an already provisioned host:
- Snapshots existing configuration files under `/var/backups/manekpanel/` before modifying configs and restores them automatically if an error aborts execution.
- Preserves existing `PANEL_MASTER_KEY`, `PANEL_HOOK_SECRET`, database passwords, `STALWART_ADMIN_KEY`, PostgreSQL/MariaDB databases, Stalwart mail data (`/var/lib/stalwart-mail/data`), and existing `owner` accounts.
- Rebuilds binaries cleanly when `--build-from-source` is passed or new source commits were pulled.

## Verification & Troubleshooting

```bash
sudo manekpanel doctor
sudo systemctl status manekpanel-api manekpanel-agent manekpanel-sftp stalwart-mail nginx postgresql mariadb fail2ban
sudo tail -n 100 /var/log/manekpanel-install.log
sudo journalctl -u manekpanel-api -u manekpanel-agent -u stalwart-mail -u manekpanel-sftp -n 100 --no-pager
```
