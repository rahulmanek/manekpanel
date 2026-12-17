<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="apps/manekpanel-api/branding/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="apps/manekpanel-api/branding/logo-light.svg">
  <img alt="ManekPanel Logo" src="apps/manekpanel-api/branding/logo-light.svg" width="84" height="84">
</picture>

# ManekPanel

### **Stop burning 4 GB of RAM on bloated PHP panels and 15-container Docker stacks.**

Run **Nginx websites, PHP-FPM, PostgreSQL & MariaDB, Jailed SFTP, AutoSSL, and a JMAP/IMAP/SMTP Mail Server** — using compiled **Go + Rust** binaries on a single **1.5 GB Linux VPS**.

[![Release](https://img.shields.io/badge/Release-v1.0.0-FACC15?style=for-the-badge&logoColor=black)](https://github.com/rahulmanek/manekpanel)
[![Backend](https://img.shields.io/badge/Backend-100%25%20Go%201.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](go.work)
[![Frontend](https://img.shields.io/badge/UI-React%2019%20%2B%20TypeScript-61DAFB?style=for-the-badge&logo=react&logoColor=black)](web/package.json)
[![Mail Engine](https://img.shields.io/badge/Mail-Stalwart%20v1.3.0%20%2B%20Bulwark-F59E0B?style=for-the-badge)](deploy/install.sh)
[![OS Support](https://img.shields.io/badge/Linux-Ubuntu%2022.04%E2%80%9326.04%20%7C%20Debian%2012%2B-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)](deploy/README.md)
[![License](https://img.shields.io/badge/License-Free%20Core%20%2B%20Commercial-22C55E?style=for-the-badge)](LICENSE)

[**Quick Install**](#quick-install) · [**Features**](#everything-you-get-out-of-the-box) · [**Why ManekPanel**](#manekpanel-vs-traditional-stacks) · [**First 5 Minutes**](#your-first-5-minutes-after-install) · [**Architecture**](#architecture--mail-delivery-pipeline) · [**License**](LICENSE)

</div>

---

## Quick Install

SSH into a clean **Ubuntu 22.04 / 24.04 / 26.04 LTS** or **Debian 12+** VPS and run one command:

```bash
curl -fsSL https://raw.githubusercontent.com/rahulmanek/manekpanel/main/deploy/install.sh -o install.sh && sudo bash install.sh
```

> **What happens automatically:** Pre-flight system and reverse DNS (`PTR`) check → 4-step interactive setup wizard → SHA256-verified package and binary installation → 9-stage progress output *(full build logs saved to `/var/log/manekpanel-install.log`)* → post-install service and HTTP verification.

### Updating an Existing Server

Check or apply updates anytime without touching your mail data, sites, passwords, or `.env` secrets — either from SSH or **Server Settings → Retention & Maintenance**:

```bash
sudo manekpanel update --check   # Check if a new release is available
sudo manekpanel update           # Update safely (downloads verified static binaries)
```

```text
  ███╗   ███╗ █████╗ ███╗   ██╗███████╗██╗  ██╗██████╗  █████╗ ███╗   ██╗███████╗██╗
  ████╗ ████║██╔══██╗████╗  ██║██╔════╝██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔════╝██║
  ██╔████╔██║███████║██╔██╗ ██║█████╗  █████╔╝ ██████╔╝███████║██╔██╗ ██║█████╗  ██║
  ██║╚██╔╝██║██╔══██║██║╚██╗██║██╔══╝  ██╔═██╗ ██╔═══╝ ██╔══██║██║╚██╗██║██╔══╝  ██║
  ██║ ╚═╝ ██║██║  ██║██║ ╚████║███████╗██║  ██╗██║     ██║  ██║██║ ╚████║███████╗███████╗
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
  ManekPanel v1.0.0 — Mail & Web Hosting Panel (by iDevelop Pro)

┌─ Pre-Flight System & Network Check ─────────────────────────────────────────┐
│  Operating System   Ubuntu 26.04.1 LTS                                    │
│  Public IPv4/PTR    203.0.113.10 (PTR: post.example.com)                  │
│  Required Ports     ALL 11 PORTS CLEAR (25,80,443,465,587,993,995,2022..) │
└───────────────────────────────────────────────────────────────────────────┘
[9/9] [████████████████████] 100% · 02:14  Post-Install Verification
┌─ Service Verification ──────────────────────────────────────────────────────┐
│  [PASS] PostgreSQL DB    active      [PASS] MariaDB Server   active       │
│  [PASS] Stalwart Mail    active      [PASS] Telemetry Hook   23 events    │
│  [PASS] Guard /internal/ HTTP 403    [PASS] Public Landing / HTTP 200     │
│  [PASS] /manekpanel/ UI  HTTP 200    [PASS] Bulwark /mail/   HTTP 200     │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## Everything You Get Out of the Box

<table>
<tr>
<td width="50%" valign="top">

### Mail Delivery Tracker (Zero Silent Drops)
Every inbound, outbound, quarantine, and bounce event writes an immutable PostgreSQL `mail_ledger` + `mail_events` record over Stalwart HTTP hooks — streamed live via **SSE** into a visual delivery flowchart with 1-click **Quarantine Release**.

</td>
<td width="50%" valign="top">

### Per-Mailbox Direct vs. Relay Routing
Send `billing@domain.com` over your **VPS IP** while routing `marketing@domain.com` through **Brevo, Amazon SES, Postmark, Mailjet**, or a custom Smarthost — synced live to Stalwart with zero restarts and automatic **IPv4-only guard** when IPv6 `PTR` is absent.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Custom Admin Path & White-Label UI
Keep `/` as a public landing page, serve JMAP webmail at `/mail/`, and mount the admin panel at `/manekpanel` *(or any custom URL path, automatically protected with `noindex` headers)*. Customize **Brand Name, DKIM selector, Favicon & Light/Dark SVGs** directly in Settings.

</td>
<td width="50%" valign="top">

### Zero-Reset cPanel & Roundcube Migration
Connect read-only over SSH/SFTP to import domains, mailboxes, aliases, Maildir folders, and **`$6$` SHA-512 password hashes** *(zero user password resets)* plus **Roundcube contacts & HTML signatures**, with pre-MX testing and post-MX delta sync.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Websites, PHP-FPM, DBs & Jailed SFTP
Launch **Static, multi-version PHP-FPM, or Reverse Proxy** Nginx sites with one-click PostgreSQL & MariaDB databases, pure-Go Let's Encrypt **AutoSSL** synced to Nginx + Stalwart (`25/465/587/993/995`), browser File Manager, and jailed Pure-Go **SFTP (`:2022`)**.

</td>
<td width="50%" valign="top">

### Privilege Separation
`manekpanel-api` (`127.0.0.1:8080`) and `manekpanel-sftp` (`:2022`) **never run as `root`**. Every firewall (`nftables`), Nginx, Fail2ban, DB, and Restic action crosses a typed Unix-RPC agent with `0600` per-service secrets, **Owner TOTP 2FA**, and ticket-gated `xterm.js`.

</td>
</tr>
</table>

<details>
<summary><strong>Explore complete technical specs (Rule Engine, Client Autodiscover, Backups & Cron)</strong></summary>

- **Separate Inbound & Outbound Rule Engine + Visual Simulator:** Match Sender, Recipient, Domains, `client_ip` CIDRs, Headers, Subject regex, Attachments, Size, or Spam Score (`allow`, `block_logged`, `quarantine`, `tag_subject`, `redirect`, RFC 3834 `autoresponder`).
- **Mail Client Autodiscover & Profiles:** Built-in Thunderbird Autoconfig XML, Outlook Autodiscover, CalDAV/CardDAV endpoints, and dynamic Apple `.mobileconfig` download matching your white-label brand.
- **Anti-Lockout Security Stack:** Auto-detects custom SSH ports in `nftables`, runs Fail2ban across `sshd` + Stalwart `auth.failed` logs, enforces sliding-window login brute-force blocks, and writes immutable admin audit logs.
- **Ops & Recovery:** Encrypted full-stack backups (S3 / R2 / Local) with 1-click granular restore & integrity verify, portable `.mpbak` export/import capsules, Cron job manager, live service health cards, and 1-command `sudo manekpanel doctor`.

</details>

---

## ManekPanel vs. Traditional Stacks

| Capability | **ManekPanel v1.0.0** | **Docker Mail Stacks (Mailcow)** | **Legacy PHP / Python Panels** |
| :--- | :--- | :--- | :--- |
| **Core Architecture** | **Go binaries + Stalwart (Rust)** | 12–16 Docker containers | Interpreted daemons + Postfix/Dovecot glue |
| **VPS RAM Footprint** | **1.5–2 GB RAM** *(auto 2 GB swap guard)* | 4–8 GB RAM recommended | 2–4 GB RAM under load |
| **Silent Mail Drops** | **0 — Immutable `mail_ledger` + live SSE** | Manual container log grepping | Raw `/var/log/mail.log` tailing |
| **Per-Mailbox Relays** | **UI toggle per address (no restarts)** | Manual Postfix transport maps | Global smarthost or CLI config edits |
| **Web + Mail Unified** | **Nginx + PHP-FPM + PG/MariaDB + SFTP + JMAP** | Mail only | Often split panels or bloated plugins |
| **API / OS Isolation** | **Unprivileged API + Unix-socket RPC root agent** | Shared container env / root mounts | Panel backend often invokes raw shell as root |

---

## Your First 5 Minutes After Install

1. **Save Your Login Credentials:** At the end of `install.sh`, copy your **Admin Console URL** (`https://your-host/manekpanel/`), **Admin Email**, and auto-generated **22-character Owner Password**.
2. **Verify DNS Records (`A`, `MX`, `SPF`, `DKIM`, `DMARC`, `PTR`):** Open **Server Settings → Identity, Bounces & DNS** and copy the generated TXT/MX/DKIM (`manekpanel._domainkey`) records into Cloudflare *(DNS Only / grey cloud for mail hostnames)*, plus set IPv4 Reverse DNS (`PTR`) with your VPS provider.
3. **Send & Watch Live Delivery:** Add your first domain and mailbox, open **Webmail** at `https://your-host/mail/`, send a test email, and inspect each SMTP and TLS step in real time under **Track Delivery**.

---

## Architecture & Mail Delivery Pipeline

```mermaid
flowchart LR
    U["Browser / Mail Client"] -->|HTTPS 443| NX["Nginx Reverse Proxy\n(Blocks /internal/ -> 403)"]
    NX -->|Landing and /manekpanel/*| API["manekpanel-api (User: manekpanel)\nGo + Embedded React UI · 127.0.0.1:8080"]
    NX -->|Webmail /mail/*| WM["Bulwark Lite JMAP Webmail\nStatic Export (/var/www)"]
    NX -->|JMAP & CalDAV/CardDAV| SW["Stalwart Mail v1.3.0\nPorts 25/465/587/993/995/4190"]
    API -->|Unix Socket RPC| AG["manekpanel-agent (root:manekpanel)\nNginx · ACME · nftables · Fail2ban · Restic"]
    API -->|pgx/sqlc| PG["PostgreSQL + MariaDB"]
    SFTP["manekpanel-sftp (User: manekpanel-sftp)\nPort 2022 Jailed SFTP"] --> PG
```

```mermaid
flowchart LR
    SMTP["Inbound / Outbound SMTP\n(Stalwart Port 25/465/587)"] -->|"Bearer Auth Webhook"| HOOK["/internal/hooks/stalwart\n(manekpanel-api 127.0.0.1:8080)"]
    HOOK -->|"Rule + Relay Evaluation"| DEC{"Decision"}
    DEC -->|Allow / Relay| TX["Stalwart Delivery\n(Direct VPS IP or Brevo/SES/Postmark)"]
    DEC -->|Suspicious| Q["Quarantine Queue\n(1-Click Approve & Release)"]
    DEC -->|Policy Match| BLK["Block / Reject (Logged)"]
    HOOK -->|"Immutable Audit"| LED["PostgreSQL mail_ledger\n+ Live SSE Delivery Tracker"]
    TX -->|"23-Event Telemetry"| LED
```

---

## CLI Automation, Pinned Stack & Source Builds

<details>
<summary><strong>1. Unattended Cloud-Init & CI Flags (Click to expand)</strong></summary>

Provision fully unattended with `-y` and pin exact branding, paths, or custom `.svg` icons:

```bash
sudo bash deploy/install.sh \
  --hostname post.yourdomain.com \
  --email admin@yourdomain.com \
  --brand "Acme Mail Cloud" \
  --panel-path /console \
  --dkim-selector mail26 \
  -y
```

See [deploy/README.md](deploy/README.md) for all flags (`--no-ssl`, `--strict-ssl`, `--skip-php`, `--skip-webmail`, `--skip-firewall`, `--favicon`, `--logo-light`, `--logo-dark`, `--repo-url`), `0600` env layout, and idempotent re-runs.

</details>

<details>
<summary><strong>2. Pinned v1.0.0 Verified Stack (SHA256-Locked)</strong></summary>

ManekPanel `v1.0.0` pins exact upstream versions instead of floating `latest` tags, verifying SHA256 digests (`amd64` & `arm64`):

| Component | Locked Version | Purpose |
| :--- | :--- | :--- |
| **Stalwart Mail Server** | `v1.3.0` | JMAP, IMAP4, POP3, SMTP/Submission, ManageSieve, RocksDB |
| **Bulwark Lite Webmail** | `1.22.2` | Static `/mail/` JMAP Webmail client (`npm ci` locked) |
| **Go Toolchain** | `go1.27.5` | Compiles `manekpanel-api`, `manekpanel-agent`, `manekpanel-sftp`, `manekpanel` |
| **Node.js (Build-time only)** | `v26.15.0` (Lithium LTS) | Frontend Vite + Bulwark static bundle builds (zero Node in prod) |
| **`pnpm` (Build-time only)** | `12.29.0` | Reproducible frontend builds via `web/pnpm-lock.yaml` |

</details>

<details>
<summary><strong>3. Developing & Running Tests from Source</strong></summary>

Requirements: Go `1.27+`, Node.js `20.9+`, `pnpm`, and optionally `sqlc`:

```bash
make sqlc        # Regenerate typed PostgreSQL Go queries
make openapi-ts  # Regenerate OpenAPI spec & web/src/api/schema.d.ts
make build-all   # Build React UI -> webdist, manekpanel-api, manekpanel-agent, manekpanel, manekpanel-sftp
make test        # Run full Go unit & security-boundary test suite
```

</details>

---

## License & Commercial Use

ManekPanel Core is **100% free** to install and run on unlimited VPS or dedicated servers for personal, agency, or commercial hosting *(unlimited domains, mailboxes, and sites)*, with transparent source code and built-in workspace branding settings.  
Cloning, repackaging, launching under another product name, or removing **Rahul Manek / iDevelop Pro** attribution requires a commercial license — see [LICENSE](LICENSE).

---

<div align="center">

**Engineered by [Rahul Manek](https://idevelop.pro) · Powered by [iDevelop Pro](https://idevelop.pro)**  
<sub>Copyright © 2026 Rahul Manek / iDevelop Pro. All rights reserved.</sub>

</div>
