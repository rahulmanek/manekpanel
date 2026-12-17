# Mail Production Operations & Domain Onboarding Guide

This runbook documents the production email architecture, live domain onboarding steps in **Cloudflare DNS** (or any authoritative DNS provider), SSL automation, brute-force security, and desktop/mobile client auto-configuration.

---

## 1. Server Mail Architecture Overview

* **Mail Hostname:** Configured dynamically during install (`deploy/install.sh --hostname <fqdn>`) or in **Admin Console -> Server Settings** (e.g., `mail.example.com`).
* **MTA / IMAP / JMAP Engine:** Stalwart Mail Server (`v1.x`, RocksDB dynamic store `/var/lib/stalwart-mail/data`, `deploy/stalwart/config.json.tmpl`)
* **Ports & Protocols:**
  * `25/tcp`: Inbound/Outbound SMTP (with opportunistic STARTTLS)
  * `465/tcp`: SMTPS Implicit TLS (authenticated client submission)
  * `587/tcp`: SMTP Submission STARTTLS (authenticated client submission)
  * `993/tcp`: IMAPS Implicit TLS
  * `995/tcp`: POP3S Implicit TLS
  * `4190/tcp`: ManageSieve
* **Policy & Delivery Engine (`manekpanel-api`):**
  * Evaluates custom inbound/outbound rules, `client_ip` CIDR matches, attachment extension blocks, spam score thresholds (`Spam Filtering` admin switch), hourly send limits (`max_sends_per_hour`), suspended mailbox locks, and 7-day cooldown autoresponders (`RFC 3834`).
  * Logs every transaction to `mail_ledger` + `mail_events` (Zero Silent Drops).

---

## 2. Domain Onboarding Checklist (Cloudflare DNS)

DNS management stays in **Cloudflare** (set all mail DNS records to **DNS Only / Grey Cloud**, never Orange-Cloud proxied!).

1. In **Infrastructure -> Domains & DNS**, add your domain (e.g., `yourdomain.com`).
   * The panel automatically generates an **RSA-2048 DKIM** keypair using your configured **Default DKIM Selector** (default: `manekpanel`, customizable in **Server Settings** or `--dkim-selector`) (`<selector>._domainkey.yourdomain.com`) and syncs it + the domain into Stalwart immediately.
2. Add the exact DNS records displayed in **DNS Records & Deliverability Check** inside Cloudflare:

| Record Type | Host / Name | Value / Target | Cloudflare Proxy |
|---|---|---|---|
| **A** *(on mail host)* | `<mail_hostname>` | `<SERVER_IPV4>` | **DNS Only** |
| **MX** | `@` (`yourdomain.com`) | `<mail_hostname>` (Priority `10`) | **DNS Only** |
| **TXT (SPF)** | `@` | `v=spf1 ip4:<SERVER_IPV4> ~all` *(plus `include:spf.brevo.com` if relay is enabled)* | — |
| **TXT (DKIM)** | `<selector>._domainkey` | `v=DKIM1; k=rsa; p=<public_key>` | — |
| **TXT (DMARC)** | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:postmaster@yourdomain.com; adkim=r; aspf=r` | — |
| **TXT (MTA-STS)** | `_mta-sts` | `v=STSv1; id=<yyyymmdd>` | — |

3. **PTR / Reverse DNS (rDNS):**
   * Ask your VPS provider to set reverse DNS for `<SERVER_IPV4>` (and `<SERVER_IPV6>` if enabled) -> `<mail_hostname>`.
4. Click **Verify Live DNS** in the panel. All checks (MX, SPF, DKIM, DMARC, `_mta-sts`, and PTR) must show **Verified**.
5. **DKIM Key Rotation:**
   * Click **Rotate DKIM** in **Domains & DNS** at any time to issue a fresh RSA-2048 key on the next selector (`<selector>2`, `<selector>3`, etc.) and publish the new TXT record in Cloudflare.

---

## 3. SSL / TLS Certificate Automation

* Nginx terminates HTTPS on `443` using Let's Encrypt certificates managed by the panel's pure-Go ACME client (`/etc/manekpanel/certs/<mail_hostname>/{fullchain.pem,privkey.pem}`).
* Running `manekpanel issue-ssl <domain>` or `manekpanel sync-stalwart-cert <mail_hostname>` pushes the Let's Encrypt certificate and private key into Stalwart's live RocksDB certificate store (`x:Certificate/set`) so ports **25, 465, 587, 993, 995** present the exact Let's Encrypt cert without self-signed warnings.
* Automated renewals run daily via `manekpanel-cert-renew.timer` (`deploy/systemd/manekpanel-cert-renew.{service,timer}`), renewing certificates within 30 days of expiry via `manekpanel issue-ssl` + `manekpanel sync-stalwart-cert` and reloading Nginx.
* Note: Whenever certificates renew (`manekpanel issue-ssl <mail_hostname>`), `manekpanel` automatically syncs the renewed cert into Stalwart (`SyncTLSCertificate`).

---

## 4. Security, Brute-Force & Spam Controls (Low-RAM VPS Ready)

* **Lightweight Attachment & Spam Filtering:** Avoid running high-memory `clamd` (~1.2 GB RAM) on compact VPS nodes; block dangerous attachment extensions (`.exe`, `.bat`, `.scr`, `.js`, `.vbs`) in **Email Filters** and tune spam thresholds in **Server Settings**.
* **Fail2ban Scope (`System & Security -> Firewall & Bans`):**
  * Jail `sshd`: Bans IPs brute-forcing SSH (`:22`, `:2222`).
  * Jail `stalwart`: Bans IPs brute-forcing SMTP/Submission/IMAP/POP3 authentication (`:25`, `:465`, `:587`, `:993`, `:995`).
* **Panel & Webmail Brute-Force Protection (No IP Lockouts Needed):**
  * `/api/v1/auth/login` enforces an in-memory sliding-window rate limit (configurable inside **Server Settings**, default `10` failed logins in `5` minutes -> HTTP `429 Too Many Requests`), while Bulwark webmail authenticates directly against Stalwart JMAP (`fail2ban` + Stalwart rate guards).
  * **Recommended Cloudflare Edge Protection:** If routing webmail/panel behind a separate proxied hostname (`panel.` / `webmail.`), protect `/api/v1/auth/login` with **Cloudflare WAF Managed Challenge / Turnstile** (keep `<mail_hostname>` as **DNS Only / Grey Cloud** whenever used directly for MX/SMTP/IMAP ports `25/465/587/993`).

---

## 5. Desktop & Mobile Mail Clients (Autodiscover / CalDAV / CardDAV)

Even when using **Bulwark JMAP Webmail** (`/mail/`), all client auto-configuration endpoints are live:

* **Thunderbird Autoconfig XML:** `GET https://<mail_hostname>/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=user@example.com`
* **Outlook / ActiveSync Autodiscover:** `POST https://<mail_hostname>/autodiscover/autodiscover.xml`
* **Apple Mail / iOS Profile:** `GET https://<mail_hostname>/api/v1/mail/mobileconfig?email=user@example.com`
* **MTA-STS Policy:** `GET https://<mail_hostname>/.well-known/mta-sts.txt`
* **CalDAV / CardDAV Discovery:** `/.well-known/caldav` and `/.well-known/carddav` proxy to Stalwart `/dav/`.

**Manual Client Settings (when needed):**
* **IMAP (Incoming):** Server `<mail_hostname>`, Port `993`, SSL/TLS, Username = full email (`user@example.com`)
* **SMTP (Outgoing):** Server `<mail_hostname>`, Port `465` (SSL/TLS) or `587` (STARTTLS), Authentication = Password, Username = full email.
