-- V2 PostgreSQL baseline schema
-- Combines tenancy, IAM/2FA/profile, system settings and branding, mail core,
-- inbound/outbound rule engine, relay delivery tracking, web hosting,
-- SSL certificates, managed databases, SFTP, server ops, and mail migration.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Shared trigger functions
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION mail_ledger_sync_search()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_text = lower(
        COALESCE(NEW.from_addr, '') || ' ' ||
        COALESCE(array_to_string(NEW.to_addrs, ' '), '') || ' ' ||
        COALESCE(NEW.subject, '') || ' ' ||
        COALESCE(NEW.domain_name, '')
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- 1. Identity, Multi-Tenancy (Accounts) & Unified System Settings
-- ============================================================================

CREATE TABLE tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE CHECK (slug = lower(slug) AND slug <> ''),
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    max_domains INTEGER NOT NULL DEFAULT 0 CHECK (max_domains >= 0),
    max_mailboxes INTEGER NOT NULL DEFAULT 0 CHECK (max_mailboxes >= 0),
    max_databases INTEGER NOT NULL DEFAULT 0 CHECK (max_databases >= 0),
    quota_bytes BIGINT NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_tenants_updated BEFORE UPDATE ON tenants FOR EACH ROW EXECUTE FUNCTION set_updated_at();

INSERT INTO tenants (id, slug, name)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'Default Owner Account')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE CHECK (email = lower(email) AND email <> ''),
    password_hash TEXT NOT NULL,
    totp_secret_enc BYTEA,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    role TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'admin', 'tenant', 'readonly')),
    last_login_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    totp_pending_secret_enc BYTEA,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    display_name TEXT NOT NULL DEFAULT '',
    company TEXT NOT NULL DEFAULT '',
    job_title TEXT NOT NULL DEFAULT '',
    recovery_email TEXT NOT NULL DEFAULT '' CHECK (recovery_email = lower(recovery_email)),
    timezone TEXT NOT NULL DEFAULT 'UTC',
    default_landing_tab TEXT NOT NULL DEFAULT 'overview' CHECK (default_landing_tab <> ''),
    ui_density TEXT NOT NULL DEFAULT 'comfortable' CHECK (ui_density IN ('comfortable', 'compact')),
    notify_security_alerts BOOLEAN NOT NULL DEFAULT TRUE,
    notify_failed_logins BOOLEAN NOT NULL DEFAULT TRUE,
    notify_quarantine_digest BOOLEAN NOT NULL DEFAULT FALSE,
    notify_backup_reports BOOLEAN NOT NULL DEFAULT TRUE,
    notify_cert_expiry BOOLEAN NOT NULL DEFAULT TRUE,
    password_changed_at TIMESTAMPTZ
);
CREATE INDEX idx_users_tenant ON users(tenant_id) WHERE tenant_id IS NOT NULL;
CREATE TRIGGER trg_users_updated BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    ip_addr TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_addr TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX idx_audit_logs_target ON audit_logs(target_type, target_id, created_at DESC);
CREATE INDEX idx_audit_logs_user ON audit_logs(user_id, created_at DESC) WHERE user_id IS NOT NULL;

CREATE TABLE system_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    panel_hostname TEXT NOT NULL DEFAULT '' CHECK (panel_hostname = lower(panel_hostname)),
    panel_admin_email TEXT NOT NULL DEFAULT '' CHECK (panel_admin_email = lower(panel_admin_email)),
    login_max_attempts INTEGER NOT NULL DEFAULT 10 CHECK (login_max_attempts BETWEEN 3 AND 100),
    login_window_minutes INTEGER NOT NULL DEFAULT 5 CHECK (login_window_minutes BETWEEN 1 AND 120),
    fail2ban_maxretry INTEGER NOT NULL DEFAULT 5 CHECK (fail2ban_maxretry BETWEEN 2 AND 50),
    fail2ban_findtime_minutes INTEGER NOT NULL DEFAULT 10 CHECK (fail2ban_findtime_minutes BETWEEN 1 AND 1440),
    fail2ban_bantime_minutes INTEGER NOT NULL DEFAULT 60 CHECK (fail2ban_bantime_minutes BETWEEN 1 AND 10080),
    spam_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    spam_threshold DOUBLE PRECISION NOT NULL DEFAULT 5.0,
    reject_threshold DOUBLE PRECISION NOT NULL DEFAULT 15.0,
    discard_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    spam_trust_contacts BOOLEAN NOT NULL DEFAULT TRUE,
    spam_trust_replies BOOLEAN NOT NULL DEFAULT TRUE,
    ledger_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (ledger_retention_days BETWEEN 7 AND 3650),
    audit_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (audit_retention_days BETWEEN 7 AND 3650),
    job_retention_days INTEGER NOT NULL DEFAULT 30 CHECK (job_retention_days BETWEEN 1 AND 365),
    domain_trash_days INTEGER NOT NULL DEFAULT 7 CHECK (domain_trash_days BETWEEN 1 AND 90),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    outbound_ip_mode TEXT NOT NULL DEFAULT 'auto'
        CHECK (outbound_ip_mode IN ('auto', 'ipv4_only', 'dual_stack')),
    ipv4_only_active BOOLEAN NOT NULL DEFAULT FALSE,
    panel_brand_name TEXT NOT NULL DEFAULT 'ManekPanel' CHECK (btrim(panel_brand_name) <> ''),
    default_dkim_selector TEXT NOT NULL DEFAULT 'manekpanel' CHECK (default_dkim_selector ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    brand_favicon_svg TEXT NOT NULL DEFAULT '',
    brand_logo_light_svg TEXT NOT NULL DEFAULT '',
    brand_logo_dark_svg TEXT NOT NULL DEFAULT '',
    panel_base_path TEXT NOT NULL DEFAULT '/manekpanel' CHECK (panel_base_path ~ '^/[a-z0-9][a-z0-9_-]{1,31}$'),
    webmail_base_path TEXT NOT NULL DEFAULT '/mail' CHECK (webmail_base_path ~ '^/[a-z0-9][a-z0-9_-]{1,31}$'),
    landing_badge TEXT NOT NULL DEFAULT 'MAIL & HOSTING PANEL',
    landing_headline TEXT NOT NULL DEFAULT 'Fast, reliable mail & hosting.',
    landing_subheadline TEXT NOT NULL DEFAULT 'JMAP webmail, automated DNS and DKIM setup, server migrations, and web hosting in one place.',
    landing_cta_label TEXT NOT NULL DEFAULT 'Open Webmail'
);
CREATE TRIGGER trg_system_settings_updated BEFORE UPDATE ON system_settings FOR EACH ROW EXECUTE FUNCTION set_updated_at();

INSERT INTO system_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- ============================================================================
-- 2. Reusable Integrations (Multi-Provider Outbound SMTP Relays)
-- ============================================================================

CREATE TABLE relay_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL CHECK (provider IN ('direct', 'brevo', 'mailjet', 'ses', 'postmark', 'sendgrid', 'mailgun', 'smarthost')),
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
    username TEXT NOT NULL DEFAULT '',
    secret_enc BYTEA,
    webhook_secret_enc BYTEA,
    tls_mode TEXT NOT NULL DEFAULT 'starttls' CHECK (tls_mode IN ('starttls', 'tls', 'none')),
    is_default_smarthost BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    provider_config JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX idx_relay_default_smarthost ON relay_profiles(is_default_smarthost) WHERE is_default_smarthost = TRUE;
CREATE TRIGGER trg_relay_profiles_updated BEFORE UPDATE ON relay_profiles FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ============================================================================
-- 3. Unified Root Domains & Mail Capabilities
-- ============================================================================

CREATE TABLE domains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL UNIQUE CHECK (name = lower(name) AND name <> ''),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'trashed', 'deleting')),
    deleted_at TIMESTAMPTZ,
    delete_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_domains_active ON domains(tenant_id, name) WHERE deleted_at IS NULL;
CREATE INDEX idx_domains_trashed ON domains(deleted_at DESC) WHERE deleted_at IS NOT NULL;
CREATE TRIGGER trg_domains_updated BEFORE UPDATE ON domains FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE domain_mail_configs (
    domain_id UUID PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    mail_routing TEXT NOT NULL DEFAULT 'local' CHECK (mail_routing IN ('local', 'remote')),
    dkim_selector TEXT NOT NULL DEFAULT 'manekpanel',
    dkim_private_enc BYTEA,
    dkim_public TEXT NOT NULL DEFAULT '',
    catch_all_email TEXT NOT NULL DEFAULT '' CHECK (catch_all_email = lower(catch_all_email)),
    mta_sts_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_domain_mail_configs_updated BEFORE UPDATE ON domain_mail_configs FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ============================================================================
-- 4. Mailboxes, Forwarders, Policies, Rules & Normalized Telemetry
-- ============================================================================

CREATE TABLE mailboxes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    local_part TEXT NOT NULL CHECK (local_part = lower(local_part) AND local_part <> ''),
    email TEXT NOT NULL UNIQUE CHECK (email = lower(email) AND email <> ''),
    password_hash TEXT NOT NULL,
    quota_bytes BIGINT NOT NULL DEFAULT 5368709120 CHECK (quota_bytes >= 0),
    outbound_mode TEXT NOT NULL DEFAULT 'direct' CHECK (outbound_mode IN ('direct', 'relay')),
    relay_profile_id UUID REFERENCES relay_profiles(id) ON DELETE SET NULL,
    max_sends_per_hour INTEGER NOT NULL DEFAULT 100 CHECK (max_sends_per_hour >= 0),
    autoresponder_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    autoresponder_subject TEXT NOT NULL DEFAULT '',
    autoresponder_body TEXT NOT NULL DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (domain_id, local_part)
);
CREATE INDEX idx_mailboxes_domain ON mailboxes(domain_id);
CREATE INDEX idx_mailboxes_relay ON mailboxes(relay_profile_id) WHERE relay_profile_id IS NOT NULL;
CREATE TRIGGER trg_mailboxes_updated BEFORE UPDATE ON mailboxes FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE aliases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    source_email TEXT NOT NULL UNIQUE CHECK (source_email = lower(source_email) AND source_email <> ''),
    destination_emails TEXT[] NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_aliases_domain ON aliases(domain_id);
CREATE TRIGGER trg_aliases_updated BEFORE UPDATE ON aliases FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE mail_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_mail_policies_updated BEFORE UPDATE ON mail_policies FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE mailbox_policies (
    mailbox_id UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES mail_policies(id) ON DELETE CASCADE,
    sort_order INTEGER NOT NULL DEFAULT 10,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (mailbox_id, policy_id)
);
CREATE INDEX idx_mailbox_policies_order ON mailbox_policies(mailbox_id, sort_order);
CREATE INDEX idx_mailbox_policies_policy ON mailbox_policies(policy_id);

CREATE TABLE mail_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mailbox_id UUID REFERENCES mailboxes(id) ON DELETE CASCADE,
    policy_id UUID REFERENCES mail_policies(id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound', 'system')),
    name TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    match_mode TEXT NOT NULL DEFAULT 'all' CHECK (match_mode IN ('all', 'any')),
    conditions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    actions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mail_rules_owner CHECK ((mailbox_id IS NOT NULL) <> (policy_id IS NOT NULL))
);
CREATE INDEX idx_mail_rules_mailbox_lookup ON mail_rules(mailbox_id, direction, is_active, priority) WHERE mailbox_id IS NOT NULL;
CREATE INDEX idx_mail_rules_policy_lookup ON mail_rules(policy_id, direction, is_active, priority) WHERE policy_id IS NOT NULL;
CREATE TRIGGER trg_mail_rules_updated BEFORE UPDATE ON mail_rules FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE mail_send_counters (
    mailbox_id UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    window_hour TIMESTAMPTZ NOT NULL,
    sent_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (mailbox_id, window_hour)
);
CREATE INDEX idx_mail_send_counters_window ON mail_send_counters(window_hour);

CREATE TABLE autoresponder_logs (
    mailbox_id UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    sender_email TEXT NOT NULL CHECK (sender_email = lower(sender_email)),
    replied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (mailbox_id, sender_email)
);
CREATE INDEX idx_autoresponder_logs_replied ON autoresponder_logs(replied_at);

CREATE TABLE mail_ledger (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id TEXT NOT NULL DEFAULT '',
    stalwart_queue_id TEXT NOT NULL DEFAULT '',
    domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    domain_name TEXT NOT NULL DEFAULT '' CHECK (domain_name = lower(domain_name)),
    mailbox_id UUID REFERENCES mailboxes(id) ON DELETE SET NULL,
    mailbox_email TEXT NOT NULL DEFAULT '' CHECK (mailbox_email = lower(mailbox_email)),
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound', 'system')),
    from_addr TEXT NOT NULL,
    to_addrs TEXT[] NOT NULL DEFAULT '{}',
    subject TEXT NOT NULL DEFAULT '',
    search_text TEXT NOT NULL DEFAULT '',
    route_used TEXT NOT NULL DEFAULT 'direct',
    relay_profile_id UUID REFERENCES relay_profiles(id) ON DELETE SET NULL,
    spam_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    final_status TEXT NOT NULL DEFAULT 'received',
    rule_id UUID REFERENCES mail_rules(id) ON DELETE SET NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_mail_ledger_created ON mail_ledger(created_at DESC);
CREATE INDEX idx_mail_ledger_domain_id ON mail_ledger(domain_id, created_at DESC) WHERE domain_id IS NOT NULL;
CREATE INDEX idx_mail_ledger_domain_name ON mail_ledger(domain_name, created_at DESC) WHERE domain_name <> '';
CREATE INDEX idx_mail_ledger_mailbox ON mail_ledger(mailbox_id, created_at DESC) WHERE mailbox_id IS NOT NULL;
CREATE INDEX idx_mail_ledger_filter ON mail_ledger(direction, final_status, created_at DESC);
CREATE INDEX idx_mail_ledger_msg_id ON mail_ledger(message_id) WHERE message_id <> '';
CREATE INDEX idx_mail_ledger_queue_id ON mail_ledger(stalwart_queue_id) WHERE stalwart_queue_id <> '';
CREATE INDEX idx_mail_ledger_search_trgm ON mail_ledger USING GIN (search_text gin_trgm_ops);
CREATE TRIGGER trg_mail_ledger_search BEFORE INSERT OR UPDATE ON mail_ledger FOR EACH ROW EXECUTE FUNCTION mail_ledger_sync_search();
CREATE TRIGGER trg_mail_ledger_updated BEFORE UPDATE ON mail_ledger FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE mail_events (
    id BIGSERIAL PRIMARY KEY,
    ledger_id UUID NOT NULL REFERENCES mail_ledger(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    status TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_mail_events_ledger ON mail_events(ledger_id, occurred_at ASC);

CREATE TABLE mail_ledger_recipients (
    id BIGSERIAL PRIMARY KEY,
    ledger_id UUID NOT NULL REFERENCES mail_ledger(id) ON DELETE CASCADE,
    recipient_email TEXT NOT NULL CHECK (recipient_email = lower(recipient_email) AND recipient_email <> ''),
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'relayed', 'delivering', 'delivered', 'deferred', 'bounced', 'blocked', 'quarantined', 'discarded', 'spam_complaint')),
    mx_host TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    smtp_code INTEGER NOT NULL DEFAULT 0,
    enhanced_code TEXT NOT NULL DEFAULT '',
    diagnostic TEXT NOT NULL DEFAULT '',
    plain_hint TEXT NOT NULL DEFAULT '',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    next_retry_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (ledger_id, recipient_email)
);
CREATE INDEX idx_mail_ledger_recipients_ledger ON mail_ledger_recipients(ledger_id, updated_at ASC);
CREATE TRIGGER trg_mail_ledger_recipients_updated BEFORE UPDATE ON mail_ledger_recipients FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE quarantine_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ledger_id UUID NOT NULL UNIQUE REFERENCES mail_ledger(id) ON DELETE CASCADE,
    raw_eml_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_quarantine_pending ON quarantine_items(created_at DESC) WHERE status = 'pending';
CREATE INDEX idx_quarantine_status ON quarantine_items(status, created_at DESC);

CREATE TABLE dns_checks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    record_type TEXT NOT NULL,
    record_name TEXT NOT NULL,
    expected TEXT NOT NULL DEFAULT '',
    actual TEXT NOT NULL DEFAULT '',
    is_valid BOOLEAN NOT NULL DEFAULT FALSE,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (domain_id, record_type, record_name)
);

-- ============================================================================
-- 5. Web Hosting, Universal SSL Certificates, Databases & SFTP
-- ============================================================================

CREATE TABLE websites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    domain TEXT NOT NULL UNIQUE CHECK (domain = lower(domain) AND domain <> ''),
    aliases TEXT[] NOT NULL DEFAULT '{}',
    doc_root TEXT NOT NULL,
    runtime_type TEXT NOT NULL DEFAULT 'static' CHECK (runtime_type IN ('static', 'php', 'proxy')),
    php_version TEXT NOT NULL DEFAULT '8.3',
    upstream_port INTEGER NOT NULL DEFAULT 0,
    ssl_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ssl_expires_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_websites_tenant ON websites(tenant_id, domain);
CREATE INDEX idx_websites_domain_id ON websites(domain_id) WHERE domain_id IS NOT NULL;
CREATE TRIGGER trg_websites_updated BEFORE UPDATE ON websites FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE ssl_certificates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scope TEXT NOT NULL DEFAULT 'website' CHECK (scope IN ('website', 'mail_subdomain', 'panel_host')),
    website_id UUID REFERENCES websites(id) ON DELETE CASCADE,
    domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    domain TEXT NOT NULL UNIQUE CHECK (domain = lower(domain) AND domain <> ''),
    cert_path TEXT NOT NULL,
    key_path TEXT NOT NULL,
    issuer TEXT NOT NULL DEFAULT 'letsencrypt',
    expires_at TIMESTAMPTZ NOT NULL,
    auto_renew BOOLEAN NOT NULL DEFAULT TRUE,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_ssl_certs_domain_id ON ssl_certificates(domain_id) WHERE domain_id IS NOT NULL;
CREATE INDEX idx_ssl_certs_expires ON ssl_certificates(expires_at) WHERE auto_renew = TRUE;
CREATE TRIGGER trg_ssl_certs_updated BEFORE UPDATE ON ssl_certificates FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE managed_databases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    engine TEXT NOT NULL CHECK (engine IN ('postgresql', 'mariadb')),
    db_name TEXT NOT NULL,
    db_username TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (engine, db_name)
);
CREATE INDEX idx_managed_dbs_tenant ON managed_databases(tenant_id, created_at DESC);
CREATE INDEX idx_managed_dbs_domain_id ON managed_databases(domain_id) WHERE domain_id IS NOT NULL;

CREATE TABLE sftp_accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    username TEXT NOT NULL UNIQUE CHECK (username = lower(username) AND username <> ''),
    home_dir TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sftp_tenant ON sftp_accounts(tenant_id, username);
CREATE INDEX idx_sftp_domain_id ON sftp_accounts(domain_id) WHERE domain_id IS NOT NULL;
CREATE TRIGGER trg_sftp_accounts_updated BEFORE UPDATE ON sftp_accounts FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ============================================================================
-- 6. Admin Infrastructure, Backups & Durable Background Jobs
-- ============================================================================

CREATE TABLE firewall_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    direction TEXT NOT NULL DEFAULT 'input' CHECK (direction IN ('input')),
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    port TEXT NOT NULL,
    source_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
    action TEXT NOT NULL CHECK (action IN ('accept', 'drop')),
    comment TEXT NOT NULL DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE backup_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL CHECK (provider IN ('local', 's3')),
    repository TEXT NOT NULL,
    access_key TEXT NOT NULL DEFAULT '',
    secret_enc BYTEA,
    repo_password_enc BYTEA NOT NULL,
    schedule_cron TEXT NOT NULL DEFAULT '0 2 * * *',
    retention_days INTEGER NOT NULL DEFAULT 14 CHECK (retention_days >= 1),
    verify_data_pct INTEGER NOT NULL DEFAULT 2 CHECK (verify_data_pct >= 0 AND verify_data_pct <= 100),
    exclude_globs TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_backup_targets_updated BEFORE UPDATE ON backup_targets FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE backup_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES backup_targets(id) ON DELETE CASCADE,
    run_type TEXT NOT NULL DEFAULT 'backup' CHECK (run_type IN ('backup', 'restore', 'verify', 'export', 'import')),
    snapshot_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
    size_bytes BIGINT NOT NULL DEFAULT 0,
    log_output TEXT NOT NULL DEFAULT '',
    manifest_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    verified_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX idx_backup_runs_target ON backup_runs(target_id, started_at DESC);

CREATE TABLE cron_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    name TEXT NOT NULL UNIQUE,
    schedule TEXT NOT NULL,
    command TEXT NOT NULL,
    run_as TEXT NOT NULL DEFAULT 'root',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_cron_jobs_updated BEFORE UPDATE ON cron_jobs FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE server_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    endpoint_url TEXT NOT NULL,
    token_enc BYTEA NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TRIGGER trg_server_nodes_updated BEFORE UPDATE ON server_nodes FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE background_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_type TEXT NOT NULL,
    target_id TEXT NOT NULL DEFAULT '',
    target_label TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    current_step TEXT NOT NULL DEFAULT '',
    progress_pct INTEGER NOT NULL DEFAULT 0,
    error_text TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX idx_background_jobs_pending ON background_jobs(created_at ASC) WHERE status = 'pending';
CREATE INDEX idx_background_jobs_recent ON background_jobs(created_at DESC);
CREATE UNIQUE INDEX idx_background_jobs_active_target
    ON background_jobs(job_type, target_id)
    WHERE status IN ('pending', 'running') AND target_id <> '';

-- ============================================================================
-- 7. Server & Webmail Migration
-- ============================================================================

CREATE TABLE migration_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_host TEXT NOT NULL CHECK (source_host <> ''),
    source_port INTEGER NOT NULL DEFAULT 22 CHECK (source_port BETWEEN 1 AND 65535),
    source_user TEXT NOT NULL DEFAULT 'root' CHECK (source_user <> ''),
    auth_type TEXT NOT NULL DEFAULT 'password' CHECK (auth_type IN ('password', 'key')),
    ssh_secret_enc BYTEA,
    ssh_passphrase_enc BYTEA,
    roundcube_mode TEXT NOT NULL DEFAULT 'auto' CHECK (roundcube_mode IN ('auto', 'sqlite', 'mysql', 'none')),
    status TEXT NOT NULL DEFAULT 'discovered' CHECK (
        status IN (
            'discovering', 'discovered', 'queued', 'running',
            'delta_queued', 'delta_running', 'completed',
            'partial_failed', 'failed', 'finalized'
        )
    ),
    current_step TEXT NOT NULL DEFAULT '',
    total_domains INTEGER NOT NULL DEFAULT 0,
    selected_domains INTEGER NOT NULL DEFAULT 0,
    total_mailboxes INTEGER NOT NULL DEFAULT 0,
    selected_mailboxes INTEGER NOT NULL DEFAULT 0,
    completed_mailboxes INTEGER NOT NULL DEFAULT 0,
    failed_mailboxes INTEGER NOT NULL DEFAULT 0,
    total_source_messages BIGINT NOT NULL DEFAULT 0,
    synced_messages BIGINT NOT NULL DEFAULT 0,
    total_source_bytes BIGINT NOT NULL DEFAULT 0,
    discovery_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_text TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    finalized_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_migration_runs_created ON migration_runs(created_at DESC);
CREATE TRIGGER trg_migration_runs_updated BEFORE UPDATE ON migration_runs FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE migration_domains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES migration_runs(id) ON DELETE CASCADE,
    domain_name TEXT NOT NULL CHECK (domain_name = lower(domain_name) AND domain_name <> ''),
    cpanel_user TEXT NOT NULL DEFAULT '',
    domain_type TEXT NOT NULL DEFAULT 'main' CHECK (domain_type IN ('main', 'addon', 'sub', 'parked', 'unknown')),
    mail_routing TEXT NOT NULL DEFAULT 'local' CHECK (mail_routing IN ('local', 'remote')),
    is_suspended BOOLEAN NOT NULL DEFAULT FALSE,
    selected BOOLEAN NOT NULL DEFAULT TRUE,
    outbound_mode TEXT NOT NULL DEFAULT 'direct' CHECK (outbound_mode IN ('direct', 'relay')),
    relay_profile_id UUID REFERENCES relay_profiles(id) ON DELETE SET NULL,
    local_domain_id UUID REFERENCES domains(id) ON DELETE SET NULL,
    catch_all_email TEXT NOT NULL DEFAULT '',
    aliases_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    mailbox_count INTEGER NOT NULL DEFAULT 0,
    alias_count INTEGER NOT NULL DEFAULT 0,
    warnings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    dns_verified BOOLEAN NOT NULL DEFAULT FALSE,
    dns_check_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'skipped', 'provisioning', 'completed', 'partial_failed', 'failed')
    ),
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    scanned BOOLEAN NOT NULL DEFAULT FALSE,
    home_dir TEXT NOT NULL DEFAULT '',
    dkim_selector TEXT NOT NULL DEFAULT 'manekpanel',
    dkim_private_enc BYTEA NOT NULL DEFAULT ''::bytea,
    dkim_public TEXT NOT NULL DEFAULT '',
    UNIQUE (run_id, domain_name)
);
CREATE INDEX idx_migration_domains_run ON migration_domains(run_id, domain_name);
CREATE TRIGGER trg_migration_domains_updated BEFORE UPDATE ON migration_domains FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE migration_mailboxes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES migration_runs(id) ON DELETE CASCADE,
    migration_domain_id UUID NOT NULL REFERENCES migration_domains(id) ON DELETE CASCADE,
    email TEXT NOT NULL CHECK (email = lower(email) AND email <> ''),
    local_part TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    cpanel_user TEXT NOT NULL DEFAULT '',
    source_maildir_path TEXT NOT NULL DEFAULT '',
    shadow_hash_enc BYTEA,
    is_locked_in_cpanel BOOLEAN NOT NULL DEFAULT FALSE,
    selected BOOLEAN NOT NULL DEFAULT TRUE,
    outbound_mode TEXT NOT NULL DEFAULT 'direct' CHECK (outbound_mode IN ('direct', 'relay')),
    relay_profile_id UUID REFERENCES relay_profiles(id) ON DELETE SET NULL,
    quota_bytes BIGINT NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    local_mailbox_id UUID REFERENCES mailboxes(id) ON DELETE SET NULL,
    autoresponder_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    filters_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    identities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    contacts_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_folders_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_msg_count INTEGER NOT NULL DEFAULT 0,
    source_size_bytes BIGINT NOT NULL DEFAULT 0,
    target_msg_count INTEGER NOT NULL DEFAULT 0,
    synced_msg_count INTEGER NOT NULL DEFAULT 0,
    skipped_msg_count INTEGER NOT NULL DEFAULT 0,
    failed_msg_count INTEGER NOT NULL DEFAULT 0,
    contacts_imported INTEGER NOT NULL DEFAULT 0,
    identities_imported INTEGER NOT NULL DEFAULT 0,
    filters_imported INTEGER NOT NULL DEFAULT 0,
    folder_parity_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    warnings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'skipped', 'provisioning', 'syncing_mail', 'syncing_profile', 'verifying', 'completed', 'failed')
    ),
    current_step TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (run_id, email)
);
CREATE INDEX idx_migration_mailboxes_run ON migration_mailboxes(run_id, domain_name, email);
CREATE INDEX idx_migration_mailboxes_dom ON migration_mailboxes(migration_domain_id, email);
CREATE TRIGGER trg_migration_mailboxes_updated BEFORE UPDATE ON migration_mailboxes FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE migration_synced_messages (
    migration_mailbox_id UUID NOT NULL REFERENCES migration_mailboxes(id) ON DELETE CASCADE,
    folder_key TEXT NOT NULL,
    source_base_key TEXT NOT NULL,
    message_id_hash TEXT NOT NULL DEFAULT '',
    synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (migration_mailbox_id, folder_key, source_base_key)
);
