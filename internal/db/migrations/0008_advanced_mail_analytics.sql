-- Advanced Mail Analytics & Intelligence Platform Schema
-- Supports idempotent event ingestion, recipient-level telemetry, hourly UTC rollups (timezone-safe 12+ month retention),
-- domain/mailbox/provider/SMTP-error rollups, SMTP auth & security telemetry, host infra sampling, alerts, and reports.

-- 1. Extend mail_ledger with normalized metadata for accurate multi-tenant, transport, auth & size analytics.
ALTER TABLE mail_ledger
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS client_ip TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_helo TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_ptr TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sasl_login TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tls_used BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS tls_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS is_internal BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS spf_result TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dkim_result TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dmarc_result TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS recipient_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS first_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_mail_ledger_tenant_created ON mail_ledger(tenant_id, created_at DESC) WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mail_ledger_updated_cursor ON mail_ledger(updated_at ASC, id);
CREATE INDEX IF NOT EXISTS idx_mail_ledger_mailbox_email ON mail_ledger(mailbox_email, created_at DESC) WHERE mailbox_email <> '';
CREATE INDEX IF NOT EXISTS idx_mail_ledger_internal ON mail_ledger(is_internal, created_at DESC) WHERE is_internal = TRUE;

-- 2. Extend mail_ledger_recipients with domain extraction and attempt timing separation.
ALTER TABLE mail_ledger_recipients
    ADD COLUMN IF NOT EXISTS recipient_domain TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS first_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS delivery_latency_ms INTEGER NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION mail_ledger_rcpt_sync_domain() RETURNS TRIGGER AS $$
DECLARE
    at_pos INT;
BEGIN
    NEW.recipient_email := lower(trim(NEW.recipient_email));
    at_pos := position('@' IN NEW.recipient_email);
    IF at_pos > 1 THEN
        NEW.recipient_domain := lower(substring(NEW.recipient_email FROM at_pos + 1));
    ELSE
        NEW.recipient_domain := '';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_mail_ledger_rcpt_domain ON mail_ledger_recipients;
CREATE TRIGGER trg_mail_ledger_rcpt_domain
    BEFORE INSERT OR UPDATE OF recipient_email ON mail_ledger_recipients
    FOR EACH ROW EXECUTE FUNCTION mail_ledger_rcpt_sync_domain();

CREATE INDEX IF NOT EXISTS idx_mail_ledger_rcpt_domain_status ON mail_ledger_recipients(recipient_domain, status, updated_at DESC) WHERE recipient_domain <> '';
CREATE INDEX IF NOT EXISTS idx_mail_ledger_rcpt_smtp_code ON mail_ledger_recipients(smtp_code, status, updated_at DESC) WHERE smtp_code > 0;
CREATE INDEX IF NOT EXISTS idx_mail_ledger_rcpt_updated ON mail_ledger_recipients(updated_at ASC, ledger_id);

-- Backfill existing mail_ledger & mail_ledger_recipients rows safely.
UPDATE mail_ledger ml
SET
    tenant_id = COALESCE(
        ml.tenant_id,
        (SELECT d.tenant_id FROM domains d WHERE d.id = ml.domain_id LIMIT 1),
        (SELECT d.tenant_id FROM domains d WHERE lower(d.name) = lower(ml.domain_name) LIMIT 1)
    ),
    recipient_count = CASE
        WHEN ml.recipient_count > 0 THEN ml.recipient_count
        ELSE GREATEST(
            COALESCE((SELECT COUNT(*)::int FROM mail_ledger_recipients r WHERE r.ledger_id = ml.id), 0),
            COALESCE(array_length(ml.to_addrs, 1), 0)
        )
    END
WHERE ml.tenant_id IS NULL OR ml.recipient_count = 0;

UPDATE mail_ledger_recipients
SET recipient_domain = CASE
    WHEN position('@' IN lower(recipient_email)) > 1
        THEN lower(substring(lower(recipient_email) FROM position('@' IN lower(recipient_email)) + 1))
    ELSE ''
END
WHERE recipient_domain = '' AND recipient_email <> '';

-- 3. Extend mail_events for webhook deduplication & accurate occurred_at timestamps.
ALTER TABLE mail_events
    ADD COLUMN IF NOT EXISTS external_event_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS raw_domain TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_mail_events_source_ext_id
    ON mail_events(source, external_event_id)
    WHERE external_event_id <> '' AND source <> '';
CREATE INDEX IF NOT EXISTS idx_mail_events_occurred ON mail_events(occurred_at DESC);

-- 4. Analytics & Intelligence Retention & Threshold Settings (isolated from core system_settings).
CREATE TABLE IF NOT EXISTS analytics_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    analytics_retention_days INTEGER NOT NULL DEFAULT 400 CHECK (analytics_retention_days = 0 OR analytics_retention_days >= 30),
    infra_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (infra_retention_days = 0 OR infra_retention_days >= 7),
    security_events_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (security_events_retention_days = 0 OR security_events_retention_days >= 7),
    anomaly_alerts_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    anomaly_min_volume INTEGER NOT NULL DEFAULT 20 CHECK (anomaly_min_volume >= 5),
    anomaly_bounce_pct_threshold DOUBLE PRECISION NOT NULL DEFAULT 5.0,
    anomaly_deferral_pct_threshold DOUBLE PRECISION NOT NULL DEFAULT 15.0,
    anomaly_auth_fail_per_hour_threshold INTEGER NOT NULL DEFAULT 25,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO analytics_settings (id) VALUES (1) ON CONFLICT DO NOTHING;
CREATE TRIGGER trg_analytics_settings_updated BEFORE UPDATE ON analytics_settings FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 5. Rollup state & dirty-hour queue for incremental + self-healing reconciliation.
CREATE TABLE IF NOT EXISTS analytics_rollup_state (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_ledger_updated_at TIMESTAMPTZ,
    last_security_event_id BIGINT NOT NULL DEFAULT 0,
    last_reconcile_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO analytics_rollup_state (id) VALUES (1) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS analytics_dirty_hours (
    bucket_hour TIMESTAMPTZ PRIMARY KEY,
    reason TEXT NOT NULL DEFAULT 'update',
    queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION analytics_queue_dirty_hour() RETURNS TRIGGER AS $$
DECLARE
    target_created TIMESTAMPTZ;
    hr TIMESTAMPTZ;
BEGIN
    IF TG_TABLE_NAME = 'mail_ledger' THEN
        target_created := NEW.created_at;
    ELSE
        SELECT created_at INTO target_created FROM mail_ledger WHERE id = NEW.ledger_id;
    END IF;
    IF target_created IS NOT NULL THEN
        hr := date_trunc('hour', target_created AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
        INSERT INTO analytics_dirty_hours (bucket_hour, reason)
        VALUES (hr, TG_TABLE_NAME)
        ON CONFLICT (bucket_hour) DO UPDATE SET queued_at = NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_analytics_dirty_ledger ON mail_ledger;
CREATE TRIGGER trg_analytics_dirty_ledger
    AFTER INSERT OR UPDATE OF final_status, route_used, domain_id, domain_name, tenant_id, mailbox_email, direction, is_internal, spf_result, dkim_result, dmarc_result, tls_used, size_bytes, spam_score ON mail_ledger
    FOR EACH ROW EXECUTE FUNCTION analytics_queue_dirty_hour();

DROP TRIGGER IF EXISTS trg_analytics_dirty_rcpt ON mail_ledger_recipients;
CREATE TRIGGER trg_analytics_dirty_rcpt
    AFTER INSERT OR UPDATE OF status, smtp_code, enhanced_code, mx_host, attempt_count, latency_ms, delivery_latency_ms ON mail_ledger_recipients
    FOR EACH ROW EXECUTE FUNCTION analytics_queue_dirty_hour();

-- 6. Hourly UTC rollups (timezone-exact up to 12+ months, preserves history across ledger pruning).
CREATE TABLE IF NOT EXISTS mail_hourly_rollups (
    bucket_hour TIMESTAMPTZ NOT NULL,
    tenant_key TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    domain_name TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'outbound',
    is_internal BOOLEAN NOT NULL DEFAULT FALSE,
    route_used TEXT NOT NULL DEFAULT 'direct',
    messages_total BIGINT NOT NULL DEFAULT 0,
    unique_recipients BIGINT NOT NULL DEFAULT 0,
    confirmed_delivered BIGINT NOT NULL DEFAULT 0,
    first_attempt_delivered BIGINT NOT NULL DEFAULT 0,
    retried_delivered BIGINT NOT NULL DEFAULT 0,
    relayed_handoff BIGINT NOT NULL DEFAULT 0,
    deferred_active BIGINT NOT NULL DEFAULT 0,
    bounced_hard BIGINT NOT NULL DEFAULT 0,
    blocked_policy BIGINT NOT NULL DEFAULT 0,
    blocked_spam BIGINT NOT NULL DEFAULT 0,
    quarantined_count BIGINT NOT NULL DEFAULT 0,
    spam_complaints BIGINT NOT NULL DEFAULT 0,
    pending_unknown BIGINT NOT NULL DEFAULT 0,
    delivery_attempts_total BIGINT NOT NULL DEFAULT 0,
    total_size_bytes BIGINT NOT NULL DEFAULT 0,
    tls_messages BIGINT NOT NULL DEFAULT 0,
    spf_pass BIGINT NOT NULL DEFAULT 0,
    spf_fail BIGINT NOT NULL DEFAULT 0,
    dkim_pass BIGINT NOT NULL DEFAULT 0,
    dkim_fail BIGINT NOT NULL DEFAULT 0,
    dmarc_pass BIGINT NOT NULL DEFAULT 0,
    dmarc_fail BIGINT NOT NULL DEFAULT 0,
    latency_samples BIGINT NOT NULL DEFAULT 0,
    latency_sum_ms BIGINT NOT NULL DEFAULT 0,
    latency_hist_lt500 BIGINT NOT NULL DEFAULT 0,
    latency_hist_500_2s BIGINT NOT NULL DEFAULT 0,
    latency_hist_2s_10s BIGINT NOT NULL DEFAULT 0,
    latency_hist_10s_60s BIGINT NOT NULL DEFAULT 0,
    latency_hist_60s_5m BIGINT NOT NULL DEFAULT 0,
    latency_hist_gt5m BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_hour, tenant_key, domain_name, direction, is_internal, route_used)
);
CREATE INDEX IF NOT EXISTS idx_mail_hourly_rollups_tenant_hour ON mail_hourly_rollups(tenant_key, bucket_hour DESC);
CREATE INDEX IF NOT EXISTS idx_mail_hourly_rollups_domain_hour ON mail_hourly_rollups(domain_name, bucket_hour DESC) WHERE domain_name <> '';

-- 7. Daily Mailbox Rollups (sender/mailbox performance across 12+ months).
CREATE TABLE IF NOT EXISTS mail_daily_mailbox_rollups (
    bucket_date DATE NOT NULL,
    tenant_key TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    domain_name TEXT NOT NULL DEFAULT '',
    mailbox_email TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'outbound',
    messages_total BIGINT NOT NULL DEFAULT 0,
    unique_recipients BIGINT NOT NULL DEFAULT 0,
    confirmed_delivered BIGINT NOT NULL DEFAULT 0,
    relayed_handoff BIGINT NOT NULL DEFAULT 0,
    deferred_active BIGINT NOT NULL DEFAULT 0,
    bounced_hard BIGINT NOT NULL DEFAULT 0,
    blocked_total BIGINT NOT NULL DEFAULT 0,
    spam_complaints BIGINT NOT NULL DEFAULT 0,
    total_size_bytes BIGINT NOT NULL DEFAULT 0,
    latency_samples BIGINT NOT NULL DEFAULT 0,
    latency_sum_ms BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_date, tenant_key, mailbox_email, direction)
);
CREATE INDEX IF NOT EXISTS idx_mail_daily_mailbox_tenant_date ON mail_daily_mailbox_rollups(tenant_key, bucket_date DESC);
CREATE INDEX IF NOT EXISTS idx_mail_daily_mailbox_domain_date ON mail_daily_mailbox_rollups(domain_name, bucket_date DESC);

-- 8. Daily Destination Provider & MX Rollups (Gmail, Outlook, Yahoo, self-hosted peers, etc.).
CREATE TABLE IF NOT EXISTS mail_daily_provider_rollups (
    bucket_date DATE NOT NULL,
    tenant_key TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    recipient_domain TEXT NOT NULL,
    mx_host TEXT NOT NULL DEFAULT '',
    route_used TEXT NOT NULL DEFAULT 'direct',
    recipients_total BIGINT NOT NULL DEFAULT 0,
    confirmed_delivered BIGINT NOT NULL DEFAULT 0,
    first_attempt_delivered BIGINT NOT NULL DEFAULT 0,
    relayed_handoff BIGINT NOT NULL DEFAULT 0,
    deferred_count BIGINT NOT NULL DEFAULT 0,
    bounced_count BIGINT NOT NULL DEFAULT 0,
    attempts_total BIGINT NOT NULL DEFAULT 0,
    smtp_4xx_count BIGINT NOT NULL DEFAULT 0,
    smtp_5xx_count BIGINT NOT NULL DEFAULT 0,
    latency_samples BIGINT NOT NULL DEFAULT 0,
    latency_sum_ms BIGINT NOT NULL DEFAULT 0,
    latency_max_ms INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_date, tenant_key, recipient_domain, mx_host, route_used)
);
CREATE INDEX IF NOT EXISTS idx_mail_daily_provider_tenant_date ON mail_daily_provider_rollups(tenant_key, bucket_date DESC);
CREATE INDEX IF NOT EXISTS idx_mail_daily_provider_domain ON mail_daily_provider_rollups(recipient_domain, bucket_date DESC);

-- 9. Daily SMTP Code & Enhanced Response Rollups.
CREATE TABLE IF NOT EXISTS mail_daily_smtp_error_rollups (
    bucket_date DATE NOT NULL,
    tenant_key TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    direction TEXT NOT NULL DEFAULT 'outbound',
    smtp_code INTEGER NOT NULL,
    enhanced_code TEXT NOT NULL DEFAULT '',
    recipient_domain TEXT NOT NULL DEFAULT '',
    outcome_status TEXT NOT NULL DEFAULT '',
    sample_diagnostic TEXT NOT NULL DEFAULT '',
    event_count BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_date, tenant_key, direction, smtp_code, enhanced_code, recipient_domain, outcome_status)
);
CREATE INDEX IF NOT EXISTS idx_mail_daily_smtp_err_tenant_date ON mail_daily_smtp_error_rollups(tenant_key, bucket_date DESC);

-- 10. SMTP Authentication, Connection & Security Telemetry.
CREATE TABLE IF NOT EXISTS mail_security_events (
    id BIGSERIAL PRIMARY KEY,
    external_event_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    domain_name TEXT NOT NULL DEFAULT '',
    mailbox_email TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL CHECK (event_type IN ('auth_failed', 'auth_success', 'auth_ban', 'smtp_connect', 'smtp_disconnect', 'smtp_tls_error', 'fail2ban_ban')),
    protocol TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mail_security_events_ext_id
    ON mail_security_events(source, external_event_id)
    WHERE external_event_id <> '' AND source <> '';
CREATE INDEX IF NOT EXISTS idx_mail_security_events_type_time ON mail_security_events(event_type, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_security_events_tenant_time ON mail_security_events(tenant_id, occurred_at DESC) WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mail_security_events_ip_time ON mail_security_events(remote_ip, occurred_at DESC) WHERE remote_ip <> '';

CREATE TABLE IF NOT EXISTS mail_security_daily_rollups (
    bucket_date DATE NOT NULL,
    tenant_key TEXT NOT NULL DEFAULT '',
    tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
    domain_name TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT '',
    event_count BIGINT NOT NULL DEFAULT 0,
    unique_ips BIGINT NOT NULL DEFAULT 0,
    unique_users BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_date, tenant_key, domain_name, event_type, protocol)
);
CREATE INDEX IF NOT EXISTS idx_mail_sec_daily_tenant_date ON mail_security_daily_rollups(tenant_key, bucket_date DESC);

-- 11. Historical Host & Mail Service Telemetry Samples.
CREATE TABLE IF NOT EXISTS server_metrics_samples (
    id BIGSERIAL PRIMARY KEY,
    sampled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    load_1m DOUBLE PRECISION NOT NULL DEFAULT 0,
    load_5m DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_mb BIGINT NOT NULL DEFAULT 0,
    mem_total_mb BIGINT NOT NULL DEFAULT 0,
    disk_used_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_total_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_rx_bps BIGINT NOT NULL DEFAULT 0,
    net_tx_bps BIGINT NOT NULL DEFAULT 0,
    mail_queue_depth INTEGER NOT NULL DEFAULT 0,
    fail2ban_banned_count INTEGER NOT NULL DEFAULT 0,
    services_status JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_server_metrics_sampled_at ON server_metrics_samples(sampled_at DESC);

-- 12. Proactive Operational Alerts (Explainable, Tenant-Isolated, Non-Destructive).
CREATE TABLE IF NOT EXISTS analytics_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dedup_key TEXT NOT NULL,
    tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
    domain_name TEXT NOT NULL DEFAULT '',
    mailbox_email TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    category TEXT NOT NULL CHECK (category IN ('bounce_spike', 'deferral_spike', 'provider_degradation', 'queue_buildup', 'outbound_surge', 'traffic_drop', 'auth_attack', 'service_health')),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    recommendation TEXT NOT NULL DEFAULT '',
    recommended_route TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
    acknowledged_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    occurrence_count INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_analytics_alerts_active_dedup
    ON analytics_alerts(dedup_key)
    WHERE status IN ('open', 'acknowledged');
CREATE INDEX IF NOT EXISTS idx_analytics_alerts_status_seen ON analytics_alerts(status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_analytics_alerts_tenant ON analytics_alerts(tenant_id, last_seen_at DESC) WHERE tenant_id IS NOT NULL;

-- 13. Scheduled Analytics Reports.
CREATE TABLE IF NOT EXISTS analytics_report_schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    report_type TEXT NOT NULL CHECK (report_type IN ('executive', 'deliverability', 'domains', 'providers', 'security')),
    cadence TEXT NOT NULL CHECK (cadence IN ('daily', 'weekly', 'monthly')),
    format TEXT NOT NULL DEFAULT 'html' CHECK (format IN ('html', 'csv', 'json')),
    timezone TEXT NOT NULL DEFAULT 'UTC',
    domain_filter TEXT NOT NULL DEFAULT '',
    recipients TEXT[] NOT NULL DEFAULT '{}',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_analytics_report_schedules_due ON analytics_report_schedules(enabled, next_run_at ASC);
CREATE TRIGGER trg_analytics_report_schedules_updated BEFORE UPDATE ON analytics_report_schedules FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Queue existing ledger hours for initial analytics rollup catch-up upon migration.
INSERT INTO analytics_dirty_hours (bucket_hour, reason)
SELECT DISTINCT date_trunc('hour', created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', 'initial_backfill'
FROM mail_ledger
ON CONFLICT (bucket_hour) DO NOTHING;
