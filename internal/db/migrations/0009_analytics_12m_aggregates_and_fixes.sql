-- Audit Remediation: 12-month long-term aggregates for host infrastructure & analytics retention alignment.

-- 1. Enforce minimum 12-month (365 days) or unlimited (0) retention for historical analytics rollups.
UPDATE analytics_settings
SET analytics_retention_days = 400
WHERE analytics_retention_days > 0 AND analytics_retention_days < 365;

ALTER TABLE analytics_settings DROP CONSTRAINT IF EXISTS analytics_settings_analytics_retention_days_check;
ALTER TABLE analytics_settings ADD CONSTRAINT analytics_settings_analytics_retention_days_check
    CHECK (analytics_retention_days = 0 OR analytics_retention_days >= 365);

-- 2. Daily infrastructure telemetry rollups preserve >= 12 months of host/queue metrics
-- independently of shorter 1-minute sample retention (infra_retention_days).
CREATE TABLE IF NOT EXISTS server_metrics_daily_rollups (
    bucket_date DATE PRIMARY KEY,
    sample_count INTEGER NOT NULL DEFAULT 0,
    cpu_avg DOUBLE PRECISION NOT NULL DEFAULT 0,
    cpu_max DOUBLE PRECISION NOT NULL DEFAULT 0,
    load_1m_avg DOUBLE PRECISION NOT NULL DEFAULT 0,
    load_1m_max DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_pct_avg DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_pct_max DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_used_gb_max DOUBLE PRECISION NOT NULL DEFAULT 0,
    net_rx_bps_avg BIGINT NOT NULL DEFAULT 0,
    net_tx_bps_avg BIGINT NOT NULL DEFAULT 0,
    queue_depth_avg DOUBLE PRECISION NOT NULL DEFAULT 0,
    queue_depth_max INTEGER NOT NULL DEFAULT 0,
    fail2ban_banned_max INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_server_metrics_daily_date ON server_metrics_daily_rollups(bucket_date DESC);

-- Backfill daily infrastructure rollups from existing samples if present.
INSERT INTO server_metrics_daily_rollups (
    bucket_date, sample_count, cpu_avg, cpu_max, load_1m_avg, load_1m_max,
    mem_used_pct_avg, mem_used_pct_max, disk_used_gb_max,
    net_rx_bps_avg, net_tx_bps_avg, queue_depth_avg, queue_depth_max, fail2ban_banned_max, updated_at
)
SELECT
    (sampled_at AT TIME ZONE 'UTC')::date,
    COUNT(*)::int,
    COALESCE(AVG(cpu_percent), 0)::double precision,
    COALESCE(MAX(cpu_percent), 0)::double precision,
    COALESCE(AVG(load_1m), 0)::double precision,
    COALESCE(MAX(load_1m), 0)::double precision,
    COALESCE(AVG(CASE WHEN mem_total_mb > 0 THEN (mem_used_mb::double precision * 100.0 / mem_total_mb) ELSE 0 END), 0)::double precision,
    COALESCE(MAX(CASE WHEN mem_total_mb > 0 THEN (mem_used_mb::double precision * 100.0 / mem_total_mb) ELSE 0 END), 0)::double precision,
    COALESCE(MAX(disk_used_gb), 0)::double precision,
    COALESCE(AVG(net_rx_bps), 0)::bigint,
    COALESCE(AVG(net_tx_bps), 0)::bigint,
    COALESCE(AVG(mail_queue_depth), 0)::double precision,
    COALESCE(MAX(mail_queue_depth), 0)::int,
    COALESCE(MAX(fail2ban_banned_count), 0)::int,
    NOW()
FROM server_metrics_samples
GROUP BY (sampled_at AT TIME ZONE 'UTC')::date
ON CONFLICT (bucket_date) DO UPDATE SET
    sample_count = EXCLUDED.sample_count,
    cpu_avg = EXCLUDED.cpu_avg,
    cpu_max = EXCLUDED.cpu_max,
    load_1m_avg = EXCLUDED.load_1m_avg,
    load_1m_max = EXCLUDED.load_1m_max,
    mem_used_pct_avg = EXCLUDED.mem_used_pct_avg,
    mem_used_pct_max = EXCLUDED.mem_used_pct_max,
    disk_used_gb_max = EXCLUDED.disk_used_gb_max,
    net_rx_bps_avg = EXCLUDED.net_rx_bps_avg,
    net_tx_bps_avg = EXCLUDED.net_tx_bps_avg,
    queue_depth_avg = EXCLUDED.queue_depth_avg,
    queue_depth_max = EXCLUDED.queue_depth_max,
    fail2ban_banned_max = EXCLUDED.fail2ban_banned_max,
    updated_at = NOW();
