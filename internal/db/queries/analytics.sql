-- name: ResolveLedgerRoutingContext :one
SELECT
    (
        SELECT d.tenant_id FROM domains d
        JOIN domain_mail_configs dmc ON dmc.domain_id = d.id
        WHERE lower(d.name) IN (lower(sqlc.arg(domain_name)::text), lower(sqlc.arg(from_domain)::text))
          AND d.deleted_at IS NULL
          AND dmc.enabled = TRUE
        ORDER BY CASE WHEN lower(d.name) = lower(sqlc.arg(domain_name)::text) THEN 0 ELSE 1 END
        LIMIT 1
    ) AS tenant_id,
    (
        EXISTS (
            SELECT 1 FROM domains d
            JOIN domain_mail_configs dmc ON dmc.domain_id = d.id
            WHERE lower(d.name) = lower(sqlc.arg(from_domain)::text)
              AND d.deleted_at IS NULL
              AND dmc.enabled = TRUE
        )
        AND COALESCE(array_length(sqlc.arg(to_domains)::text[], 1), 0) > 0
        AND NOT EXISTS (
            SELECT 1 FROM unnest(sqlc.arg(to_domains)::text[]) AS td
            WHERE td <> '' AND NOT EXISTS (
                SELECT 1 FROM domains d2
                JOIN domain_mail_configs dmc2 ON dmc2.domain_id = d2.id
                WHERE lower(d2.name) = lower(td)
                  AND d2.deleted_at IS NULL
                  AND dmc2.enabled = TRUE
            )
        )
    )::boolean AS is_internal;

-- name: CreateLedgerEntryWithMeta :one
INSERT INTO mail_ledger (
    message_id, stalwart_queue_id, domain_id, domain_name, mailbox_id, mailbox_email,
    direction, from_addr, to_addrs, subject, route_used, relay_profile_id,
    spam_score, final_status, rule_id, reason,
    tenant_id, client_ip, client_helo, client_ptr, sasl_login,
    tls_used, tls_version, size_bytes, is_internal,
    spf_result, dkim_result, dmarc_result, recipient_count
) VALUES (
    $1, $2, $3, lower($4), $5, lower($6),
    $7, $8, $9, $10, $11, $12,
    $13, $14, $15, $16,
    $17, $18, $19, $20, $21,
    $22, $23, $24, $25,
    $26, $27, $28, $29
) RETURNING *;

-- name: InsertMailEventIdempotent :execrows
INSERT INTO mail_events (ledger_id, stage, status, detail_json, external_event_id, source, raw_domain, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (source, external_event_id) WHERE external_event_id <> '' AND source <> '' DO NOTHING;

-- name: TouchLedgerTimingAndTenant :exec
UPDATE mail_ledger
SET
    tenant_id = COALESCE(mail_ledger.tenant_id, sqlc.narg(tenant_id)::uuid),
    first_attempt_at = COALESCE(mail_ledger.first_attempt_at, sqlc.narg(first_attempt_at)::timestamptz),
    completed_at = CASE
        WHEN sqlc.arg(is_terminal)::boolean THEN COALESCE(mail_ledger.completed_at, sqlc.narg(completed_at)::timestamptz)
        ELSE mail_ledger.completed_at
    END,
    updated_at = NOW()
WHERE id = sqlc.arg(id);

-- name: UpsertLedgerRecipientTelemetry :one
INSERT INTO mail_ledger_recipients (
    ledger_id, recipient_email, status, mx_host, remote_ip, smtp_code, enhanced_code,
    diagnostic, plain_hint, attempt_count, latency_ms, next_retry_at,
    first_attempt_at, last_attempt_at, completed_at, delivery_latency_ms
)
VALUES (
    sqlc.arg(ledger_id),
    lower(sqlc.arg(recipient_email)),
    sqlc.arg(status),
    sqlc.arg(mx_host),
    sqlc.arg(remote_ip),
    sqlc.arg(smtp_code),
    sqlc.arg(enhanced_code),
    sqlc.arg(diagnostic),
    sqlc.arg(plain_hint),
    GREATEST(sqlc.arg(attempt_delta)::int, sqlc.arg(min_attempts)::int),
    sqlc.arg(latency_ms),
    sqlc.narg(next_retry_at),
    sqlc.narg(attempt_at),
    sqlc.narg(attempt_at),
    sqlc.narg(completed_at),
    sqlc.arg(delivery_latency_ms)
)
ON CONFLICT (ledger_id, recipient_email) DO UPDATE SET
    status = CASE
        WHEN (
            CASE EXCLUDED.status
                WHEN 'spam_complaint' THEN 110
                WHEN 'delivered' THEN 100
                WHEN 'bounced' THEN 100
                WHEN 'blocked' THEN 100
                WHEN 'discarded' THEN 100
                WHEN 'quarantined' THEN 80
                WHEN 'relayed' THEN 50
                WHEN 'deferred' THEN 40
                WHEN 'delivering' THEN 20
                ELSE 10
            END
        ) >= (
            CASE mail_ledger_recipients.status
                WHEN 'spam_complaint' THEN 110
                WHEN 'delivered' THEN 100
                WHEN 'bounced' THEN 100
                WHEN 'blocked' THEN 100
                WHEN 'discarded' THEN 100
                WHEN 'quarantined' THEN 80
                WHEN 'relayed' THEN 50
                WHEN 'deferred' THEN 40
                WHEN 'delivering' THEN 20
                ELSE 10
            END
        ) THEN EXCLUDED.status
        ELSE mail_ledger_recipients.status
    END,
    mx_host = CASE WHEN EXCLUDED.mx_host <> '' THEN EXCLUDED.mx_host ELSE mail_ledger_recipients.mx_host END,
    remote_ip = CASE WHEN EXCLUDED.remote_ip <> '' THEN EXCLUDED.remote_ip ELSE mail_ledger_recipients.remote_ip END,
    smtp_code = CASE
        WHEN EXCLUDED.smtp_code > 0 AND (
            CASE EXCLUDED.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) >= (
            CASE mail_ledger_recipients.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) THEN EXCLUDED.smtp_code
        WHEN mail_ledger_recipients.smtp_code = 0 THEN EXCLUDED.smtp_code
        ELSE mail_ledger_recipients.smtp_code
    END,
    enhanced_code = CASE
        WHEN EXCLUDED.enhanced_code <> '' THEN EXCLUDED.enhanced_code
        ELSE mail_ledger_recipients.enhanced_code
    END,
    diagnostic = CASE
        WHEN EXCLUDED.diagnostic <> '' AND (
            CASE EXCLUDED.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) >= (
            CASE mail_ledger_recipients.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) THEN EXCLUDED.diagnostic
        WHEN mail_ledger_recipients.diagnostic = '' THEN EXCLUDED.diagnostic
        ELSE mail_ledger_recipients.diagnostic
    END,
    plain_hint = CASE
        WHEN EXCLUDED.plain_hint <> '' AND (
            CASE EXCLUDED.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) >= (
            CASE mail_ledger_recipients.status WHEN 'spam_complaint' THEN 110 WHEN 'delivered' THEN 100 WHEN 'bounced' THEN 100 WHEN 'blocked' THEN 100 WHEN 'discarded' THEN 100 WHEN 'quarantined' THEN 80 WHEN 'relayed' THEN 50 WHEN 'deferred' THEN 40 WHEN 'delivering' THEN 20 ELSE 10 END
        ) THEN EXCLUDED.plain_hint
        WHEN mail_ledger_recipients.plain_hint = '' THEN EXCLUDED.plain_hint
        ELSE mail_ledger_recipients.plain_hint
    END,
    attempt_count = CASE
        WHEN mail_ledger_recipients.status IN ('delivered', 'bounced', 'blocked', 'discarded', 'spam_complaint')
         AND EXCLUDED.status IN ('queued', 'delivering')
            THEN mail_ledger_recipients.attempt_count
        ELSE GREATEST(
            mail_ledger_recipients.attempt_count + sqlc.arg(attempt_delta)::int,
            sqlc.arg(min_attempts)::int
        )
    END,
    latency_ms = CASE WHEN EXCLUDED.latency_ms > 0 THEN EXCLUDED.latency_ms ELSE mail_ledger_recipients.latency_ms END,
    next_retry_at = COALESCE(EXCLUDED.next_retry_at, mail_ledger_recipients.next_retry_at),
    first_attempt_at = LEAST(
        COALESCE(mail_ledger_recipients.first_attempt_at, EXCLUDED.first_attempt_at),
        COALESCE(EXCLUDED.first_attempt_at, mail_ledger_recipients.first_attempt_at)
    ),
    last_attempt_at = GREATEST(
        COALESCE(mail_ledger_recipients.last_attempt_at, EXCLUDED.last_attempt_at),
        COALESCE(EXCLUDED.last_attempt_at, mail_ledger_recipients.last_attempt_at)
    ),
    completed_at = COALESCE(mail_ledger_recipients.completed_at, EXCLUDED.completed_at),
    delivery_latency_ms = CASE
        WHEN mail_ledger_recipients.delivery_latency_ms > 0 THEN mail_ledger_recipients.delivery_latency_ms
        WHEN EXCLUDED.delivery_latency_ms > 0 THEN EXCLUDED.delivery_latency_ms
        ELSE 0
    END,
    updated_at = NOW()
RETURNING *;

-- name: InsertMailSecurityEvent :execrows
INSERT INTO mail_security_events (
    external_event_id, source, tenant_id, domain_name, mailbox_email,
    event_type, protocol, remote_ip, username, reason, occurred_at
) VALUES (
    $1, $2, $3, lower($4), lower($5),
    $6, $7, $8, lower($9), $10, $11
)
ON CONFLICT (source, external_event_id) WHERE external_event_id <> '' AND source <> '' DO NOTHING;

-- name: InsertServerMetricsSample :exec
INSERT INTO server_metrics_samples (
    sampled_at, cpu_percent, load_1m, load_5m, mem_used_mb, mem_total_mb,
    disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps,
    mail_queue_depth, fail2ban_banned_count, services_status
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);

-- name: GetAnalyticsSettings :one
SELECT * FROM analytics_settings WHERE id = 1;

-- name: UpdateAnalyticsSettings :one
UPDATE analytics_settings SET
    analytics_retention_days = $1,
    infra_retention_days = $2,
    security_events_retention_days = $3,
    anomaly_alerts_enabled = $4,
    anomaly_min_volume = $5,
    anomaly_bounce_pct_threshold = $6,
    anomaly_deferral_pct_threshold = $7,
    anomaly_auth_fail_per_hour_threshold = $8,
    updated_at = NOW()
WHERE id = 1
RETURNING *;

-- name: UpdateAnalyticsRetentionOnly :one
UPDATE analytics_settings SET
    analytics_retention_days = $1,
    infra_retention_days = $2,
    security_events_retention_days = $3,
    updated_at = NOW()
WHERE id = 1
RETURNING *;

-- name: GetAnalyticsRollupState :one
SELECT * FROM analytics_rollup_state WHERE id = 1;

-- name: UpdateAnalyticsRollupState :exec
UPDATE analytics_rollup_state SET
    last_ledger_updated_at = COALESCE(sqlc.narg(last_ledger_updated_at), last_ledger_updated_at),
    last_security_event_id = GREATEST(last_security_event_id, sqlc.arg(last_security_event_id)::bigint),
    last_reconcile_at = COALESCE(sqlc.narg(last_reconcile_at), last_reconcile_at),
    last_error = sqlc.arg(last_error),
    updated_at = NOW()
WHERE id = 1;

-- name: ListDirtyAnalyticsHours :many
SELECT bucket_hour, dirty_gen FROM analytics_dirty_hours
ORDER BY bucket_hour ASC
LIMIT $1;

-- name: QueueDirtyAnalyticsHoursInRange :exec
INSERT INTO analytics_dirty_hours (bucket_hour, reason, dirty_gen)
SELECT DISTINCT date_trunc('hour', created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', 'manual_reconcile', 1
FROM mail_ledger
WHERE created_at >= $1 AND created_at <= $2
ON CONFLICT (bucket_hour) DO UPDATE SET
    queued_at = NOW(),
    dirty_gen = analytics_dirty_hours.dirty_gen + 1;

-- name: ClearDirtyAnalyticsHour :exec
DELETE FROM analytics_dirty_hours WHERE bucket_hour = $1 AND dirty_gen = $2;

-- name: CountLedgerInHour :one
SELECT COUNT(*)::bigint FROM mail_ledger
WHERE created_at >= $1 AND created_at < ($1 + INTERVAL '1 hour');

-- name: DeleteHourlyRollupsForHour :exec
DELETE FROM mail_hourly_rollups WHERE bucket_hour = $1;

-- name: RebuildHourlyRollupsForHour :exec
WITH rcpt_per_msg AS (
    SELECT
        r.ledger_id,
        COUNT(*)::bigint AS rcpt_cnt,
        COUNT(*) FILTER (WHERE r.status = 'delivered')::bigint AS delivered_cnt,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND r.attempt_count <= 1)::bigint AS first_attempt_cnt,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND r.attempt_count > 1)::bigint AS retried_cnt,
        COUNT(*) FILTER (WHERE r.status = 'relayed')::bigint AS relayed_cnt,
        COUNT(*) FILTER (WHERE r.status IN ('deferred', 'delivering'))::bigint AS deferred_cnt,
        COUNT(*) FILTER (WHERE r.status = 'bounced' OR r.status = 'discarded')::bigint AS bounced_cnt,
        COUNT(*) FILTER (WHERE r.status = 'blocked')::bigint AS blocked_cnt,
        COUNT(*) FILTER (WHERE r.status = 'quarantined')::bigint AS quarantined_cnt,
        COUNT(*) FILTER (WHERE r.status = 'spam_complaint')::bigint AS spam_complaint_cnt,
        COUNT(*) FILTER (WHERE r.status = 'queued')::bigint AS queued_cnt,
        COALESCE(SUM(GREATEST(r.attempt_count, 0)), 0)::bigint AS attempts_sum,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0)::bigint AS lat_samples,
        COALESCE(SUM(CASE WHEN r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0 THEN GREATEST(r.delivery_latency_ms, r.latency_ms) ELSE 0 END), 0)::bigint AS lat_sum,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0 AND GREATEST(r.delivery_latency_ms, r.latency_ms) < 500)::bigint AS h_lt500,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) BETWEEN 500 AND 1999)::bigint AS h_500_2s,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) BETWEEN 2000 AND 9999)::bigint AS h_2s_10s,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) BETWEEN 10000 AND 59999)::bigint AS h_10s_60s,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) BETWEEN 60000 AND 299999)::bigint AS h_60s_5m,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) >= 300000)::bigint AS h_gt5m
    FROM mail_ledger_recipients r
    JOIN mail_ledger ml ON ml.id = r.ledger_id
    WHERE ml.created_at >= sqlc.arg(bucket_hour)::timestamptz
      AND ml.created_at < (sqlc.arg(bucket_hour)::timestamptz + INTERVAL '1 hour')
    GROUP BY r.ledger_id
),
msg_enriched AS (
    SELECT
        COALESCE(ml.tenant_id, d.tenant_id) AS resolved_tenant_id,
        COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') AS tenant_key,
        lower(ml.domain_name) AS domain_name,
        ml.direction,
        ml.is_internal,
        ml.route_used,
        ml.size_bytes,
        ml.tls_used,
        ml.spf_result,
        ml.dkim_result,
        ml.dmarc_result,
        ml.final_status,
        ml.spam_score,
        ml.rule_id,
        ml.reason,
        COALESCE(rm.rcpt_cnt, 0) AS rcpt_cnt,
        COALESCE(rm.delivered_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status = 'delivered' THEN 1 ELSE 0 END) AS delivered_cnt,
        COALESCE(rm.first_attempt_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status = 'delivered' THEN 1 ELSE 0 END) AS first_attempt_cnt,
        COALESCE(rm.retried_cnt, 0) AS retried_cnt,
        COALESCE(rm.relayed_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status = 'relayed' THEN 1 ELSE 0 END) AS relayed_cnt,
        COALESCE(rm.deferred_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status IN ('deferred', 'delivering') THEN 1 ELSE 0 END) AS deferred_cnt,
        COALESCE(rm.bounced_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status IN ('bounced', 'discarded') AND ml.spam_score < 5 AND ml.rule_id IS NULL THEN 1 ELSE 0 END) AS bounced_cnt,
        CASE
            WHEN ml.final_status IN ('blocked', 'discarded', 'quarantined', 'rate_limited') AND (ml.spam_score >= 5 OR lower(ml.reason) LIKE '%spam%') AND ml.rule_id IS NULL
                THEN GREATEST(COALESCE(rm.blocked_cnt, 0) + COALESCE(rm.quarantined_cnt, 0), 1)
            ELSE 0
        END AS blocked_spam_cnt,
        CASE
            WHEN ml.final_status IN ('blocked', 'discarded', 'quarantined', 'rate_limited') AND NOT ((ml.spam_score >= 5 OR lower(ml.reason) LIKE '%spam%') AND ml.rule_id IS NULL)
                THEN GREATEST(COALESCE(rm.blocked_cnt, 0) + COALESCE(rm.quarantined_cnt, 0), 1)
            ELSE COALESCE(rm.blocked_cnt, 0)
        END AS blocked_policy_cnt,
        CASE WHEN ml.final_status = 'quarantined' THEN GREATEST(COALESCE(rm.quarantined_cnt, 0), 1) ELSE 0 END AS quarantined_cnt,
        COALESCE(rm.spam_complaint_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status = 'spam_complaint' THEN 1 ELSE 0 END) AS spam_complaint_cnt,
        COALESCE(rm.queued_cnt, CASE WHEN COALESCE(rm.rcpt_cnt, 0) = 0 AND ml.final_status IN ('received', 'queued', 'accepted') THEN 1 ELSE 0 END) AS pending_cnt,
        COALESCE(rm.attempts_sum, 0) AS attempts_sum,
        COALESCE(rm.lat_samples, 0) AS lat_samples,
        COALESCE(rm.lat_sum, 0) AS lat_sum,
        COALESCE(rm.h_lt500, 0) AS h_lt500,
        COALESCE(rm.h_500_2s, 0) AS h_500_2s,
        COALESCE(rm.h_2s_10s, 0) AS h_2s_10s,
        COALESCE(rm.h_10s_60s, 0) AS h_10s_60s,
        COALESCE(rm.h_60s_5m, 0) AS h_60s_5m,
        COALESCE(rm.h_gt5m, 0) AS h_gt5m
    FROM mail_ledger ml
    LEFT JOIN domains d ON d.id = ml.domain_id
    LEFT JOIN rcpt_per_msg rm ON rm.ledger_id = ml.id
    WHERE ml.created_at >= sqlc.arg(bucket_hour)::timestamptz
      AND ml.created_at < (sqlc.arg(bucket_hour)::timestamptz + INTERVAL '1 hour')
)
INSERT INTO mail_hourly_rollups (
    bucket_hour, tenant_key, tenant_id, domain_name, direction, is_internal, route_used,
    messages_total, unique_recipients, confirmed_delivered, first_attempt_delivered, retried_delivered,
    relayed_handoff, deferred_active, bounced_hard, blocked_policy, blocked_spam,
    quarantined_count, spam_complaints, pending_unknown, delivery_attempts_total,
    total_size_bytes, tls_messages, spf_pass, spf_fail, dkim_pass, dkim_fail, dmarc_pass, dmarc_fail,
    latency_samples, latency_sum_ms, latency_hist_lt500, latency_hist_500_2s,
    latency_hist_2s_10s, latency_hist_10s_60s, latency_hist_60s_5m, latency_hist_gt5m, updated_at
)
SELECT
    sqlc.arg(bucket_hour)::timestamptz,
    tenant_key,
    NULLIF(MAX(resolved_tenant_id::text), '')::uuid,
    domain_name,
    direction,
    is_internal,
    route_used,
    COUNT(*)::bigint,
    SUM(GREATEST(rcpt_cnt, 1))::bigint,
    SUM(delivered_cnt)::bigint,
    SUM(first_attempt_cnt)::bigint,
    SUM(retried_cnt)::bigint,
    SUM(relayed_cnt)::bigint,
    SUM(deferred_cnt)::bigint,
    SUM(bounced_cnt)::bigint,
    SUM(blocked_policy_cnt)::bigint,
    SUM(blocked_spam_cnt)::bigint,
    SUM(quarantined_cnt)::bigint,
    SUM(spam_complaint_cnt)::bigint,
    SUM(pending_cnt)::bigint,
    SUM(attempts_sum)::bigint,
    COALESCE(SUM(size_bytes), 0)::bigint,
    SUM(CASE WHEN tls_used THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN spf_result = 'pass' THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN spf_result IN ('fail', 'softfail', 'permerror') THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN dkim_result = 'pass' THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN dkim_result IN ('fail', 'permerror') THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN dmarc_result = 'pass' THEN 1 ELSE 0 END)::bigint,
    SUM(CASE WHEN dmarc_result IN ('fail', 'permerror') THEN 1 ELSE 0 END)::bigint,
    SUM(lat_samples)::bigint,
    SUM(lat_sum)::bigint,
    SUM(h_lt500)::bigint,
    SUM(h_500_2s)::bigint,
    SUM(h_2s_10s)::bigint,
    SUM(h_10s_60s)::bigint,
    SUM(h_60s_5m)::bigint,
    SUM(h_gt5m)::bigint,
    NOW()
FROM msg_enriched
GROUP BY tenant_key, domain_name, direction, is_internal, route_used
ON CONFLICT (bucket_hour, tenant_key, domain_name, direction, is_internal, route_used)
DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    messages_total = EXCLUDED.messages_total,
    unique_recipients = EXCLUDED.unique_recipients,
    confirmed_delivered = EXCLUDED.confirmed_delivered,
    first_attempt_delivered = EXCLUDED.first_attempt_delivered,
    retried_delivered = EXCLUDED.retried_delivered,
    relayed_handoff = EXCLUDED.relayed_handoff,
    deferred_active = EXCLUDED.deferred_active,
    bounced_hard = EXCLUDED.bounced_hard,
    blocked_policy = EXCLUDED.blocked_policy,
    blocked_spam = EXCLUDED.blocked_spam,
    quarantined_count = EXCLUDED.quarantined_count,
    spam_complaints = EXCLUDED.spam_complaints,
    pending_unknown = EXCLUDED.pending_unknown,
    delivery_attempts_total = EXCLUDED.delivery_attempts_total,
    total_size_bytes = EXCLUDED.total_size_bytes,
    tls_messages = EXCLUDED.tls_messages,
    spf_pass = EXCLUDED.spf_pass,
    spf_fail = EXCLUDED.spf_fail,
    dkim_pass = EXCLUDED.dkim_pass,
    dkim_fail = EXCLUDED.dkim_fail,
    dmarc_pass = EXCLUDED.dmarc_pass,
    dmarc_fail = EXCLUDED.dmarc_fail,
    latency_samples = EXCLUDED.latency_samples,
    latency_sum_ms = EXCLUDED.latency_sum_ms,
    latency_hist_lt500 = EXCLUDED.latency_hist_lt500,
    latency_hist_500_2s = EXCLUDED.latency_hist_500_2s,
    latency_hist_2s_10s = EXCLUDED.latency_hist_2s_10s,
    latency_hist_10s_60s = EXCLUDED.latency_hist_10s_60s,
    latency_hist_60s_5m = EXCLUDED.latency_hist_60s_5m,
    latency_hist_gt5m = EXCLUDED.latency_hist_gt5m,
    updated_at = NOW();

-- name: DeleteDailyMailboxRollupsForDate :exec
DELETE FROM mail_daily_mailbox_rollups WHERE bucket_date = $1;

-- name: RebuildDailyMailboxRollupsForDate :exec
WITH rcpt_counts AS (
    SELECT
        r.ledger_id,
        COUNT(*)::bigint AS rcpt_cnt,
        COUNT(*) FILTER (WHERE r.status = 'delivered')::bigint AS delivered_cnt,
        COUNT(*) FILTER (WHERE r.status = 'relayed')::bigint AS relayed_cnt,
        COUNT(*) FILTER (WHERE r.status IN ('deferred', 'delivering'))::bigint AS deferred_cnt,
        COUNT(*) FILTER (WHERE r.status IN ('bounced', 'discarded'))::bigint AS bounced_cnt,
        COUNT(*) FILTER (WHERE r.status IN ('blocked', 'quarantined'))::bigint AS blocked_cnt,
        COUNT(*) FILTER (WHERE r.status = 'spam_complaint')::bigint AS complaint_cnt,
        COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0)::bigint AS lat_samples,
        COALESCE(SUM(CASE WHEN r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0 THEN GREATEST(r.delivery_latency_ms, r.latency_ms) ELSE 0 END), 0)::bigint AS lat_sum
    FROM mail_ledger_recipients r
    JOIN mail_ledger ml ON ml.id = r.ledger_id
    WHERE (ml.created_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
    GROUP BY r.ledger_id
)
INSERT INTO mail_daily_mailbox_rollups (
    bucket_date, tenant_key, tenant_id, domain_name, mailbox_email, direction,
    messages_total, unique_recipients, confirmed_delivered, relayed_handoff,
    deferred_active, bounced_hard, blocked_total, spam_complaints,
    total_size_bytes, latency_samples, latency_sum_ms, updated_at
)
SELECT
    sqlc.arg(bucket_date)::date,
    COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') AS tenant_key,
    NULLIF(MAX(COALESCE(ml.tenant_id, d.tenant_id)::text), '')::uuid,
    MAX(lower(ml.domain_name)),
    lower(ml.mailbox_email),
    ml.direction,
    COUNT(*)::bigint,
    SUM(GREATEST(COALESCE(rc.rcpt_cnt, 0), 1))::bigint,
    SUM(COALESCE(rc.delivered_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status = 'delivered' THEN 1 ELSE 0 END))::bigint,
    SUM(COALESCE(rc.relayed_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status = 'relayed' THEN 1 ELSE 0 END))::bigint,
    SUM(COALESCE(rc.deferred_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status IN ('deferred', 'delivering') THEN 1 ELSE 0 END))::bigint,
    SUM(COALESCE(rc.bounced_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status = 'bounced' THEN 1 ELSE 0 END))::bigint,
    SUM(COALESCE(rc.blocked_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited') THEN 1 ELSE 0 END))::bigint,
    SUM(COALESCE(rc.complaint_cnt, CASE WHEN COALESCE(rc.rcpt_cnt, 0) = 0 AND ml.final_status = 'spam_complaint' THEN 1 ELSE 0 END))::bigint,
    COALESCE(SUM(ml.size_bytes), 0)::bigint,
    COALESCE(SUM(rc.lat_samples), 0)::bigint,
    COALESCE(SUM(rc.lat_sum), 0)::bigint,
    NOW()
FROM mail_ledger ml
LEFT JOIN domains d ON d.id = ml.domain_id
LEFT JOIN rcpt_counts rc ON rc.ledger_id = ml.id
WHERE (ml.created_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
  AND ml.mailbox_email <> ''
GROUP BY tenant_key, lower(ml.mailbox_email), ml.direction
ON CONFLICT (bucket_date, tenant_key, mailbox_email, direction)
DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    domain_name = EXCLUDED.domain_name,
    messages_total = EXCLUDED.messages_total,
    unique_recipients = EXCLUDED.unique_recipients,
    confirmed_delivered = EXCLUDED.confirmed_delivered,
    relayed_handoff = EXCLUDED.relayed_handoff,
    deferred_active = EXCLUDED.deferred_active,
    bounced_hard = EXCLUDED.bounced_hard,
    blocked_total = EXCLUDED.blocked_total,
    spam_complaints = EXCLUDED.spam_complaints,
    total_size_bytes = EXCLUDED.total_size_bytes,
    latency_samples = EXCLUDED.latency_samples,
    latency_sum_ms = EXCLUDED.latency_sum_ms,
    updated_at = NOW();

-- name: DeleteDailyProviderRollupsForDate :exec
DELETE FROM mail_daily_provider_rollups WHERE bucket_date = $1;

-- name: RebuildDailyProviderRollupsForDate :exec
INSERT INTO mail_daily_provider_rollups (
    bucket_date, tenant_key, tenant_id, recipient_domain, mx_host, route_used,
    recipients_total, confirmed_delivered, first_attempt_delivered, relayed_handoff,
    deferred_count, bounced_count, attempts_total, smtp_4xx_count, smtp_5xx_count,
    latency_samples, latency_sum_ms, latency_max_ms, updated_at
)
SELECT
    sqlc.arg(bucket_date)::date,
    COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') AS tenant_key,
    NULLIF(MAX(COALESCE(ml.tenant_id, d.tenant_id)::text), '')::uuid,
    r.recipient_domain,
    r.mx_host,
    ml.route_used,
    COUNT(*)::bigint,
    COUNT(*) FILTER (WHERE r.status = 'delivered')::bigint,
    COUNT(*) FILTER (WHERE r.status = 'delivered' AND r.attempt_count <= 1)::bigint,
    COUNT(*) FILTER (WHERE r.status = 'relayed')::bigint,
    COUNT(*) FILTER (WHERE r.status IN ('deferred', 'delivering'))::bigint,
    COUNT(*) FILTER (WHERE r.status IN ('bounced', 'discarded'))::bigint,
    COALESCE(SUM(GREATEST(r.attempt_count, 0)), 0)::bigint,
    COUNT(*) FILTER (WHERE r.smtp_code BETWEEN 400 AND 499)::bigint,
    COUNT(*) FILTER (WHERE r.smtp_code BETWEEN 500 AND 599)::bigint,
    COUNT(*) FILTER (WHERE r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0)::bigint,
    COALESCE(SUM(CASE WHEN r.status = 'delivered' AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0 THEN GREATEST(r.delivery_latency_ms, r.latency_ms) ELSE 0 END), 0)::bigint,
    COALESCE(MAX(CASE WHEN r.status = 'delivered' THEN GREATEST(r.delivery_latency_ms, r.latency_ms) ELSE 0 END), 0)::int,
    NOW()
FROM mail_ledger_recipients r
JOIN mail_ledger ml ON ml.id = r.ledger_id
LEFT JOIN domains d ON d.id = ml.domain_id
WHERE (ml.created_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
  AND r.recipient_domain <> ''
  AND ml.direction = 'outbound'
GROUP BY tenant_key, r.recipient_domain, r.mx_host, ml.route_used
ON CONFLICT (bucket_date, tenant_key, recipient_domain, mx_host, route_used)
DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    recipients_total = EXCLUDED.recipients_total,
    confirmed_delivered = EXCLUDED.confirmed_delivered,
    first_attempt_delivered = EXCLUDED.first_attempt_delivered,
    relayed_handoff = EXCLUDED.relayed_handoff,
    deferred_count = EXCLUDED.deferred_count,
    bounced_count = EXCLUDED.bounced_count,
    attempts_total = EXCLUDED.attempts_total,
    smtp_4xx_count = EXCLUDED.smtp_4xx_count,
    smtp_5xx_count = EXCLUDED.smtp_5xx_count,
    latency_samples = EXCLUDED.latency_samples,
    latency_sum_ms = EXCLUDED.latency_sum_ms,
    latency_max_ms = EXCLUDED.latency_max_ms,
    updated_at = NOW();

-- name: DeleteDailySmtpErrorRollupsForDate :exec
DELETE FROM mail_daily_smtp_error_rollups WHERE bucket_date = $1;

-- name: RebuildDailySmtpErrorRollupsForDate :exec
INSERT INTO mail_daily_smtp_error_rollups (
    bucket_date, tenant_key, tenant_id, direction, smtp_code, enhanced_code,
    recipient_domain, outcome_status, sample_diagnostic, event_count, updated_at
)
SELECT
    sqlc.arg(bucket_date)::date,
    COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') AS tenant_key,
    NULLIF(MAX(COALESCE(ml.tenant_id, d.tenant_id)::text), '')::uuid,
    ml.direction,
    r.smtp_code,
    r.enhanced_code,
    r.recipient_domain,
    r.status,
    MAX(r.diagnostic),
    COUNT(*)::bigint,
    NOW()
FROM mail_ledger_recipients r
JOIN mail_ledger ml ON ml.id = r.ledger_id
LEFT JOIN domains d ON d.id = ml.domain_id
WHERE (ml.created_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
  AND (r.smtp_code >= 400 OR r.status IN ('deferred', 'bounced', 'blocked'))
GROUP BY tenant_key, ml.direction, r.smtp_code, r.enhanced_code, r.recipient_domain, r.status
ON CONFLICT (bucket_date, tenant_key, direction, smtp_code, enhanced_code, recipient_domain, outcome_status)
DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    sample_diagnostic = EXCLUDED.sample_diagnostic,
    event_count = EXCLUDED.event_count,
    updated_at = NOW();

-- name: DeleteSecurityDailyRollupsForDate :exec
DELETE FROM mail_security_daily_rollups WHERE bucket_date = $1;

-- name: RebuildSecurityDailyRollupsForDate :exec
INSERT INTO mail_security_daily_rollups (
    bucket_date, tenant_key, tenant_id, domain_name, event_type, protocol,
    event_count, unique_ips, unique_users, updated_at
)
SELECT
    sqlc.arg(bucket_date)::date,
    COALESCE(tenant_id::text, '__global__') AS tenant_key,
    NULLIF(MAX(tenant_id::text), '')::uuid,
    domain_name,
    event_type,
    protocol,
    COUNT(*)::bigint,
    COUNT(DISTINCT NULLIF(remote_ip, ''))::bigint,
    COUNT(DISTINCT NULLIF(username, ''))::bigint,
    NOW()
FROM mail_security_events
WHERE (occurred_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
GROUP BY tenant_key, domain_name, event_type, protocol
ON CONFLICT (bucket_date, tenant_key, domain_name, event_type, protocol)
DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    event_count = EXCLUDED.event_count,
    unique_ips = EXCLUDED.unique_ips,
    unique_users = EXCLUDED.unique_users,
    updated_at = NOW();

-- name: QueryAnalyticsSummary :one
SELECT
    COALESCE(SUM(messages_total), 0)::bigint AS messages_total,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'inbound'), 0)::bigint AS inbound_messages,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'outbound' AND is_internal = FALSE), 0)::bigint AS outbound_messages,
    COALESCE(SUM(messages_total) FILTER (WHERE is_internal = TRUE), 0)::bigint AS internal_messages,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'system'), 0)::bigint AS system_messages,
    COALESCE(SUM(unique_recipients), 0)::bigint AS unique_recipients,
    COALESCE(SUM(confirmed_delivered), 0)::bigint AS confirmed_delivered,
    COALESCE(SUM(first_attempt_delivered), 0)::bigint AS first_attempt_delivered,
    COALESCE(SUM(retried_delivered), 0)::bigint AS retried_delivered,
    COALESCE(SUM(relayed_handoff), 0)::bigint AS relayed_handoff,
    COALESCE(SUM(deferred_active), 0)::bigint AS deferred_active,
    COALESCE(SUM(bounced_hard), 0)::bigint AS bounced_hard,
    COALESCE(SUM(blocked_policy), 0)::bigint AS blocked_policy,
    COALESCE(SUM(blocked_spam), 0)::bigint AS blocked_spam,
    COALESCE(SUM(quarantined_count), 0)::bigint AS quarantined_count,
    COALESCE(SUM(spam_complaints), 0)::bigint AS spam_complaints,
    COALESCE(SUM(pending_unknown), 0)::bigint AS pending_unknown,
    COALESCE(SUM(delivery_attempts_total), 0)::bigint AS delivery_attempts_total,
    COALESCE(SUM(total_size_bytes), 0)::bigint AS total_size_bytes,
    COALESCE(SUM(tls_messages), 0)::bigint AS tls_messages,
    COALESCE(SUM(spf_pass), 0)::bigint AS spf_pass,
    COALESCE(SUM(spf_fail), 0)::bigint AS spf_fail,
    COALESCE(SUM(dkim_pass), 0)::bigint AS dkim_pass,
    COALESCE(SUM(dkim_fail), 0)::bigint AS dkim_fail,
    COALESCE(SUM(dmarc_pass), 0)::bigint AS dmarc_pass,
    COALESCE(SUM(dmarc_fail), 0)::bigint AS dmarc_fail,
    COALESCE(SUM(latency_samples), 0)::bigint AS latency_samples,
    COALESCE(SUM(latency_sum_ms), 0)::bigint AS latency_sum_ms,
    COALESCE(SUM(latency_hist_lt500), 0)::bigint AS latency_hist_lt500,
    COALESCE(SUM(latency_hist_500_2s), 0)::bigint AS latency_hist_500_2s,
    COALESCE(SUM(latency_hist_2s_10s), 0)::bigint AS latency_hist_2s_10s,
    COALESCE(SUM(latency_hist_10s_60s), 0)::bigint AS latency_hist_10s_60s,
    COALESCE(SUM(latency_hist_60s_5m), 0)::bigint AS latency_hist_60s_5m,
    COALESCE(SUM(latency_hist_gt5m), 0)::bigint AS latency_hist_gt5m
FROM mail_hourly_rollups
WHERE bucket_hour >= sqlc.arg(from_ts)::timestamptz
  AND bucket_hour < sqlc.arg(to_ts)::timestamptz
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
  AND (sqlc.arg(direction)::text = '' OR (
      CASE WHEN sqlc.arg(direction)::text = 'internal' THEN is_internal = TRUE
           WHEN sqlc.arg(direction)::text = 'outbound' THEN direction = 'outbound' AND is_internal = FALSE
           ELSE direction = sqlc.arg(direction) END
  ))
  AND (sqlc.arg(route_used)::text = '' OR route_used = sqlc.arg(route_used));

-- name: QueryExactLatencyPercentiles :one
SELECT
    COUNT(*)::bigint AS sample_count,
    COALESCE(percentile_cont(0.50) WITHIN GROUP (ORDER BY GREATEST(r.delivery_latency_ms, r.latency_ms)), 0)::double precision AS p50_ms,
    COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY GREATEST(r.delivery_latency_ms, r.latency_ms)), 0)::double precision AS p95_ms,
    COALESCE(percentile_cont(0.99) WITHIN GROUP (ORDER BY GREATEST(r.delivery_latency_ms, r.latency_ms)), 0)::double precision AS p99_ms
FROM mail_ledger_recipients r
JOIN mail_ledger ml ON ml.id = r.ledger_id
LEFT JOIN domains d ON d.id = ml.domain_id
WHERE ml.created_at >= sqlc.arg(from_ts)::timestamptz
  AND ml.created_at < sqlc.arg(to_ts)::timestamptz
  AND r.status = 'delivered'
  AND GREATEST(r.delivery_latency_ms, r.latency_ms) > 0
  AND (sqlc.arg(tenant_key)::text = '' OR COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR lower(ml.domain_name) = lower(sqlc.arg(domain_name)))
  AND (sqlc.arg(direction)::text = '' OR (
      CASE WHEN sqlc.arg(direction)::text = 'internal' THEN ml.is_internal = TRUE
           WHEN sqlc.arg(direction)::text = 'outbound' THEN ml.direction = 'outbound' AND ml.is_internal = FALSE
           ELSE ml.direction = sqlc.arg(direction) END
  ))
  AND (sqlc.arg(route_used)::text = '' OR ml.route_used = sqlc.arg(route_used));

-- name: QueryAnalyticsTimeSeriesZeroFilled :many
WITH series AS (
    SELECT
        CASE WHEN sqlc.arg(granularity)::text = 'hour' THEN gs
        ELSE gs AT TIME ZONE sqlc.arg(tz)::text
        END AS bucket_ts
    FROM (
        SELECT generate_series(
            date_trunc('hour', sqlc.arg(from_ts)::timestamptz),
            sqlc.arg(to_ts)::timestamptz,
            INTERVAL '1 hour'
        ) AS gs
        WHERE sqlc.arg(granularity)::text = 'hour'
        UNION ALL
        SELECT generate_series(
            CASE sqlc.arg(granularity)::text
                WHEN 'month' THEN date_trunc('month', sqlc.arg(from_ts)::timestamptz AT TIME ZONE sqlc.arg(tz)::text)
                WHEN 'week' THEN date_trunc('week', sqlc.arg(from_ts)::timestamptz AT TIME ZONE sqlc.arg(tz)::text)
                ELSE date_trunc('day', sqlc.arg(from_ts)::timestamptz AT TIME ZONE sqlc.arg(tz)::text)
            END,
            (sqlc.arg(to_ts)::timestamptz AT TIME ZONE sqlc.arg(tz)::text),
            CASE sqlc.arg(granularity)::text
                WHEN 'month' THEN INTERVAL '1 month'
                WHEN 'week' THEN INTERVAL '1 week'
                ELSE INTERVAL '1 day'
            END
        ) AS gs
        WHERE sqlc.arg(granularity)::text <> 'hour'
    ) gen
),
agg AS (
    SELECT
        CASE sqlc.arg(granularity)::text
            WHEN 'hour' THEN date_trunc('hour', bucket_hour)
            WHEN 'month' THEN date_trunc('month', bucket_hour AT TIME ZONE sqlc.arg(tz)::text) AT TIME ZONE sqlc.arg(tz)::text
            WHEN 'week' THEN date_trunc('week', bucket_hour AT TIME ZONE sqlc.arg(tz)::text) AT TIME ZONE sqlc.arg(tz)::text
            ELSE date_trunc('day', bucket_hour AT TIME ZONE sqlc.arg(tz)::text) AT TIME ZONE sqlc.arg(tz)::text
        END AS bucket_ts,
        SUM(messages_total)::bigint AS messages_total,
        SUM(messages_total) FILTER (WHERE direction = 'inbound')::bigint AS inbound_messages,
        SUM(messages_total) FILTER (WHERE direction = 'outbound' AND is_internal = FALSE)::bigint AS outbound_messages,
        SUM(messages_total) FILTER (WHERE is_internal = TRUE)::bigint AS internal_messages,
        SUM(unique_recipients)::bigint AS unique_recipients,
        SUM(confirmed_delivered)::bigint AS confirmed_delivered,
        SUM(first_attempt_delivered)::bigint AS first_attempt_delivered,
        SUM(retried_delivered)::bigint AS retried_delivered,
        SUM(relayed_handoff)::bigint AS relayed_handoff,
        SUM(deferred_active)::bigint AS deferred_active,
        SUM(bounced_hard)::bigint AS bounced_hard,
        SUM(blocked_policy)::bigint AS blocked_policy,
        SUM(blocked_spam)::bigint AS blocked_spam,
        SUM(spam_complaints)::bigint AS spam_complaints,
        SUM(total_size_bytes)::bigint AS total_size_bytes,
        SUM(latency_samples)::bigint AS latency_samples,
        SUM(latency_sum_ms)::bigint AS latency_sum_ms
    FROM mail_hourly_rollups
    WHERE bucket_hour >= sqlc.arg(from_ts)::timestamptz
      AND bucket_hour < sqlc.arg(to_ts)::timestamptz
      AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
      AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
      AND (sqlc.arg(direction)::text = '' OR (
          CASE WHEN sqlc.arg(direction)::text = 'internal' THEN is_internal = TRUE
               WHEN sqlc.arg(direction)::text = 'outbound' THEN direction = 'outbound' AND is_internal = FALSE
               ELSE direction = sqlc.arg(direction) END
      ))
      AND (sqlc.arg(route_used)::text = '' OR route_used = sqlc.arg(route_used))
    GROUP BY 1
)
SELECT
    s.bucket_ts::timestamptz AS bucket_ts,
    COALESCE(a.messages_total, 0)::bigint AS messages_total,
    COALESCE(a.inbound_messages, 0)::bigint AS inbound_messages,
    COALESCE(a.outbound_messages, 0)::bigint AS outbound_messages,
    COALESCE(a.internal_messages, 0)::bigint AS internal_messages,
    COALESCE(a.unique_recipients, 0)::bigint AS unique_recipients,
    COALESCE(a.confirmed_delivered, 0)::bigint AS confirmed_delivered,
    COALESCE(a.first_attempt_delivered, 0)::bigint AS first_attempt_delivered,
    COALESCE(a.retried_delivered, 0)::bigint AS retried_delivered,
    COALESCE(a.relayed_handoff, 0)::bigint AS relayed_handoff,
    COALESCE(a.deferred_active, 0)::bigint AS deferred_active,
    COALESCE(a.bounced_hard, 0)::bigint AS bounced_hard,
    COALESCE(a.blocked_policy, 0)::bigint AS blocked_policy,
    COALESCE(a.blocked_spam, 0)::bigint AS blocked_spam,
    COALESCE(a.spam_complaints, 0)::bigint AS spam_complaints,
    COALESCE(a.total_size_bytes, 0)::bigint AS total_size_bytes,
    COALESCE(a.latency_samples, 0)::bigint AS latency_samples,
    COALESCE(a.latency_sum_ms, 0)::bigint AS latency_sum_ms
FROM series s
LEFT JOIN agg a ON a.bucket_ts = s.bucket_ts
WHERE s.bucket_ts < sqlc.arg(to_ts)::timestamptz
ORDER BY s.bucket_ts ASC;

-- name: ListAnalyticsDomainsBreakdown :many
SELECT
    domain_name,
    COALESCE(SUM(messages_total), 0)::bigint AS messages_total,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'inbound'), 0)::bigint AS inbound_messages,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'outbound' AND is_internal = FALSE), 0)::bigint AS outbound_messages,
    COALESCE(SUM(unique_recipients), 0)::bigint AS unique_recipients,
    COALESCE(SUM(confirmed_delivered), 0)::bigint AS confirmed_delivered,
    COALESCE(SUM(relayed_handoff), 0)::bigint AS relayed_handoff,
    COALESCE(SUM(deferred_active), 0)::bigint AS deferred_active,
    COALESCE(SUM(bounced_hard), 0)::bigint AS bounced_hard,
    COALESCE(SUM(blocked_policy + blocked_spam), 0)::bigint AS blocked_total,
    COALESCE(SUM(spam_complaints), 0)::bigint AS spam_complaints,
    COALESCE(SUM(total_size_bytes), 0)::bigint AS total_size_bytes,
    COALESCE(SUM(spf_pass), 0)::bigint AS spf_pass,
    COALESCE(SUM(spf_fail), 0)::bigint AS spf_fail,
    COALESCE(SUM(dkim_pass), 0)::bigint AS dkim_pass,
    COALESCE(SUM(dkim_fail), 0)::bigint AS dkim_fail,
    COALESCE(SUM(dmarc_pass), 0)::bigint AS dmarc_pass,
    COALESCE(SUM(dmarc_fail), 0)::bigint AS dmarc_fail,
    COALESCE(SUM(latency_samples), 0)::bigint AS latency_samples,
    COALESCE(SUM(latency_sum_ms), 0)::bigint AS latency_sum_ms
FROM mail_hourly_rollups
WHERE bucket_hour >= sqlc.arg(from_ts)::timestamptz
  AND bucket_hour < sqlc.arg(to_ts)::timestamptz
  AND domain_name <> ''
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(direction)::text = '' OR (
      CASE WHEN sqlc.arg(direction)::text = 'internal' THEN is_internal = TRUE
           WHEN sqlc.arg(direction)::text = 'outbound' THEN direction = 'outbound' AND is_internal = FALSE
           ELSE direction = sqlc.arg(direction) END
  ))
GROUP BY domain_name
ORDER BY SUM(messages_total) DESC
LIMIT sqlc.arg(row_limit);

-- name: ListAnalyticsMailboxesBreakdown :many
SELECT
    mailbox_email,
    COALESCE(MAX(domain_name), '')::text AS domain_name,
    COALESCE(SUM(messages_total), 0)::bigint AS messages_total,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'inbound'), 0)::bigint AS inbound_messages,
    COALESCE(SUM(messages_total) FILTER (WHERE direction = 'outbound'), 0)::bigint AS outbound_messages,
    COALESCE(SUM(unique_recipients), 0)::bigint AS unique_recipients,
    COALESCE(SUM(confirmed_delivered), 0)::bigint AS confirmed_delivered,
    COALESCE(SUM(relayed_handoff), 0)::bigint AS relayed_handoff,
    COALESCE(SUM(deferred_active), 0)::bigint AS deferred_active,
    COALESCE(SUM(bounced_hard), 0)::bigint AS bounced_hard,
    COALESCE(SUM(blocked_total), 0)::bigint AS blocked_total,
    COALESCE(SUM(spam_complaints), 0)::bigint AS spam_complaints,
    COALESCE(SUM(total_size_bytes), 0)::bigint AS total_size_bytes,
    COALESCE(SUM(latency_samples), 0)::bigint AS latency_samples,
    COALESCE(SUM(latency_sum_ms), 0)::bigint AS latency_sum_ms
FROM mail_daily_mailbox_rollups
WHERE bucket_date >= sqlc.arg(from_date)::date
  AND bucket_date <= sqlc.arg(to_date)::date
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
  AND (sqlc.arg(direction)::text = '' OR direction = sqlc.arg(direction))
GROUP BY mailbox_email
ORDER BY SUM(messages_total) DESC
LIMIT sqlc.arg(row_limit);

-- name: ListAnalyticsProvidersBreakdown :many
SELECT
    recipient_domain,
    COALESCE(MAX(mx_host), '')::text AS primary_mx_host,
    route_used,
    COALESCE(SUM(recipients_total), 0)::bigint AS recipients_total,
    COALESCE(SUM(confirmed_delivered), 0)::bigint AS confirmed_delivered,
    COALESCE(SUM(first_attempt_delivered), 0)::bigint AS first_attempt_delivered,
    COALESCE(SUM(relayed_handoff), 0)::bigint AS relayed_handoff,
    COALESCE(SUM(deferred_count), 0)::bigint AS deferred_count,
    COALESCE(SUM(bounced_count), 0)::bigint AS bounced_count,
    COALESCE(SUM(attempts_total), 0)::bigint AS attempts_total,
    COALESCE(SUM(smtp_4xx_count), 0)::bigint AS smtp_4xx_count,
    COALESCE(SUM(smtp_5xx_count), 0)::bigint AS smtp_5xx_count,
    COALESCE(SUM(latency_samples), 0)::bigint AS latency_samples,
    COALESCE(SUM(latency_sum_ms), 0)::bigint AS latency_sum_ms,
    COALESCE(MAX(latency_max_ms), 0)::int AS latency_max_ms
FROM mail_daily_provider_rollups
WHERE bucket_date >= sqlc.arg(from_date)::date
  AND bucket_date <= sqlc.arg(to_date)::date
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(route_used)::text = '' OR route_used = sqlc.arg(route_used))
GROUP BY recipient_domain, route_used
ORDER BY SUM(recipients_total) DESC
LIMIT sqlc.arg(row_limit);

-- name: ListAnalyticsSmtpErrors :many
SELECT
    direction,
    smtp_code,
    enhanced_code,
    outcome_status,
    COALESCE(MAX(recipient_domain), '')::text AS sample_recipient_domain,
    COALESCE(MAX(sample_diagnostic), '')::text AS sample_diagnostic,
    COALESCE(SUM(event_count), 0)::bigint AS event_count
FROM mail_daily_smtp_error_rollups
WHERE bucket_date >= sqlc.arg(from_date)::date
  AND bucket_date <= sqlc.arg(to_date)::date
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(direction)::text = '' OR direction = sqlc.arg(direction))
GROUP BY direction, smtp_code, enhanced_code, outcome_status
ORDER BY SUM(event_count) DESC
LIMIT sqlc.arg(row_limit);

-- name: QuerySecuritySummary :one
SELECT
    COUNT(*) FILTER (WHERE event_type = 'auth_failed')::bigint AS auth_failed,
    COUNT(*) FILTER (WHERE event_type = 'auth_success')::bigint AS auth_success,
    COUNT(*) FILTER (WHERE event_type = 'auth_ban')::bigint AS auth_bans,
    COUNT(*) FILTER (WHERE event_type = 'fail2ban_ban')::bigint AS fail2ban_bans,
    COUNT(*) FILTER (WHERE event_type = 'smtp_connect')::bigint AS smtp_connections,
    COUNT(*) FILTER (WHERE event_type = 'smtp_tls_error')::bigint AS smtp_tls_errors,
    COUNT(DISTINCT NULLIF(remote_ip, '')) FILTER (WHERE event_type IN ('auth_failed', 'auth_ban', 'fail2ban_ban'))::bigint AS unique_attacking_ips,
    COUNT(DISTINCT NULLIF(username, '')) FILTER (WHERE event_type = 'auth_failed')::bigint AS unique_targeted_accounts
FROM mail_security_events
WHERE occurred_at >= sqlc.arg(from_ts)::timestamptz
  AND occurred_at < sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)));

-- name: ListTopAttackingIPs :many
SELECT
    remote_ip,
    COUNT(*) FILTER (WHERE event_type = 'auth_failed')::bigint AS fail_count,
    COUNT(*) FILTER (WHERE event_type IN ('auth_ban', 'fail2ban_ban'))::bigint AS ban_count,
    COUNT(DISTINCT NULLIF(username, ''))::bigint AS targeted_accounts,
    COALESCE(MAX(occurred_at), '1970-01-01T00:00:00Z'::timestamptz)::timestamptz AS last_seen_at
FROM mail_security_events
WHERE occurred_at >= sqlc.arg(from_ts)::timestamptz
  AND occurred_at < sqlc.arg(to_ts)::timestamptz
  AND remote_ip <> ''
  AND event_type IN ('auth_failed', 'auth_ban', 'fail2ban_ban')
  AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
GROUP BY remote_ip
ORDER BY COUNT(*) DESC
LIMIT sqlc.arg(row_limit);

-- name: ListTopTargetedAccounts :many
SELECT
    username,
    COALESCE(MAX(domain_name), '')::text AS domain_name,
    COUNT(*) FILTER (WHERE event_type = 'auth_failed')::bigint AS fail_count,
    COUNT(*) FILTER (WHERE event_type = 'auth_success')::bigint AS success_count,
    COUNT(DISTINCT NULLIF(remote_ip, '')) FILTER (WHERE event_type = 'auth_failed')::bigint AS distinct_ips,
    COALESCE(MAX(occurred_at), '1970-01-01T00:00:00Z'::timestamptz)::timestamptz AS last_seen_at
FROM mail_security_events
WHERE occurred_at >= sqlc.arg(from_ts)::timestamptz
  AND occurred_at < sqlc.arg(to_ts)::timestamptz
  AND username <> ''
  AND event_type IN ('auth_failed', 'auth_success')
  AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
GROUP BY username
ORDER BY COUNT(*) FILTER (WHERE event_type = 'auth_failed') DESC, COUNT(*) DESC
LIMIT sqlc.arg(row_limit);

-- name: ListRecentSecurityEvents :many
SELECT * FROM mail_security_events
WHERE occurred_at >= sqlc.arg(from_ts)::timestamptz
  AND occurred_at < sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
  AND (sqlc.arg(event_type)::text = '' OR event_type = sqlc.arg(event_type))
ORDER BY occurred_at DESC
LIMIT sqlc.arg(row_limit);

-- name: ListServerMetricsSeries :many
SELECT * FROM (
    SELECT * FROM server_metrics_samples
    WHERE sampled_at >= sqlc.arg(from_ts)::timestamptz
      AND sampled_at < sqlc.arg(to_ts)::timestamptz
    ORDER BY sampled_at DESC
    LIMIT 2000
) sub
ORDER BY sampled_at ASC;

-- name: GetLatestServerMetricsSample :one
SELECT * FROM server_metrics_samples
ORDER BY sampled_at DESC
LIMIT 1;

-- name: ListServerMetricsHourlySeries :many
SELECT
    date_trunc('hour', sampled_at)::timestamptz AS sampled_at,
    COALESCE(AVG(cpu_percent), 0)::double precision AS cpu_percent,
    COALESCE(AVG(load_1m), 0)::double precision AS load_1m,
    COALESCE(AVG(load_5m), 0)::double precision AS load_5m,
    COALESCE(AVG(mem_used_mb), 0)::bigint AS mem_used_mb,
    COALESCE(MAX(mem_total_mb), 0)::bigint AS mem_total_mb,
    COALESCE(MAX(disk_used_gb), 0)::double precision AS disk_used_gb,
    COALESCE(MAX(disk_total_gb), 0)::double precision AS disk_total_gb,
    COALESCE(AVG(net_rx_bps), 0)::bigint AS net_rx_bps,
    COALESCE(AVG(net_tx_bps), 0)::bigint AS net_tx_bps,
    COALESCE(MAX(mail_queue_depth), 0)::int AS mail_queue_depth,
    COALESCE(MAX(fail2ban_banned_count), 0)::int AS fail2ban_banned_count
FROM server_metrics_samples
WHERE sampled_at >= sqlc.arg(from_ts)::timestamptz
  AND sampled_at < sqlc.arg(to_ts)::timestamptz
GROUP BY 1
ORDER BY 1 ASC
LIMIT 1000;

-- name: QueryDataCoverageStats :one
SELECT
    COUNT(*)::bigint AS raw_ledger_messages,
    COALESCE(MIN(ml.created_at), '1970-01-01T00:00:00Z'::timestamptz)::timestamptz AS earliest_ledger_at,
    COALESCE(MAX(ml.created_at), '1970-01-01T00:00:00Z'::timestamptz)::timestamptz AS latest_ledger_at,
    COALESCE(MAX(ml.updated_at), '1970-01-01T00:00:00Z'::timestamptz)::timestamptz AS latest_telemetry_at,
    COUNT(*) FILTER (WHERE ml.spf_result <> '' OR ml.dkim_result <> '' OR ml.dmarc_result <> '')::bigint AS auth_header_covered,
    COUNT(*) FILTER (WHERE ml.route_used LIKE 'relay:%' AND ml.final_status = 'relayed')::bigint AS relay_unconfirmed_count,
    COUNT(*) FILTER (WHERE ml.final_status IN ('received', 'queued', 'accepted', 'delivering'))::bigint AS pending_unresolved_count
FROM mail_ledger ml
LEFT JOIN domains d ON d.id = ml.domain_id
WHERE ml.created_at >= sqlc.arg(from_ts)::timestamptz
  AND ml.created_at < sqlc.arg(to_ts)::timestamptz
  AND (sqlc.arg(tenant_key)::text = '' OR COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR lower(ml.domain_name) = lower(sqlc.arg(domain_name)));

-- name: ListAnalyticsAlerts :many
SELECT * FROM analytics_alerts
WHERE (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
  AND (sqlc.arg(status)::text = '' OR status = sqlc.arg(status))
ORDER BY
    CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END ASC,
    CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END ASC,
    last_seen_at DESC
LIMIT sqlc.arg(row_limit);

-- name: GetAnalyticsAlert :one
SELECT * FROM analytics_alerts WHERE id = $1;

-- name: UpsertAnalyticsAlert :one
INSERT INTO analytics_alerts (
    dedup_key, tenant_id, domain_name, mailbox_email,
    severity, category, title, summary, evidence_json, recommendation, recommended_route
) VALUES ($1, $2, lower($3), lower($4), $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (dedup_key) WHERE status IN ('open', 'acknowledged')
DO UPDATE SET
    severity = CASE
        WHEN EXCLUDED.severity = 'critical' THEN 'critical'
        WHEN analytics_alerts.severity = 'critical' THEN 'critical'
        WHEN EXCLUDED.severity = 'warning' THEN 'warning'
        ELSE analytics_alerts.severity
    END,
    summary = EXCLUDED.summary,
    evidence_json = EXCLUDED.evidence_json,
    recommendation = EXCLUDED.recommendation,
    last_seen_at = NOW(),
    occurrence_count = analytics_alerts.occurrence_count + 1
RETURNING *;

-- name: AcknowledgeAnalyticsAlert :one
UPDATE analytics_alerts SET
    status = 'acknowledged',
    acknowledged_by = $2,
    acknowledged_at = NOW()
WHERE id = $1 AND status = 'open'
RETURNING *;

-- name: ResolveAnalyticsAlert :one
UPDATE analytics_alerts SET
    status = 'resolved',
    resolved_at = NOW()
WHERE id = $1 AND status IN ('open', 'acknowledged')
RETURNING *;

-- name: ListAnalyticsReportSchedules :many
SELECT * FROM analytics_report_schedules
WHERE (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
ORDER BY created_at DESC;

-- name: GetAnalyticsReportSchedule :one
SELECT * FROM analytics_report_schedules WHERE id = $1;

-- name: CreateAnalyticsReportSchedule :one
INSERT INTO analytics_report_schedules (
    tenant_id, created_by, name, report_type, cadence, format, timezone, domain_filter, recipients, enabled, next_run_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, lower($8), $9, $10, $11)
RETURNING *;

-- name: UpdateAnalyticsReportSchedule :one
UPDATE analytics_report_schedules SET
    name = $2,
    report_type = $3,
    cadence = $4,
    format = $5,
    timezone = $6,
    domain_filter = lower($7),
    recipients = $8,
    enabled = $9,
    updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeleteAnalyticsReportSchedule :exec
DELETE FROM analytics_report_schedules WHERE id = $1;

-- name: ListDueAnalyticsReportSchedules :many
SELECT * FROM analytics_report_schedules
WHERE enabled = TRUE AND next_run_at <= NOW()
ORDER BY next_run_at ASC
LIMIT 10;

-- name: MarkAnalyticsReportScheduleRun :exec
UPDATE analytics_report_schedules SET
    last_run_at = NOW(),
    last_status = $2,
    last_error = $3,
    next_run_at = $4,
    updated_at = NOW()
WHERE id = $1;

-- name: PruneOldHourlyRollups :exec
DELETE FROM mail_hourly_rollups WHERE bucket_hour < NOW() - make_interval(days => $1);

-- name: PruneOldMailboxRollups :exec
DELETE FROM mail_daily_mailbox_rollups WHERE bucket_date < (CURRENT_DATE - $1::int);

-- name: PruneOldProviderRollups :exec
DELETE FROM mail_daily_provider_rollups WHERE bucket_date < (CURRENT_DATE - $1::int);

-- name: PruneOldSmtpErrorRollups :exec
DELETE FROM mail_daily_smtp_error_rollups WHERE bucket_date < (CURRENT_DATE - $1::int);

-- name: PruneOldSecurityDailyRollups :exec
DELETE FROM mail_security_daily_rollups WHERE bucket_date < (CURRENT_DATE - $1::int);

-- name: PruneOldSecurityEvents :exec
DELETE FROM mail_security_events WHERE occurred_at < NOW() - make_interval(days => $1);

-- name: PruneOldServerMetricsSamples :exec
DELETE FROM server_metrics_samples WHERE sampled_at < NOW() - make_interval(days => $1);


-- name: EnqueueDirtyHoursSinceCursor :exec
INSERT INTO analytics_dirty_hours (bucket_hour, reason, dirty_gen)
SELECT DISTINCT date_trunc('hour', created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', 'cursor_sweep', 1
FROM mail_ledger
WHERE updated_at > $1
ON CONFLICT (bucket_hour) DO UPDATE SET
    queued_at = NOW(),
    dirty_gen = analytics_dirty_hours.dirty_gen + 1;

-- name: ListRuleBlockBreakdown :many
SELECT
    COALESCE(mr.name, 'Default Policy / Spam')::text AS rule_name,
    COALESCE(mr.id::text, '')::text AS rule_id,
    ml.direction,
    ml.final_status,
    COUNT(*)::bigint AS hit_count
FROM mail_ledger ml
LEFT JOIN mail_rules mr ON mr.id = ml.rule_id
LEFT JOIN domains d ON d.id = ml.domain_id
WHERE ml.created_at >= sqlc.arg(from_ts)::timestamptz
  AND ml.created_at < sqlc.arg(to_ts)::timestamptz
  AND ml.final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited')
  AND (sqlc.arg(tenant_key)::text = '' OR COALESCE((COALESCE(ml.tenant_id, d.tenant_id))::text, '__global__') = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR lower(ml.domain_name) = lower(sqlc.arg(domain_name)))
GROUP BY COALESCE(mr.name, 'Default Policy / Spam'), COALESCE(mr.id::text, ''), ml.direction, ml.final_status
ORDER BY COUNT(*) DESC
LIMIT sqlc.arg(row_limit);

-- name: ResolveDomainTenantID :one
SELECT tenant_id FROM domains
WHERE lower(name) = lower($1)
LIMIT 1;

-- name: ListAnalyticsDomainsScope :many
SELECT d.id, d.tenant_id, lower(d.name)::text AS domain_name, dmc.mail_routing, d.status
FROM domains d
JOIN domain_mail_configs dmc ON dmc.domain_id = d.id
WHERE (sqlc.narg(tenant_id)::uuid IS NULL OR d.tenant_id = sqlc.narg(tenant_id)::uuid)
  AND d.deleted_at IS NULL
  AND dmc.enabled = TRUE
ORDER BY d.name ASC;

-- name: ListSecurityTimeSeriesZeroFilled :many
WITH series AS (
    SELECT generate_series(
        date_trunc('hour', sqlc.arg(from_ts)::timestamptz),
        sqlc.arg(to_ts)::timestamptz,
        INTERVAL '1 hour'
    ) AS bucket_ts
),
agg AS (
    SELECT
        date_trunc('hour', occurred_at) AS bucket_ts,
        COUNT(*) FILTER (WHERE event_type = 'auth_failed')::bigint AS auth_failed,
        COUNT(*) FILTER (WHERE event_type = 'auth_success')::bigint AS auth_success,
        COUNT(*) FILTER (WHERE event_type IN ('auth_ban', 'fail2ban_ban'))::bigint AS bans,
        COUNT(*) FILTER (WHERE event_type = 'smtp_connect')::bigint AS smtp_connects
    FROM mail_security_events
    WHERE occurred_at >= sqlc.arg(from_ts)::timestamptz
      AND occurred_at < sqlc.arg(to_ts)::timestamptz
      AND (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid)
      AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
    GROUP BY 1
)
SELECT
    s.bucket_ts::timestamptz AS bucket_ts,
    COALESCE(a.auth_failed, 0)::bigint AS auth_failed,
    COALESCE(a.auth_success, 0)::bigint AS auth_success,
    COALESCE(a.bans, 0)::bigint AS bans,
    COALESCE(a.smtp_connects, 0)::bigint AS smtp_connects
FROM series s
LEFT JOIN agg a ON a.bucket_ts = s.bucket_ts
WHERE s.bucket_ts < sqlc.arg(to_ts)::timestamptz
ORDER BY s.bucket_ts ASC;

-- name: ListFlightDeckSparklineAccurate24h :many
WITH hrs AS (
    SELECT generate_series(
        date_trunc('hour', NOW() - INTERVAL '23 hours'),
        date_trunc('hour', NOW()),
        INTERVAL '1 hour'
    ) AS bucket_hour
)
SELECT
    h.bucket_hour::timestamptz AS bucket_hour,
    COALESCE(SUM(r.confirmed_delivered), 0)::bigint AS confirmed_delivered,
    COALESCE(SUM(r.relayed_handoff), 0)::bigint AS relayed_handoff,
    COALESCE(SUM(r.deferred_active), 0)::bigint AS deferred,
    COALESCE(SUM(r.blocked_policy + r.blocked_spam), 0)::bigint AS blocked,
    COALESCE(SUM(r.bounced_hard), 0)::bigint AS failed,
    COALESCE(SUM(r.messages_total), 0)::bigint AS messages_total
FROM hrs h
LEFT JOIN mail_hourly_rollups r ON date_trunc('hour', r.bucket_hour) = h.bucket_hour
GROUP BY h.bucket_hour
ORDER BY h.bucket_hour ASC;

-- name: QueryHourlyTotalsDirectFromLedger24h :one
SELECT
    COUNT(*) FILTER (WHERE direction <> 'system')::bigint AS total_24h,
    COUNT(*) FILTER (WHERE direction <> 'system' AND final_status = 'delivered')::bigint AS confirmed_delivered_24h,
    COUNT(*) FILTER (WHERE direction <> 'system' AND final_status = 'relayed')::bigint AS relayed_handoff_24h,
    COUNT(*) FILTER (WHERE direction <> 'system' AND final_status IN ('bounced', 'discarded'))::bigint AS bounced_24h,
    COUNT(*) FILTER (WHERE direction <> 'system' AND final_status IN ('deferred', 'delivering'))::bigint AS deferred_24h,
    COUNT(*) FILTER (WHERE direction <> 'system' AND final_status IN ('blocked', 'quarantined'))::bigint AS blocked_24h,
    COUNT(*) FILTER (WHERE direction = 'inbound')::bigint AS inbound_24h,
    COUNT(*) FILTER (WHERE direction = 'outbound' AND is_internal = FALSE)::bigint AS outbound_24h,
    COUNT(*) FILTER (WHERE is_internal = TRUE)::bigint AS internal_24h
FROM mail_ledger
WHERE created_at >= NOW() - INTERVAL '24 hours';

-- name: ResolveMailEventQueueLedgerByExternal :one
SELECT COUNT(*)::bigint FROM mail_events
WHERE source = $1 AND external_event_id = $2;


-- name: GetMaxSecurityEventID :one
SELECT COALESCE(MAX(id), 0)::bigint FROM mail_security_events;

-- name: ListSecurityDirtyDatesBetween :many
SELECT DISTINCT (occurred_at AT TIME ZONE 'UTC')::date AS bucket_date
FROM mail_security_events
WHERE id > $1 AND id <= $2
ORDER BY bucket_date ASC;

-- name: QuerySecuritySummaryFromRollups :one
SELECT
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'auth_failed'), 0)::bigint AS auth_failed,
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'auth_success'), 0)::bigint AS auth_success,
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'auth_ban'), 0)::bigint AS auth_bans,
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'fail2ban_ban'), 0)::bigint AS fail2ban_bans,
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'smtp_connect'), 0)::bigint AS smtp_connections,
    COALESCE(SUM(event_count) FILTER (WHERE event_type = 'smtp_tls_error'), 0)::bigint AS smtp_tls_errors
FROM mail_security_daily_rollups
WHERE bucket_date >= sqlc.arg(from_date)::date
  AND bucket_date <= sqlc.arg(to_date)::date
  AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
  AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)));

-- name: ResolveStaleAnalyticsAlerts :exec
UPDATE analytics_alerts SET
    status = 'resolved',
    resolved_at = NOW()
WHERE status = 'open'
  AND category = $1
  AND last_seen_at < $2;

-- name: ListOpenAnalyticsAlertsCount :one
SELECT
    COUNT(*) FILTER (WHERE status = 'open')::bigint AS open_count,
    COUNT(*) FILTER (WHERE status = 'open' AND severity = 'critical')::bigint AS critical_count,
    COUNT(*) FILTER (WHERE status = 'open' AND severity = 'warning')::bigint AS warning_count
FROM analytics_alerts
WHERE (sqlc.narg(tenant_id)::uuid IS NULL OR tenant_id = sqlc.narg(tenant_id)::uuid);


-- name: RebuildServerMetricsDailyRollupForDate :exec
INSERT INTO server_metrics_daily_rollups (
    bucket_date, sample_count, cpu_avg, cpu_max, load_1m_avg, load_1m_max,
    mem_used_pct_avg, mem_used_pct_max, disk_used_gb_max,
    net_rx_bps_avg, net_tx_bps_avg, queue_depth_avg, queue_depth_max, fail2ban_banned_max, updated_at
)
SELECT
    sqlc.arg(bucket_date)::date,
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
WHERE (sampled_at AT TIME ZONE 'UTC')::date = sqlc.arg(bucket_date)::date
HAVING COUNT(*) > 0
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

-- name: ListServerMetricsDailyRollups :many
SELECT * FROM server_metrics_daily_rollups
WHERE bucket_date >= sqlc.arg(from_date)::date
  AND bucket_date <= sqlc.arg(to_date)::date
ORDER BY bucket_date ASC;

-- name: PruneOldServerMetricsDailyRollups :exec
DELETE FROM server_metrics_daily_rollups WHERE bucket_date < (CURRENT_DATE - $1::int);

-- name: ListSecurityTimeSeriesFromRollups :many
WITH series AS (
    SELECT generate_series(
        sqlc.arg(from_date)::date,
        sqlc.arg(to_date)::date,
        INTERVAL '1 day'
    )::date AS bucket_date
),
agg AS (
    SELECT
        bucket_date,
        SUM(event_count) FILTER (WHERE event_type = 'auth_failed')::bigint AS auth_failed,
        SUM(event_count) FILTER (WHERE event_type = 'auth_success')::bigint AS auth_success,
        SUM(event_count) FILTER (WHERE event_type IN ('auth_ban', 'fail2ban_ban'))::bigint AS bans,
        SUM(event_count) FILTER (WHERE event_type = 'smtp_connect')::bigint AS smtp_connects
    FROM mail_security_daily_rollups
    WHERE bucket_date >= sqlc.arg(from_date)::date
      AND bucket_date <= sqlc.arg(to_date)::date
      AND (sqlc.arg(tenant_key)::text = '' OR tenant_key = sqlc.arg(tenant_key))
      AND (sqlc.arg(domain_name)::text = '' OR domain_name = lower(sqlc.arg(domain_name)))
    GROUP BY bucket_date
)
SELECT
    s.bucket_date AS bucket_date,
    COALESCE(a.auth_failed, 0)::bigint AS auth_failed,
    COALESCE(a.auth_success, 0)::bigint AS auth_success,
    COALESCE(a.bans, 0)::bigint AS bans,
    COALESCE(a.smtp_connects, 0)::bigint AS smtp_connects
FROM series s
LEFT JOIN agg a ON a.bucket_date = s.bucket_date
ORDER BY s.bucket_date ASC;
