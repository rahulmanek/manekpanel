-- name: CreateLedgerEntry :one
INSERT INTO mail_ledger (
    message_id, stalwart_queue_id, mailbox_id, mailbox_email, domain_id, domain_name,
    direction, from_addr, to_addrs, subject, route_used, relay_profile_id, spam_score, final_status, rule_id, reason
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
)
RETURNING *;

-- name: UpdateLedgerStatus :one
UPDATE mail_ledger
SET final_status = $2,
    route_used = CASE WHEN sqlc.arg('route_used')::text <> '' THEN sqlc.arg('route_used')::text ELSE route_used END,
    relay_profile_id = COALESCE(sqlc.narg('relay_profile_id'), relay_profile_id),
    spam_score = COALESCE(sqlc.narg('spam_score'), spam_score),
    rule_id = COALESCE(sqlc.narg('rule_id'), rule_id),
    reason = CASE WHEN sqlc.arg('reason')::text <> '' THEN sqlc.arg('reason')::text ELSE reason END
WHERE id = $1
RETURNING *;

-- name: GetLedgerEntry :one
SELECT * FROM mail_ledger WHERE id = $1;

-- name: GetLedgerByMessageID :one
SELECT * FROM mail_ledger WHERE message_id = $1 ORDER BY created_at DESC LIMIT 1;

-- name: GetLedgerByQueueID :one
SELECT * FROM mail_ledger
WHERE stalwart_queue_id = $1 OR stalwart_queue_id = $2
ORDER BY created_at DESC
LIMIT 1;

-- name: UpsertLedgerRecipient :one
INSERT INTO mail_ledger_recipients (
    ledger_id, recipient_email, status, mx_host, remote_ip,
    smtp_code, enhanced_code, diagnostic, plain_hint, attempt_count, latency_ms, next_retry_at
) VALUES (
    $1, lower($2), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
)
ON CONFLICT (ledger_id, recipient_email) DO UPDATE SET
    status = EXCLUDED.status,
    mx_host = CASE WHEN EXCLUDED.mx_host <> '' THEN EXCLUDED.mx_host ELSE mail_ledger_recipients.mx_host END,
    remote_ip = CASE WHEN EXCLUDED.remote_ip <> '' THEN EXCLUDED.remote_ip ELSE mail_ledger_recipients.remote_ip END,
    smtp_code = CASE WHEN EXCLUDED.smtp_code > 0 THEN EXCLUDED.smtp_code ELSE mail_ledger_recipients.smtp_code END,
    enhanced_code = CASE WHEN EXCLUDED.enhanced_code <> '' THEN EXCLUDED.enhanced_code ELSE mail_ledger_recipients.enhanced_code END,
    diagnostic = CASE WHEN EXCLUDED.diagnostic <> '' THEN EXCLUDED.diagnostic ELSE mail_ledger_recipients.diagnostic END,
    plain_hint = CASE WHEN EXCLUDED.plain_hint <> '' THEN EXCLUDED.plain_hint ELSE mail_ledger_recipients.plain_hint END,
    attempt_count = GREATEST(mail_ledger_recipients.attempt_count, EXCLUDED.attempt_count),
    latency_ms = CASE WHEN EXCLUDED.latency_ms > 0 THEN EXCLUDED.latency_ms ELSE mail_ledger_recipients.latency_ms END,
    next_retry_at = COALESCE(EXCLUDED.next_retry_at, mail_ledger_recipients.next_retry_at)
RETURNING *;

-- name: ListLedgerRecipients :many
SELECT * FROM mail_ledger_recipients
WHERE ledger_id = $1
ORDER BY id ASC;

-- name: ListLedgerEntries :many
SELECT * FROM mail_ledger
WHERE ($1::text = '' OR direction = ANY(string_to_array($1, ',')))
  AND ($2::text = '' OR final_status = ANY(string_to_array($2, ',')))
  AND (
      $3::text = ''
      OR search_text ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(reason) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(stalwart_queue_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(message_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR created_at <= sqlc.narg('until')::timestamptz)
ORDER BY created_at DESC
LIMIT $4 OFFSET $5;

-- name: CountLedgerEntries :one
SELECT COUNT(*)::bigint FROM mail_ledger
WHERE ($1::text = '' OR direction = ANY(string_to_array($1, ',')))
  AND ($2::text = '' OR final_status = ANY(string_to_array($2, ',')))
  AND (
      $3::text = ''
      OR search_text ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(reason) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(stalwart_queue_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(message_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR created_at <= sqlc.narg('until')::timestamptz);

-- name: GetLedgerSummaryCounts :one
SELECT
    COUNT(*)::bigint AS total_count,
    COUNT(*) FILTER (WHERE final_status IN ('delivered', 'released'))::bigint AS delivered_count,
    COUNT(*) FILTER (WHERE final_status = 'relayed')::bigint AS relayed_count,
    COUNT(*) FILTER (WHERE final_status IN ('deferred', 'queued', 'delivering', 'accepted'))::bigint AS queued_count,
    COUNT(*) FILTER (WHERE final_status IN ('bounced', 'partial'))::bigint AS bounced_count,
    COUNT(*) FILTER (WHERE final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited', 'rejected_quarantine', 'spam_complaint'))::bigint AS blocked_count
FROM mail_ledger
WHERE ($1::text = '' OR direction = ANY(string_to_array($1, ',')))
  AND (
      $2::text = ''
      OR search_text ILIKE '%' || lower($2) || '%' ESCAPE '\'
      OR lower(reason) ILIKE '%' || lower($2) || '%' ESCAPE '\'
      OR lower(stalwart_queue_id) ILIKE '%' || lower($2) || '%' ESCAPE '\'
      OR lower(message_id) ILIKE '%' || lower($2) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR created_at <= sqlc.narg('until')::timestamptz);

-- name: ListLedgerEntriesByTenant :many
SELECT l.* FROM mail_ledger l
JOIN domains d ON d.id = l.domain_id
WHERE d.tenant_id = $1
  AND ($2::text = '' OR l.direction = ANY(string_to_array($2, ',')))
  AND ($3::text = '' OR l.final_status = ANY(string_to_array($3, ',')))
  AND (
      $4::text = ''
      OR l.search_text ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.reason) ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.stalwart_queue_id) ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.message_id) ILIKE '%' || lower($4) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(l.domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(l.route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR l.created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR l.created_at <= sqlc.narg('until')::timestamptz)
ORDER BY l.created_at DESC
LIMIT $5 OFFSET $6;

-- name: CountLedgerEntriesByTenant :one
SELECT COUNT(*)::bigint FROM mail_ledger l
JOIN domains d ON d.id = l.domain_id
WHERE d.tenant_id = $1
  AND ($2::text = '' OR l.direction = ANY(string_to_array($2, ',')))
  AND ($3::text = '' OR l.final_status = ANY(string_to_array($3, ',')))
  AND (
      $4::text = ''
      OR l.search_text ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.reason) ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.stalwart_queue_id) ILIKE '%' || lower($4) || '%' ESCAPE '\'
      OR lower(l.message_id) ILIKE '%' || lower($4) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(l.domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(l.route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR l.created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR l.created_at <= sqlc.narg('until')::timestamptz);

-- name: GetLedgerSummaryCountsByTenant :one
SELECT
    COUNT(*)::bigint AS total_count,
    COUNT(*) FILTER (WHERE l.final_status IN ('delivered', 'released'))::bigint AS delivered_count,
    COUNT(*) FILTER (WHERE l.final_status = 'relayed')::bigint AS relayed_count,
    COUNT(*) FILTER (WHERE l.final_status IN ('deferred', 'queued', 'delivering', 'accepted'))::bigint AS queued_count,
    COUNT(*) FILTER (WHERE l.final_status IN ('bounced', 'partial'))::bigint AS bounced_count,
    COUNT(*) FILTER (WHERE l.final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited', 'rejected_quarantine', 'spam_complaint'))::bigint AS blocked_count
FROM mail_ledger l
JOIN domains d ON d.id = l.domain_id
WHERE d.tenant_id = $1
  AND ($2::text = '' OR l.direction = ANY(string_to_array($2, ',')))
  AND (
      $3::text = ''
      OR l.search_text ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(l.reason) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(l.stalwart_queue_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
      OR lower(l.message_id) ILIKE '%' || lower($3) || '%' ESCAPE '\'
  )
  AND (sqlc.arg('domain_name')::text = '' OR lower(l.domain_name) = lower(sqlc.arg('domain_name')))
  AND (sqlc.arg('route_used')::text = '' OR lower(l.route_used) = lower(sqlc.arg('route_used')))
  AND (sqlc.narg('since')::timestamptz IS NULL OR l.created_at >= sqlc.narg('since')::timestamptz)
  AND (sqlc.narg('until')::timestamptz IS NULL OR l.created_at <= sqlc.narg('until')::timestamptz);

-- name: InsertMailEvent :one
INSERT INTO mail_events (ledger_id, stage, status, detail_json)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: ListMailEventsByLedger :many
SELECT * FROM mail_events WHERE ledger_id = $1 ORDER BY occurred_at ASC;

-- name: ListRecentRelayWebhookEvents :many
SELECT
    e.id,
    e.ledger_id,
    e.stage,
    e.status,
    e.detail_json,
    e.occurred_at,
    l.from_addr,
    l.to_addrs,
    l.subject,
    l.route_used,
    l.final_status,
    l.message_id
FROM mail_events e
JOIN mail_ledger l ON l.id = e.ledger_id
WHERE e.stage IN ('relay_webhook', 'brevo_webhook')
ORDER BY e.occurred_at DESC
LIMIT $1 OFFSET $2;

-- name: CountRecentRelayWebhookEvents :one
SELECT COUNT(*)::bigint
FROM mail_events e
WHERE e.stage IN ('relay_webhook', 'brevo_webhook');

-- name: CreateQuarantineItem :one
INSERT INTO quarantine_items (
    ledger_id, raw_eml_path, size_bytes
) VALUES ($1, $2, $3)
RETURNING *;

-- name: ListQuarantineItems :many
SELECT q.id, q.ledger_id, l.mailbox_id, l.domain_id, l.domain_name, l.direction, l.rule_id,
       l.from_addr, l.to_addrs, l.subject, q.raw_eml_path, q.size_bytes, q.status,
       q.reviewed_by, q.reviewed_at, q.created_at
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
WHERE ($1::text = '' OR q.status = $1)
  AND (sqlc.arg('direction')::text = '' OR l.direction = sqlc.arg('direction'))
  AND (sqlc.arg('q')::text = '' OR l.search_text ILIKE '%' || lower(sqlc.arg('q')) || '%' ESCAPE '\')
ORDER BY q.created_at DESC
LIMIT $2 OFFSET $3;

-- name: CountQuarantineItems :one
SELECT COUNT(*)::bigint
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
WHERE ($1::text = '' OR q.status = $1)
  AND (sqlc.arg('direction')::text = '' OR l.direction = sqlc.arg('direction'))
  AND (sqlc.arg('q')::text = '' OR l.search_text ILIKE '%' || lower(sqlc.arg('q')) || '%' ESCAPE '\');

-- name: ListQuarantineItemsByTenant :many
SELECT q.id, q.ledger_id, l.mailbox_id, l.domain_id, l.domain_name, l.direction, l.rule_id,
       l.from_addr, l.to_addrs, l.subject, q.raw_eml_path, q.size_bytes, q.status,
       q.reviewed_by, q.reviewed_at, q.created_at
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
JOIN domains d ON d.id = l.domain_id
WHERE d.tenant_id = $1
  AND ($2::text = '' OR q.status = $2)
  AND (sqlc.arg('direction')::text = '' OR l.direction = sqlc.arg('direction'))
  AND (sqlc.arg('q')::text = '' OR l.search_text ILIKE '%' || lower(sqlc.arg('q')) || '%' ESCAPE '\')
ORDER BY q.created_at DESC
LIMIT $3 OFFSET $4;

-- name: CountQuarantineItemsByTenant :one
SELECT COUNT(*)::bigint
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
JOIN domains d ON d.id = l.domain_id
WHERE d.tenant_id = $1
  AND ($2::text = '' OR q.status = $2)
  AND (sqlc.arg('direction')::text = '' OR l.direction = sqlc.arg('direction'))
  AND (sqlc.arg('q')::text = '' OR l.search_text ILIKE '%' || lower(sqlc.arg('q')) || '%' ESCAPE '\');

-- name: GetQuarantineItem :one
SELECT q.id, q.ledger_id, l.mailbox_id, l.domain_id, l.domain_name, l.direction, l.rule_id,
       l.from_addr, l.to_addrs, l.subject, q.raw_eml_path, q.size_bytes, q.status,
       q.reviewed_by, q.reviewed_at, q.created_at
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
WHERE q.id = $1;

-- name: MarkQuarantineReviewed :one
UPDATE quarantine_items
SET status = $2, reviewed_by = $3, reviewed_at = NOW()
WHERE id = $1
RETURNING *;

-- name: ListQuarantineByDomainMatch :many
SELECT q.id, q.ledger_id, q.raw_eml_path, q.status
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
WHERE l.domain_id = $1
   OR (
       l.domain_id IS NULL
       AND (
           lower(l.domain_name) = lower($2)
           OR split_part(trim(both ' <>' from lower(l.from_addr)), '@', 2) = lower($2)
           OR EXISTS (
               SELECT 1 FROM unnest(l.to_addrs) t
               WHERE split_part(trim(both ' <>' from lower(t)), '@', 2) = lower($2)
           )
       )
   );

-- name: ListQuarantineByMailbox :many
SELECT q.id, q.ledger_id, q.raw_eml_path
FROM quarantine_items q
JOIN mail_ledger l ON l.id = q.ledger_id
WHERE l.mailbox_id = $1;

-- name: DeleteQuarantineByDomainMatch :exec
DELETE FROM quarantine_items q
USING mail_ledger l
WHERE q.ledger_id = l.id
  AND (
    l.domain_id = $1
    OR (
      l.domain_id IS NULL
      AND (
        lower(l.domain_name) = lower($2)
        OR split_part(trim(both ' <>' from lower(l.from_addr)), '@', 2) = lower($2)
        OR EXISTS (
          SELECT 1 FROM unnest(l.to_addrs) t
          WHERE split_part(trim(both ' <>' from lower(t)), '@', 2) = lower($2)
        )
      )
    )
  );

-- name: DeleteQuarantineByMailbox :exec
DELETE FROM quarantine_items q
USING mail_ledger l
WHERE q.ledger_id = l.id AND l.mailbox_id = $1;

-- name: ListExpiredQuarantineItems :many
SELECT id, ledger_id, raw_eml_path
FROM quarantine_items
WHERE created_at < NOW() - make_interval(days => $1)
  AND status <> 'pending';

-- name: DeleteQuarantineItemByID :exec
DELETE FROM quarantine_items WHERE id = $1;

-- name: CountLedgerByDomainMatch :one
SELECT COUNT(*)::int FROM mail_ledger
WHERE domain_id = $1
   OR (
       domain_id IS NULL
       AND (
           lower(domain_name) = lower($2)
           OR split_part(trim(both ' <>' from lower(from_addr)), '@', 2) = lower($2)
           OR EXISTS (
               SELECT 1 FROM unnest(to_addrs) t
               WHERE split_part(trim(both ' <>' from lower(t)), '@', 2) = lower($2)
           )
       )
   );

-- name: DeleteLedgerByDomainMatch :exec
DELETE FROM mail_ledger
WHERE domain_id = $1
   OR (
       domain_id IS NULL
       AND (
           lower(domain_name) = lower($2)
           OR split_part(trim(both ' <>' from lower(from_addr)), '@', 2) = lower($2)
           OR EXISTS (
               SELECT 1 FROM unnest(to_addrs) t
               WHERE split_part(trim(both ' <>' from lower(t)), '@', 2) = lower($2)
           )
       )
   );

-- name: PruneOldMailTelemetry :exec
DELETE FROM mail_send_counters WHERE window_hour < NOW() - INTERVAL '48 hours';

-- name: PruneOldAutoresponderLogs :exec
DELETE FROM autoresponder_logs WHERE replied_at < NOW() - INTERVAL '7 days';

-- name: PruneExpiredSessions :exec
DELETE FROM sessions WHERE expires_at < NOW();

-- name: PruneOldLedger :exec
DELETE FROM mail_ledger l
WHERE l.created_at < NOW() - make_interval(days => $1)
  AND NOT EXISTS (SELECT 1 FROM quarantine_items q WHERE q.ledger_id = l.id);

-- name: GetMailStats24h :one
SELECT
    COUNT(*)::int AS total_24h,
    COUNT(*) FILTER (WHERE final_status IN ('delivered', 'released'))::int AS delivered_24h,
    COUNT(*) FILTER (WHERE final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited', 'spam_complaint'))::int AS blocked_24h,
    COUNT(*) FILTER (
        WHERE final_status = 'spam_complaint'
           OR (
               final_status IN ('blocked', 'quarantined', 'discarded')
               AND (
                   (rule_id IS NULL AND reason <> 'Mailbox is suspended' AND spam_score >= COALESCE((SELECT NULLIF(spam_threshold, 0) FROM system_settings WHERE id = 1), 5.0))
                   OR EXISTS (
                       SELECT 1 FROM mail_rules mr
                       WHERE mr.id = mail_ledger.rule_id
                         AND mr.conditions_json::text LIKE '%"spam_score"%'
                   )
               )
           )
    )::int AS spam_blocked_24h,
    COUNT(*) FILTER (
        WHERE final_status IN ('blocked', 'quarantined', 'discarded', 'rate_limited')
          AND NOT (
              (rule_id IS NULL AND reason <> 'Mailbox is suspended' AND spam_score >= COALESCE((SELECT NULLIF(spam_threshold, 0) FROM system_settings WHERE id = 1), 5.0))
              OR EXISTS (
                  SELECT 1 FROM mail_rules mr
                  WHERE mr.id = mail_ledger.rule_id
                    AND mr.conditions_json::text LIKE '%"spam_score"%'
              )
          )
    )::int AS rule_blocked_24h,
    COUNT(*) FILTER (WHERE final_status IN ('bounced', 'partial'))::int AS bounced_24h,
    COUNT(*) FILTER (WHERE final_status = 'relayed')::int AS relayed_24h,
    COUNT(*) FILTER (WHERE final_status IN ('deferred', 'accepted', 'delivering', 'queued'))::int AS deferred_24h
FROM mail_ledger
WHERE created_at >= NOW() - INTERVAL '24 hours'
  AND direction <> 'system';

-- name: ListMailSparkline24h :many
SELECT
    date_trunc('hour', created_at)::timestamptz AS hour_bucket,
    COUNT(*) FILTER (WHERE final_status IN ('delivered', 'released', 'relayed'))::int AS delivered,
    COUNT(*) FILTER (WHERE final_status IN ('blocked', 'quarantined', 'spam_complaint', 'bounced', 'partial'))::int AS blocked
FROM mail_ledger
WHERE created_at >= NOW() - INTERVAL '24 hours'
  AND direction <> 'system'
GROUP BY date_trunc('hour', created_at)
ORDER BY hour_bucket ASC;
