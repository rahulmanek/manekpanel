-- Backfill historical system mail ledger rows that actually connected to the configured relay host
-- (e.g. smtp-relay.brevo.com) while telemetry previously hardcoded route_used = 'direct'.
WITH target_relay AS (
    SELECT rp.id,
           rp.provider || ':' || rp.name AS route_label,
           lower(rp.host) AS host_lower
    FROM system_settings ss
    JOIN relay_profiles rp ON rp.id = ss.system_mail_relay_profile_id
    WHERE ss.id = 1 AND rp.is_active = TRUE AND rp.host <> ''
)
UPDATE mail_ledger l
SET route_used = tr.route_label,
    relay_profile_id = tr.id,
    updated_at = NOW()
FROM target_relay tr
WHERE l.direction = 'system'
  AND l.route_used = 'direct'
  AND EXISTS (
      SELECT 1 FROM mail_events e
      WHERE e.ledger_id = l.id
        AND lower(COALESCE(e.detail_json->>'hostname', '')) = tr.host_lower
  );
