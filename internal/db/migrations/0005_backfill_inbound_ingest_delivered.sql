-- Backfill historical inbound messages that were locally ingested by Stalwart
-- (e.g. Spam/Junk via message-ingest.spam before telemetry mapped it) yet stayed in accepted/delivering.
UPDATE mail_ledger l
SET final_status = 'delivered',
    reason = CASE
        WHEN COALESCE(reason, '') = '' OR reason = 'Accepted' THEN 'Delivered to local mailbox'
        ELSE reason
    END,
    updated_at = NOW()
WHERE l.direction = 'inbound'
  AND l.final_status IN ('accepted', 'delivering')
  AND l.created_at < NOW() - INTERVAL '5 minutes';

UPDATE mail_ledger_recipients r
SET status = 'delivered',
    diagnostic = CASE
        WHEN COALESCE(r.diagnostic, '') = '' THEN 'Delivered to local mailbox'
        ELSE r.diagnostic
    END
FROM mail_ledger l
WHERE r.ledger_id = l.id
  AND l.direction = 'inbound'
  AND l.final_status = 'delivered'
  AND r.status IN ('accepted', 'delivering', 'queued', 'pending');
