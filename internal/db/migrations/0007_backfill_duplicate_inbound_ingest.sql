-- Reconcile historical inbound rows stuck in accepted/delivering when Stalwart
-- skipped a duplicate (message-ingest.duplicate) before duplicate telemetry was mapped.
UPDATE mail_ledger l
SET final_status = 'delivered',
    reason = CASE
        WHEN COALESCE(l.reason, '') IN ('', 'Accepted') THEN
            CASE WHEN EXISTS (
                SELECT 1 FROM mail_ledger prev
                WHERE prev.id <> l.id
                  AND prev.direction = 'inbound'
                  AND prev.final_status = 'delivered'
                  AND prev.from_addr = l.from_addr
                  AND prev.to_addrs = l.to_addrs
                  AND prev.subject = l.subject
                  AND prev.created_at BETWEEN l.created_at - INTERVAL '2 minutes' AND l.created_at
            ) THEN 'Duplicate message skipped (already in mailbox)'
            ELSE 'Delivered to local mailbox'
            END
        ELSE l.reason
    END,
    updated_at = NOW()
WHERE l.direction = 'inbound'
  AND l.final_status IN ('accepted', 'delivering')
  AND l.created_at < NOW() - INTERVAL '5 minutes';

UPDATE mail_ledger_recipients r
SET status = 'delivered',
    diagnostic = CASE
        WHEN COALESCE(r.diagnostic, '') = '' THEN COALESCE(NULLIF(l.reason, ''), 'Delivered to local mailbox')
        ELSE r.diagnostic
    END
FROM mail_ledger l
WHERE r.ledger_id = l.id
  AND l.direction = 'inbound'
  AND l.final_status = 'delivered'
  AND r.status IN ('accepted', 'delivering', 'queued', 'pending');
