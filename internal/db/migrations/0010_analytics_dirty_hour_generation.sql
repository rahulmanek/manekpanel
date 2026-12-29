-- Ensure concurrent mail_ledger / mail_ledger_recipients writes in the same UTC hour
-- never silently lose dirty-hour reconciliation markers when racing with ClearDirtyAnalyticsHour.

ALTER TABLE analytics_dirty_hours
    ADD COLUMN IF NOT EXISTS dirty_gen BIGINT NOT NULL DEFAULT 1;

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
        INSERT INTO analytics_dirty_hours (bucket_hour, reason, dirty_gen)
        VALUES (hr, TG_TABLE_NAME, 1)
        ON CONFLICT (bucket_hour) DO UPDATE SET
            queued_at = NOW(),
            dirty_gen = analytics_dirty_hours.dirty_gen + 1;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
