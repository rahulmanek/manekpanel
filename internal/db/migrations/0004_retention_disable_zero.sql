-- Allow 0 ("Never auto-delete / manual only") for all retention windows and default to 0.
ALTER TABLE system_settings
    DROP CONSTRAINT IF EXISTS system_settings_ledger_retention_days_check,
    DROP CONSTRAINT IF EXISTS system_settings_audit_retention_days_check,
    DROP CONSTRAINT IF EXISTS system_settings_job_retention_days_check,
    DROP CONSTRAINT IF EXISTS system_settings_domain_trash_days_check;

ALTER TABLE system_settings
    ALTER COLUMN ledger_retention_days SET DEFAULT 0,
    ALTER COLUMN audit_retention_days SET DEFAULT 0,
    ALTER COLUMN job_retention_days SET DEFAULT 0,
    ALTER COLUMN domain_trash_days SET DEFAULT 0;

ALTER TABLE system_settings
    ADD CONSTRAINT system_settings_ledger_retention_days_check CHECK (ledger_retention_days BETWEEN 0 AND 3650),
    ADD CONSTRAINT system_settings_audit_retention_days_check CHECK (audit_retention_days BETWEEN 0 AND 3650),
    ADD CONSTRAINT system_settings_job_retention_days_check CHECK (job_retention_days BETWEEN 0 AND 365),
    ADD CONSTRAINT system_settings_domain_trash_days_check CHECK (domain_trash_days BETWEEN 0 AND 90);

-- Reset untouched legacy defaults (90, 90, 30, 7) to 0 so auto-cleaning stays off until explicitly enabled.
UPDATE system_settings
SET ledger_retention_days = 0,
    audit_retention_days = 0,
    job_retention_days = 0,
    domain_trash_days = 0
WHERE id = 1
  AND ledger_retention_days = 90
  AND audit_retention_days = 90
  AND job_retention_days = 30
  AND domain_trash_days = 7;
