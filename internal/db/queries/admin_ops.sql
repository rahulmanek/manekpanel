-- name: CreateFirewallRule :one
INSERT INTO firewall_rules (direction, protocol, port, source_cidr, action, comment, is_active)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: ListFirewallRules :many
SELECT * FROM firewall_rules ORDER BY created_at ASC;

-- name: UpdateFirewallRule :one
UPDATE firewall_rules
SET protocol = $2, port = $3, source_cidr = $4, action = $5, comment = $6, is_active = $7
WHERE id = $1
RETURNING *;

-- name: DeleteFirewallRule :exec
DELETE FROM firewall_rules WHERE id = $1;

-- name: CreateBackupTarget :one
INSERT INTO backup_targets (tenant_id, name, provider, repository, access_key, secret_enc, repo_password_enc, schedule_cron, retention_days, verify_data_pct, exclude_globs)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING *;

-- name: ListBackupTargets :many
SELECT * FROM backup_targets ORDER BY name ASC;

-- name: GetBackupTarget :one
SELECT * FROM backup_targets WHERE id = $1;

-- name: GetBackupTargetByName :one
SELECT * FROM backup_targets WHERE name = $1;

-- name: UpdateBackupTarget :one
UPDATE backup_targets
SET name = $2,
    provider = $3,
    repository = $4,
    access_key = $5,
    secret_enc = COALESCE(sqlc.narg('secret_enc'), secret_enc),
    repo_password_enc = COALESCE(sqlc.narg('repo_password_enc'), repo_password_enc),
    schedule_cron = $6,
    retention_days = $7,
    verify_data_pct = $8,
    exclude_globs = $9
WHERE id = $1
RETURNING *;

-- name: DeleteBackupTarget :exec
DELETE FROM backup_targets WHERE id = $1;

-- name: CreateBackupRun :one
INSERT INTO backup_runs (target_id, run_type, status)
VALUES ($1, $2, 'running')
RETURNING *;

-- name: GetBackupRun :one
SELECT * FROM backup_runs WHERE id = $1;

-- name: FinishBackupRun :one
UPDATE backup_runs
SET status = $2,
    snapshot_id = $3,
    size_bytes = $4,
    log_output = $5,
    manifest_json = COALESCE(sqlc.narg('manifest_json')::jsonb, manifest_json),
    verified_at = COALESCE(sqlc.narg('verified_at')::timestamptz, verified_at),
    finished_at = NOW()
WHERE id = $1
RETURNING *;

-- name: ListBackupRuns :many
SELECT * FROM backup_runs ORDER BY started_at DESC LIMIT $1 OFFSET $2;

-- name: CountBackupRuns :one
SELECT COUNT(*)::bigint FROM backup_runs;

-- name: FailStaleRunningBackupRuns :exec
UPDATE backup_runs
SET status = 'failed',
    log_output = CASE WHEN log_output = '' THEN 'Interrupted by API restart or timeout' ELSE log_output END,
    finished_at = COALESCE(finished_at, NOW())
WHERE status = 'running';

-- name: PruneOldBackupRuns :exec
DELETE FROM backup_runs WHERE started_at < NOW() - make_interval(days => $1) AND status <> 'running';

-- name: CreateCronJob :one
INSERT INTO cron_jobs (tenant_id, name, schedule, command, run_as, is_active)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: ListCronJobs :many
SELECT * FROM cron_jobs ORDER BY name ASC;

-- name: UpdateCronJob :one
UPDATE cron_jobs
SET name = $2, schedule = $3, command = $4, run_as = $5, is_active = $6
WHERE id = $1
RETURNING *;

-- name: DeleteCronJob :exec
DELETE FROM cron_jobs WHERE id = $1;

-- name: CreateServerNode :one
INSERT INTO server_nodes (name, endpoint_url, token_enc, status)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: ListServerNodes :many
SELECT * FROM server_nodes ORDER BY name ASC;

-- name: UpdateServerNode :one
UPDATE server_nodes
SET name = $2,
    endpoint_url = $3,
    token_enc = COALESCE(sqlc.narg('token_enc'), token_enc)
WHERE id = $1
RETURNING *;

-- name: UpdateServerNodeStatus :one
UPDATE server_nodes
SET status = $2, last_seen_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeleteServerNode :exec
DELETE FROM server_nodes WHERE id = $1;

-- name: GetSystemSettings :one
SELECT * FROM system_settings WHERE id = 1;

-- name: UpdateSystemHostname :one
INSERT INTO system_settings (id, panel_hostname, panel_admin_email)
VALUES (1, $1, $2)
ON CONFLICT (id) DO UPDATE SET
    panel_hostname = EXCLUDED.panel_hostname,
    panel_admin_email = CASE WHEN EXCLUDED.panel_admin_email <> '' THEN EXCLUDED.panel_admin_email ELSE system_settings.panel_admin_email END
RETURNING *;

-- name: UpdatePlatformIdentitySettings :one
INSERT INTO system_settings (id, panel_brand_name, default_dkim_selector)
VALUES (1, $1, $2)
ON CONFLICT (id) DO UPDATE SET
    panel_brand_name = CASE WHEN btrim(EXCLUDED.panel_brand_name) <> '' THEN EXCLUDED.panel_brand_name ELSE system_settings.panel_brand_name END,
    default_dkim_selector = CASE WHEN btrim(EXCLUDED.default_dkim_selector) <> '' THEN EXCLUDED.default_dkim_selector ELSE system_settings.default_dkim_selector END
RETURNING *;

-- name: UpdatePlatformPortalSettings :one
INSERT INTO system_settings (
    id, panel_base_path, webmail_base_path,
    landing_badge, landing_headline, landing_subheadline, landing_cta_label
)
VALUES (
    1,
    CASE WHEN btrim(sqlc.arg(panel_base_path)::text) <> '' THEN sqlc.arg(panel_base_path)::text ELSE '/manekpanel' END,
    CASE WHEN btrim(sqlc.arg(webmail_base_path)::text) <> '' THEN sqlc.arg(webmail_base_path)::text ELSE '/mail' END,
    CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_badge)::text ELSE 'MAIL & HOSTING PANEL' END,
    CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_headline)::text ELSE 'Fast, reliable mail & hosting.' END,
    CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_subheadline)::text ELSE 'JMAP webmail, automated DNS and DKIM setup, server migrations, and web hosting in one place.' END,
    CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_cta_label)::text ELSE 'Open Webmail' END
)
ON CONFLICT (id) DO UPDATE SET
    panel_base_path = CASE WHEN btrim(sqlc.arg(panel_base_path)::text) <> '' THEN sqlc.arg(panel_base_path)::text ELSE system_settings.panel_base_path END,
    webmail_base_path = CASE WHEN btrim(sqlc.arg(webmail_base_path)::text) <> '' THEN sqlc.arg(webmail_base_path)::text ELSE system_settings.webmail_base_path END,
    landing_badge = CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_badge)::text ELSE system_settings.landing_badge END,
    landing_headline = CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_headline)::text ELSE system_settings.landing_headline END,
    landing_subheadline = CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_subheadline)::text ELSE system_settings.landing_subheadline END,
    landing_cta_label = CASE WHEN sqlc.arg(apply_landing)::bool THEN sqlc.arg(landing_cta_label)::text ELSE system_settings.landing_cta_label END
RETURNING *;

-- name: UpdatePlatformBrandingAssets :one
INSERT INTO system_settings (
    id, brand_favicon_svg, brand_logo_light_svg, brand_logo_dark_svg
)
VALUES (
    1,
    CASE WHEN sqlc.arg(apply_favicon)::bool THEN sqlc.arg(favicon_svg)::text ELSE '' END,
    CASE WHEN sqlc.arg(apply_logo_light)::bool THEN sqlc.arg(logo_light_svg)::text ELSE '' END,
    CASE WHEN sqlc.arg(apply_logo_dark)::bool THEN sqlc.arg(logo_dark_svg)::text ELSE '' END
)
ON CONFLICT (id) DO UPDATE SET
    brand_favicon_svg = CASE WHEN sqlc.arg(apply_favicon)::bool THEN sqlc.arg(favicon_svg)::text ELSE system_settings.brand_favicon_svg END,
    brand_logo_light_svg = CASE WHEN sqlc.arg(apply_logo_light)::bool THEN sqlc.arg(logo_light_svg)::text ELSE system_settings.brand_logo_light_svg END,
    brand_logo_dark_svg = CASE WHEN sqlc.arg(apply_logo_dark)::bool THEN sqlc.arg(logo_dark_svg)::text ELSE system_settings.brand_logo_dark_svg END
RETURNING *;

-- name: UpsertSecuritySettings :one
INSERT INTO system_settings (
    id, login_max_attempts, login_window_minutes,
    fail2ban_maxretry, fail2ban_findtime_minutes, fail2ban_bantime_minutes
)
VALUES (1, $1, $2, $3, $4, $5)
ON CONFLICT (id) DO UPDATE SET
    login_max_attempts = EXCLUDED.login_max_attempts,
    login_window_minutes = EXCLUDED.login_window_minutes,
    fail2ban_maxretry = EXCLUDED.fail2ban_maxretry,
    fail2ban_findtime_minutes = EXCLUDED.fail2ban_findtime_minutes,
    fail2ban_bantime_minutes = EXCLUDED.fail2ban_bantime_minutes
RETURNING *;

-- name: UpsertSpamSettings :one
INSERT INTO system_settings (
    id, spam_enabled, spam_threshold, reject_threshold, discard_threshold, spam_trust_contacts, spam_trust_replies
)
VALUES (1, $1, $2, $3, $4, $5, $6)
ON CONFLICT (id) DO UPDATE SET
    spam_enabled = EXCLUDED.spam_enabled,
    spam_threshold = EXCLUDED.spam_threshold,
    reject_threshold = EXCLUDED.reject_threshold,
    discard_threshold = EXCLUDED.discard_threshold,
    spam_trust_contacts = EXCLUDED.spam_trust_contacts,
    spam_trust_replies = EXCLUDED.spam_trust_replies
RETURNING *;

-- name: UpsertRetentionSettings :one
INSERT INTO system_settings (
    id, ledger_retention_days, audit_retention_days, job_retention_days, domain_trash_days
)
VALUES (1, $1, $2, $3, $4)
ON CONFLICT (id) DO UPDATE SET
    ledger_retention_days = EXCLUDED.ledger_retention_days,
    audit_retention_days = EXCLUDED.audit_retention_days,
    job_retention_days = EXCLUDED.job_retention_days,
    domain_trash_days = EXCLUDED.domain_trash_days
RETURNING *;

-- name: UpsertOutboundIPSettings :one
INSERT INTO system_settings (
    id, outbound_ip_mode, ipv4_only_active
)
VALUES (1, $1, $2)
ON CONFLICT (id) DO UPDATE SET
    outbound_ip_mode = EXCLUDED.outbound_ip_mode,
    ipv4_only_active = EXCLUDED.ipv4_only_active
RETURNING *;

-- name: UpsertSystemMailRelay :one
INSERT INTO system_settings (
    id, system_mail_relay_profile_id
)
VALUES (1, $1)
ON CONFLICT (id) DO UPDATE SET
    system_mail_relay_profile_id = EXCLUDED.system_mail_relay_profile_id
RETURNING *;

-- name: CreateBackgroundJob :one
INSERT INTO background_jobs (job_type, target_id, target_label, payload_json, status, current_step, progress_pct)
VALUES ($1, $2, $3, $4, 'pending', $5, 0)
RETURNING *;

-- name: GetBackgroundJob :one
SELECT * FROM background_jobs WHERE id = $1;

-- name: ListBackgroundJobs :many
SELECT * FROM background_jobs ORDER BY created_at DESC LIMIT $1 OFFSET $2;

-- name: CountBackgroundJobs :one
SELECT COUNT(*)::bigint FROM background_jobs;

-- name: RecoverStuckBackgroundJobs :exec
UPDATE background_jobs
SET status = 'pending', current_step = 'Resuming after service restart'
WHERE status = 'running';

-- name: ClaimNextBackgroundJob :one
UPDATE background_jobs
SET status = 'running', started_at = NOW(), attempts = attempts + 1
WHERE id = (
    SELECT id FROM background_jobs
    WHERE status = 'pending'
    ORDER BY created_at ASC
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING *;

-- name: UpdateBackgroundJobProgress :exec
UPDATE background_jobs
SET current_step = $2, progress_pct = $3
WHERE id = $1;

-- name: CompleteBackgroundJob :exec
UPDATE background_jobs
SET status = 'completed', current_step = $2, progress_pct = 100, error_text = '', finished_at = NOW()
WHERE id = $1;

-- name: FailBackgroundJob :exec
UPDATE background_jobs
SET status = 'failed', current_step = $2, error_text = $3, finished_at = NOW()
WHERE id = $1;

-- name: RetryBackgroundJob :one
UPDATE background_jobs
SET status = 'pending', error_text = '', finished_at = NULL
WHERE id = $1
RETURNING *;

-- name: PruneOldBackgroundJobs :exec
DELETE FROM background_jobs
WHERE created_at < NOW() - make_interval(days => $1)
  AND status IN ('completed', 'failed');

-- name: GetFlightDeckCounts :one
SELECT
    (SELECT COUNT(*)::int FROM domains WHERE deleted_at IS NULL) AS active_domains,
    (SELECT COUNT(*)::int FROM domains WHERE deleted_at IS NOT NULL) AS trashed_domains,
    (SELECT COUNT(*)::int FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.deleted_at IS NULL) AS total_mailboxes,
    (SELECT COUNT(*)::int FROM websites) AS total_websites,
    (SELECT COUNT(*)::int FROM managed_databases) AS total_databases,
    (SELECT COUNT(*)::int FROM sftp_accounts) AS total_sftp,
    (SELECT COUNT(*)::int FROM relay_profiles WHERE is_active = TRUE) AS active_relays,
    (SELECT COUNT(*)::int FROM quarantine_items WHERE status = 'pending') AS quarantine_pending,
    (SELECT COUNT(*)::int FROM dns_checks c JOIN domains d ON d.id = c.domain_id
     WHERE d.deleted_at IS NULL
       AND c.record_type <> 'SRV'
       AND LOWER(c.record_name) NOT LIKE 'autoconfig.%'
       AND LOWER(c.record_name) NOT LIKE 'mta-sts.%'
       AND LOWER(c.record_name) NOT LIKE '\_mta-sts.%' ESCAPE '\'
       AND LOWER(c.record_name) NOT LIKE '\_smtp.\_tls.%' ESCAPE '\') AS dns_checks_total,
    (SELECT COUNT(*)::int FROM dns_checks c JOIN domains d ON d.id = c.domain_id
     WHERE d.deleted_at IS NULL
       AND c.is_valid = TRUE
       AND c.record_type <> 'SRV'
       AND LOWER(c.record_name) NOT LIKE 'autoconfig.%'
       AND LOWER(c.record_name) NOT LIKE 'mta-sts.%'
       AND LOWER(c.record_name) NOT LIKE '\_mta-sts.%' ESCAPE '\'
       AND LOWER(c.record_name) NOT LIKE '\_smtp.\_tls.%' ESCAPE '\') AS dns_checks_valid,
    (SELECT COUNT(*)::int FROM firewall_rules WHERE is_active = TRUE) AS firewall_rules_count,
    (SELECT COUNT(*)::int FROM backup_targets) AS backup_targets_count,
    (SELECT COUNT(*)::int FROM background_jobs WHERE status IN ('pending', 'running')) AS active_jobs_count,
    (SELECT COUNT(*)::int FROM background_jobs WHERE status = 'failed') AS failed_jobs_count,
    (SELECT COALESCE(SUM(m.quota_bytes), 0)::bigint FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.deleted_at IS NULL) AS total_mailbox_quota_bytes;
