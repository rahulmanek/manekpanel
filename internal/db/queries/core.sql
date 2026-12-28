-- name: EnsureDefaultTenant :one
INSERT INTO tenants (id, slug, name)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'Default Owner Account')
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name
RETURNING *;

-- name: CreateTenant :one
INSERT INTO tenants (slug, name, max_domains, max_mailboxes, max_databases, quota_bytes)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: ListTenants :many
SELECT * FROM tenants WHERE deleted_at IS NULL ORDER BY created_at ASC;

-- name: GetTenant :one
SELECT * FROM tenants WHERE id = $1;

-- name: CreateUser :one
INSERT INTO users (tenant_id, email, password_hash, role)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = lower($1) AND deleted_at IS NULL;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL;

-- name: CountUsers :one
SELECT COUNT(*) FROM users WHERE deleted_at IS NULL;

-- name: UpdateUserLastLogin :exec
UPDATE users SET last_login_at = NOW() WHERE id = $1;

-- name: UpdateUserTOTP :exec
UPDATE users
SET totp_secret_enc = $2, totp_enabled = $3
WHERE id = $1;

-- name: SetUserPendingTOTP :exec
UPDATE users
SET totp_pending_secret_enc = $2
WHERE id = $1 AND deleted_at IS NULL;

-- name: EnableUserTOTPFromPending :one
UPDATE users
SET totp_secret_enc = totp_pending_secret_enc,
    totp_pending_secret_enc = NULL,
    totp_enabled = TRUE,
    totp_last_step = GREATEST(totp_last_step, $2)
WHERE id = $1 AND deleted_at IS NULL AND totp_pending_secret_enc IS NOT NULL
RETURNING id;

-- name: ClaimUserTOTPStep :one
UPDATE users
SET totp_last_step = $2
WHERE id = $1 AND deleted_at IS NULL AND totp_last_step < $2
RETURNING id;

-- name: CreateSession :one
INSERT INTO sessions (user_id, token_hash, ip_addr, user_agent, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetSessionByTokenHash :one
SELECT s.*, u.email AS user_email, u.role AS user_role, u.totp_enabled, u.tenant_id AS user_tenant_id,
       u.display_name AS user_display_name, u.default_landing_tab AS user_default_landing_tab, u.ui_density AS user_ui_density
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.deleted_at IS NULL;

-- name: UpdateUserProfile :one
UPDATE users
SET email = lower($2),
    display_name = $3,
    company = $4,
    job_title = $5,
    recovery_email = lower($6),
    timezone = $7,
    default_landing_tab = $8,
    ui_density = $9,
    notify_security_alerts = $10,
    notify_failed_logins = $11,
    notify_quarantine_digest = $12,
    notify_backup_reports = $13,
    notify_cert_expiry = $14
WHERE id = $1 AND deleted_at IS NULL
RETURNING *;

-- name: UpdateUserPassword :exec
UPDATE users
SET password_hash = $2,
    password_changed_at = NOW()
WHERE id = $1 AND deleted_at IS NULL;

-- name: DisableUserTOTP :exec
UPDATE users
SET totp_enabled = FALSE,
    totp_secret_enc = NULL,
    totp_pending_secret_enc = NULL
WHERE id = $1 AND deleted_at IS NULL;

-- name: ListUserSessions :many
SELECT id, user_id, token_hash, ip_addr, user_agent, expires_at, created_at
FROM sessions
WHERE user_id = $1 AND expires_at > NOW()
ORDER BY created_at DESC;

-- name: DeleteUserSessionByID :execrows
DELETE FROM sessions
WHERE id = $1 AND user_id = $2;

-- name: DeleteOtherSessionsForUser :exec
DELETE FROM sessions
WHERE user_id = $1 AND id <> $2;

-- name: ListUserAuditLogs :many
SELECT id, tenant_id, user_id, action, target_type, target_id, detail_json, ip_addr, created_at
FROM audit_logs
WHERE user_id = $1
ORDER BY created_at DESC
LIMIT $2 OFFSET $3;

-- name: CountUserAuditLogs :one
SELECT COUNT(*)::bigint FROM audit_logs WHERE user_id = $1;

-- name: GetTenantUsageCounts :one
SELECT
    (SELECT COUNT(*)::BIGINT FROM domains d WHERE d.tenant_id = $1 AND d.deleted_at IS NULL) AS domains_count,
    (SELECT COUNT(*)::BIGINT FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.tenant_id = $1 AND d.deleted_at IS NULL) AS mailboxes_count,
    (SELECT COUNT(*)::BIGINT FROM managed_databases md WHERE md.tenant_id = $1) AS databases_count,
    (SELECT COUNT(*)::BIGINT FROM websites w WHERE w.tenant_id = $1) AS websites_count;

-- name: DeleteSessionByTokenHash :exec
DELETE FROM sessions WHERE token_hash = $1;

-- name: DeleteAllSessionsForUser :exec
DELETE FROM sessions WHERE user_id = $1;

-- name: InsertAuditLog :one
INSERT INTO audit_logs (tenant_id, user_id, action, target_type, target_id, detail_json, ip_addr)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: ListAuditLogs :many
SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2;

-- name: CountAuditLogs :one
SELECT COUNT(*)::bigint FROM audit_logs;

-- name: PruneOldAuditLogs :exec
DELETE FROM audit_logs WHERE created_at < NOW() - make_interval(days => $1);

-- name: CreateRelayProfile :one
INSERT INTO relay_profiles (
    tenant_id, name, provider, host, port, username, secret_enc, webhook_secret_enc, tls_mode, is_default_smarthost, is_active
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING *;

-- name: ListRelayProfiles :many
SELECT * FROM relay_profiles ORDER BY is_default_smarthost DESC, created_at ASC;

-- name: GetRelayProfile :one
SELECT * FROM relay_profiles WHERE id = $1;

-- name: GetDefaultSmarthost :one
SELECT * FROM relay_profiles WHERE is_default_smarthost = TRUE AND is_active = TRUE LIMIT 1;

-- name: ClearDefaultSmarthost :exec
UPDATE relay_profiles SET is_default_smarthost = FALSE WHERE is_default_smarthost = TRUE;

-- name: UpdateRelayProfile :one
UPDATE relay_profiles
SET name = $2, provider = $3, host = $4, port = $5, username = $6,
    secret_enc = COALESCE($7, secret_enc),
    webhook_secret_enc = COALESCE($8, webhook_secret_enc),
    tls_mode = $9, is_default_smarthost = $10, is_active = $11
WHERE id = $1
RETURNING *;

-- name: DeleteRelayProfile :exec
DELETE FROM relay_profiles WHERE id = $1;
