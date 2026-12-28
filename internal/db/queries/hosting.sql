-- name: CreateWebsite :one
INSERT INTO websites (tenant_id, domain, domain_id, aliases, doc_root, runtime_type, php_version, upstream_port, ssl_enabled, status)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING *;

-- name: ListWebsites :many
SELECT * FROM websites ORDER BY domain ASC;

-- name: ListWebsitesByDomainMatch :many
SELECT * FROM websites
WHERE domain_id = $1
   OR (
       domain_id IS NULL
       AND (
           lower(domain) = lower($2)
           OR right(lower(domain), char_length(lower($2)) + 1) = '.' || lower($2)
           OR EXISTS (SELECT 1 FROM unnest(aliases) a WHERE lower(a) = lower($2))
       )
       AND lower(domain) <> COALESCE((SELECT lower(panel_hostname) FROM system_settings WHERE id = 1), '')
       AND NOT EXISTS (
           SELECT 1 FROM domains other
           WHERE other.id IS DISTINCT FROM $1
             AND (
                 lower(websites.domain) = lower(other.name)
                 OR right(lower(websites.domain), char_length(lower(other.name)) + 1) = '.' || lower(other.name)
             )
             AND char_length(other.name) > char_length(lower($2))
       )
   )
ORDER BY domain ASC;

-- name: LinkWebsitesToDomain :exec
UPDATE websites
SET domain_id = $1
WHERE domain_id IS NULL
  AND (
      lower(domain) = lower($2)
      OR right(lower(domain), char_length(lower($2)) + 1) = '.' || lower($2)
      OR EXISTS (SELECT 1 FROM unnest(aliases) a WHERE lower(a) = lower($2))
  )
  AND lower(domain) <> COALESCE((SELECT lower(panel_hostname) FROM system_settings WHERE id = 1), '')
  AND NOT EXISTS (
      SELECT 1 FROM domains other
      WHERE other.id IS DISTINCT FROM $1
        AND (
            lower(websites.domain) = lower(other.name)
            OR right(lower(websites.domain), char_length(lower(other.name)) + 1) = '.' || lower(other.name)
        )
        AND char_length(other.name) > char_length(lower($2))
  );

-- name: CountWebsitesSharingDocRoot :one
SELECT COUNT(*)::int FROM websites WHERE doc_root = $1 AND id <> $2;

-- name: GetWebsite :one
SELECT * FROM websites WHERE id = $1;

-- name: UpdateWebsite :one
UPDATE websites
SET aliases = $2,
    doc_root = $3,
    runtime_type = $4,
    php_version = $5,
    upstream_port = $6,
    status = $7
WHERE id = $1
RETURNING *;

-- name: UpdateWebsiteSSL :one
UPDATE websites
SET ssl_enabled = $2, ssl_expires_at = $3
WHERE id = $1
RETURNING *;

-- name: DeleteWebsite :exec
DELETE FROM websites WHERE id = $1;

-- name: UpsertSSLCertificate :one
INSERT INTO ssl_certificates (scope, website_id, domain_id, domain, cert_path, key_path, issuer, expires_at, auto_renew, last_error)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '')
ON CONFLICT (domain) DO UPDATE SET
    scope = EXCLUDED.scope,
    website_id = COALESCE(EXCLUDED.website_id, ssl_certificates.website_id),
    domain_id = COALESCE(EXCLUDED.domain_id, ssl_certificates.domain_id),
    cert_path = EXCLUDED.cert_path,
    key_path = EXCLUDED.key_path,
    expires_at = EXCLUDED.expires_at,
    last_error = ''
RETURNING *;

-- name: DeleteSSLCertificateByDomain :exec
DELETE FROM ssl_certificates WHERE domain = lower($1) AND scope <> 'panel_host';

-- name: ListSSLCertificates :many
SELECT * FROM ssl_certificates ORDER BY expires_at ASC;

-- name: CreateManagedDatabase :one
INSERT INTO managed_databases (tenant_id, engine, domain_id, db_name, db_username)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: ListManagedDatabases :many
SELECT * FROM managed_databases ORDER BY created_at DESC;

-- name: ListManagedDatabasesByDomain :many
SELECT * FROM managed_databases WHERE domain_id = $1 ORDER BY created_at DESC;

-- name: GetManagedDatabase :one
SELECT * FROM managed_databases WHERE id = $1;

-- name: DeleteManagedDatabase :exec
DELETE FROM managed_databases WHERE id = $1;

-- name: CreateSFTPAccount :one
INSERT INTO sftp_accounts (tenant_id, domain_id, username, home_dir, password_hash, read_only, is_active)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: ListSFTPAccounts :many
SELECT * FROM sftp_accounts ORDER BY username ASC;

-- name: ListSFTPAccountsByDomain :many
SELECT * FROM sftp_accounts
WHERE domain_id = $1
   OR (
       domain_id IS NULL
       AND left(lower(home_dir), 9) = '/var/www/'
       AND split_part(substring(lower(home_dir) from 10), '/', 1) <> ''
       AND (
           split_part(substring(lower(home_dir) from 10), '/', 1) = lower($2)
           OR right(
               split_part(substring(lower(home_dir) from 10), '/', 1),
               char_length(lower($2)) + 1
           ) = '.' || lower($2)
       )
       AND split_part(substring(lower(home_dir) from 10), '/', 1) <> COALESCE((SELECT lower(panel_hostname) FROM system_settings WHERE id = 1), '')
       AND NOT EXISTS (
           SELECT 1 FROM domains other
           WHERE other.id IS DISTINCT FROM $1
             AND char_length(other.name) > char_length(lower($2))
             AND (
                 split_part(substring(lower(sftp_accounts.home_dir) from 10), '/', 1) = lower(other.name)
                 OR right(
                     split_part(substring(lower(sftp_accounts.home_dir) from 10), '/', 1),
                     char_length(lower(other.name)) + 1
                 ) = '.' || lower(other.name)
             )
       )
   )
ORDER BY username ASC;

-- name: LinkSFTPToDomain :exec
UPDATE sftp_accounts
SET domain_id = $1
WHERE domain_id IS NULL
  AND left(lower(home_dir), 9) = '/var/www/'
  AND split_part(substring(lower(home_dir) from 10), '/', 1) <> ''
  AND (
      split_part(substring(lower(home_dir) from 10), '/', 1) = lower($2)
      OR right(
          split_part(substring(lower(home_dir) from 10), '/', 1),
          char_length(lower($2)) + 1
      ) = '.' || lower($2)
  )
  AND split_part(substring(lower(home_dir) from 10), '/', 1) <> COALESCE((SELECT lower(panel_hostname) FROM system_settings WHERE id = 1), '')
  AND NOT EXISTS (
      SELECT 1 FROM domains other
      WHERE other.id IS DISTINCT FROM $1
        AND char_length(other.name) > char_length(lower($2))
        AND (
            split_part(substring(lower(sftp_accounts.home_dir) from 10), '/', 1) = lower(other.name)
            OR right(
                split_part(substring(lower(sftp_accounts.home_dir) from 10), '/', 1),
                char_length(lower(other.name)) + 1
            ) = '.' || lower(other.name)
        )
  );

-- name: GetSFTPAccountByUsername :one
SELECT * FROM sftp_accounts WHERE username = lower($1) AND is_active = TRUE;

-- name: GetSFTPAccount :one
SELECT * FROM sftp_accounts WHERE id = $1;

-- name: UpdateSFTPAccount :one
UPDATE sftp_accounts
SET domain_id = $2,
    home_dir = $3,
    password_hash = CASE WHEN $4 <> '' THEN $4 ELSE password_hash END,
    read_only = $5,
    is_active = $6
WHERE id = $1
RETURNING *;

-- name: DeleteSFTPAccount :exec
DELETE FROM sftp_accounts WHERE id = $1;

-- name: ListWebsitesByTenant :many
SELECT * FROM websites WHERE tenant_id = $1 ORDER BY domain ASC;

-- name: ListManagedDatabasesByTenant :many
SELECT * FROM managed_databases WHERE tenant_id = $1 ORDER BY created_at DESC;

-- name: ListSFTPAccountsByTenant :many
SELECT * FROM sftp_accounts WHERE tenant_id = $1 ORDER BY username ASC;
