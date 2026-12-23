-- name: CreateMigrationRun :one
INSERT INTO migration_runs (
    tenant_id, source_host, source_port, source_user, auth_type,
    ssh_secret_enc, ssh_passphrase_enc, roundcube_mode,
    status, current_step, total_domains, selected_domains,
    total_mailboxes, selected_mailboxes, total_source_messages, total_source_bytes,
    discovery_summary_json
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8,
    $9, $10, $11, $12,
    $13, $14, $15, $16,
    $17
)
RETURNING *;

-- name: ListMigrationRuns :many
SELECT * FROM migration_runs ORDER BY created_at DESC LIMIT $1;

-- name: ListMigrationRunsByTenant :many
SELECT * FROM migration_runs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2;

-- name: GetMigrationRun :one
SELECT * FROM migration_runs WHERE id = $1;

-- name: UpdateMigrationRunStatus :exec
UPDATE migration_runs
SET status = sqlc.arg('status'),
    current_step = sqlc.arg('current_step'),
    completed_mailboxes = sqlc.arg('completed_mailboxes'),
    failed_mailboxes = sqlc.arg('failed_mailboxes'),
    synced_messages = sqlc.arg('synced_messages'),
    error_text = sqlc.arg('error_text'),
    started_at = COALESCE(started_at, sqlc.narg('started_at')),
    finished_at = sqlc.narg('finished_at')
WHERE id = sqlc.arg('id');

-- name: UpdateMigrationRunCounts :exec
UPDATE migration_runs
SET selected_domains = $2,
    selected_mailboxes = $3,
    total_domains = $4,
    total_mailboxes = $5,
    total_source_messages = $6,
    total_source_bytes = $7
WHERE id = $1;

-- name: FinalizeMigrationRun :exec
UPDATE migration_runs
SET status = 'finalized',
    ssh_secret_enc = NULL,
    ssh_passphrase_enc = NULL,
    finalized_at = NOW(),
    current_step = 'Finalized; source credentials removed'
WHERE id = $1;

-- name: DeleteMigrationRun :exec
DELETE FROM migration_runs WHERE id = $1;

-- name: UpdateMigrationRunDiscoveryProgress :exec
UPDATE migration_runs
SET status = sqlc.arg('status'),
    current_step = sqlc.arg('current_step'),
    total_domains = sqlc.arg('total_domains'),
    selected_domains = sqlc.arg('selected_domains'),
    total_mailboxes = sqlc.arg('total_mailboxes'),
    selected_mailboxes = sqlc.arg('selected_mailboxes'),
    total_source_messages = sqlc.arg('total_source_messages'),
    total_source_bytes = sqlc.arg('total_source_bytes'),
    discovery_summary_json = sqlc.arg('discovery_summary_json'),
    error_text = sqlc.arg('error_text')
WHERE id = sqlc.arg('id');

-- name: RecoverStuckMigrationRuns :exec
UPDATE migration_runs
SET status = CASE WHEN status = 'discovering' THEN 'failed' ELSE 'partial_failed' END,
    current_step = CASE WHEN status = 'discovering' THEN 'Discovery interrupted by server restart — please re-scan' ELSE 'Interrupted by server restart — ready to resume' END
WHERE status IN ('discovering', 'queued', 'running', 'delta_queued', 'delta_running');

-- name: CreateMigrationDomain :one
INSERT INTO migration_domains (
    run_id, domain_name, cpanel_user, domain_type, home_dir, mail_routing,
    is_suspended, selected, scanned, outbound_mode, relay_profile_id,
    catch_all_email, aliases_json, mailbox_count, alias_count, warnings_json, status
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10, $11,
    $12, $13, $14, $15, $16, $17
)
RETURNING *;

-- name: UpdateMigrationDomainScanned :exec
UPDATE migration_domains
SET scanned = TRUE,
    mail_routing = $2,
    is_suspended = $3,
    catch_all_email = $4,
    aliases_json = $5,
    mailbox_count = $6,
    alias_count = $7,
    warnings_json = $8
WHERE id = $1;

-- name: ListMigrationDomains :many
SELECT * FROM migration_domains WHERE run_id = $1 ORDER BY domain_name ASC;

-- name: GetMigrationDomain :one
SELECT * FROM migration_domains WHERE id = $1;

-- name: UpdateMigrationDomainPlan :exec
UPDATE migration_domains
SET selected = $2,
    outbound_mode = $3,
    relay_profile_id = $4
WHERE id = $1;

-- name: UpdateMigrationDomainExecution :exec
UPDATE migration_domains
SET local_domain_id = COALESCE(sqlc.narg('local_domain_id'), local_domain_id),
    status = sqlc.arg('status'),
    last_error = sqlc.arg('last_error')
WHERE id = sqlc.arg('id');

-- name: UpdateMigrationDomainDNS :exec
UPDATE migration_domains
SET dns_verified = $2,
    dns_check_json = $3
WHERE id = $1;

-- name: UpdateMigrationDomainDKIM :exec
UPDATE migration_domains
SET dkim_selector = $2,
    dkim_private_enc = $3,
    dkim_public = $4
WHERE id = $1;

-- name: UpsertMigrationMailboxScan :one
INSERT INTO migration_mailboxes (
    run_id, migration_domain_id, email, local_part, domain_name, cpanel_user,
    source_maildir_path, shadow_hash_enc, is_locked_in_cpanel, selected,
    outbound_mode, relay_profile_id, quota_bytes,
    autoresponder_json, filters_json, identities_json, contacts_json,
    source_folders_json, source_msg_count, source_size_bytes, warnings_json, status
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10,
    $11, $12, $13,
    $14, $15, $16, $17,
    $18, $19, $20, $21, $22
)
ON CONFLICT (run_id, email) DO UPDATE SET
    source_maildir_path = EXCLUDED.source_maildir_path,
    shadow_hash_enc = COALESCE(EXCLUDED.shadow_hash_enc, migration_mailboxes.shadow_hash_enc),
    is_locked_in_cpanel = EXCLUDED.is_locked_in_cpanel,
    quota_bytes = EXCLUDED.quota_bytes,
    autoresponder_json = EXCLUDED.autoresponder_json,
    filters_json = EXCLUDED.filters_json,
    identities_json = EXCLUDED.identities_json,
    contacts_json = EXCLUDED.contacts_json,
    source_folders_json = EXCLUDED.source_folders_json,
    source_msg_count = EXCLUDED.source_msg_count,
    source_size_bytes = EXCLUDED.source_size_bytes,
    warnings_json = EXCLUDED.warnings_json
RETURNING *;

-- name: ListMigrationMailboxesByRun :many
SELECT * FROM migration_mailboxes WHERE run_id = $1 ORDER BY domain_name ASC, email ASC;

-- name: ListMigrationMailboxesByDomain :many
SELECT * FROM migration_mailboxes WHERE migration_domain_id = $1 ORDER BY email ASC;

-- name: DeleteRemovedMigrationMailboxesByDomain :exec
DELETE FROM migration_mailboxes
WHERE migration_domain_id = $1
  AND NOT (email = ANY(sqlc.arg('kept_emails')::text[]));

-- name: GetMigrationMailbox :one
SELECT * FROM migration_mailboxes WHERE id = $1;

-- name: UpdateMigrationMailboxPlan :exec
UPDATE migration_mailboxes
SET selected = $2,
    outbound_mode = $3,
    relay_profile_id = $4
WHERE id = $1;

-- name: UpdateMigrationMailboxRoutingByDomain :exec
UPDATE migration_mailboxes
SET selected = $2,
    outbound_mode = $3,
    relay_profile_id = $4
WHERE migration_domain_id = $1;

-- name: UpdateMigrationMailboxProgress :exec
UPDATE migration_mailboxes
SET local_mailbox_id = COALESCE(sqlc.narg('local_mailbox_id'), local_mailbox_id),
    status = sqlc.arg('status'),
    current_step = sqlc.arg('current_step'),
    synced_msg_count = sqlc.arg('synced_msg_count'),
    skipped_msg_count = sqlc.arg('skipped_msg_count'),
    failed_msg_count = sqlc.arg('failed_msg_count'),
    target_msg_count = sqlc.arg('target_msg_count'),
    contacts_imported = sqlc.arg('contacts_imported'),
    identities_imported = sqlc.arg('identities_imported'),
    filters_imported = sqlc.arg('filters_imported'),
    folder_parity_json = sqlc.arg('folder_parity_json'),
    last_error = sqlc.arg('last_error'),
    last_synced_at = COALESCE(sqlc.narg('last_synced_at'), last_synced_at)
WHERE id = sqlc.arg('id');

-- name: UpdateMigrationMailboxDiscoveryRefresh :exec
UPDATE migration_mailboxes
SET source_folders_json = $2,
    source_msg_count = $3,
    source_size_bytes = $4
WHERE id = $1;

-- name: UpdateMigrationMailboxRoundcube :exec
UPDATE migration_mailboxes
SET identities_json = $2,
    contacts_json = $3
WHERE id = $1;

-- name: WipeMigrationRunSecrets :exec
UPDATE migration_mailboxes
SET shadow_hash_enc = NULL
WHERE run_id = $1;

-- name: ListSyncedMessageKeys :many
SELECT folder_key, source_base_key, message_id_hash
FROM migration_synced_messages
WHERE migration_mailbox_id = $1;

-- name: UpsertSyncedMessagesBatch :exec
INSERT INTO migration_synced_messages (
    migration_mailbox_id, folder_key, source_base_key, message_id_hash
)
SELECT
    $1,
    unnest($2::text[]),
    unnest($3::text[]),
    unnest($4::text[])
ON CONFLICT (migration_mailbox_id, folder_key, source_base_key) DO NOTHING;

-- name: DeleteSyncedMessagesByRun :exec
DELETE FROM migration_synced_messages
WHERE migration_mailbox_id IN (
    SELECT id FROM migration_mailboxes WHERE run_id = $1
);
