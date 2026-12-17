-- name: CreateDomain :one
WITH ins AS (
    INSERT INTO domains (tenant_id, name, status)
    VALUES ($1, $2, $3)
    RETURNING *
), cfg AS (
    INSERT INTO domain_mail_configs (
        domain_id, enabled, mail_routing, dkim_selector, dkim_private_enc, dkim_public, catch_all_email
    )
    SELECT ins.id, TRUE, $4, $5, $6, $7, $8 FROM ins
    RETURNING *
)
SELECT ins.id, ins.tenant_id, ins.name, ins.status, ins.deleted_at, ins.delete_error, ins.created_at, ins.updated_at,
       cfg.enabled AS mail_enabled, cfg.mail_routing, cfg.dkim_selector, cfg.dkim_private_enc, cfg.dkim_public, cfg.catch_all_email, cfg.mta_sts_enabled
FROM ins
JOIN cfg ON cfg.domain_id = ins.id;

-- name: ListDomains :many
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.deleted_at IS NULL
ORDER BY d.name ASC;

-- name: ListTrashedDomains :many
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.deleted_at IS NOT NULL
ORDER BY d.deleted_at DESC;

-- name: ListExpiredTrashedDomains :many
SELECT d.* FROM domains d
WHERE d.deleted_at IS NOT NULL
  AND d.deleted_at < NOW() - make_interval(days => $1)
  AND d.status = 'trashed';

-- name: GetDomain :one
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.id = $1;

-- name: GetDomainByName :one
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.name = lower($1);

-- name: SoftDeleteDomain :one
UPDATE domains
SET deleted_at = NOW(), status = 'trashed', delete_error = ''
WHERE id = $1
RETURNING *;

-- name: RestoreDomain :one
UPDATE domains
SET deleted_at = NULL, status = 'active', delete_error = ''
WHERE id = $1
RETURNING *;

-- name: SetDomainDeleting :one
UPDATE domains
SET status = 'deleting', delete_error = ''
WHERE id = $1
RETURNING *;

-- name: SetDomainDeleteError :exec
UPDATE domains
SET delete_error = $2
WHERE id = $1;

-- name: SetDomainMailboxesActive :exec
UPDATE mailboxes
SET is_active = $2
WHERE domain_id = $1;

-- name: UpdateDomainSettings :one
UPDATE domain_mail_configs
SET catch_all_email = $2,
    mail_routing = $3,
    mta_sts_enabled = $4
WHERE domain_id = $1
RETURNING *;

-- name: RotateDomainDKIM :one
UPDATE domain_mail_configs
SET dkim_selector = $2, dkim_private_enc = $3, dkim_public = $4
WHERE domain_id = $1
RETURNING *;

-- name: DeleteDomain :exec
DELETE FROM domains WHERE id = $1;

-- name: CreateMailbox :one
INSERT INTO mailboxes (
    domain_id, local_part, email, password_hash, quota_bytes, outbound_mode, relay_profile_id,
    autoresponder_enabled, autoresponder_subject, autoresponder_body, is_active, max_sends_per_hour
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING *;

-- name: ListMailboxes :many
SELECT m.*
FROM mailboxes m
JOIN domains d ON d.id = m.domain_id
WHERE d.deleted_at IS NULL AND d.status <> 'deleting'
ORDER BY m.email ASC;

-- name: ListMailboxesByDomain :many
SELECT * FROM mailboxes WHERE domain_id = $1 ORDER BY email ASC;

-- name: GetMailbox :one
SELECT * FROM mailboxes WHERE id = $1;

-- name: GetMailboxByEmail :one
SELECT m.*, d.status AS domain_status, d.deleted_at AS domain_deleted_at, mc.enabled AS mail_enabled
FROM mailboxes m
JOIN domains d ON d.id = m.domain_id
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE m.email = lower($1);

-- name: CountMailRulesByDomain :one
SELECT COUNT(*)::int FROM mail_rules r JOIN mailboxes m ON m.id = r.mailbox_id WHERE m.domain_id = $1;

-- name: CountMailboxPolicyLinksByDomain :one
SELECT COUNT(*)::int FROM mailbox_policies mp JOIN mailboxes m ON m.id = mp.mailbox_id WHERE m.domain_id = $1;

-- name: CountSendCountersByDomain :one
SELECT COUNT(*)::int FROM mail_send_counters c JOIN mailboxes m ON m.id = c.mailbox_id WHERE m.domain_id = $1;

-- name: CountAutoresponderLogsByDomain :one
SELECT COUNT(*)::int FROM autoresponder_logs a JOIN mailboxes m ON m.id = a.mailbox_id WHERE m.domain_id = $1;

-- name: CountDNSChecksByDomain :one
SELECT COUNT(*)::int FROM dns_checks WHERE domain_id = $1;

-- name: UpdateMailbox :one
UPDATE mailboxes
SET quota_bytes = $2,
    outbound_mode = $3,
    relay_profile_id = $4,
    autoresponder_enabled = $5,
    autoresponder_subject = $6,
    autoresponder_body = $7,
    is_active = $8,
    max_sends_per_hour = $9
WHERE id = $1
RETURNING *;

-- name: UpdateMailboxPassword :exec
UPDATE mailboxes SET password_hash = $2 WHERE id = $1;

-- name: DeleteMailbox :exec
DELETE FROM mailboxes WHERE id = $1;

-- name: CreateAlias :one
INSERT INTO aliases (domain_id, source_email, destination_emails, is_active)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetAlias :one
SELECT * FROM aliases WHERE id = $1;

-- name: ListAliasesByDomain :many
SELECT * FROM aliases WHERE domain_id = $1 ORDER BY source_email ASC;

-- name: UpdateAlias :one
UPDATE aliases
SET destination_emails = $2,
    is_active = $3
WHERE id = $1
RETURNING *;

-- name: DeleteAlias :exec
DELETE FROM aliases WHERE id = $1;

-- name: IncrementMailboxHourlySends :one
INSERT INTO mail_send_counters (mailbox_id, window_hour, sent_count)
VALUES ($1, date_trunc('hour', NOW()), 1)
ON CONFLICT (mailbox_id, window_hour)
DO UPDATE SET sent_count = mail_send_counters.sent_count + 1
RETURNING sent_count;

-- name: GetAutoresponderLog :one
SELECT * FROM autoresponder_logs
WHERE mailbox_id = $1 AND sender_email = lower($2);

-- name: UpsertAutoresponderLog :exec
INSERT INTO autoresponder_logs (mailbox_id, sender_email, replied_at)
VALUES ($1, lower($2), NOW())
ON CONFLICT (mailbox_id, sender_email)
DO UPDATE SET replied_at = NOW();

-- name: CreateMailRule :one
INSERT INTO mail_rules (mailbox_id, policy_id, direction, name, priority, match_mode, conditions_json, actions_json, is_active)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: ListMailRulesByMailbox :many
SELECT * FROM mail_rules
WHERE mailbox_id = $1 AND ($2::text = '' OR direction = $2)
ORDER BY direction ASC, priority ASC, created_at ASC;

-- name: ListMailRulesByPolicy :many
SELECT * FROM mail_rules
WHERE policy_id = $1 AND ($2::text = '' OR direction = $2)
ORDER BY direction ASC, priority ASC, created_at ASC;

-- name: ListActiveRulesForEvaluation :many
SELECT * FROM mail_rules
WHERE mailbox_id = $1 AND direction = $2 AND is_active = TRUE
ORDER BY priority ASC, created_at ASC;

-- name: ListActivePolicyRulesForMailbox :many
SELECT r.*, p.name AS policy_name
FROM mailbox_policies mp
JOIN mail_policies p ON p.id = mp.policy_id
JOIN mail_rules r ON r.policy_id = p.id
WHERE mp.mailbox_id = $1 AND r.direction = $2 AND r.is_active = TRUE
ORDER BY mp.sort_order ASC, r.priority ASC, r.created_at ASC;

-- name: GetMailRule :one
SELECT * FROM mail_rules WHERE id = $1;

-- name: UpdateMailRule :one
UPDATE mail_rules
SET name = $2, priority = $3, match_mode = $4, conditions_json = $5, actions_json = $6, is_active = $7
WHERE id = $1
RETURNING *;

-- name: UpdateMailRulePriority :exec
UPDATE mail_rules SET priority = $2 WHERE id = $1;

-- name: DeleteMailRule :exec
DELETE FROM mail_rules WHERE id = $1;

-- name: CreateMailPolicy :one
INSERT INTO mail_policies (tenant_id, name, description)
VALUES ($1, $2, $3)
RETURNING *;

-- name: ListMailPolicies :many
SELECT * FROM mail_policies ORDER BY name ASC;

-- name: GetMailPolicy :one
SELECT * FROM mail_policies WHERE id = $1;

-- name: UpdateMailPolicy :one
UPDATE mail_policies
SET name = $2, description = $3
WHERE id = $1
RETURNING *;

-- name: DeleteMailPolicy :exec
DELETE FROM mail_policies WHERE id = $1;

-- name: ClearMailboxPolicies :exec
DELETE FROM mailbox_policies WHERE mailbox_id = $1;

-- name: AttachMailboxPolicy :exec
INSERT INTO mailbox_policies (mailbox_id, policy_id, sort_order)
VALUES ($1, $2, $3)
ON CONFLICT (mailbox_id, policy_id) DO UPDATE SET sort_order = EXCLUDED.sort_order;

-- name: ListPoliciesByMailbox :many
SELECT p.*, mp.sort_order
FROM mailbox_policies mp
JOIN mail_policies p ON p.id = mp.policy_id
WHERE mp.mailbox_id = $1
ORDER BY mp.sort_order ASC, p.name ASC;

-- name: ListMailboxesByPolicy :many
SELECT m.id, m.email
FROM mailbox_policies mp
JOIN mailboxes m ON m.id = mp.mailbox_id
WHERE mp.policy_id = $1
ORDER BY m.email ASC;

-- name: CountRulesByPolicy :many
SELECT policy_id, COUNT(*)::int AS rule_count
FROM mail_rules
WHERE policy_id IS NOT NULL
GROUP BY policy_id;

-- name: CountMailboxesByPolicy :many
SELECT policy_id, COUNT(*)::int AS mailbox_count
FROM mailbox_policies
GROUP BY policy_id;

-- name: UpsertDNSCheck :one
INSERT INTO dns_checks (domain_id, record_type, record_name, expected, actual, is_valid, checked_at)
VALUES ($1, $2, $3, $4, $5, $6, NOW())
ON CONFLICT (domain_id, record_type, record_name)
DO UPDATE SET expected = EXCLUDED.expected, actual = EXCLUDED.actual, is_valid = EXCLUDED.is_valid, checked_at = NOW()
RETURNING *;

-- name: ListDNSChecksByDomain :many
SELECT * FROM dns_checks WHERE domain_id = $1 ORDER BY record_type ASC, record_name ASC;

-- name: ListFailingDNSChecks :many
SELECT c.domain_id, d.name AS domain_name, c.record_type, c.record_name, c.expected, c.actual, c.checked_at
FROM dns_checks c
JOIN domains d ON d.id = c.domain_id
WHERE d.deleted_at IS NULL
  AND c.is_valid = FALSE
  AND c.record_type <> 'SRV'
  AND LOWER(c.record_name) NOT LIKE 'autoconfig.%'
  AND LOWER(c.record_name) NOT LIKE 'mta-sts.%'
  AND LOWER(c.record_name) NOT LIKE '\_mta-sts.%' ESCAPE '\'
  AND LOWER(c.record_name) NOT LIKE '\_smtp.\_tls.%' ESCAPE '\'
ORDER BY c.checked_at DESC
LIMIT $1;

-- name: ListDomainsByTenant :many
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.deleted_at IS NULL AND d.tenant_id = $1
ORDER BY d.name ASC;

-- name: ListTrashedDomainsByTenant :many
SELECT d.id, d.tenant_id, d.name, d.status, d.deleted_at, d.delete_error, d.created_at, d.updated_at,
       mc.enabled AS mail_enabled, mc.mail_routing, mc.dkim_selector, mc.dkim_private_enc, mc.dkim_public, mc.catch_all_email, mc.mta_sts_enabled
FROM domains d
JOIN domain_mail_configs mc ON mc.domain_id = d.id
WHERE d.deleted_at IS NOT NULL AND d.tenant_id = $1
ORDER BY d.deleted_at DESC;

-- name: ListMailboxesByTenant :many
SELECT m.*
FROM mailboxes m
JOIN domains d ON d.id = m.domain_id
WHERE d.deleted_at IS NULL AND d.status <> 'deleting' AND d.tenant_id = $1
ORDER BY m.email ASC;

-- name: ListMailPoliciesByTenant :many
SELECT * FROM mail_policies WHERE tenant_id = $1 ORDER BY name ASC;
