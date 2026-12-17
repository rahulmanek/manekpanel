import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Database, Globe, Mail, ShieldAlert, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { AlertBanner, Button, Input, Modal } from '@/components/ui'

export interface DomainTarget {
  id: string
  name: string
  status?: string
  delete_error?: string
  isTrashed?: boolean
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`
}

export function DomainDeleteModal({
  target,
  onClose,
  onDeleted,
}: {
  target: DomainTarget | null
  onClose: () => void
  onDeleted: (deletedDomainId: string) => void
}) {
  const qc = useQueryClient()
  const [permanent, setPermanent] = useState(Boolean(target?.isTrashed))
  const [deleteWebsites, setDeleteWebsites] = useState(false)
  const [deleteDatabases, setDeleteDatabases] = useState(false)
  const [forceDB, setForceDB] = useState(false)
  const [confirmText, setConfirmText] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    if (target) {
      setPermanent(Boolean(target.isTrashed))
      setDeleteWebsites(false)
      setDeleteDatabases(false)
      setForceDB(false)
      setConfirmText('')
      setErr('')
    }
  }, [target?.id, target?.isTrashed])

  const impactQ = useQuery({
    queryKey: ['mail-domain-impact', target?.id],
    enabled: Boolean(target?.id),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/domains/{id}/impact', {
          params: { path: { id: target!.id } },
        }),
      ),
  })

  const delMut = useMutation({
    mutationFn: async () => {
      if (!target) throw new Error('No domain selected')
      return unwrap(
        await api.DELETE('/api/v1/mail/domains/{id}', {
          params: {
            path: { id: target.id },
            query: permanent
              ? {
                  permanent: true,
                  delete_websites: deleteWebsites,
                  delete_databases: deleteDatabases,
                  delete_ledger: true,
                  force: forceDB,
                }
              : { permanent: false },
          },
        }),
      )
    },
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domains-trashed'] })
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
      void qc.invalidateQueries({ queryKey: ['hosting-databases'] })
      void qc.invalidateQueries({ queryKey: ['hosting-sftp'] })
      void qc.invalidateQueries({ queryKey: ['admin-jobs'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
      if (res.action === 'purge' && !res.deleted) {
        setErr(
          res.error ||
            (res.job_status === 'running' || res.job_status === 'queued'
              ? 'Domain purge is still running in the background — check Ops Console / Jobs in a few seconds.'
              : 'Cleanup stopped — database record was preserved to prevent orphaned files.'),
        )
        void impactQ.refetch()
        return
      }
      if (target) onDeleted(target.id)
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  if (!target) return null
  const impact = impactQ.data
  const websites = impact?.websites ?? []
  const databases = impact?.databases ?? []
  const sftps = impact?.sftp_accounts ?? []
  const hasWebOrSftp = websites.length > 0 || sftps.length > 0
  const hasDeleteErr = Boolean(impact?.delete_error || target.delete_error || err)
  const needsConfirm = permanent && confirmText.trim().toLowerCase() !== target.name.toLowerCase()

  return (
    <Modal
      open={Boolean(target)}
      onClose={onClose}
      title={`Delete Domain: ${target.name}`}
      subtitle="All emails, aliases, account filters, DKIM keys, queue & delivery logs are scoped together."
      maxWidth="max-w-lg"
    >
      <div className="space-y-4">
        {hasDeleteErr && (
          <AlertBanner tone="warn" title="Previous Cleanup Error">
            <span className="font-mono text-[11px]">{impact?.delete_error || target.delete_error || err}</span>
          </AlertBanner>
        )}

        {impactQ.isLoading ? (
          <div className="rounded border border-outline-variant bg-surface-container-low p-4 text-xs text-on-surface-variant">
            Scanning linked mailboxes, websites, SFTP &amp; databases...
          </div>
        ) : impactQ.isError ? (
          <AlertBanner tone="danger">
            Failed to scan domain resources: {(impactQ.error as Error).message}
          </AlertBanner>
        ) : impact ? (
          <div className="space-y-2 rounded border border-outline-variant bg-surface-container-low p-3.5 text-xs">
            <div className="flex items-start gap-2.5 text-on-surface">
              <Mail className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
              <div className="min-w-0">
                <div className="font-medium">
                  {impact.mailboxes_count} mailbox(es) ({formatBytes(impact.mailbox_bytes)}) &amp; {impact.aliases_count} alias(es)
                </div>
                {(impact.mailbox_emails ?? []).length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1 font-mono text-[11px] text-on-surface-variant">
                    {(impact.mailbox_emails ?? []).slice(0, 4).map((e) => (
                      <span key={e} className="rounded bg-surface-container-high px-1.5 py-0.5">
                        {e}
                      </span>
                    ))}
                    {(impact.mailbox_emails ?? []).length > 4 && (
                      <span>+{(impact.mailbox_emails ?? []).length - 4} more</span>
                    )}
                  </div>
                )}
                <p className="mt-1.5 text-[11px] text-on-surface-variant">
                  Reusable global Policies &amp; Address Lists stay untouched.
                </p>
              </div>
            </div>
          </div>
        ) : null}

        {!target.isTrashed && (
          <div className="grid gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => {
                setPermanent(false)
                setDeleteWebsites(false)
                setDeleteDatabases(false)
              }}
              className={`rounded border p-3 text-left transition ${
                !permanent
                  ? 'border-primary bg-primary-container/50'
                  : 'border-outline-variant bg-surface-container-low hover:border-outline'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-on-surface">
                <AlertTriangle className="h-3.5 w-3.5 text-primary" /> Move to Trash (7 days)
              </div>
              <p className="mt-1 text-[11px] text-on-surface-variant">
                Locks IMAP/SMTP/Webmail logins immediately; restore anytime within retention window.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setPermanent(true)}
              className={`rounded border p-3 text-left transition ${
                permanent
                  ? 'border-error bg-error-container/50'
                  : 'border-outline-variant bg-surface-container-low hover:border-outline'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-on-error-container">
                <Trash2 className="h-3.5 w-3.5" /> Delete Permanently
              </div>
              <p className="mt-1 text-[11px] text-on-surface-variant">
                Deletes Stalwart accounts, DKIM keys, messages, certificates, and DB records immediately.
              </p>
            </button>
          </div>
        )}

        <div className="space-y-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-variant">
            Linked Website Files, SFTP &amp; Databases (unchecked = kept safe)
          </div>

          <label className={`flex items-start gap-2 ${hasWebOrSftp ? 'cursor-pointer' : 'cursor-not-allowed opacity-55'}`}>
            <input
              type="checkbox"
              disabled={!hasWebOrSftp}
              checked={deleteWebsites}
              onChange={(e) => {
                setDeleteWebsites(e.target.checked)
                if (e.target.checked) setPermanent(true)
              }}
              className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span className="min-w-0">
              <span className="inline-flex items-center gap-1 font-medium text-on-surface">
                <Globe className="h-3.5 w-3.5 text-primary" /> Also delete linked Websites,{' '}
                <code className="font-mono">/var/www</code> files &amp; SFTP ({websites.length} site(s), {sftps.length} SFTP)
              </span>
              <span className="mt-0.5 block font-mono text-[10px] text-on-surface-variant">
                {hasWebOrSftp
                  ? [...websites.map((w) => w.domain), ...sftps.map((s) => `sftp:${s.username}`)].join(', ')
                  : `None linked to ${target.name}.`}
              </span>
            </span>
          </label>

          <label className={`flex items-start gap-2 ${databases.length > 0 ? 'cursor-pointer' : 'cursor-not-allowed opacity-55'}`}>
            <input
              type="checkbox"
              disabled={databases.length === 0}
              checked={deleteDatabases}
              onChange={(e) => {
                setDeleteDatabases(e.target.checked)
                if (e.target.checked) setPermanent(true)
              }}
              className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span className="min-w-0">
              <span className="inline-flex items-center gap-1 font-medium text-on-surface">
                <Database className="h-3.5 w-3.5 text-primary" /> Also drop linked Databases &amp; DB users ({databases.length} DB(s))
              </span>
              <span className="mt-0.5 block font-mono text-[10px] text-on-surface-variant">
                {databases.length > 0
                  ? databases.map((d) => `${d.engine}:${d.db_name}`).join(', ')
                  : `None linked to ${target.name}.`}
              </span>
            </span>
          </label>
        </div>

        {permanent && (
          <div className="space-y-3 rounded border border-error/40 bg-error-container/25 p-3">
            {hasDeleteErr && (
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-on-warning-container">
                <input
                  type="checkbox"
                  checked={forceDB}
                  onChange={(e) => setForceDB(e.target.checked)}
                  className="rounded border-outline-variant bg-surface-container-lowest text-warning"
                />
                <span className="inline-flex items-center gap-1">
                  <ShieldAlert className="h-3.5 w-3.5" /> Force Delete DB Record Only (skip unresponsive external cleanup errors)
                </span>
              </label>
            )}
            <Input
              label={`Type "${target.name}" to confirm permanent deletion`}
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder={target.name}
              className="font-mono"
            />
          </div>
        )}

        {err && <AlertBanner tone="danger">{err}</AlertBanner>}

        <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
          <Button variant="secondary" size="sm" onClick={onClose} disabled={delMut.isPending}>
            Cancel
          </Button>
          <Button
            variant={permanent ? 'danger' : 'primary'}
            size="sm"
            disabled={impactQ.isLoading || impactQ.isError || delMut.isPending || needsConfirm}
            onClick={() => delMut.mutate()}
          >
            {permanent ? (
              <>
                <Trash2 className="h-3.5 w-3.5" /> {delMut.isPending ? 'Deleting Forever...' : 'Delete Forever'}
              </>
            ) : (
              <>{delMut.isPending ? 'Moving to Trash...' : 'Move to Trash'}</>
            )}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
