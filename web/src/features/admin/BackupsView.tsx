import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive, FileText, Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  Modal,
  PageHeader,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'

type BackupTarget = components['schemas']['BackupTargetDTO']
type BackupRun = components['schemas']['BackupRun']

export function BackupsView() {
  const qc = useQueryClient()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editingTarget, setEditingTarget] = useState<BackupTarget | null>(null)
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<'local' | 's3'>('local')
  const [repo, setRepo] = useState('/var/backups/manekpanel')
  const [accessKey, setAccessKey] = useState('')
  const [secretKey, setSecretKey] = useState('')
  const [repoPass, setRepoPass] = useState('')
  const [scheduleCron, setScheduleCron] = useState('0 2 * * *')
  const [retentionDays, setRetentionDays] = useState('14')
  const [err, setErr] = useState('')
  const [runErr, setRunErr] = useState('')
  const [pendingRunID, setPendingRunID] = useState<string | null>(null)
  const [delTarget, setDelTarget] = useState<BackupTarget | null>(null)
  const [viewRun, setViewRun] = useState<BackupRun | null>(null)

  const backupsQ = useQuery({
    queryKey: ['admin-backups'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/backups')),
    refetchInterval: (q) => {
      const hasRunning = (q.state.data?.runs ?? []).some((r) => r.status === 'running')
      return hasRunning ? 5000 : false
    },
  })

  const targetNameByID = useMemo(
    () => new Map((backupsQ.data?.targets ?? []).map((t) => [t.id, t.name])),
    [backupsQ.data?.targets],
  )

  const openCreateTarget = () => {
    setEditingTarget(null)
    setName('')
    setProvider('local')
    setRepo('/var/backups/manekpanel')
    setAccessKey('')
    setSecretKey('')
    setRepoPass('')
    setScheduleCron('0 2 * * *')
    setRetentionDays('14')
    setErr('')
    setDrawerOpen(true)
  }

  const openEditTarget = (t: BackupTarget) => {
    setEditingTarget(t)
    setName(t.name)
    setProvider((t.provider as 'local' | 's3') || 'local')
    setRepo(t.repository)
    setAccessKey(t.access_key || '')
    setSecretKey('')
    setRepoPass('')
    setScheduleCron(t.schedule_cron || '0 2 * * *')
    setRetentionDays(String(t.retention_days || 14))
    setErr('')
    setDrawerOpen(true)
  }

  const saveMut = useMutation({
    mutationFn: async () => {
      if (editingTarget) {
        return unwrap(
          await api.PUT('/api/v1/admin/backups/{id}', {
            params: { path: { id: editingTarget.id } },
            body: {
              name: name.trim(),
              provider,
              repository: repo.trim(),
              access_key: provider === 's3' ? accessKey.trim() : undefined,
              secret_key: provider === 's3' && secretKey ? secretKey : undefined,
              repo_password: repoPass || undefined,
              schedule_cron: scheduleCron.trim() || '0 2 * * *',
              retention_days: Math.max(1, Number(retentionDays) || 14),
            },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/admin/backups', {
          body: {
            name: name.trim(),
            provider,
            repository: repo.trim(),
            access_key: provider === 's3' ? accessKey : undefined,
            secret_key: provider === 's3' ? secretKey : undefined,
            repo_password: repoPass,
            schedule_cron: scheduleCron.trim() || '0 2 * * *',
            retention_days: Math.max(1, Number(retentionDays) || 14),
          },
        }),
      )
    },
    onSuccess: () => {
      setEditingTarget(null)
      setName('')
      setSecretKey('')
      setRepoPass('')
      setErr('')
      setDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const runMut = useMutation({
    mutationFn: async (id: string) => {
      setPendingRunID(id)
      return unwrap(await api.POST('/api/v1/admin/backups/{id}/run', { params: { path: { id } } }))
    },
    onSuccess: () => {
      setPendingRunID(null)
      setRunErr('')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => {
      setPendingRunID(null)
      setRunErr((e as Error).message)
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/backups/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setRunErr('')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setRunErr((e as Error).message),
  })

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Backups (Restic Local & S3)"
        subtitle="Encrypted deduplicated snapshots of /var/www, Stalwart mail store, and PostgreSQL databases"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => void backupsQ.refetch()} disabled={backupsQ.isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${backupsQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
            <Button size="sm" onClick={openCreateTarget}>
              <Plus className="h-3.5 w-3.5" /> Add Backup Target (Restic)
            </Button>
          </>
        }
      />

      {runErr && !delTarget && <AlertBanner tone="danger">{runErr}</AlertBanner>}

      <Card title={`Configured Restic Targets (${(backupsQ.data?.targets ?? []).length})`} noPadding>
        {backupsQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={3} />
          </div>
        ) : (backupsQ.data?.targets ?? []).length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={Archive}
              title="No backup targets configured"
              description="Add a local path or S3/Cloudflare R2/Backblaze B2 repository to schedule encrypted snapshots."
              action={
                <Button size="sm" onClick={openCreateTarget}>
                  <Plus className="h-3.5 w-3.5" /> Add Backup Target
                </Button>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                <tr>
                  <th className="px-4 py-2.5">Target Name</th>
                  <th className="px-4 py-2.5">Provider / Repository</th>
                  <th className="px-4 py-2.5">Schedule &amp; Retention</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant">
                {(backupsQ.data?.targets ?? []).map((t) => {
                  const isRunning = pendingRunID === t.id
                  return (
                    <tr key={t.id} className="hover:bg-surface-container/50">
                      <td className="px-4 py-3 font-semibold text-on-surface">{t.name}</td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone="info">{t.provider}</Badge>
                          <span className="font-mono text-xs text-on-surface-variant">{t.repository}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-on-surface-variant">
                        {t.schedule_cron} · Keep {t.retention_days}d
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <Button variant="secondary" size="sm" disabled={isRunning} onClick={() => runMut.mutate(t.id)}>
                            <Play className="h-3.5 w-3.5" /> {isRunning ? 'Starting...' : 'Run Now'}
                          </Button>
                          <Button variant="secondary" size="sm" onClick={() => openEditTarget(t)} aria-label={`Edit target ${t.name}`}>
                            <Pencil className="h-3.5 w-3.5" /> Edit
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            aria-label={`Delete target ${t.name}`}
                            onClick={() => {
                              setRunErr('')
                              setDelTarget(t)
                            }}
                          >
                            <Trash2 className="h-4 w-4 text-on-error-container" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title={`Recent Backup Runs (${(backupsQ.data?.runs ?? []).length})`} noPadding>
        {(backupsQ.data?.runs ?? []).length === 0 ? (
          <div className="p-4 text-xs text-on-surface-variant">No snapshots triggered yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                <tr>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Snapshot ID</th>
                  <th className="px-4 py-2.5">Size</th>
                  <th className="px-4 py-2.5">Started</th>
                  <th className="px-4 py-2.5 text-right">Log</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant">
                {(backupsQ.data?.runs ?? []).map((run) => (
                  <tr key={run.id} className="hover:bg-surface-container/50">
                    <td className="px-4 py-3">
                      <Badge
                        tone={
                          run.status === 'completed'
                            ? 'success'
                            : run.status === 'failed'
                              ? 'danger'
                              : 'warn'
                        }
                      >
                        {run.status}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 font-medium text-on-surface">
                      {targetNameByID.get(run.target_id) || run.target_id.slice(0, 8)}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-on-surface-variant">{run.snapshot_id || '—'}</td>
                    <td className="px-4 py-3 font-mono text-xs tabular-nums text-on-surface-variant">
                      {run.size_bytes > 0 ? `${(run.size_bytes / (1024 * 1024)).toFixed(1)} MB` : '—'}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-on-surface-variant">
                      {new Date(run.started_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Button variant="secondary" size="sm" onClick={() => setViewRun(run)}>
                        <FileText className="h-3.5 w-3.5" /> View Log
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Drawer
        open={drawerOpen}
        onClose={() => {
          setDrawerOpen(false)
          setEditingTarget(null)
        }}
        title={editingTarget ? `Edit Backup Target: ${editingTarget.name}` : 'Add Backup Target (Restic)'}
        subtitle="Credentials & repository passphrase are encrypted AES-256-GCM at rest"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            saveMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Target Name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="local-daily"
            className="font-mono"
          />

          <Select
            label="Provider"
            value={provider}
            onChange={(e) => {
              const p = e.target.value as 'local' | 's3'
              setProvider(p)
              setRepo(p === 'local' ? '/var/backups/manekpanel' : 's3:s3.amazonaws.com/my-bucket/manekpanel')
            }}
          >
            <option value="local">Local Disk</option>
            <option value="s3">S3 / Backblaze B2 / Cloudflare R2</option>
          </Select>

          <Input label="Repository Path / URL" required value={repo} onChange={(e) => setRepo(e.target.value)} className="font-mono" />

          {provider === 's3' && (
            <>
              <Input
                label="S3 Access Key"
                noAutofill
                name="backup_s3_access"
                value={accessKey}
                onChange={(e) => setAccessKey(e.target.value)}
                className="font-mono"
              />
              <PasswordInput
                label={editingTarget ? 'S3 Secret Key (leave blank to keep existing)' : 'S3 Secret Key'}
                name="backup_s3_secret"
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
              />
            </>
          )}

          <PasswordInput
            label={
              editingTarget
                ? 'Repository Encryption Password (leave blank to keep existing)'
                : 'Repository Encryption Password (min 8 chars)'
            }
            name="backup_repo_secret"
            required={!editingTarget}
            minLength={editingTarget ? undefined : 8}
            value={repoPass}
            onChange={(e) => setRepoPass(e.target.value)}
          />

          <div className="grid gap-3 sm:grid-cols-2">
            <Input
              label="Schedule (Cron)"
              required
              value={scheduleCron}
              onChange={(e) => setScheduleCron(e.target.value)}
              placeholder="0 2 * * *"
              className="font-mono"
            />
            <Input
              label="Retention (Days)"
              type="number"
              min={1}
              max={3650}
              required
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
              className="font-mono"
            />
          </div>

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setDrawerOpen(false)
                setEditingTarget(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveMut.isPending}>
              {saveMut.isPending ? 'Saving...' : editingTarget ? 'Save Changes' : 'Save Target'}
            </Button>
          </div>
        </form>
      </Drawer>

      <Modal open={Boolean(viewRun)} onClose={() => setViewRun(null)} title="Backup Run Output Log" maxWidth="max-w-2xl">
        <div className="space-y-3">
          <div className="flex items-center justify-between font-mono text-xs text-on-surface-variant">
            <span>Snapshot: {viewRun?.snapshot_id || '—'}</span>
            <Badge tone={viewRun?.status === 'completed' ? 'success' : viewRun?.status === 'failed' ? 'danger' : 'warn'}>
              {viewRun?.status}
            </Badge>
          </div>
          <pre className="h-80 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3 font-mono text-xs text-on-surface">
            {viewRun?.log_output || 'No log output captured.'}
          </pre>
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Delete Backup Target: ${delTarget?.name ?? ''}?`}
        description="Removes the backup target configuration from PostgreSQL (existing Restic snapshots on disk or S3 are not deleted)."
        confirmLabel="Delete Target"
        isPending={delMut.isPending}
        error={runErr}
      />
    </div>
  )
}
