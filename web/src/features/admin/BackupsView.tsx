import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Archive,
  CheckCircle2,
  Download,
  FileText,
  HardDrive,
  History,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react'
import { api, readCookie, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { usePagination } from '@/lib/usePagination'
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
  Pagination,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'

type BackupTarget = components['schemas']['BackupTargetDTO']
type BackupRun = components['schemas']['BackupRunDTO']
type BackupSnapshot = components['schemas']['BackupSnapshotInfo']
type ExportFile = components['schemas']['ExportFileDTO']
type RestoreScope = 'full' | 'mail' | 'websites' | 'website' | 'databases'

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—'
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${Math.max(1, Math.round(bytes / 1024))} KB`
}

function formatCronHuman(expr: string): string {
  const parts = expr.trim().split(/\s+/)
  if (parts.length !== 5) return expr
  const [m, h, dom, mon, dow] = parts
  if (dom === '*' && mon === '*' && dow === '*') {
    if (m.startsWith('*/') && h === '*') return `Every ${m.slice(2)} min`
    if (/^\d+$/.test(m) && h.startsWith('*/')) return `Every ${h.slice(2)} hr`
    if (/^\d+$/.test(m) && h === '*') return 'Hourly'
    if (/^\d+$/.test(m) && /^\d+$/.test(h)) {
      return `Daily ${h.padStart(2, '0')}:${m.padStart(2, '0')}`
    }
  }
  return expr
}

export function BackupsView() {
  const qc = useQueryClient()

  // Target create/edit drawer state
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
  const [verifyDataPct, setVerifyDataPct] = useState('2')
  const [excludeGlobs, setExcludeGlobs] = useState('')
  const [err, setErr] = useState('')

  // General action feedback / confirm / logs
  const [bannerMsg, setBannerMsg] = useState('')
  const [bannerErr, setBannerErr] = useState('')
  const [delTarget, setDelTarget] = useState<BackupTarget | null>(null)
  const [viewRun, setViewRun] = useState<BackupRun | null>(null)

  // Snapshots & 1-click Restore drawer
  const [snapTarget, setSnapTarget] = useState<BackupTarget | null>(null)
  const [restoreConfirmSnap, setRestoreConfirmSnap] = useState<BackupSnapshot | null>(null)
  const [restoreScope, setRestoreScope] = useState<RestoreScope>('full')
  const [restoreDomain, setRestoreDomain] = useState('')

  // Export .mpbak modal
  const [exportOpen, setExportOpen] = useState(false)
  const [exportScope, setExportScope] = useState<RestoreScope>('full')
  const [exportDomain, setExportDomain] = useState('')
  const [exportPass, setExportPass] = useState('')

  // Import .mpbak modal
  const [importOpen, setImportOpen] = useState(false)
  const [importPath, setImportPath] = useState('')
  const [importPass, setImportPass] = useState('')
  const [importScope, setImportScope] = useState<RestoreScope>('full')
  const [importDomain, setImportDomain] = useState('')
  const [uploading, setUploading] = useState(false)
  const [uploadPct, setUploadPct] = useState('')
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const runsPg = usePagination(25)

  const backupsQ = useQuery({
    queryKey: ['admin-backups', runsPg.pageSize, runsPg.offset],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/backups', {
          params: { query: { runs_limit: runsPg.pageSize, runs_offset: runsPg.offset } },
        }),
      ),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => {
      const hasRunning = (q.state.data?.runs ?? []).some((r) => r.status === 'running')
      return hasRunning ? 3000 : false
    },
  })

  const runsList = backupsQ.data?.runs ?? []
  const runsTotal = backupsQ.data?.runs_total ?? runsList.length
  useEffect(() => {
    if (backupsQ.data) runsPg.clampToTotal(runsTotal)
  }, [backupsQ.data, runsTotal, runsPg.clampToTotal])

  const diskQ = useQuery({
    queryKey: ['admin-backups-disk'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/backups/disk-status')),
    staleTime: 30000,
  })

  const snapshotsQ = useQuery({
    queryKey: ['admin-backup-snapshots', snapTarget?.id],
    enabled: Boolean(snapTarget?.id),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/backups/{id}/snapshots', {
          params: { path: { id: snapTarget!.id } },
        }),
      ),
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
    setVerifyDataPct('2')
    setExcludeGlobs('')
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
    setVerifyDataPct(String(t.verify_data_pct ?? 2))
    setExcludeGlobs(t.exclude_globs || '')
    setErr('')
    setDrawerOpen(true)
  }

  const saveMut = useMutation({
    mutationFn: async () => {
      const pct = Math.min(100, Math.max(0, Number(verifyDataPct) || 0))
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
              verify_data_pct: pct,
              exclude_globs: excludeGlobs.trim(),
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
            verify_data_pct: pct,
            exclude_globs: excludeGlobs.trim(),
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
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/admin/backups/{id}/run', { params: { path: { id } } })),
    onSuccess: () => {
      setBannerErr('')
      setBannerMsg('Full-stack backup job started safely in background. Live status will refresh automatically.')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const verifyMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/admin/backups/{id}/verify', { params: { path: { id } } })),
    onSuccess: () => {
      setBannerErr('')
      setBannerMsg('Integrity check started. Watch Recent Operations for verification badge.')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const restoreMut = useMutation({
    mutationFn: async ({ targetID, snapID }: { targetID: string; snapID: string }) =>
      unwrap(
        await api.POST('/api/v1/admin/backups/{id}/restore', {
          params: { path: { id: targetID } },
          body: {
            snapshot_id: snapID,
            scope: restoreScope,
            domain_filter: restoreScope === 'website' ? restoreDomain.trim() : undefined,
          },
        }),
      ),
    onSuccess: () => {
      setRestoreConfirmSnap(null)
      setSnapTarget(null)
      setBannerErr('')
      setBannerMsg('Restore started in background. Services and configs will sync automatically once complete.')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const exportMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/backup-capsules/export', {
          body: {
            scope: exportScope,
            domain_filter: exportScope === 'website' ? exportDomain.trim() : undefined,
            passphrase: exportPass || undefined,
          },
        }),
      ),
    onSuccess: () => {
      setExportOpen(false)
      setExportPass('')
      setBannerErr('')
      setBannerMsg('Portable .mpbak capsule export started. It will appear under Ready Export Bundles below once finished.')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const importMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/backup-capsules/import', {
          body: {
            input_path: importPath.trim(),
            passphrase: importPass || undefined,
            scope: importScope,
            domain_filter: importScope === 'website' ? importDomain.trim() : undefined,
          },
        }),
      ),
    onSuccess: () => {
      setImportOpen(false)
      setImportPass('')
      setBannerErr('')
      setBannerMsg('Capsule import started. Check Recent Operations below for live progress and logs.')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const delExportMut = useMutation({
    mutationFn: async (fname: string) =>
      unwrap(await api.DELETE('/api/v1/admin/backup-capsules/files/{name}', { params: { path: { name: fname } } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/backups/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setBannerErr('')
      void qc.invalidateQueries({ queryKey: ['admin-backups'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setBannerErr((e as Error).message),
  })

  const handleCapsuleFileUpload = async (file: File) => {
    setUploading(true)
    setUploadPct('Uploading capsule...')
    setBannerErr('')
    try {
      const fd = new FormData()
      fd.append('file', file)
      const headers: Record<string, string> = {}
      const csrf = readCookie('panel_csrf')
      if (csrf) headers['X-CSRF-Token'] = csrf
      const res = await fetch('/api/v1/admin/backup-capsules/import/upload', {
        method: 'POST',
        credentials: 'include',
        headers,
        body: fd,
      })
      if (!res.ok) {
        throw new Error((await res.text()) || `Upload failed (HTTP ${res.status})`)
      }
      const data = (await res.json()) as { input_path: string; size_bytes: number }
      setImportPath(data.input_path)
      setUploadPct(`Uploaded ${formatBytes(data.size_bytes)} cleanly`)
    } catch (e) {
      setUploadPct('')
      setBannerErr((e as Error).message)
    } finally {
      setUploading(false)
    }
  }

  const unhealthyMounts = (diskQ.data?.mounts ?? []).filter((m) => !m.healthy)
  const exportsList: ExportFile[] = backupsQ.data?.exports ?? []

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Backups & Recovery"
        subtitle="Resource-safe snapshots for websites, databases, and mail, plus encrypted .mpbak archives to move between servers"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => void backupsQ.refetch()} disabled={backupsQ.isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${backupsQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
            <Button variant="secondary" size="sm" onClick={() => setImportOpen(true)}>
              <Upload className="h-3.5 w-3.5" /> Import .mpbak
            </Button>
            <Button variant="secondary" size="sm" onClick={() => setExportOpen(true)}>
              <Download className="h-3.5 w-3.5" /> Export .mpbak
            </Button>
            <Button size="sm" onClick={openCreateTarget}>
              <Plus className="h-3.5 w-3.5" /> Add Backup Target
            </Button>
          </>
        }
      />

      {bannerMsg && (
        <AlertBanner tone="info" onDismiss={() => setBannerMsg('')}>
          {bannerMsg}
        </AlertBanner>
      )}
      {bannerErr && !delTarget && (
        <AlertBanner tone="danger" onDismiss={() => setBannerErr('')}>
          {bannerErr}
        </AlertBanner>
      )}
      {unhealthyMounts.length > 0 && (
        <AlertBanner tone="warn" title="Low Disk Space Safeguard">
          {unhealthyMounts
            .map((m) => `${m.path}: ${formatBytes(m.free_bytes)} free (${m.used_pct.toFixed(1)}% used)`)
            .join(' · ')}{' '}
          — backups require at least 1.5 GB & 10% free space to avoid crashing databases.
        </AlertBanner>
      )}

      {/* Disk Health + Portable Exports Strip */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Storage Headroom Guard" subtitle="Pre-flight free space checked before every backup, restore, or export">
          {(diskQ.data?.mounts ?? []).length === 0 ? (
            <div className="text-xs text-on-surface-variant">Checking server mounts...</div>
          ) : (
            <div className="space-y-2.5">
              {(diskQ.data?.mounts ?? []).map((m) => (
                <div key={m.path} className="flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2 font-mono text-on-surface">
                    <HardDrive className="h-3.5 w-3.5 text-on-surface-variant" />
                    <span>{m.path}</span>
                  </div>
                  <div className="flex items-center gap-2 font-mono tabular-nums">
                    <span className="text-on-surface-variant">
                      {formatBytes(m.free_bytes)} free ({m.used_pct.toFixed(0)}% used)
                    </span>
                    <Badge tone={m.healthy ? 'success' : 'danger'}>{m.healthy ? 'OK' : 'Low'}</Badge>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card
          title={`Portable .mpbak Export Bundles (${exportsList.length})`}
          subtitle="Encrypted single-file full server bundles for laptop download or migrating to a new VPS"
        >
          {exportsList.length === 0 ? (
            <div className="flex items-center justify-between gap-3 text-xs text-on-surface-variant">
              <span>No .mpbak bundles staged yet. Use Export .mpbak for a portable snapshot.</span>
              <Button variant="secondary" size="sm" onClick={() => setExportOpen(true)}>
                <Download className="h-3.5 w-3.5" /> Export Now
              </Button>
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {exportsList.map((ex) => (
                <div key={ex.name} className="flex flex-wrap items-center justify-between gap-2 py-2 first:pt-0 last:pb-0 text-xs">
                  <div className="min-w-0">
                    <div className="truncate font-mono font-medium text-on-surface">{ex.name}</div>
                    <div className="font-mono text-[11px] text-on-surface-variant">
                      {formatBytes(ex.size_bytes)} · {new Date(ex.mod_time).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <a
                      href={`/api/v1/admin/backup-capsules/files/${encodeURIComponent(ex.name)}`}
                      className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container px-2.5 py-1 text-xs font-medium text-on-surface hover:bg-surface-container-high"
                    >
                      <Download className="h-3 w-3" /> Download
                    </a>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setImportPath(ex.path)
                        setImportOpen(true)
                      }}
                    >
                      <RotateCcw className="h-3 w-3" /> Restore
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => delExportMut.mutate(ex.name)} title="Delete bundle">
                      <Trash2 className="h-3.5 w-3.5 text-on-error-container" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Configured Restic Targets */}
      <Card title={`Automated Backup Targets (${(backupsQ.data?.targets ?? []).length})`} noPadding>
        {backupsQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={3} />
          </div>
        ) : (backupsQ.data?.targets ?? []).length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={Archive}
              title="No backup targets configured"
              description="Add Cloudflare R2, S3, Backblaze B2, or a local /var/backups repository to schedule daily full-stack snapshots."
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
                  <th className="px-4 py-2.5">Schedule, Retention &amp; Verify</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant">
                {(backupsQ.data?.targets ?? []).map((t) => (
                  <tr key={t.id} className="hover:bg-surface-container/50">
                    <td className="px-4 py-3 font-semibold text-on-surface">{t.name}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="info">{t.provider}</Badge>
                        <span className="font-mono text-xs text-on-surface-variant">{t.repository}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-on-surface-variant">
                      <span className="font-medium text-on-surface">{formatCronHuman(t.schedule_cron)}</span>
                      {formatCronHuman(t.schedule_cron) !== t.schedule_cron && (
                        <span className="ml-1.5 font-mono text-[11px] text-outline">({t.schedule_cron})</span>
                      )}
                      <span> · Keep {t.retention_days}d · Verify {t.verify_data_pct}%</span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={runMut.isPending}
                          onClick={() => runMut.mutate(t.id)}
                        >
                          <Play className="h-3.5 w-3.5" /> Run Now
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            setRestoreScope('full')
                            setRestoreDomain('')
                            setSnapTarget(t)
                          }}
                        >
                          <History className="h-3.5 w-3.5" /> Snapshots &amp; Restore
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={verifyMut.isPending}
                          onClick={() => verifyMut.mutate(t.id)}
                          title="Verify repository & data checksums"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" /> Verify
                        </Button>
                        <Button variant="secondary" size="sm" onClick={() => openEditTarget(t)} aria-label={`Edit target ${t.name}`}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={`Delete target ${t.name}`}
                          onClick={() => {
                            setBannerErr('')
                            setDelTarget(t)
                          }}
                        >
                          <Trash2 className="h-4 w-4 text-on-error-container" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Run & Restore History */}
      <Card title={`Recent Operations (${runsTotal})`} noPadding>
        {runsList.length === 0 ? (
          <div className="p-4 text-xs text-on-surface-variant">No backup, verify, restore, or capsule jobs recorded yet.</div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                  <tr>
                    <th className="px-4 py-2.5">Type &amp; Status</th>
                    <th className="px-4 py-2.5">Target / Bundle</th>
                    <th className="px-4 py-2.5">Included Components</th>
                    <th className="px-4 py-2.5">Snapshot / File</th>
                    <th className="px-4 py-2.5">Size</th>
                    <th className="px-4 py-2.5">Started</th>
                    <th className="px-4 py-2.5 text-right">Log</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {runsList.map((run) => {
                    const comps = run.manifest?.components
                    return (
                      <tr key={run.id} className="hover:bg-surface-container/50">
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone="neutral">{run.run_type || 'backup'}</Badge>
                            <Badge tone={run.status === 'completed' ? 'success' : run.status === 'failed' ? 'danger' : 'warn'}>
                              {run.status}
                            </Badge>
                            {run.verified_at && (
                              <Badge tone="success">
                                <CheckCircle2 className="mr-1 h-3 w-3" /> Verified
                              </Badge>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-medium text-on-surface">
                          {run.target_id ? targetNameByID.get(run.target_id) || run.target_id.slice(0, 8) : 'Portable Capsule'}
                        </td>
                        <td className="px-4 py-3">
                          {comps ? (
                            <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                              {comps.postgres?.ok && <Badge tone="info">PG ×{comps.postgres.items}</Badge>}
                              {comps.mariadb?.ok && <Badge tone="info">MariaDB ×{comps.mariadb.items}</Badge>}
                              {comps.mail?.ok && <Badge tone="info">Mail ✓</Badge>}
                              {comps.websites?.ok && <Badge tone="info">Sites ×{comps.websites.items}</Badge>}
                            </div>
                          ) : (
                            <span className="text-on-surface-variant">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-on-surface-variant">{run.snapshot_id || '—'}</td>
                        <td className="px-4 py-3 font-mono text-xs tabular-nums text-on-surface-variant">
                          {formatBytes(run.size_bytes)}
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
                    )
                  })}
                </tbody>
              </table>
            </div>
            <Pagination
              page={runsPg.page}
              pageSize={runsPg.pageSize}
              total={runsTotal}
              onPageChange={runsPg.setPage}
              onPageSizeChange={runsPg.setPageSize}
              itemLabel="operations"
              disabled={backupsQ.isFetching}
            />
          </>
        )}
      </Card>

      {/* Add/Edit Target Drawer */}
      <Drawer
        open={drawerOpen}
        onClose={() => {
          setDrawerOpen(false)
          setEditingTarget(null)
        }}
        title={editingTarget ? `Edit Backup Target: ${editingTarget.name}` : 'Add Backup Target (Restic)'}
        subtitle="Credentials & repository encryption password are stored AES-256-GCM encrypted"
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
            placeholder="cloudflare-r2-daily"
            className="font-mono"
          />

          <Select
            label="Provider"
            value={provider}
            onChange={(e) => {
              const p = e.target.value as 'local' | 's3'
              setProvider(p)
              setRepo(p === 'local' ? '/var/backups/manekpanel' : 's3:https://<account-id>.r2.cloudflarestorage.com/my-bucket/manekpanel')
            }}
          >
            <option value="local">Local Disk (/var/backups/...)</option>
            <option value="s3">Cloudflare R2 / Backblaze B2 / AWS S3</option>
          </Select>

          <Input label="Repository Path / URL" required value={repo} onChange={(e) => setRepo(e.target.value)} className="font-mono" />

          {provider === 's3' && (
            <>
              <Input
                label="S3 / R2 Access Key ID"
                noAutofill
                name="backup_s3_access"
                value={accessKey}
                onChange={(e) => setAccessKey(e.target.value)}
                className="font-mono"
              />
              <PasswordInput
                label={editingTarget ? 'S3 / R2 Secret Access Key (leave blank to keep existing)' : 'S3 / R2 Secret Access Key'}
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
                : 'Repository Encryption Password (min 8 chars — keep safe for disaster recovery)'
            }
            name="backup_repo_secret"
            required={!editingTarget}
            minLength={editingTarget ? undefined : 8}
            value={repoPass}
            onChange={(e) => setRepoPass(e.target.value)}
          />

          <div className="grid gap-3 sm:grid-cols-3">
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
            <Input
              label="Weekly Verify (%)"
              type="number"
              min={0}
              max={100}
              value={verifyDataPct}
              onChange={(e) => setVerifyDataPct(e.target.value)}
              hint="0 skips AWS egress"
              className="font-mono"
            />
          </div>

          <Input
            label="Extra Exclude Globs (comma separated)"
            value={excludeGlobs}
            onChange={(e) => setExcludeGlobs(e.target.value)}
            placeholder="**/uploads/tmp/**, *.iso"
            hint="node_modules, .cache, wp-content/cache & litespeed caches are excluded automatically."
            className="font-mono"
          />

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

      {/* Snapshots & Granular Restore Drawer */}
      <Drawer
        open={Boolean(snapTarget)}
        onClose={() => setSnapTarget(null)}
        title={`Snapshots & Restore: ${snapTarget?.name ?? ''}`}
        subtitle="Browse real snapshots inside repository and restore full server or individual components"
      >
        <div className="space-y-4">
          <div className="grid gap-3 rounded-lg border border-outline-variant bg-surface-container p-3 sm:grid-cols-2">
            <Select
              label="Restore Scope"
              value={restoreScope}
              onChange={(e) => setRestoreScope(e.target.value as RestoreScope)}
            >
              <option value="full">Full Server (DBs + Mail + Sites + Configs)</option>
              <option value="mail">Mail Server Only (Mailboxes, Rules &amp; Messages)</option>
              <option value="websites">All Websites &amp; Nginx Configs</option>
              <option value="website">Single Website Domain</option>
              <option value="databases">Databases Only (PostgreSQL + MariaDB)</option>
            </Select>
            {restoreScope === 'website' && (
              <Input
                label="Website Domain"
                value={restoreDomain}
                onChange={(e) => setRestoreDomain(e.target.value)}
                placeholder="example.com"
                className="font-mono"
              />
            )}
          </div>

          {snapshotsQ.isLoading ? (
            <SkeletonRows count={3} />
          ) : snapshotsQ.isError ? (
            <AlertBanner tone="danger">{(snapshotsQ.error as Error).message}</AlertBanner>
          ) : (snapshotsQ.data?.items ?? []).length === 0 ? (
            <div className="rounded border border-outline-variant p-4 text-xs text-on-surface-variant">
              No snapshots found in this repository yet. Click <strong>Run Now</strong> first.
            </div>
          ) : (
            <div className="divide-y divide-outline-variant rounded-lg border border-outline-variant">
              {(snapshotsQ.data?.items ?? []).map((s) => (
                <div key={s.id} className="flex flex-wrap items-center justify-between gap-2 p-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 font-mono">
                      <Badge tone="info">{s.short_id}</Badge>
                      <span className="font-semibold text-on-surface">{new Date(s.time).toLocaleString()}</span>
                    </div>
                    <div className="font-mono text-[11px] text-on-surface-variant">
                      host={s.hostname}
                      {s.manifest
                        ? ` · PG=${s.manifest.postgres_dbs?.length ?? 0} · MariaDB=${s.manifest.mariadb_dbs?.length ?? 0} · Sites=${s.manifest.websites?.length ?? 0}`
                        : ''}
                    </div>
                  </div>
                  <Button variant="secondary" size="sm" onClick={() => setRestoreConfirmSnap(s)}>
                    <RotateCcw className="h-3.5 w-3.5" /> Restore
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </Drawer>

      {/* Export .mpbak Modal */}
      <Modal open={exportOpen} onClose={() => setExportOpen(false)} title="Export Portable Capsule (.mpbak)">
        <div className="space-y-4">
          <AlertBanner tone="info">
            Generates a single zstd-compressed, AES-256-GCM encrypted server bundle (.mpbak) you can download or restore onto any fresh ManekPanel server. For servers above 4 GB, use CLI: <code className="font-mono">manekpanel export</code>.
          </AlertBanner>
          <Select
            label="Export Scope"
            value={exportScope}
            onChange={(e) => setExportScope(e.target.value as RestoreScope)}
          >
            <option value="full">Full Server (Recommended — Mail, Rules, DBs, Sites, Secrets)</option>
            <option value="mail">Mail Server Only</option>
            <option value="websites">All Websites</option>
            <option value="website">Single Website</option>
            <option value="databases">Databases Only</option>
          </Select>
          {exportScope === 'website' && (
            <Input label="Website Domain" value={exportDomain} onChange={(e) => setExportDomain(e.target.value)} placeholder="example.com" className="font-mono" />
          )}
          <PasswordInput
            label="Encryption Passphrase (Recommended)"
            value={exportPass}
            onChange={(e) => setExportPass(e.target.value)}
            placeholder="Strong passphrase to protect API & DKIM secrets"
          />
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button variant="secondary" size="sm" onClick={() => setExportOpen(false)}>
              Cancel
            </Button>
            <Button size="sm" disabled={exportMut.isPending} onClick={() => exportMut.mutate()}>
              <Download className="h-3.5 w-3.5" /> {exportMut.isPending ? 'Starting...' : 'Create .mpbak Export'}
            </Button>
          </div>
        </div>
      </Modal>

      {/* Import .mpbak Modal */}
      <Modal open={importOpen} onClose={() => setImportOpen(false)} title="Import / Restore Portable Capsule (.mpbak)">
        <div className="space-y-4">
          <AlertBanner tone="warn">
            Restoring overwrites selected components on this server cleanly, runs schema migrations, resets file ownership by username, and recompiles Nginx PHP-FPM configs automatically.
          </AlertBanner>
          <div className="space-y-2">
            <label className="block text-xs font-medium text-on-surface">Upload .mpbak File (up to 4 GB via browser)</label>
            <input
              ref={fileInputRef}
              type="file"
              accept=".mpbak"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) void handleCapsuleFileUpload(f)
              }}
            />
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="sm" disabled={uploading} onClick={() => fileInputRef.current?.click()}>
                <Upload className="h-3.5 w-3.5" /> {uploading ? 'Uploading...' : 'Choose .mpbak File'}
              </Button>
              {uploadPct && <span className="font-mono text-xs text-on-surface-variant">{uploadPct}</span>}
            </div>
          </div>
          <Input
            label="Or Server File Path (/var/backups/... or exports)"
            value={importPath}
            onChange={(e) => setImportPath(e.target.value)}
            placeholder="/var/backups/manekpanel/server-backup.mpbak"
            className="font-mono"
          />
          <PasswordInput
            label="Capsule Passphrase (if encrypted)"
            value={importPass}
            onChange={(e) => setImportPass(e.target.value)}
          />
          <Select label="Restore Scope" value={importScope} onChange={(e) => setImportScope(e.target.value as RestoreScope)}>
            <option value="full">Full Server</option>
            <option value="mail">Mail Server Only</option>
            <option value="websites">All Websites</option>
            <option value="website">Single Website</option>
            <option value="databases">Databases Only</option>
          </Select>
          {importScope === 'website' && (
            <Input label="Website Domain" value={importDomain} onChange={(e) => setImportDomain(e.target.value)} placeholder="example.com" className="font-mono" />
          )}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button variant="secondary" size="sm" onClick={() => setImportOpen(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              disabled={!importPath.trim() || uploading || importMut.isPending}
              onClick={() => importMut.mutate()}
            >
              <RotateCcw className="h-3.5 w-3.5" /> {importMut.isPending ? 'Importing...' : 'Start Restore From .mpbak'}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={Boolean(viewRun)} onClose={() => setViewRun(null)} title="Backup / Restore Output Log" maxWidth="max-w-2xl">
        <div className="space-y-3">
          <div className="flex items-center justify-between font-mono text-xs text-on-surface-variant">
            <span>
              {viewRun?.run_type?.toUpperCase()} · {viewRun?.snapshot_id || '—'}
            </span>
            <Badge tone={viewRun?.status === 'completed' ? 'success' : viewRun?.status === 'failed' ? 'danger' : 'warn'}>
              {viewRun?.status}
            </Badge>
          </div>
          <pre className="h-80 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3 font-mono text-xs text-on-surface">
            {viewRun?.log_output || 'Job is running or no log output captured yet.'}
          </pre>
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(restoreConfirmSnap)}
        onClose={() => setRestoreConfirmSnap(null)}
        onConfirm={() => {
          if (snapTarget && restoreConfirmSnap) {
            restoreMut.mutate({ targetID: snapTarget.id, snapID: restoreConfirmSnap.id })
          }
        }}
        title={`Restore Snapshot ${restoreConfirmSnap?.short_id ?? ''} (${restoreScope})?`}
        description="This overwrites live data in the selected scope from this snapshot, runs database migrations automatically, and reloads affected services."
        confirmLabel="Confirm & Restore Now"
        isPending={restoreMut.isPending}
        error={bannerErr}
      />

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Delete Backup Target: ${delTarget?.name ?? ''}?`}
        description="Removes the backup target configuration from PostgreSQL (existing Restic snapshots on disk or S3 are not deleted)."
        confirmLabel="Delete Target"
        isPending={delMut.isPending}
        error={bannerErr}
      />
    </div>
  )
}
