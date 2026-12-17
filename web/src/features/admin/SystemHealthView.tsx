import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  RefreshCw,
  RotateCcw,
  Sliders,
  Terminal,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { NavTab } from '@/navigation'
import { useViewSubTab } from '@/search'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  PageHeader,
  SkeletonRows,
} from '@/components/ui'

export function SystemHealthView({ onNavigate }: { onNavigate?: (tab: NavTab) => void }) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<'services' | 'logs' | 'jobs'>('system', 'services')
  const [logService, setLogService] = useState('stalwart')
  const [pendingService, setPendingService] = useState<string | null>(null)
  const [svcErr, setSvcErr] = useState('')
  const [svcMsg, setSvcMsg] = useState('')

  const sysQ = useQuery({
    queryKey: ['admin-system'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/system')),
    refetchInterval: 10_000,
  })

  const logsQ = useQuery({
    queryKey: ['admin-logs', logService],
    queryFn: async () =>
      unwrap(await api.GET('/api/v1/admin/logs', { params: { query: { service: logService, lines: 120 } } })),
  })

  const auditQ = useQuery({
    queryKey: ['admin-audit'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/audit', { params: { query: { limit: 40 } } })),
  })

  const jobsQ = useQuery({
    queryKey: ['admin-jobs'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/jobs', { params: { query: { limit: 30 } } })),
    refetchInterval: (q) => {
      const hasActive = (q.state.data?.items ?? []).some((j) => j.status === 'pending' || j.status === 'running')
      return hasActive ? 3_000 : 15_000
    },
  })

  const reloadMut = useMutation({
    mutationFn: async (service: string) => {
      setPendingService(service)
      return unwrap(await api.POST('/api/v1/admin/services/{service}/reload', { params: { path: { service } } }))
    },
    onSuccess: (_, service) => {
      setPendingService(null)
      setSvcErr('')
      setSvcMsg(`Reloaded ${service} via manekpanel-agent.`)
      void qc.invalidateQueries({ queryKey: ['admin-system'] })
    },
    onError: (e) => {
      setPendingService(null)
      setSvcErr((e as Error).message)
    },
  })

  const retryJobMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/admin/jobs/{id}/retry', { params: { path: { id } } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['admin-jobs'] }),
  })

  const host = sysQ.data?.host
  const services = host?.services ?? [
    { name: 'stalwart', state: 'unknown', active: false },
    { name: 'postgresql', state: 'unknown', active: false },
    { name: 'nginx', state: 'unknown', active: false },
    { name: 'manekpanel-api', state: 'unknown', active: false },
    { name: 'manekpanel-agent', state: 'unknown', active: false },
  ]

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Server Health, Logs & Background Jobs"
        subtitle="Host resource telemetry, systemd watchdogs, journald logs, audit history & async job queue"
        meta={
          <div className="inline-flex flex-wrap rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            {(
              [
                ['services', 'Overview & Services'],
                ['logs', 'Logs & Audit'],
                ['jobs', `Background Jobs (${(jobsQ.data?.items ?? []).length})`],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setSubTab(id)}
                className={`rounded-sm px-3 py-1 font-medium transition ${
                  subTab === id ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        }
        actions={
          onNavigate && (
            <Button variant="secondary" size="sm" onClick={() => onNavigate('settings')}>
              <Sliders className="h-3.5 w-3.5" /> Server Settings →
            </Button>
          )
        }
      />

      {subTab === 'services' && (
        <div className="space-y-5">
          {/* Top 4 Telemetry Cards */}
          <div className="grid gap-4 md:grid-cols-4">
            <Card>
              <div className="font-mono text-[11px] uppercase text-on-surface-variant">Host &amp; Load (1m)</div>
              <div className="mt-1 font-mono text-lg font-semibold text-on-surface">{host?.hostname ?? 'Local / Offline'}</div>
              <div className="mt-0.5 font-mono text-xs text-primary">
                Load: {host ? host.load_avg_1.toFixed(2) : '—'} · Uptime: {host ? `${Math.floor(host.uptime_sec / 3600)}h` : '—'}
              </div>
            </Card>
            <Card>
              <div className="font-mono text-[11px] uppercase text-on-surface-variant">Memory Usage</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-on-surface">
                {host ? `${host.mem_used_mb} / ${host.mem_total_mb} MB` : '—'}
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-container-high">
                <div
                  className="h-full bg-primary"
                  style={{ width: `${host && host.mem_total_mb > 0 ? Math.min(100, (host.mem_used_mb * 100) / host.mem_total_mb) : 0}%` }}
                />
              </div>
            </Card>
            <Card>
              <div className="font-mono text-[11px] uppercase text-on-surface-variant">Disk (/)</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-on-surface">
                {host ? `${host.disk_used_gb} / ${host.disk_total_gb} GB` : '—'}
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-container-high">
                <div
                  className="h-full bg-info"
                  style={{ width: `${host && host.disk_total_gb > 0 ? Math.min(100, (host.disk_used_gb * 100) / host.disk_total_gb) : 0}%` }}
                />
              </div>
            </Card>
            <Card>
              <div className="font-mono text-[11px] uppercase text-on-surface-variant">Core Daemons</div>
              <div className="mt-2 flex flex-wrap gap-2">
                <Badge tone={sysQ.data?.agent_connected ? 'success' : 'danger'}>
                  Agent {sysQ.data?.agent_connected ? 'UP' : 'DOWN'}
                </Badge>
                <Badge tone={sysQ.data?.stalwart_up ? 'success' : 'warn'}>
                  Stalwart {sysQ.data?.stalwart_up ? 'UP' : 'DOWN'}
                </Badge>
              </div>
            </Card>
          </div>

          {svcErr && <AlertBanner tone="danger">{svcErr}</AlertBanner>}
          {svcMsg && <AlertBanner tone="success">{svcMsg}</AlertBanner>}

          <Card
            title="Service Watchdog & Controls"
            subtitle="Privileged reloads routed safely through manekpanel-agent Unix socket"
            action={
              <Button variant="secondary" size="sm" onClick={() => void sysQ.refetch()} disabled={sysQ.isFetching}>
                <RefreshCw className={`h-3.5 w-3.5 ${sysQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
              </Button>
            }
          >
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {services.map((svc) => {
                const isReloading = pendingService === svc.name
                return (
                  <div
                    key={svc.name}
                    className="flex flex-col justify-between gap-3 rounded border border-outline-variant bg-surface-container-lowest p-3.5"
                  >
                    <div>
                      <div className="flex items-center gap-2 font-mono text-xs font-semibold text-on-surface">
                        <span className={`h-2 w-2 rounded-full ${svc.active ? 'bg-success' : 'bg-warning'}`} />
                        {svc.name}
                      </div>
                      <span className="mt-1 block font-mono text-[11px] text-on-surface-variant">{svc.state}</span>
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!sysQ.data?.agent_connected || isReloading}
                      onClick={() => reloadMut.mutate(svc.name)}
                    >
                      {isReloading ? 'Reloading...' : 'Reload'}
                    </Button>
                  </div>
                )
              })}
            </div>
          </Card>
        </div>
      )}

      {subTab === 'logs' && (
        <div className="space-y-5">
          <Card
            title="Live Service Logs (journald)"
            action={
              <>
                <select
                  value={logService}
                  onChange={(e) => setLogService(e.target.value)}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs font-mono text-on-surface focus:border-primary focus:outline-none"
                >
                  <option value="stalwart">stalwart</option>
                  <option value="manekpanel-api">manekpanel-api</option>
                  <option value="manekpanel-agent">manekpanel-agent</option>
                  <option value="manekpanel-sftp">manekpanel-sftp</option>
                  <option value="nginx">nginx</option>
                  <option value="postgresql">postgresql</option>
                  <option value="mariadb">mariadb</option>
                  <option value="fail2ban">fail2ban</option>
                </select>
                <Button variant="secondary" size="sm" onClick={() => void logsQ.refetch()} disabled={logsQ.isFetching}>
                  <Terminal className="h-3.5 w-3.5" /> Tail / Refresh
                </Button>
              </>
            }
          >
            <pre className="h-80 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3.5 font-mono text-xs text-on-surface">
              {(logsQ.data?.lines ?? []).join('\n') || 'No log lines yet.'}
            </pre>
          </Card>

          <Card title={`Audit Trail (${(auditQ.data?.items ?? []).length})`} noPadding>
            {(auditQ.data?.items ?? []).length === 0 ? (
              <div className="p-4 text-xs text-on-surface-variant">No audit events recorded yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                    <tr>
                      <th className="px-4 py-2.5">Timestamp</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5">Target</th>
                      <th className="px-4 py-2.5">IP Address</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-outline-variant">
                    {(auditQ.data?.items ?? []).map((a) => (
                      <tr key={a.id} className="hover:bg-surface-container/50">
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">
                          {new Date(a.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-2.5 font-mono font-medium text-primary">{a.action}</td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">
                          {a.target_type} {a.target_id}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">{a.ip_addr || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {subTab === 'jobs' && (
        <Card
          title="Background Jobs & Cleanup Queue"
          subtitle="Durable async worker queue for permanent domain wipes, Trash expiry, and nightly retention"
          action={
            <Button variant="secondary" size="sm" onClick={() => void jobsQ.refetch()} disabled={jobsQ.isFetching}>
              <Activity className="h-3.5 w-3.5" /> Refresh
            </Button>
          }
          noPadding
        >
          {jobsQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={3} />
            </div>
          ) : (jobsQ.data?.items ?? []).length === 0 ? (
            <div className="p-4 text-xs text-on-surface-variant">No background cleanup jobs queued yet.</div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {(jobsQ.data?.items ?? []).map((job) => (
                <div key={job.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge
                        tone={
                          job.status === 'completed'
                            ? 'success'
                            : job.status === 'failed'
                              ? 'danger'
                              : job.status === 'running'
                                ? 'warn'
                                : 'info'
                        }
                      >
                        {job.status}
                      </Badge>
                      <span className="font-mono text-xs font-semibold text-on-surface">{job.job_type}</span>
                      <span className="font-mono text-xs text-primary">{job.target_label}</span>
                      <span className="font-mono text-[11px] text-on-surface-variant">({job.progress_pct}%)</span>
                    </div>
                    <p className="font-mono text-[11px] text-on-surface-variant">
                      {job.current_step} · {new Date(job.created_at).toLocaleString()}
                    </p>
                    {job.error_text && (
                      <p className="rounded bg-error-container px-2 py-1 font-mono text-[11px] text-on-error-container">
                        {job.error_text}
                      </p>
                    )}
                  </div>
                  {job.status === 'failed' && (
                    <Button variant="secondary" size="sm" onClick={() => retryJobMut.mutate(job.id)} disabled={retryJobMut.isPending}>
                      <RotateCcw className="h-3.5 w-3.5" /> Retry
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
