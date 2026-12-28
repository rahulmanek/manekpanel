import { useEffect, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  RefreshCw,
  RotateCcw,
  Sliders,
  Terminal,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { usePagination } from '@/lib/usePagination'
import type { NavTab } from '@/navigation'
import { useViewSubTab } from '@/search'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  PageHeader,
  PageTabs,
  Pagination,
  SkeletonRows,
  TabLink,
  buttonClasses,
} from '@/components/ui'

export function SystemHealthView({ onNavigate }: { onNavigate?: (tab: NavTab) => void }) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<'services' | 'logs' | 'jobs'>('system', 'services')
  const [logService, setLogService] = useState('stalwart')
  const [pendingService, setPendingService] = useState<string | null>(null)
  const [svcErr, setSvcErr] = useState('')
  const [svcMsg, setSvcMsg] = useState('')

  const auditPg = usePagination(25)
  const jobsPg = usePagination(25)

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
    queryKey: ['admin-audit', auditPg.pageSize, auditPg.offset],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/audit', {
          params: { query: { limit: auditPg.pageSize, offset: auditPg.offset } },
        }),
      ),
    placeholderData: keepPreviousData,
  })

  const jobsQ = useQuery({
    queryKey: ['admin-jobs', jobsPg.pageSize, jobsPg.offset],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/jobs', {
          params: { query: { limit: jobsPg.pageSize, offset: jobsPg.offset } },
        }),
      ),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => {
      const hasActive = (q.state.data?.items ?? []).some((j) => j.status === 'pending' || j.status === 'running')
      return hasActive ? 3_000 : 15_000
    },
  })

  const auditItems = auditQ.data?.items ?? []
  const auditTotal = auditQ.data?.total ?? auditItems.length
  const jobItems = jobsQ.data?.items ?? []
  const jobsTotal = jobsQ.data?.total ?? jobItems.length

  useEffect(() => {
    if (auditQ.data) auditPg.clampToTotal(auditTotal)
  }, [auditQ.data, auditTotal, auditPg.clampToTotal])

  useEffect(() => {
    if (jobsQ.data) jobsPg.clampToTotal(jobsTotal)
  }, [jobsQ.data, jobsTotal, jobsPg.clampToTotal])

  const reloadMut = useMutation({
    mutationFn: async (service: string) => {
      setPendingService(service)
      return unwrap(await api.POST('/api/v1/admin/services/{service}/reload', { params: { path: { service } } }))
    },
    onSuccess: (_, service) => {
      setPendingService(null)
      setSvcErr('')
      setSvcMsg(`Reloaded ${service} cleanly.`)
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
        title="Server Health & Logs"
        subtitle="Live CPU, memory, and disk telemetry, service controls, logs, audit trail, and background jobs"
        tabs={
          <PageTabs<'services' | 'logs' | 'jobs'>
            value={subTab}
            onChange={setSubTab}
            tabs={[
              { id: 'services', label: 'Overview & Services' },
              { id: 'logs', label: 'Logs & Audit' },
              { id: 'jobs', label: `Background Jobs (${jobsTotal})` },
            ]}
          />
        }
        actions={
          onNavigate && (
            <TabLink tab="settings" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
              <Sliders className="h-3.5 w-3.5" /> Server Settings →
            </TabLink>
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
              <div className="font-mono text-[11px] uppercase text-on-surface-variant">Core Services</div>
              <div className="mt-2 flex flex-wrap gap-2">
                <Badge tone={sysQ.data?.agent_connected ? 'success' : 'danger'}>
                  Host Agent {sysQ.data?.agent_connected ? 'UP' : 'DOWN'}
                </Badge>
                <Badge tone={sysQ.data?.stalwart_up ? 'success' : 'warn'}>
                  Mail Engine {sysQ.data?.stalwart_up ? 'UP' : 'DOWN'}
                </Badge>
              </div>
            </Card>
          </div>

          {svcErr && <AlertBanner tone="danger">{svcErr}</AlertBanner>}
          {svcMsg && <AlertBanner tone="success">{svcMsg}</AlertBanner>}

          <Card
            title="Service Controls"
            subtitle="Safely reload running server services without interrupting active sessions"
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
            title="Live Service Logs"
            action={
              <>
                <select
                  value={logService}
                  onChange={(e) => setLogService(e.target.value)}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs font-mono text-on-surface focus:border-primary focus:outline-none"
                >
                  <option value="stalwart">Mail Engine</option>
                  <option value="manekpanel-api">Panel API</option>
                  <option value="manekpanel-agent">Host Agent</option>
                  <option value="manekpanel-sftp">SFTP Server</option>
                  <option value="nginx">Web Server (Nginx)</option>
                  <option value="postgresql">PostgreSQL</option>
                  <option value="mariadb">MariaDB</option>
                  <option value="fail2ban">Fail2ban</option>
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

          <Card
            title={`Audit Trail (${auditTotal})`}
            action={
              <Button variant="secondary" size="sm" onClick={() => void auditQ.refetch()} disabled={auditQ.isFetching}>
                <RefreshCw className={`h-3.5 w-3.5 ${auditQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
              </Button>
            }
            noPadding
          >
            {auditQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={4} />
              </div>
            ) : auditItems.length === 0 ? (
              <div className="p-4 text-xs text-on-surface-variant">No audit events recorded yet.</div>
            ) : (
              <>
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
                      {auditItems.map((a) => (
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
                <Pagination
                  page={auditPg.page}
                  pageSize={auditPg.pageSize}
                  total={auditTotal}
                  onPageChange={auditPg.setPage}
                  onPageSizeChange={auditPg.setPageSize}
                  itemLabel="audit events"
                  disabled={auditQ.isFetching}
                />
              </>
            )}
          </Card>
        </div>
      )}

      {subTab === 'jobs' && (
        <Card
          title={`Background Jobs & Cleanup Queue (${jobsTotal})`}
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
          ) : jobItems.length === 0 ? (
            <div className="p-4 text-xs text-on-surface-variant">No background cleanup jobs queued yet.</div>
          ) : (
            <>
              <div className="divide-y divide-outline-variant">
                {jobItems.map((job) => (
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
              <Pagination
                page={jobsPg.page}
                pageSize={jobsPg.pageSize}
                total={jobsTotal}
                onPageChange={jobsPg.setPage}
                onPageSizeChange={jobsPg.setPageSize}
                itemLabel="jobs"
                disabled={jobsQ.isFetching}
              />
            </>
          )}
        </Card>
      )}
    </div>
  )
}
