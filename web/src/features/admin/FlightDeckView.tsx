import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowRight,
  ArrowUpRight,
  BarChart3,
  CheckCircle2,
  Cpu,
  Globe,
  Mail,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  Shield,
  SlidersHorizontal,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { classifyQueuedItem } from '@/lib/mail'
import { buildRoutePath, navigateTo } from '@/lib/router'
import { formatPanelTimeOnly, formatRetrySchedule, resolvePanelTimeZone } from '@/lib/time'
import { AlertBanner, Badge, Button, Card, PageHeader, SkeletonRows, TabLink, buttonClasses } from '@/components/ui'
import { NavTab } from '@/navigation'

function Sparkline({ values, stroke }: { values: number[]; stroke: string }) {
  const pts = values.length >= 2 ? values : [0, 0, ...(values.length === 1 ? [values[0]] : [0])]
  const max = Math.max(1, ...pts)
  const w = 72
  const h = 28
  const coords = pts
    .map((v, i) => {
      const x = (i * w) / Math.max(1, pts.length - 1)
      const y = h - 4 - (v / max) * (h - 8)
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
  return (
    <svg width="56" height="28" viewBox="0 0 72 28" fill="none" aria-hidden="true" className="shrink-0">
      <polyline points={coords} stroke={stroke} strokeWidth="1.75" fill="none" />
    </svg>
  )
}

export function FlightDeckView({
  onNavigate,
  onInspectDomainDNS,
}: {
  onNavigate: (tab: NavTab) => void
  onInspectDomainDNS?: (domainID: string) => void
}) {
  const qc = useQueryClient()
  const [sseState, setSseState] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting')
  const [cliMsg, setCliMsg] = useState('')
  const [cliErr, setCliErr] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const ovQ = useQuery({
    queryKey: ['admin-overview'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/overview')),
    refetchInterval: 10_000,
  })
  const sysQ = useQuery({
    queryKey: ['admin-system'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/system')),
    refetchInterval: 10_000,
  })
  const jobsQ = useQuery({
    queryKey: ['admin-jobs'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/jobs', { params: { query: { limit: 15 } } })),
    refetchInterval: 10_000,
  })
  const quarantineQ = useQuery({
    queryKey: ['mail-quarantine', 'pending'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/quarantine', { params: { query: { status: 'pending' } } })),
    refetchInterval: 15_000,
  })
  const ledgerQ = useQuery({
    queryKey: ['mail-ledger', 'flight-deck'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/ledger', { params: { query: { limit: 8 } } })),
  })

  useEffect(() => {
    const es = new EventSource('/api/v1/mail/ledger/stream')
    es.onopen = () => setSseState('connected')
    es.onerror = () => setSseState('reconnecting')
    es.onmessage = () => {
      setSseState('connected')
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    }
    return () => es.close()
  }, [qc])

  const retryQueueMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/queue/{id}/retry', { params: { path: { id } } })),
    onSuccess: () => {
      setCliErr('')
      setCliMsg('Queued delivery retry triggered.')
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
      void qc.invalidateQueries({ queryKey: ['mail-queue'] })
    },
    onError: (e) => setCliErr((e as Error).message),
  })

  const releaseMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/quarantine/{id}/approve', { params: { path: { id } } })),
    onSuccess: () => {
      setCliErr('')
      setCliMsg('Quarantined message approved and released.')
      void qc.invalidateQueries({ queryKey: ['mail-quarantine'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setCliErr((e as Error).message),
  })

  const retryJobMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/admin/jobs/{id}/retry', { params: { path: { id } } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin-jobs'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setCliErr((e as Error).message),
  })

  const reloadMailMut = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST('/api/v1/admin/services/{service}/reload', { params: { path: { service: 'stalwart' } } })),
    onSuccess: () => {
      setCliErr('')
      setCliMsg('Mail service configuration reloaded cleanly.')
      void qc.invalidateQueries({ queryKey: ['admin-system'] })
    },
    onError: (e) => setCliErr((e as Error).message),
  })

  const syncDnsMut = useMutation({
    mutationFn: async (domainID: string) =>
      unwrap(await api.POST('/api/v1/mail/domains/{id}/dns/sync', { params: { path: { id: domainID } }, body: { verify: true } })),
    onSuccess: () => {
      setCliErr('')
      setCliMsg('Triggered live DNS re-verification.')
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setCliErr((e as Error).message),
  })

  const ov = ovQ.data
  const displayTz = resolvePanelTimeZone(authQ.data?.server_timezone, authQ.data?.user_timezone)
  const host = sysQ.data?.host
  const counts = ov?.counts
  const mail24h = ov?.mail_24h
  const sparkDelivered =
    (ov?.sparkline_accurate?.length ?? 0) > 0
      ? (ov?.sparkline_accurate ?? []).map((p) => p.confirmed_delivered + p.relayed_handoff)
      : (ov?.sparkline ?? []).map((p) => p.delivered)
  const sparkBlocked =
    (ov?.sparkline_accurate?.length ?? 0) > 0
      ? (ov?.sparkline_accurate ?? []).map((p) => p.blocked + p.failed)
      : (ov?.sparkline ?? []).map((p) => p.blocked)

  const failedJobs = (jobsQ.data?.items ?? []).filter((j) => j.status === 'failed').slice(0, 3)
  const queueSample = ov?.queue_sample ?? []
  const heldItems = (quarantineQ.data?.items ?? []).slice(0, 2)
  const failDNS = (ov?.failing_dns ?? []).slice(0, 4)

  const totalTriageCount = queueSample.length + failDNS.length + heldItems.length + failedJobs.length
  const needsOnboarding = ov !== undefined && (counts?.active_domains ?? 0) === 0

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        title="Overview"
        subtitle="Server health, mail deliverability, pending alerts, and quick access across your suite"
        meta={
          <Badge tone={sysQ.data?.agent_connected ? 'success' : 'warn'}>
            {ov?.panel_hostname || host?.hostname || 'Server'} · {sysQ.data?.agent_connected ? 'Online' : 'Agent Offline'}
          </Badge>
        }
        actions={
          <>
            <TabLink tab="analytics" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
              <BarChart3 className="h-3.5 w-3.5" /> Mail Analytics
            </TabLink>
            <TabLink tab="domains" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
              <Globe className="h-3.5 w-3.5" /> Domains Hub
            </TabLink>
            <TabLink tab="mailboxes" onNavigate={onNavigate} className={buttonClasses('primary', 'sm')}>
              <Plus className="h-3.5 w-3.5" /> New Mailbox
            </TabLink>
          </>
        }
      />

      {cliErr && <AlertBanner tone="danger" onDismiss={() => setCliErr('')}>{cliErr}</AlertBanner>}
      {cliMsg && <AlertBanner tone="success" onDismiss={() => setCliMsg('')}>{cliMsg}</AlertBanner>}

      {(ov?.open_alerts_count ?? 0) > 0 && (
        <AlertBanner
          tone={(ov?.critical_alerts_count ?? 0) > 0 ? 'danger' : 'warn'}
          title={`${ov?.open_alerts_count} Active Mail Anomaly Alert${(ov?.open_alerts_count ?? 0) > 1 ? 's' : ''}`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>
              {(ov?.active_alerts ?? [])
                .slice(0, 2)
                .map((a) => `${a.title}: ${a.summary}`)
                .join(' · ')}
            </span>
            <Button variant="secondary" size="sm" onClick={() => navigateTo('analytics', 'intelligence')}>
              <AlertTriangle className="h-3.5 w-3.5" /> Investigate Alerts
            </Button>
          </div>
        </AlertBanner>
      )}

      {/* Top Executive KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <TabLink
          tab="analytics"
          onNavigate={onNavigate}
          className="flex items-center justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4 text-left transition hover:border-outline hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-on-surface-variant">Confirmed Delivery (24h)</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="font-mono text-xl font-semibold tabular-nums text-on-success-container">
                {ov?.has_confirmed_data
                  ? `${ov.confirmed_delivery_pct.toFixed(1)}%`
                  : mail24h && mail24h.delivered_24h + mail24h.relayed_24h + mail24h.bounced_24h > 0
                    ? `${ov.deliverability_pct.toFixed(1)}%`
                    : '—'}
              </span>
              <span className="truncate font-mono text-xs text-on-surface-variant">
                {mail24h
                  ? `${mail24h.delivered_24h} confirmed${(ov?.relay_handoff_count ?? mail24h.relayed_24h) > 0 ? ` · ${ov?.relay_handoff_count ?? mail24h.relayed_24h} relayed` : ''}${(ov?.deferred_count_24h ?? mail24h.deferred_24h) > 0 ? ` · ${ov?.deferred_count_24h ?? mail24h.deferred_24h} retrying` : ''}`
                  : '0 delivered'}
              </span>
            </div>
          </div>
          <Sparkline values={sparkDelivered} stroke="#10B981" />
        </TabLink>

        <TabLink
          tab="queue"
          onNavigate={onNavigate}
          className="flex items-center justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4 text-left transition hover:border-outline hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-on-surface-variant">Queue &amp; Quarantine</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="font-mono text-xl font-semibold tabular-nums text-primary">{ov?.queue_count ?? 0}</span>
              <span className="font-mono text-xs text-on-warning-container">/ {counts?.quarantine_pending ?? 0} held</span>
            </div>
          </div>
          <Sparkline values={sparkBlocked} stroke="#FAC921" />
        </TabLink>

        <TabLink
          tab="ledger"
          onNavigate={onNavigate}
          className="flex items-center justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4 text-left transition hover:border-outline hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-on-surface-variant">Blocked (24h)</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="font-mono text-xl font-semibold tabular-nums text-on-error-container">
                {mail24h?.blocked_24h ?? 0}
              </span>
              <span className="truncate font-mono text-[11px] text-on-surface-variant">
                {mail24h ? `${mail24h.rule_blocked_24h} rules · ${mail24h.spam_blocked_24h} spam` : '0 rules · 0 spam'}
              </span>
            </div>
          </div>
          <Sparkline values={sparkBlocked} stroke="#E11D48" />
        </TabLink>

        <TabLink
          tab="system"
          onNavigate={onNavigate}
          className="flex items-center justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4 text-left transition hover:border-outline hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-on-surface-variant">Host Load &amp; Memory</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="font-mono text-xl font-semibold tabular-nums text-on-surface">
                {host ? host.load_avg_1.toFixed(2) : '—'}
              </span>
              <span className="font-mono text-xs text-on-surface-variant">
                {host ? `${(host.mem_used_mb / 1024).toFixed(1)}/${(host.mem_total_mb / 1024).toFixed(1)} GB` : 'offline'}
              </span>
            </div>
          </div>
          <div className="text-right font-mono text-[11px] text-on-surface-variant">
            <div className={sysQ.data?.agent_connected ? 'text-success font-semibold' : 'text-on-error-container font-semibold'}>
              {sysQ.data?.agent_connected ? 'Healthy' : 'Offline'}
            </div>
            <div>{host ? `${host.disk_used_gb}/${host.disk_total_gb} GB disk` : ''}</div>
          </div>
        </TabLink>
      </div>

      {/* First-Run Onboarding Checklist (shown cleanly on brand new servers) */}
      {needsOnboarding && (
        <Card
          title="Getting Started"
          subtitle="Complete these 3 steps to get your server ready for live domains, mail, and websites"
        >
          <div className="grid gap-3 md:grid-cols-3">
            {[
              {
                step: '01',
                title: 'Verify Server Identity',
                desc: 'Confirm hostname, SSL, and reverse DNS readiness in Settings.',
                btn: 'Server Settings',
                tab: 'settings' as NavTab,
              },
              {
                step: '02',
                title: 'Add Your First Domain',
                desc: 'Create a domain, publish DNS records, and optionally launch its site and inbox.',
                btn: 'Open Domains Hub',
                tab: 'domains' as NavTab,
              },
              {
                step: '03',
                title: 'Enable Backups',
                desc: 'Add a local or S3 backup destination for automated recovery snapshots.',
                btn: 'Configure Backups',
                tab: 'backups' as NavTab,
              },
            ].map((item) => (
              <div
                key={item.step}
                className="flex flex-col justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-lowest p-4"
              >
                <div>
                  <span className="font-mono text-[11px] font-semibold text-primary">STEP {item.step}</span>
                  <h3 className="mt-1 text-sm font-semibold text-on-surface">{item.title}</h3>
                  <p className="mt-1 text-xs text-on-surface-variant">{item.desc}</p>
                </div>
                <TabLink tab={item.tab} onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
                  {item.btn} <ArrowRight className="h-3.5 w-3.5" />
                </TabLink>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Main 12-Col Layout */}
      <div className="grid gap-6 xl:grid-cols-12 xl:items-start">
        {/* Left 8 Cols: Action Triage + Suite Modules */}
        <div className="space-y-6 xl:col-span-8">
          <Card
            title={`Needs Attention (${totalTriageCount})`}
            subtitle="Missing DNS records, deferred queue retries, held messages, or failed tasks"
            action={
              <Button variant="secondary" size="sm" onClick={() => void ovQ.refetch()} disabled={ovQ.isFetching}>
                <RefreshCw className={`h-3.5 w-3.5 ${ovQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
              </Button>
            }
            noPadding
          >
            {ovQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={2} />
              </div>
            ) : ovQ.isError ? (
              <div className="p-4">
                <AlertBanner tone="danger" title="Failed to load overview status">
                  {(ovQ.error as Error)?.message ?? 'Unable to query /api/v1/admin/overview'}
                </AlertBanner>
              </div>
            ) : totalTriageCount === 0 ? (
              <div className="flex items-center gap-3 px-5 py-4 text-xs text-on-success-container">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>Everything looks healthy — no deferred emails, missing DNS checks, held quarantine items, or failed tasks.</span>
              </div>
            ) : (
              <div className="divide-y divide-outline-variant">
                {queueSample.map((q) => {
                  const info = classifyQueuedItem(q.returnPath)
                  const rcpts = Object.keys(q.recipients ?? {}).join(', ') || '—'
                  return (
                    <div
                      key={q.id}
                      className="flex flex-col gap-2.5 px-4 py-3 hover:bg-surface-container/40 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                    >
                      <div className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
                        <Badge tone={info.badgeTone} className="shrink-0">
                          {info.badgeLabel}
                        </Badge>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-xs font-medium text-on-surface">
                            {info.headline} <span className="font-mono text-primary">{q.id}</span> from {q.returnPath || '<>'}
                          </div>
                          <div className="truncate font-mono text-[11px] text-on-surface-variant">
                            To: {rcpts} · {info.timeLabel}: {formatRetrySchedule(q.nextRetry, displayTz)}
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2 self-end whitespace-nowrap sm:self-center">
                        <Button variant="secondary" size="sm" onClick={() => retryQueueMut.mutate(q.id)} disabled={retryQueueMut.isPending}>
                          {info.kind === 'dmarc_report' || info.kind === 'tls_report' ? 'Send Now' : 'Retry Now'}
                        </Button>
                        <TabLink tab="queue" onNavigate={onNavigate} className="text-xs font-medium text-primary hover:underline">
                          Open Queue →
                        </TabLink>
                      </div>
                    </div>
                  )
                })}

                {failDNS.map((dns) => (
                  <div
                    key={`${dns.domain_id}-${dns.record_type}-${dns.record_name}`}
                    className="flex flex-col gap-2.5 px-4 py-3 hover:bg-surface-container/40 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
                      <Badge tone="warn" className="shrink-0">DNS</Badge>
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs font-medium text-on-surface">
                          {dns.record_type} record needs update on <span className="font-mono text-primary">{dns.domain_name}</span>
                        </div>
                        <div className="truncate font-mono text-[11px] text-on-surface-variant">
                          {dns.record_name} · Live value: {dns.actual || 'missing'}
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 self-end whitespace-nowrap sm:self-center">
                      <Button variant="secondary" size="sm" onClick={() => syncDnsMut.mutate(dns.domain_id)} disabled={syncDnsMut.isPending}>
                        Re-check
                      </Button>
                      <TabLink
                        tab="domains"
                        href={`${buildRoutePath('domains', 'active')}?domain=${encodeURIComponent(dns.domain_name)}`}
                        onNavigate={onNavigate}
                        onClick={(e) => {
                          if (onInspectDomainDNS && e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
                            e.preventDefault()
                            onInspectDomainDNS(dns.domain_id)
                          }
                        }}
                        className="text-xs font-medium text-primary hover:underline"
                      >
                        Fix DNS →
                      </TabLink>
                    </div>
                  </div>
                ))}

                {heldItems.map((item) => (
                  <div
                    key={item.id}
                    className="flex flex-col gap-2.5 px-4 py-3 hover:bg-surface-container/40 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
                      <Badge tone="warn" className="shrink-0">Held</Badge>
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs font-medium text-on-surface">{item.subject || '(no subject)'}</div>
                        <div className="truncate font-mono text-[11px] text-on-surface-variant">
                          {item.from_addr} → {(item.to_addrs ?? []).join(', ')}
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 self-end whitespace-nowrap sm:self-center">
                      <Button variant="secondary" size="sm" onClick={() => releaseMut.mutate(item.id)} disabled={releaseMut.isPending}>
                        Release
                      </Button>
                      <TabLink tab="quarantine" onNavigate={onNavigate} className="text-xs font-medium text-primary hover:underline">
                        Review →
                      </TabLink>
                    </div>
                  </div>
                ))}

                {failedJobs.map((job) => (
                  <div
                    key={job.id}
                    className="flex flex-col gap-2.5 px-4 py-3 hover:bg-surface-container/40 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
                      <Badge tone="danger" className="shrink-0">Task</Badge>
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs font-medium text-on-surface">
                          {job.job_type} failed on <span className="font-mono">{job.target_label}</span>
                        </div>
                        <div className="truncate font-mono text-[11px] text-on-error-container">{job.error_text || job.current_step}</div>
                      </div>
                    </div>
                    <div className="shrink-0 self-end whitespace-nowrap sm:self-center">
                      <Button variant="secondary" size="sm" onClick={() => retryJobMut.mutate(job.id)} disabled={retryJobMut.isPending}>
                        <RotateCcw className="h-3 w-3" /> Retry Task
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* All-in-One Suite Snapshot Grid */}
          <div className="space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-on-surface-variant">
              Control Suite Summary
            </h2>
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <Mail className="h-4 w-4 text-primary" /> Mail Engine
                  </span>
                  <Badge tone={sysQ.data?.stalwart_up ? 'success' : 'danger'}>
                    {sysQ.data?.stalwart_up ? 'Running' : 'Down'}
                  </Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  SMTP, IMAP, JMAP Webmail, and delivery telemetry across your domains.
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <button
                    type="button"
                    onClick={() => reloadMailMut.mutate()}
                    disabled={reloadMailMut.isPending}
                    className="text-on-surface-variant hover:text-primary disabled:opacity-50"
                  >
                    {reloadMailMut.isPending ? 'Reloading...' : 'Reload Config'}
                  </button>
                  <TabLink tab="system" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Health &amp; Logs →
                  </TabLink>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <Globe className="h-4 w-4 text-primary" /> Domains &amp; Mailboxes
                  </span>
                  <Badge tone="neutral">{counts?.total_mailboxes ?? 0} inboxes</Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  {counts?.active_domains ?? 0} active domains · {counts?.dns_checks_valid ?? 0}/{counts?.dns_checks_total ?? 0} DNS checks passing
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <TabLink tab="domains" onNavigate={onNavigate} className="text-on-surface-variant hover:text-on-surface">
                    DNS Hub
                  </TabLink>
                  <TabLink tab="mailboxes" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Manage Mailboxes →
                  </TabLink>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <Send className="h-4 w-4 text-primary" /> Relays &amp; Spam
                  </span>
                  <Badge tone={ov?.spam_enabled ? 'success' : 'neutral'}>
                    Spam {ov?.spam_enabled ? 'On' : 'Off'}
                  </Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  {counts?.active_relays ?? 0} outbound relay profile{(counts?.active_relays ?? 0) === 1 ? '' : 's'} ·{' '}
                  {mail24h?.spam_blocked_24h ?? 0} spam blocked (24h)
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <TabLink tab="relays" onNavigate={onNavigate} className="text-on-surface-variant hover:text-on-surface">
                    Relays
                  </TabLink>
                  <TabLink tab="spam" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Spam Settings →
                  </TabLink>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <SlidersHorizontal className="h-4 w-4 text-primary" /> Mail Rules
                  </span>
                  <Badge tone="neutral">{mail24h?.rule_blocked_24h ?? 0} blocked (24h)</Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  Ordered inbound &amp; outbound policies with quarantine holds and rule simulator.
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <TabLink tab="quarantine" onNavigate={onNavigate} className="text-on-surface-variant hover:text-on-surface">
                    Quarantine
                  </TabLink>
                  <TabLink tab="rules" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Configure Rules →
                  </TabLink>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <Cpu className="h-4 w-4 text-primary" /> Hosting &amp; Data
                  </span>
                  <Badge tone="neutral">{counts?.total_websites ?? 0} sites</Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  {counts?.total_databases ?? 0} databases · {counts?.total_sftp ?? 0} SFTP logins configured
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <TabLink tab="databases" onNavigate={onNavigate} className="text-on-surface-variant hover:text-on-surface">
                    Databases
                  </TabLink>
                  <TabLink tab="websites" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Websites &amp; SSL →
                  </TabLink>
                </div>
              </div>

              <div className="flex flex-col justify-between gap-3 rounded-xl border border-outline-variant bg-surface-container-low p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 text-xs font-semibold text-on-surface">
                    <Archive className="h-4 w-4 text-primary" /> Backups &amp; Security
                  </span>
                  <Badge tone="primary">{counts?.backup_targets_count ?? 0} targets</Badge>
                </div>
                <p className="text-xs text-on-surface-variant">
                  Scheduled snapshots, portable archives, firewall rules, and IP ban protection.
                </p>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2.5 text-xs">
                  <TabLink tab="firewall" onNavigate={onNavigate} className="text-on-surface-variant hover:text-on-surface">
                    Firewall
                  </TabLink>
                  <TabLink tab="backups" onNavigate={onNavigate} className="font-medium text-primary hover:underline">
                    Open Backups →
                  </TabLink>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right 4 Cols: Live Mail Feed + Common Shortcuts */}
        <div className="space-y-4 xl:col-span-4">
          <Card
            title="Live Mail Activity"
            subtitle={sseState === 'connected' ? 'Streaming live transactions' : 'Reconnecting live stream...'}
            action={
              <TabLink
                tab="ledger"
                onNavigate={onNavigate}
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                Full Log <ArrowUpRight className="h-3.5 w-3.5" />
              </TabLink>
            }
            noPadding
          >
            <div className="divide-y divide-outline-variant">
              {(ledgerQ.data?.items ?? []).length === 0 ? (
                <div className="p-6 text-center text-xs text-on-surface-variant">
                  No recent mail transactions yet. Incoming and outgoing email events will appear here automatically.
                </div>
              ) : (
                (ledgerQ.data?.items ?? []).map((ev) => {
                  const statusTone =
                    ev.final_status === 'accepted' || ev.final_status === 'delivered' || ev.final_status === 'released'
                      ? 'border-l-success'
                      : ev.final_status === 'quarantined' || ev.final_status === 'deferred'
                        ? 'border-l-warning'
                        : 'border-l-error'
                  return (
                    <TabLink
                      key={ev.id}
                      tab="ledger"
                      onNavigate={onNavigate}
                      className={`flex w-full flex-col gap-0.5 border-l-2 ${statusTone} px-4 py-2.5 text-left transition hover:bg-surface-container/40`}
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                        <span className="font-mono">
                          {ev.direction} · {ev.route_used || 'direct'}
                        </span>
                        <span className="font-mono">{formatPanelTimeOnly(ev.created_at, displayTz)}</span>
                      </div>
                      <div className="truncate font-mono text-xs text-on-surface">
                        {ev.from_addr} → {(ev.to_addrs ?? []).join(', ')}
                      </div>
                      {ev.reason && <div className="truncate text-[11px] text-on-surface-variant">{ev.reason}</div>}
                    </TabLink>
                  )
                })
              )}
            </div>
          </Card>

          <Card title="Quick Shortcuts">
            <div className="grid grid-cols-2 gap-2">
              <TabLink tab="rules" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
                <SlidersHorizontal className="h-3.5 w-3.5" /> Test Filter Rules
              </TabLink>
              <TabLink tab="migration" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
                <Activity className="h-3.5 w-3.5" /> Migrate Mail
              </TabLink>
              <TabLink tab="settings" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
                <Shield className="h-3.5 w-3.5" /> Server Settings
              </TabLink>
              <TabLink tab="backups" onNavigate={onNavigate} className={buttonClasses('secondary', 'sm')}>
                <Archive className="h-3.5 w-3.5" /> Backups
              </TabLink>
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
