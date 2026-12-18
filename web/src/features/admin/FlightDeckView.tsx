import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Plus,
  RefreshCw,
  RotateCcw,
  Terminal,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { AlertBanner, Badge, Button, SkeletonRows } from '@/components/ui'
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
      setCliMsg('Queued delivery retry dispatched to Stalwart.')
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

  const reloadStalwartMut = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST('/api/v1/admin/services/{service}/reload', { params: { path: { service: 'stalwart' } } })),
    onSuccess: () => {
      setCliErr('')
      setCliMsg('Reloaded stalwart-mail via manekpanel-agent.')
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
  const host = sysQ.data?.host
  const counts = ov?.counts
  const mail24h = ov?.mail_24h
  const sparkDelivered = (ov?.sparkline ?? []).map((p) => p.delivered)
  const sparkBlocked = (ov?.sparkline ?? []).map((p) => p.blocked)

  const failedJobs = (jobsQ.data?.items ?? []).filter((j) => j.status === 'failed').slice(0, 3)
  const queueSample = ov?.queue_sample ?? []
  const heldItems = (quarantineQ.data?.items ?? []).slice(0, 2)
  const failDNS = (ov?.failing_dns ?? []).slice(0, 3)

  const totalTriageCount = queueSample.length + failDNS.length + heldItems.length + failedJobs.length

  return (
    <div className="flex min-h-screen flex-col">
      {/* Top Hardware Telemetry Strip */}
      <header className="grid grid-cols-2 divide-x divide-y divide-outline-variant border-b border-outline-variant bg-surface-container-low lg:grid-cols-4 lg:divide-y-0">
        <div className="flex items-center justify-between gap-2 px-4 py-3.5">
          <div className="min-w-0">
            <div className="font-mono text-[11px] uppercase text-on-surface-variant">Deliverability (24H)</div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-lg font-semibold tabular-nums text-on-success-container">
                {mail24h && mail24h.total_24h > 0 ? `${ov.deliverability_pct.toFixed(1)}%` : '—'}
              </span>
              <span className="font-mono text-xs tabular-nums text-on-surface-variant whitespace-nowrap">
                {mail24h?.total_24h ?? 0} total
              </span>
            </div>
          </div>
          <Sparkline values={sparkDelivered} stroke="#10B981" />
        </div>

        <button
          type="button"
          onClick={() => onNavigate('queue')}
          className="flex items-center justify-between gap-2 px-4 py-3.5 text-left hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="font-mono text-[11px] uppercase text-on-surface-variant">Queue / Quarantine</div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-lg font-semibold tabular-nums text-primary">{ov?.queue_count ?? 0}</span>
              <span className="font-mono text-xs tabular-nums text-on-warning-container whitespace-nowrap">
                / {counts?.quarantine_pending ?? 0} held
              </span>
            </div>
          </div>
          <Sparkline values={sparkBlocked} stroke="#FAC921" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ledger')}
          className="flex items-center justify-between gap-2 px-4 py-3.5 text-left hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="font-mono text-[11px] uppercase text-on-surface-variant">Blocked &amp; Held (24H)</div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-lg font-semibold tabular-nums text-on-error-container">
                {mail24h?.blocked_24h ?? 0}
              </span>
              <span className="font-mono text-xs tabular-nums text-on-surface-variant whitespace-nowrap">
                {mail24h && mail24h.total_24h > 0
                  ? `${((mail24h.blocked_24h * 100) / mail24h.total_24h).toFixed(1)}% · ${mail24h.rule_blocked_24h} rules · ${mail24h.spam_blocked_24h} spam`
                  : '0.0%'}
              </span>
            </div>
          </div>
          <Sparkline values={sparkBlocked} stroke="#E11D48" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('system')}
          className="flex items-center justify-between gap-2 px-4 py-3.5 text-left hover:bg-surface-container"
        >
          <div className="min-w-0">
            <div className="font-mono text-[11px] uppercase text-on-surface-variant">Host Load · RAM</div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-lg font-semibold tabular-nums text-on-surface">
                {host ? host.load_avg_1.toFixed(2) : '—'}
              </span>
              <span className="font-mono text-xs tabular-nums text-on-surface-variant whitespace-nowrap">
                {host ? `${(host.mem_used_mb / 1024).toFixed(1)}/${(host.mem_total_mb / 1024).toFixed(1)} GB` : 'offline'}
              </span>
            </div>
          </div>
          <div className="text-right font-mono text-[11px]">
            <span className={sysQ.data?.agent_connected ? 'text-success' : 'text-on-error-container'}>
              {sysQ.data?.agent_connected ? 'AGENT UP' : 'AGENT DOWN'}
            </span>
            <div className="text-on-surface-variant">
              {host ? `${host.disk_used_gb}/${host.disk_total_gb}GB` : ''}
            </div>
          </div>
        </button>
      </header>

      {/* Main Grid */}
      <div className="grid flex-1 grid-cols-1 xl:grid-cols-12">
        {/* Left Column */}
        <div className="flex flex-col gap-5 border-b border-outline-variant p-6 xl:col-span-8 xl:border-r xl:border-b-0">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-xl font-semibold tracking-tight text-on-surface">Mail Overview</h1>
                <span className="rounded-sm border border-outline-variant bg-surface-container px-2 py-0.5 font-mono text-[11px] text-primary">
                  {ov?.panel_hostname || host?.hostname || 'ManekPanel'}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-on-surface-variant">
                Mail server health, pending issues, and quick fixes
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => onNavigate('mailboxes')}>
                <Plus className="h-3.5 w-3.5" /> New Mailbox
              </Button>
              <Button variant="secondary" size="sm" onClick={() => onNavigate('domains')}>
                Domains &amp; DNS
              </Button>
            </div>
          </div>

          {cliErr && <AlertBanner tone="danger">{cliErr}</AlertBanner>}
          {cliMsg && <AlertBanner tone="success">{cliMsg}</AlertBanner>}

          {/* Needs Attention */}
          <section className="flex flex-col rounded-sm border border-outline-variant bg-surface-container-low">
            <div className="flex items-center justify-between gap-2 border-b border-outline-variant bg-surface-container px-4 py-2.5">
              <div className="flex items-center gap-2">
                {totalTriageCount > 0 ? (
                  <AlertTriangle className="h-4 w-4 text-primary" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-success" />
                )}
                <h2 className="font-mono text-xs uppercase text-on-surface">
                  Needs Attention ({totalTriageCount})
                </h2>
              </div>
              <span className="font-mono text-[11px] text-on-surface-variant">Live server state</span>
            </div>

            {ovQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={2} />
              </div>
            ) : totalTriageCount === 0 ? (
              <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-4">
                <div className="flex items-center gap-2.5 text-xs text-on-success-container">
                  <CheckCircle2 className="h-4 w-4" />
                  <span>Everything is working normally — no deferred emails, held quarantine messages, or failed jobs.</span>
                </div>
                <Button variant="secondary" size="sm" onClick={() => void ovQ.refetch()}>
                  <RefreshCw className="h-3 w-3" /> Refresh
                </Button>
              </div>
            ) : (
              <div className="divide-y divide-outline-variant">
                {queueSample.map((q) => (
                  <div key={q.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 hover:bg-surface-container">
                    <div className="flex min-w-0 items-center gap-3">
                      <Badge tone="danger">QUEUE</Badge>
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-on-surface">
                          Queued message <span className="font-mono text-primary">{q.id}</span> from {q.returnPath || '<>'}
                        </div>
                        <div className="truncate font-mono text-[11px] text-on-surface-variant">
                          To: {Object.keys(q.recipients ?? {}).join(', ') || '—'} · Next retry: {q.nextRetry || 'pending'}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="secondary" size="sm" onClick={() => retryQueueMut.mutate(q.id)} disabled={retryQueueMut.isPending}>
                        Retry Queue
                      </Button>
                      <button type="button" onClick={() => onNavigate('queue')} className="font-mono text-[11px] text-on-surface-variant hover:text-on-surface">
                        Inspect →
                      </button>
                    </div>
                  </div>
                ))}

                {failDNS.map((dns) => (
                  <div
                    key={`${dns.domain_id}-${dns.record_type}-${dns.record_name}`}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 hover:bg-surface-container"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <Badge tone="warn">DNS</Badge>
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-on-surface">
                          {dns.record_type} mismatch on <span className="font-mono text-primary">{dns.domain_name}</span>
                        </div>
                        <div className="truncate font-mono text-[11px] text-on-surface-variant">
                          {dns.record_name} · Actual: {dns.actual || 'missing'}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="secondary" size="sm" onClick={() => syncDnsMut.mutate(dns.domain_id)} disabled={syncDnsMut.isPending}>
                        Verify DNS
                      </Button>
                      <button
                        type="button"
                        onClick={() => (onInspectDomainDNS ? onInspectDomainDNS(dns.domain_id) : onNavigate('domains'))}
                        className="font-mono text-[11px] text-on-surface-variant hover:text-on-surface"
                      >
                        DNS →
                      </button>
                    </div>
                  </div>
                ))}

                {heldItems.map((item) => (
                  <div key={item.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 hover:bg-surface-container">
                    <div className="flex min-w-0 items-center gap-3">
                      <Badge tone="warn">HELD</Badge>
                      <div className="min-w-0">
                        <div className="truncate text-xs font-medium text-on-surface">{item.subject || '(no subject)'}</div>
                        <div className="truncate font-mono text-[11px] text-on-surface-variant">
                          {item.from_addr} → {(item.to_addrs ?? []).join(', ')}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="secondary" size="sm" onClick={() => releaseMut.mutate(item.id)} disabled={releaseMut.isPending}>
                        Release
                      </Button>
                      <button type="button" onClick={() => onNavigate('quarantine')} className="font-mono text-[11px] text-on-surface-variant hover:text-on-surface">
                        Review →
                      </button>
                    </div>
                  </div>
                ))}

                {failedJobs.map((job) => (
                  <div key={job.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 hover:bg-surface-container">
                    <div className="flex min-w-0 items-center gap-3">
                      <Badge tone="danger">JOB</Badge>
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-on-surface">
                          {job.job_type} failed on <span className="font-mono">{job.target_label}</span>
                        </div>
                        <div className="truncate font-mono text-[11px] text-on-error-container">{job.error_text || job.current_step}</div>
                      </div>
                    </div>
                    <Button variant="secondary" size="sm" onClick={() => retryJobMut.mutate(job.id)} disabled={retryJobMut.isPending}>
                      <RotateCcw className="h-3 w-3" /> Retry Job
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Core Mail & Server Services */}
          <section className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <h2 className="font-mono text-xs uppercase text-on-surface-variant">Mail &amp; Server Services</h2>
              <span className={`font-mono text-xs ${sysQ.data?.stalwart_up ? 'text-success' : 'text-warning'}`}>
                {sysQ.data?.stalwart_up ? 'Stalwart & Agent Running' : 'Check Service Status'}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {/* Unit 1: Stalwart */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">stalwart-mail</span>
                  <Badge tone={sysQ.data?.stalwart_up ? 'success' : 'danger'}>
                    {sysQ.data?.stalwart_up ? 'UP' : 'DOWN'}
                  </Badge>
                </div>
                <div className="font-mono text-xs tabular-nums text-on-surface-variant">:25 :465 :587 :993 · JMAP</div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <button
                    type="button"
                    onClick={() => reloadStalwartMut.mutate()}
                    disabled={reloadStalwartMut.isPending}
                    className="font-mono text-xs text-on-surface-variant hover:text-primary disabled:opacity-50"
                  >
                    {reloadStalwartMut.isPending ? 'Reloading...' : 'Reload'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('system')}
                    className="font-mono text-xs text-on-surface-variant hover:text-on-surface"
                  >
                    Tail Logs →
                  </button>
                </div>
              </div>

              {/* Unit 2: Relays */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">outbound-relays</span>
                  <Badge tone={(counts?.active_relays ?? 0) > 0 ? 'success' : 'neutral'}>
                    {counts?.active_relays ?? 0} ACTIVE
                  </Badge>
                </div>
                <div className="font-mono text-xs text-on-surface-variant">Brevo / SES / Smarthost routing</div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <span className="font-mono text-[11px] text-on-surface-variant">Per-mailbox policy</span>
                  <button type="button" onClick={() => onNavigate('relays')} className="font-mono text-xs text-on-surface-variant hover:text-on-surface">
                    Relays →
                  </button>
                </div>
              </div>

              {/* Unit 3: Spam Engine */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">stalwart-spam</span>
                  <Badge tone={ov?.spam_enabled ? 'success' : 'warn'}>{ov?.spam_enabled ? 'ON' : 'OFF'}</Badge>
                </div>
                <div className="font-mono text-xs tabular-nums text-on-surface-variant">
                  {mail24h?.spam_blocked_24h ?? 0} spam / {mail24h?.total_24h ?? 0} msgs (24h)
                </div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <span className="font-mono text-[11px] text-on-surface-variant">
                    {ov?.spam_enabled ? 'Built-in scoring active' : 'Scoring disabled'}
                  </span>
                  <button type="button" onClick={() => onNavigate('spam')} className="font-mono text-xs text-primary hover:underline">
                    Thresholds →
                  </button>
                </div>
              </div>

              {/* Unit 4: Mailboxes */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">mailboxes</span>
                  <Badge tone="neutral">{counts?.total_mailboxes ?? 0} TOTAL</Badge>
                </div>
                <div className="font-mono text-xs tabular-nums text-on-surface-variant">
                  {counts?.active_domains ?? 0} active domains · {counts?.trashed_domains ?? 0} trashed
                </div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <button type="button" onClick={() => onNavigate('mailboxes')} className="font-mono text-xs text-on-surface-variant hover:text-primary">
                    + Mailbox
                  </button>
                  <button type="button" onClick={() => onNavigate('mailboxes')} className="font-mono text-xs text-on-surface-variant hover:text-on-surface">
                    Accounts →
                  </button>
                </div>
              </div>

              {/* Unit 5: DNS Checks */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">dns-records</span>
                  <Badge tone={failDNS.length > 0 ? 'warn' : 'success'}>
                    {counts?.dns_checks_valid ?? 0} / {counts?.dns_checks_total ?? 0}
                  </Badge>
                </div>
                <div className="font-mono text-xs text-on-surface-variant">
                  {failDNS.length > 0
                    ? `${failDNS.length} DNS ${failDNS.length === 1 ? 'issue' : 'issues'}`
                    : 'Core: MX · SPF · DKIM · DMARC'}
                </div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <span className="font-mono text-[11px] text-on-surface-variant">Cloudflare / Manual</span>
                  <button type="button" onClick={() => onNavigate('domains')} className="font-mono text-xs text-on-surface-variant hover:text-on-surface">
                    DNS Matrix →
                  </button>
                </div>
              </div>

              {/* Unit 6: Hosting & Backups */}
              <div className="flex flex-col justify-between gap-3 rounded-sm border border-outline-variant bg-surface-container-low p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] text-on-surface">hosting &amp; backups</span>
                  <Badge tone="primary">{counts?.backup_targets_count ?? 0} TARGETS</Badge>
                </div>
                <div className="font-mono text-xs tabular-nums text-on-surface-variant">
                  {counts?.total_websites ?? 0} sites · {counts?.total_databases ?? 0} DBs · {counts?.total_sftp ?? 0} SFTP
                </div>
                <div className="flex items-center justify-between border-t border-outline-variant pt-2">
                  <button type="button" onClick={() => onNavigate('websites')} className="font-mono text-xs text-on-surface-variant hover:text-primary">
                    Websites →
                  </button>
                  <button type="button" onClick={() => onNavigate('backups')} className="font-mono text-xs text-on-surface-variant hover:text-on-surface">
                    Backups →
                  </button>
                </div>
              </div>
            </div>
          </section>
        </div>

        {/* Docked Right Live Mail SSE & Safe Ops Rail */}
        <aside className="flex flex-col justify-between bg-surface-container-lowest xl:col-span-4">
          <div className="flex flex-col">
            <div className="flex items-center justify-between border-b border-outline-variant px-4 py-3">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    sseState === 'connected' ? 'bg-primary animate-pulse' : sseState === 'connecting' ? 'bg-warning' : 'bg-error'
                  }`}
                />
                <span className="font-mono text-xs uppercase text-on-surface">
                  Live Mail SSE ({sseState})
                </span>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('ledger')}
                className="inline-flex items-center gap-1 font-mono text-xs text-on-surface-variant hover:text-primary"
              >
                Full Ledger <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="flex flex-col gap-3 p-4 font-mono text-xs tabular-nums">
              {(ledgerQ.data?.items ?? []).length === 0 ? (
                <div className="rounded border border-dashed border-outline-variant p-4 text-center text-on-surface-variant">
                  No recent mail transactions yet. Live SMTP hook &amp; Brevo events stream here automatically.
                </div>
              ) : (
                (ledgerQ.data?.items ?? []).map((ev) => {
                  const borderColor =
                    ev.final_status === 'accepted' || ev.final_status === 'delivered' || ev.final_status === 'released'
                      ? 'border-success'
                      : ev.final_status === 'quarantined' || ev.final_status === 'deferred'
                        ? 'border-warning'
                        : 'border-error'
                  return (
                    <div key={ev.id} className={`flex flex-col gap-0.5 border-l-2 ${borderColor} pl-2.5`}>
                      <span className="text-[11px] text-on-surface-variant">
                        {new Date(ev.created_at).toLocaleTimeString()} · {ev.direction}/{ev.route_used || 'direct'} ·{' '}
                        {ev.final_status}
                      </span>
                      <span className="truncate text-on-surface">
                        {ev.from_addr} → {(ev.to_addrs ?? []).join(', ')}
                      </span>
                      {ev.reason && <span className="truncate text-[11px] text-on-surface-variant">{ev.reason}</span>}
                    </div>
                  )
                })
              )}
            </div>
          </div>

          {/* Quick Actions */}
          <div className="flex flex-col gap-2.5 border-t border-outline-variant bg-surface-container-low p-4">
            <div className="flex items-center justify-between font-mono text-[11px] text-on-surface-variant">
              <span className="inline-flex items-center gap-1.5">
                <Terminal className="h-3.5 w-3.5 text-primary" /> Quick Actions
              </span>
              <span className={sysQ.data?.agent_connected ? 'text-success' : 'text-error'}>
                {sysQ.data?.agent_connected ? 'Agent UP' : 'Offline'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <Button variant="secondary" size="sm" onClick={() => onNavigate('ops')}>
                <Terminal className="h-3.5 w-3.5 text-primary" /> Server Terminal
              </Button>
              <Button variant="secondary" size="sm" onClick={() => onNavigate('rules')}>
                Test Filter Rules <ArrowRight className="h-3 w-3" />
              </Button>
              <Button variant="secondary" size="sm" onClick={() => reloadStalwartMut.mutate()} disabled={reloadStalwartMut.isPending}>
                Reload Stalwart
              </Button>
              <Button variant="secondary" size="sm" onClick={() => onNavigate('system')}>
                Retention &amp; SSL
              </Button>
            </div>
          </div>
        </aside>
      </div>
    </div>
  )
}
