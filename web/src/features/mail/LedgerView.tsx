import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Filter,
  MinusCircle,
  Radio,
  RotateCcw,
  RotateCw,
  ScrollText,
  Search,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { formatPanelDateTime, formatPanelShortDateTime, formatPanelTimeOnly, getShortTimeZoneLabel, resolvePanelTimeZone } from '@/lib/time'
import { AlertBanner, Badge, Button, Card, Drawer, EmptyState, PageHeader, Pagination, SkeletonRows } from '@/components/ui'
import type { NavTab } from '@/navigation'

type TrafficMode = 'mailbox_all' | 'mailbox_in' | 'mailbox_out' | 'server' | 'all'
type SummaryKey = 'all' | 'delivered' | 'relayed' | 'queued' | 'bounced' | 'blocked'

const STATUS_PILLS: Array<{ value: string; label: string; summaryKey: SummaryKey }> = [
  { value: '', label: 'All', summaryKey: 'all' },
  { value: 'delivered,released', label: 'Delivered', summaryKey: 'delivered' },
  { value: 'relayed', label: 'Relayed', summaryKey: 'relayed' },
  { value: 'deferred,queued,delivering,accepted', label: 'In Queue', summaryKey: 'queued' },
  { value: 'bounced,partial', label: 'Bounced', summaryKey: 'bounced' },
  {
    value: 'blocked,quarantined,discarded,rate_limited,rejected_quarantine,spam_complaint',
    label: 'Blocked / Held',
    summaryKey: 'blocked',
  },
]

const TIMEFRAME_OPTIONS: Array<{ value: string; label: string }> = [
  { value: '', label: 'All Time' },
  { value: '1', label: 'Last 1h' },
  { value: '24', label: 'Last 24h' },
  { value: '168', label: 'Last 7 Days' },
  { value: '720', label: 'Last 30 Days' },
]

function nodeIcon(status: string) {
  switch (status) {
    case 'ok':
      return <CheckCircle2 className="h-4 w-4 text-success" />
    case 'warn':
      return <AlertTriangle className="h-4 w-4 text-warning" />
    case 'error':
      return <XCircle className="h-4 w-4 text-on-error-container" />
    case 'skipped':
      return <MinusCircle className="h-4 w-4 text-on-surface-variant" />
    default:
      return <Clock className="h-4 w-4 text-primary" />
  }
}

function nodeRing(status: string) {
  switch (status) {
    case 'ok':
      return 'border-success/40 bg-success/10'
    case 'warn':
      return 'border-warning/40 bg-warning/10'
    case 'error':
      return 'border-error/40 bg-error-container/40'
    case 'skipped':
      return 'border-outline-variant bg-surface-container-low opacity-70'
    default:
      return 'border-primary/40 bg-primary/10'
  }
}

function actionTabLabel(tab?: string) {
  switch (tab) {
    case 'relays':
      return 'Open Outbound Relays'
    case 'domains':
      return 'Check Domains & DNS'
    case 'queue':
      return 'Open Mail Queue'
    default:
      return 'Inspect Settings'
  }
}

function directionLabel(dir: string) {
  if (dir === 'system') return 'Server'
  if (dir === 'inbound') return 'Incoming'
  if (dir === 'outbound') return 'Outgoing'
  return dir
}

export function LedgerView({
  initialSelectedID,
  onClearInitial,
  initialQuery,
  onClearInitialQuery,
  onNavigate,
}: {
  initialSelectedID?: string | null
  onClearInitial?: () => void
  initialQuery?: string | null
  onClearInitialQuery?: () => void
  onNavigate?: (tab: NavTab) => void
}) {
  const qc = useQueryClient()
  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isGlobalAdmin = authQ.data?.role === 'owner' || authQ.data?.role === 'admin'
  const displayTz = resolvePanelTimeZone(authQ.data?.server_timezone, authQ.data?.user_timezone)
  const shortTzLabel = useMemo(() => getShortTimeZoneLabel(displayTz), [displayTz])

  const [traffic, setTraffic] = useState<TrafficMode>('mailbox_all')
  const [domainFilter, setDomainFilter] = useState('')
  const [routeFilter, setRouteFilter] = useState('')
  const [sinceHours, setSinceHours] = useState('')
  const [status, setStatus] = useState('')
  const [inputQuery, setInputQuery] = useState(initialQuery ?? '')
  const [debouncedQuery, setDebouncedQuery] = useState(initialQuery ?? '')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const [selectedID, setSelectedID] = useState<string | null>(initialSelectedID ?? null)
  const [sseState, setSseState] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting')

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
  const relaysQ = useQuery({
    queryKey: ['admin-relays'],
    enabled: isGlobalAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays')),
  })

  useEffect(() => {
    if (initialSelectedID) {
      setSelectedID(initialSelectedID)
      onClearInitial?.()
    }
  }, [initialSelectedID, onClearInitial])

  useEffect(() => {
    if (initialQuery) {
      setInputQuery(initialQuery)
      setDebouncedQuery(initialQuery)
      onClearInitialQuery?.()
    }
  }, [initialQuery, onClearInitialQuery])

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(inputQuery.trim()), 260)
    return () => clearTimeout(t)
  }, [inputQuery])

  const effectiveDirections = useMemo(() => {
    if (!isGlobalAdmin) {
      if (traffic === 'mailbox_in') return 'inbound'
      if (traffic === 'mailbox_out') return 'outbound'
      return 'inbound,outbound'
    }
    switch (traffic) {
      case 'mailbox_in':
        return 'inbound'
      case 'mailbox_out':
        return 'outbound'
      case 'server':
        return 'system'
      case 'all':
        return ''
      default:
        return 'inbound,outbound'
    }
  }, [isGlobalAdmin, traffic])

  useEffect(() => {
    setPage(1)
  }, [effectiveDirections, domainFilter, routeFilter, sinceHours, status, debouncedQuery, pageSize])

  const ledgerQ = useQuery({
    queryKey: [
      'mail-ledger',
      effectiveDirections,
      domainFilter,
      routeFilter,
      sinceHours,
      status,
      debouncedQuery,
      page,
      pageSize,
    ],
    placeholderData: keepPreviousData,
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/ledger', {
          params: {
            query: {
              direction: effectiveDirections || undefined,
              status: status || undefined,
              q: debouncedQuery || undefined,
              domain: domainFilter || undefined,
              route: routeFilter || undefined,
              since_hours: sinceHours ? Number(sinceHours) : undefined,
              limit: pageSize,
              offset: (page - 1) * pageSize,
            },
          },
        }),
      ),
  })

  const eventsQ = useQuery({
    queryKey: ['mail-ledger-events', selectedID],
    enabled: Boolean(selectedID),
    queryFn: async () =>
      unwrap(await api.GET('/api/v1/mail/ledger/{id}/events', { params: { path: { id: selectedID! } } })),
    refetchInterval: (q) => {
      const st = q.state.data?.entry?.final_status
      if (st === 'accepted' || st === 'delivering' || st === 'queued' || st === 'deferred') {
        return 3000
      }
      if (st === 'relayed') {
        return 10000
      }
      return false
    },
  })

  useEffect(() => {
    const es = new EventSource('/api/v1/mail/ledger/stream')
    es.onopen = () => setSseState('connected')
    es.onerror = () => setSseState('reconnecting')
    es.onmessage = () => {
      setSseState('connected')
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      if (selectedID) {
        void qc.invalidateQueries({ queryKey: ['mail-ledger-events', selectedID] })
      }
    }
    return () => es.close()
  }, [qc, selectedID])

  const hasActiveFilters = Boolean(
    inputQuery.trim() ||
      domainFilter ||
      routeFilter ||
      sinceHours ||
      status ||
      traffic !== 'mailbox_all',
  )

  const resetAllFilters = () => {
    setTraffic('mailbox_all')
    setDomainFilter('')
    setRouteFilter('')
    setSinceHours('')
    setStatus('')
    setInputQuery('')
    setDebouncedQuery('')
    setPage(1)
  }

  const routeOptions = useMemo(() => {
    const opts = new Set<string>(['direct'])
    for (const r of relaysQ.data?.items ?? []) {
      if (r.name) opts.add(r.name)
      if (r.provider) opts.add(r.provider)
    }
    for (const row of ledgerQ.data?.items ?? []) {
      if (row.route_used) opts.add(row.route_used)
    }
    return Array.from(opts).sort((a, b) => (a === 'direct' ? -1 : b === 'direct' ? 1 : a.localeCompare(b)))
  }, [relaysQ.data?.items, ledgerQ.data?.items])

  const toneFor = (st: string) => {
    if (st === 'delivered' || st === 'released') return 'success' as const
    if (st === 'relayed' || st === 'delivering') return 'info' as const
    if (st === 'quarantined' || st === 'deferred' || st === 'partial' || st === 'queued' || st === 'accepted') {
      return 'warn' as const
    }
    if (
      st === 'blocked' ||
      st === 'bounced' ||
      st === 'spam_complaint' ||
      st === 'discarded' ||
      st === 'rate_limited' ||
      st === 'rejected_quarantine'
    ) {
      return 'danger' as const
    }
    return 'neutral' as const
  }

  const summary = ledgerQ.data?.summary
  const rows = ledgerQ.data?.items ?? []
  const total = ledgerQ.data?.total ?? rows.length

  return (
    <div className="space-y-4 p-6">
      <PageHeader
        title="Track Delivery"
        subtitle="Live transaction log of delivered, relayed, queued, bounced, and blocked messages"
        meta={
          <Badge tone={sseState === 'connected' ? 'success' : sseState === 'connecting' ? 'warn' : 'danger'}>
            <Radio className={`h-3 w-3 ${sseState === 'connected' ? 'animate-pulse' : ''}`} />
            {sseState === 'connected' ? 'Live' : sseState === 'connecting' ? 'Connecting...' : 'Reconnecting...'}
          </Badge>
        }
        actions={
          <Button
            size="sm"
            variant="secondary"
            disabled={ledgerQ.isFetching}
            onClick={() => void qc.invalidateQueries({ queryKey: ['mail-ledger'] })}
          >
            <RotateCw className={`h-3.5 w-3.5 ${ledgerQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </Button>
        }
      />

      {/* Unified Filter Strip */}
      <div className="space-y-3 rounded border border-outline-variant bg-surface-container-low p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
            <input
              value={inputQuery}
              onChange={(e) => setInputQuery(e.target.value)}
              placeholder="Search sender, recipient, subject, error, Queue ID, Message-ID..."
              aria-label="Search mail ledger"
              className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by domain"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 font-mono text-xs text-on-surface focus:border-primary focus:outline-none"
          >
            <option value="">All Domains</option>
            {(domainsQ.data?.items ?? []).map((d) => (
              <option key={d.id} value={d.name}>
                {d.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter traffic source and direction"
            value={traffic}
            onChange={(e) => setTraffic(e.target.value as TrafficMode)}
            className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
          >
            {isGlobalAdmin ? (
              <>
                <option value="mailbox_all">Mailbox · All</option>
                <option value="mailbox_in">Mailbox · Incoming</option>
                <option value="mailbox_out">Mailbox · Outgoing</option>
                <option value="server">Server Mail (System)</option>
                <option value="all">All Traffic</option>
              </>
            ) : (
              <>
                <option value="mailbox_all">All Directions</option>
                <option value="mailbox_in">Incoming</option>
                <option value="mailbox_out">Outgoing</option>
              </>
            )}
          </select>

          <select
            aria-label="Filter by route"
            value={routeFilter}
            onChange={(e) => setRouteFilter(e.target.value)}
            className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 font-mono text-xs text-on-surface focus:border-primary focus:outline-none"
          >
            <option value="">All Routes</option>
            {routeOptions.map((rt) => (
              <option key={rt} value={rt}>
                {rt === 'direct' ? 'direct (Server IP)' : rt}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter timeframe"
            value={sinceHours}
            onChange={(e) => setSinceHours(e.target.value)}
            className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
          >
            {TIMEFRAME_OPTIONS.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>

          {hasActiveFilters && (
            <Button size="sm" variant="ghost" onClick={resetAllFilters}>
              <RotateCcw className="h-3.5 w-3.5" /> Reset
            </Button>
          )}
        </div>

        {/* 1-Click Status Strip with Real Filtered Counts */}
        <div className="flex flex-wrap items-center gap-1.5 border-t border-outline-variant/60 pt-2.5">
          {STATUS_PILLS.map((pill) => {
            const count = summary ? summary[pill.summaryKey] : undefined
            const active = status === pill.value
            return (
              <button
                key={pill.label}
                type="button"
                onClick={() => setStatus(pill.value)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                  active
                    ? 'border-primary bg-primary/15 text-primary'
                    : 'border-outline-variant bg-surface-container-lowest text-on-surface-variant hover:text-on-surface'
                }`}
              >
                <span>{pill.label}</span>
                {count !== undefined && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                      active ? 'bg-primary/20 text-primary' : 'bg-surface-container text-on-surface-variant'
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            )
          })}
        </div>
      </div>

      <Card
        title={`Delivery Log (${total})`}
        subtitle="Click any row to inspect the step-by-step delivery timeline and diagnostics"
        noPadding
      >
        {ledgerQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={5} />
          </div>
        ) : ledgerQ.isError ? (
          <div className="p-4">
            <AlertBanner tone="danger">{(ledgerQ.error as Error).message}</AlertBanner>
          </div>
        ) : rows.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={ScrollText}
              title="No matching mail transactions"
              description={
                hasActiveFilters
                  ? 'Try clearing or widening your search, domain, route, or timeframe filters.'
                  : 'Every inbound and outbound email accepted, relayed, deferred, bounced, or blocked is logged here.'
              }
              action={
                hasActiveFilters ? (
                  <Button size="sm" variant="secondary" onClick={resetAllFilters}>
                    <RotateCcw className="h-3.5 w-3.5" /> Reset Filters
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                  <tr>
                    <th className="whitespace-nowrap px-4 py-2.5">Time ({shortTzLabel})</th>
                    <th className="px-4 py-2.5">From</th>
                    <th className="px-4 py-2.5">To</th>
                    <th className="px-4 py-2.5">Subject &amp; Reason</th>
                    <th className="px-4 py-2.5">Dir</th>
                    <th className="px-4 py-2.5">Route</th>
                    <th className="px-4 py-2.5 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {rows.map((row) => {
                    const rcpts = row.to_addrs ?? []
                    const primaryTo = rcpts[0] || '—'
                    const extraRcptCount = Math.max(0, rcpts.length - 1)
                    return (
                      <tr
                        key={row.id}
                        onClick={() => setSelectedID(row.id)}
                        className={`cursor-pointer transition ${
                          selectedID === row.id ? 'bg-surface-container' : 'hover:bg-surface-container/60'
                        }`}
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">
                          {formatPanelShortDateTime(row.created_at, displayTz)}
                        </td>
                        <td
                          className="max-w-[180px] truncate px-4 py-2.5 font-mono text-[11px] text-on-surface"
                          title={row.from_addr || '(bounce)'}
                        >
                          {row.from_addr || '(bounce)'}
                        </td>
                        <td
                          className="max-w-[200px] px-4 py-2.5 font-mono text-[11px] text-on-surface"
                          title={rcpts.join(', ')}
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="truncate">{primaryTo}</span>
                            {extraRcptCount > 0 && (
                              <span className="shrink-0 rounded bg-surface-container-high px-1.5 py-0.5 text-[10px] text-on-surface-variant">
                                +{extraRcptCount}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="max-w-sm px-4 py-2.5">
                          <div className="truncate font-medium text-on-surface">{row.subject || '(no subject)'}</div>
                          {row.reason && (
                            <div className="truncate font-mono text-[11px] text-on-surface-variant" title={row.reason}>
                              {row.reason}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5">
                          <Badge tone={row.direction === 'system' ? 'warn' : row.direction === 'inbound' ? 'info' : 'neutral'}>
                            {directionLabel(row.direction)}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-primary">
                          {row.route_used || 'direct'}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          <Badge tone={toneFor(row.final_status)}>{row.final_status}</Badge>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <Pagination
              page={page}
              pageSize={pageSize}
              total={total}
              onPageChange={setPage}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize)
                setPage(1)
              }}
              itemLabel="messages"
              disabled={ledgerQ.isFetching}
            />
          </>
        )}
      </Card>

      {/* Slide-Over Delivery Trace Drawer */}
      <Drawer
        open={Boolean(selectedID)}
        onClose={() => setSelectedID(null)}
        title="Delivery Trace"
        subtitle={eventsQ.data?.entry?.subject ? `Subject: ${eventsQ.data.entry.subject}` : 'Start-to-Finish Delivery Pipeline'}
        width="max-w-2xl"
      >
        {eventsQ.isLoading ? (
          <SkeletonRows count={5} />
        ) : eventsQ.isError ? (
          <AlertBanner tone="danger">{(eventsQ.error as Error).message}</AlertBanner>
        ) : (
          <div className="space-y-5">
            {eventsQ.data?.entry && (
              <div className="space-y-2 rounded border border-outline-variant bg-surface-container-low p-3.5 font-mono text-xs text-on-surface-variant">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-on-surface">
                    {eventsQ.data.entry.from_addr || '(bounce)'} → {(eventsQ.data.entry.to_addrs ?? []).join(', ')}
                  </span>
                  <Badge tone={toneFor(eventsQ.data.entry.final_status)}>{eventsQ.data.entry.final_status}</Badge>
                </div>
                <div className="text-[11px]">
                  <span className="text-on-surface">Route:</span> {eventsQ.data.entry.route_used || 'direct'} ·{' '}
                  <span className="text-on-surface">Queue ID:</span> {eventsQ.data.entry.stalwart_queue_id || '—'}
                </div>
                <div className="truncate text-[11px]">
                  <span className="text-on-surface">Message-ID:</span> {eventsQ.data.entry.message_id || '—'}
                </div>
                <div className="flex flex-wrap items-center gap-2 pt-1 font-sans">
                  {eventsQ.data.entry.from_addr && (
                    <button
                      type="button"
                      onClick={() => {
                        const from = eventsQ.data!.entry.from_addr
                        setInputQuery(from)
                        setDebouncedQuery(from)
                        if (eventsQ.data!.entry.direction === 'system') {
                          setTraffic('server')
                        }
                        setSelectedID(null)
                      }}
                      className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container-lowest px-2 py-0.5 text-[11px] font-medium text-on-surface hover:border-primary/60 hover:text-primary"
                    >
                      <Filter className="h-3 w-3" /> Filter by Sender
                    </button>
                  )}
                  {eventsQ.data.entry.domain_name && (
                    <button
                      type="button"
                      onClick={() => {
                        setDomainFilter(eventsQ.data!.entry.domain_name)
                        setSelectedID(null)
                      }}
                      className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container-lowest px-2 py-0.5 text-[11px] font-medium text-on-surface hover:border-primary/60 hover:text-primary"
                    >
                      <Filter className="h-3 w-3" /> Filter {eventsQ.data.entry.domain_name}
                    </button>
                  )}
                </div>
              </div>
            )}

            {eventsQ.data?.flowchart?.diagnosis && (
              <div className="rounded-lg border border-error/40 bg-error-container/25 p-4 text-xs">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-on-error-container" />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="font-semibold text-on-surface">What Went Wrong</div>
                    <p className="text-on-surface">{eventsQ.data.flowchart.diagnosis.summary}</p>
                    <p className="text-on-surface-variant">
                      <span className="font-semibold text-on-surface">Recommended Fix:</span>{' '}
                      {eventsQ.data.flowchart.diagnosis.action_hint}
                    </p>
                    {eventsQ.data.flowchart.diagnosis.action_tab && onNavigate && (
                      <div className="pt-1">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            const target = eventsQ.data!.flowchart!.diagnosis!.action_tab as NavTab
                            setSelectedID(null)
                            onNavigate(target)
                          }}
                        >
                          {actionTabLabel(eventsQ.data.flowchart.diagnosis.action_tab)}
                          <ArrowRight className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            <div>
              <h3 className="mb-3 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
                Delivery Pipeline (Start → Finish)
              </h3>
              <div className="space-y-0">
                {(eventsQ.data?.flowchart?.nodes ?? []).map((node, idx, arr) => (
                  <div key={node.key} className="relative flex gap-3 pb-4 last:pb-0">
                    {idx < arr.length - 1 && (
                      <div
                        className="absolute top-8 bottom-0 left-[15px] w-px bg-outline-variant"
                        aria-hidden="true"
                      />
                    )}
                    <div
                      className={`relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border ${nodeRing(node.status)}`}
                    >
                      {nodeIcon(node.status)}
                    </div>
                    <div className="min-w-0 flex-1 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-on-surface">
                          {idx + 1}. {node.title}
                        </span>
                        {node.timestamp && (
                          <span className="font-mono text-[10px] text-on-surface-variant">
                            {formatPanelTimeOnly(node.timestamp, displayTz)}
                          </span>
                        )}
                      </div>
                      <p className="mt-1 text-on-surface-variant">{node.subtitle}</p>
                      {node.detail && node.detail !== node.subtitle && (
                        <pre className="mt-2 max-h-28 overflow-auto whitespace-pre-wrap rounded border border-outline-variant bg-surface-container p-2 font-mono text-[11px] text-on-surface">
                          {node.detail}
                        </pre>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {(eventsQ.data?.recipients ?? []).length > 0 && (
              <div>
                <h3 className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
                  Per-Recipient Outcomes ({eventsQ.data?.recipients?.length})
                </h3>
                <div className="space-y-2">
                  {(eventsQ.data?.recipients ?? []).map((r) => (
                    <div
                      key={r.id}
                      className="space-y-1 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-medium text-on-surface">{r.recipient_email}</span>
                        <div className="flex items-center gap-1.5">
                          {r.smtp_code > 0 && <Badge tone="neutral">SMTP {r.smtp_code}</Badge>}
                          <Badge tone={toneFor(r.status)}>{r.status}</Badge>
                        </div>
                      </div>
                      {(r.mx_host || r.remote_ip || r.latency_ms > 0) && (
                        <div className="font-mono text-[11px] text-on-surface-variant">
                          {r.mx_host && <span>MX: {r.mx_host} </span>}
                          {r.remote_ip && <span>· IP: {r.remote_ip} </span>}
                          {r.latency_ms > 0 && <span>· {r.latency_ms}ms</span>}
                        </div>
                      )}
                      {r.diagnostic && <div className="font-mono text-[11px] text-on-surface-variant">{r.diagnostic}</div>}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <details className="rounded border border-outline-variant bg-surface-container-low p-3 text-xs">
              <summary className="cursor-pointer font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
                Raw Telemetry Events ({(eventsQ.data?.events ?? []).length})
              </summary>
              <div className="mt-3 space-y-2">
                {(eventsQ.data?.events ?? []).length === 0 ? (
                  <p className="text-xs text-on-surface-variant">No detailed stage events recorded yet.</p>
                ) : (
                  (eventsQ.data?.events ?? []).map((ev) => (
                    <div key={ev.id} className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-primary">{ev.stage}</span>
                        <Badge tone={toneFor(ev.status)}>{ev.status}</Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                        {formatPanelDateTime(ev.occurred_at, displayTz, { includeSeconds: true })}
                      </p>
                      {ev.detail_json != null &&
                      typeof ev.detail_json === 'object' &&
                      Object.keys(ev.detail_json as Record<string, unknown>).length > 0 ? (
                        <pre className="mt-2 max-h-36 overflow-auto rounded border border-outline-variant bg-surface-container p-2 font-mono text-[11px] text-on-surface">
                          {JSON.stringify(ev.detail_json, null, 2)}
                        </pre>
                      ) : null}
                    </div>
                  ))
                )}
              </div>
            </details>
          </div>
        )}
      </Drawer>
    </div>
  )
}
