import { useEffect, useState } from 'react'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  MinusCircle,
  Radio,
  ScrollText,
  Search,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { formatPanelDateTime, formatPanelTimeOnly, resolvePanelTimeZone } from '@/lib/time'
import { AlertBanner, Badge, Button, Card, Drawer, EmptyState, PageHeader, Pagination, SkeletonRows } from '@/components/ui'
import type { NavTab } from '@/navigation'

const QUICK_STATUS_FILTERS: Array<{ value: string; label: string }> = [
  { value: '', label: 'All Messages' },
  { value: 'delivered', label: 'Delivered' },
  { value: 'relayed', label: 'Relayed (At Provider)' },
  { value: 'deferred', label: 'Retrying (Queue)' },
  { value: 'bounced', label: 'Bounced (Failed)' },
  { value: 'quarantined', label: 'Quarantined' },
  { value: 'blocked', label: 'Blocked' },
  { value: 'partial', label: 'Partial' },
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

  const [showServerMail, setShowServerMail] = useState(false)
  const [showMailboxMail, setShowMailboxMail] = useState(true)
  const [direction, setDirection] = useState('')
  const [status, setStatus] = useState('')
  const [inputQuery, setInputQuery] = useState(initialQuery ?? '')
  const [debouncedQuery, setDebouncedQuery] = useState(initialQuery ?? '')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [selectedID, setSelectedID] = useState<string | null>(initialSelectedID ?? null)
  const [sseState, setSseState] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting')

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
    const t = setTimeout(() => setDebouncedQuery(inputQuery.trim()), 280)
    return () => clearTimeout(t)
  }, [inputQuery])

  const effectiveDirections = (() => {
    if (!isGlobalAdmin) {
      return direction || undefined
    }
    const parts: string[] = []
    if (showServerMail) parts.push('system')
    if (showMailboxMail) {
      if (direction === 'inbound' || direction === 'outbound') parts.push(direction)
      else parts.push('inbound', 'outbound')
    }
    return parts.join(',') || 'system'
  })()

  useEffect(() => {
    setPage(1)
  }, [effectiveDirections, status, debouncedQuery, pageSize])

  const ledgerQ = useQuery({
    queryKey: ['mail-ledger', effectiveDirections, status, debouncedQuery, page, pageSize],
    placeholderData: keepPreviousData,
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/ledger', {
          params: {
            query: {
              direction: effectiveDirections,
              status: status || undefined,
              q: debouncedQuery || undefined,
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

  const toneFor = (st: string) => {
    if (st === 'delivered' || st === 'released') return 'success' as const
    if (st === 'relayed' || st === 'delivering') return 'info' as const
    if (st === 'quarantined' || st === 'deferred' || st === 'partial') return 'warn' as const
    if (st === 'blocked' || st === 'bounced' || st === 'spam_complaint' || st === 'discarded') return 'danger' as const
    return 'neutral' as const
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Track Delivery"
        subtitle="Live trace of delivered, relayed, deferred, blocked, and held messages"
        meta={
          <Badge tone={sseState === 'connected' ? 'success' : sseState === 'connecting' ? 'warn' : 'danger'}>
            <Radio className={`h-3 w-3 ${sseState === 'connected' ? 'animate-pulse' : ''}`} />
            {sseState === 'connected' ? 'Live' : sseState === 'connecting' ? 'Connecting...' : 'Reconnecting...'}
          </Badge>
        }
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={inputQuery}
                onChange={(e) => setInputQuery(e.target.value)}
                placeholder="Search sender, recipient, subject..."
                className="w-64 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            {isGlobalAdmin && (
              <div className="inline-flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    if (showServerMail && !showMailboxMail) return
                    setShowServerMail((v) => !v)
                  }}
                  aria-pressed={showServerMail}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                    showServerMail
                      ? 'border-primary bg-primary/15 text-primary'
                      : 'border-outline-variant bg-surface-container-low text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  {showServerMail && <CheckCircle2 className="h-3 w-3" />}
                  Server Mail
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (showMailboxMail && !showServerMail) return
                    setShowMailboxMail((v) => !v)
                  }}
                  aria-pressed={showMailboxMail}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                    showMailboxMail
                      ? 'border-primary bg-primary/15 text-primary'
                      : 'border-outline-variant bg-surface-container-low text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  {showMailboxMail && <CheckCircle2 className="h-3 w-3" />}
                  Mailbox Mail
                </button>
              </div>
            )}
            {(!isGlobalAdmin || showMailboxMail) && (
              <select
                aria-label="Filter direction"
                value={direction}
                onChange={(e) => setDirection(e.target.value)}
                className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                <option value="">All Directions</option>
                <option value="inbound">Incoming</option>
                <option value="outbound">Outgoing</option>
              </select>
            )}
          </>
        }
      />

      <div className="flex flex-wrap gap-1.5">
        {QUICK_STATUS_FILTERS.map((f) => (
          <button
            key={f.value}
            type="button"
            onClick={() => setStatus(f.value)}
            className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
              status === f.value
                ? 'border-primary bg-primary/15 text-primary'
                : 'border-outline-variant bg-surface-container-low text-on-surface-variant hover:text-on-surface'
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      <Card
        title={`Delivery Log (${ledgerQ.data?.total ?? (ledgerQ.data?.items ?? []).length})`}
        subtitle="Click any message row to inspect its step-by-step delivery timeline"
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
        ) : (ledgerQ.data?.items ?? []).length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={ScrollText}
              title="No mail transactions found"
              description="Every inbound and outbound email accepted, relayed, deferred, bounced, or blocked is logged here."
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                  <tr>
                    <th className="px-4 py-2.5">Time</th>
                    <th className="px-4 py-2.5">Direction / Verdict</th>
                    <th className="px-4 py-2.5">From → To</th>
                    <th className="px-4 py-2.5">Subject &amp; Live Reason</th>
                    <th className="px-4 py-2.5">Route</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {(ledgerQ.data?.items ?? []).map((row) => (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedID(row.id)}
                      className={`cursor-pointer transition ${
                        selectedID === row.id ? 'bg-surface-container' : 'hover:bg-surface-container/60'
                      }`}
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-on-surface-variant">
                        {formatPanelDateTime(row.created_at, displayTz)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <div className="flex items-center gap-1.5">
                          <Badge tone={row.direction === 'system' ? 'warn' : row.direction === 'inbound' ? 'info' : 'neutral'}>
                            {row.direction === 'system' ? 'server' : row.direction}
                          </Badge>
                          <Badge tone={toneFor(row.final_status)}>{row.final_status}</Badge>
                        </div>
                      </td>
                      <td className="max-w-xs truncate px-4 py-3 font-mono text-[11px] text-on-surface">
                        {row.from_addr} → {(row.to_addrs ?? []).join(', ')}
                      </td>
                      <td className="max-w-md px-4 py-3">
                        <div className="truncate font-medium text-on-surface">{row.subject || '(no subject)'}</div>
                        {row.reason && <div className="truncate font-mono text-[11px] text-on-surface-variant">{row.reason}</div>}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-primary">
                        {row.route_used || 'direct'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={page}
              pageSize={pageSize}
              total={ledgerQ.data?.total ?? (ledgerQ.data?.items ?? []).length}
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
              <div className="space-y-1.5 rounded border border-outline-variant bg-surface-container-low p-3.5 font-mono text-xs text-on-surface-variant">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-on-surface">
                    {eventsQ.data.entry.from_addr} → {(eventsQ.data.entry.to_addrs ?? []).join(', ')}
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
              </div>
            )}

            {/* Delivery Error Details */}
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

            {/* Visual Delivery Pipeline */}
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

            {/* Per-Recipient Breakdown */}
            {(eventsQ.data?.recipients ?? []).length > 0 && (
              <div>
                <h3 className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
                  Per-Recipient Outcomes ({eventsQ.data?.recipients?.length})
                </h3>
                <div className="space-y-2">
                  {(eventsQ.data?.recipients ?? []).map((r) => (
                    <div
                      key={r.id}
                      className="rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs space-y-1"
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

            {/* Collapsible Raw Telemetry Events */}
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
