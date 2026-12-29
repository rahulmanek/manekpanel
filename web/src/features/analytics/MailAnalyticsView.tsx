import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  Info,
  RefreshCw,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { NavTab } from '@/navigation'
import { useViewSubTab } from '@/search'
import { resolvePanelTimeZone } from '@/lib/time'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  PageHeader,
  PageTabs,
  Select,
  SkeletonRows,
} from '@/components/ui'
import {
  LatencyHistogramBar,
  OutcomeFunnelBar,
  TimeSeriesStackedChart,
  fmtBytes,
  fmtCompact,
  fmtDurationMs,
} from './AnalyticsCharts'
import {
  type AnalyticsCommonQuery,
  DomainsAndMailboxesTab,
  InfrastructureHistoryTab,
  IntelligenceAndReportsTab,
  ProvidersAndSmtpTab,
  SecurityAndAuthTab,
} from './AnalyticsSubViews'

export type AnalyticsSubTabId =
  | 'traffic'
  | 'domains'
  | 'providers'
  | 'security'
  | 'infrastructure'
  | 'intelligence'

type RangePreset = '24h' | '7d' | '30d' | '90d' | '12m' | 'custom'

export interface AnalyticsViewProps {
  userRole: string
  panelTimezone?: string
  userTimezone?: string
  onNavigate?: (tab: NavTab, subTab?: string) => void
  onDrillToLedger?: (opts: { domain?: string; status?: string; search?: string }) => void
}

function computeWindowForPreset(preset: RangePreset, customFrom: string, customTo: string) {
  const now = new Date()
  const to = preset === 'custom' && customTo ? new Date(customTo) : now
  const safeTo = Number.isNaN(to.getTime()) ? now : to

  let hours = 7 * 24
  switch (preset) {
    case '24h':
      hours = 24
      break
    case '7d':
      hours = 7 * 24
      break
    case '30d':
      hours = 30 * 24
      break
    case '90d':
      hours = 90 * 24
      break
    case '12m':
      hours = 365 * 24
      break
    case 'custom': {
      const cf = customFrom ? new Date(customFrom) : new Date(safeTo.getTime() - 7 * 86400_000)
      const safeFrom = Number.isNaN(cf.getTime()) ? new Date(safeTo.getTime() - 7 * 86400_000) : cf
      if (safeFrom.getTime() > safeTo.getTime()) {
        return {
          fromISO: safeTo.toISOString(),
          toISO: safeFrom.toISOString(),
        }
      }
      if (safeFrom.getTime() === safeTo.getTime()) {
        return {
          fromISO: safeFrom.toISOString(),
          toISO: new Date(safeTo.getTime() + 86400_000 - 1000).toISOString(),
        }
      }
      return {
        fromISO: safeFrom.toISOString(),
        toISO: safeTo.toISOString(),
      }
    }
  }
  const from = new Date(safeTo.getTime() - hours * 3600_000)
  return { fromISO: from.toISOString(), toISO: safeTo.toISOString() }
}

function toLocalDateInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

export function MailAnalyticsView({
  userRole,
  panelTimezone,
  userTimezone,
  onNavigate,
  onDrillToLedger,
}: AnalyticsViewProps) {
  const roleLower = userRole.toLowerCase()
  const isGlobalAdmin = roleLower === 'owner' || roleLower === 'admin'
  const canWrite = roleLower !== 'readonly'
  const displayTz = resolvePanelTimeZone(panelTimezone, userTimezone)

  const [subTab, setSubTab] = useViewSubTab<AnalyticsSubTabId>('analytics', 'traffic')
  const [preset, setPreset] = useState<RangePreset>('7d')
  const [customFrom, setCustomFrom] = useState(() => toLocalDateInput(new Date(Date.now() - 7 * 86400_000)))
  const [customTo, setCustomTo] = useState(() => toLocalDateInput(new Date()))
  const [domain, setDomain] = useState('')
  const [direction, setDirection] = useState('')
  const [route, setRoute] = useState('')
  const [compare, setCompare] = useState(true)
  const [chartMode, setChartMode] = useState<'outcomes' | 'direction'>('outcomes')
  const [showCoverage, setShowCoverage] = useState(false)

  const { fromISO, toISO } = useMemo(
    () =>
      computeWindowForPreset(
        preset,
        customFrom ? `${customFrom}T00:00:00` : '',
        customTo ? `${customTo}T23:59:59` : '',
      ),
    [preset, customFrom, customTo],
  )

  const overviewQ = useQuery({
    queryKey: ['analytics-overview', fromISO, toISO, displayTz, domain, direction, route, compare],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/overview', {
          params: {
            query: {
              from: fromISO,
              to: toISO,
              tz: displayTz,
              domain: domain || undefined,
              direction: direction || undefined,
              route: route || undefined,
              compare,
            },
          },
        }),
      ),
  })

  const tsQ = useQuery({
    queryKey: ['analytics-timeseries', fromISO, toISO, displayTz, domain, direction, route, compare],
    enabled: subTab === 'traffic',
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/timeseries', {
          params: {
            query: {
              from: fromISO,
              to: toISO,
              tz: displayTz,
              domain: domain || undefined,
              direction: direction || undefined,
              route: route || undefined,
              compare,
            },
          },
        }),
      ),
  })

  const ov = overviewQ.data
  const sum = ov?.summary
  const rates = ov?.rates
  const lat = ov?.latency
  const cov = ov?.data_coverage
  const deltas = ov?.deltas

  const tabs = useMemo(() => {
    const items: Array<{ id: AnalyticsSubTabId; label: string }> = [
      { id: 'traffic', label: 'Traffic & Deliverability' },
      { id: 'domains', label: 'Domains & Mailboxes' },
      { id: 'providers', label: 'Providers, MX & SMTP' },
      { id: 'security', label: 'Security & Auth' },
    ]
    if (isGlobalAdmin) {
      items.push({ id: 'infrastructure', label: 'Infrastructure' })
    }
    items.push({
      id: 'intelligence',
      label:
        (ov?.open_alerts_count ?? 0) > 0
          ? `Intelligence & Reports (${ov?.open_alerts_count})`
          : 'Intelligence & Reports',
    })
    return items
  }, [isGlobalAdmin, ov?.open_alerts_count])

  const commonQuery: AnalyticsCommonQuery = {
    from: fromISO,
    to: toISO,
    tz: displayTz,
    domain,
    direction,
    route,
    userRole,
    canWrite,
    isGlobalAdmin,
    onNavigate,
    onSelectDomain: setDomain,
    onDrillToLedger,
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Mail Analytics & Intelligence"
        subtitle={`Historical deliverability, provider health, security posture, and proactive diagnostics (${displayTz})`}
        tabs={<PageTabs tabs={tabs} value={subTab} onChange={(next) => setSubTab(next as AnalyticsSubTabId)} />}
        actions={
          <div className="flex items-center gap-2">
            {(ov?.open_alerts_count ?? 0) > 0 && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setSubTab('intelligence')}
                className="border-warning/60 text-warning"
              >
                <AlertTriangle className="h-3.5 w-3.5" />
                {ov?.open_alerts_count} Alert{(ov?.open_alerts_count ?? 0) > 1 ? 's' : ''}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void overviewQ.refetch()
                void tsQ.refetch()
              }}
              disabled={overviewQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${overviewQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
          </div>
        }
      />

      {/* Global Sticky Filter & Telemetry Coverage Bar */}
      <Card noPadding className="p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Date window presets */}
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Time window presets">
            {(['24h', '7d', '30d', '90d', '12m'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setPreset(p)}
                className={`rounded px-2.5 py-1 font-mono text-xs uppercase transition-colors ${
                  preset === p
                    ? 'bg-primary font-semibold text-on-primary'
                    : 'bg-surface-container-high text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {p}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setPreset('custom')}
              className={`rounded px-2.5 py-1 font-mono text-xs uppercase transition-colors ${
                preset === 'custom'
                  ? 'bg-primary font-semibold text-on-primary'
                  : 'bg-surface-container-high text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Custom
            </button>

            {preset === 'custom' && (
              <div className="ml-1 flex items-center gap-1.5">
                <input
                  type="date"
                  aria-label="From date"
                  value={customFrom}
                  onChange={(e) => setCustomFrom(e.target.value)}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-xs text-on-surface"
                />
                <span className="text-xs text-on-surface-variant">→</span>
                <input
                  type="date"
                  aria-label="To date"
                  value={customTo}
                  onChange={(e) => setCustomTo(e.target.value)}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-xs text-on-surface"
                />
              </div>
            )}
          </div>

          {/* Scope, Direction, Route & Compare controls */}
          <div className="flex flex-wrap items-center gap-2">
            <Select
              aria-label="Scope domain"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              className="w-44"
            >
              <option value="">{isGlobalAdmin ? 'All Server Domains' : 'All My Domains'}</option>
              {(ov?.scope?.domains ?? []).map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name}
                </option>
              ))}
            </Select>

            <Select
              aria-label="Traffic direction"
              value={direction}
              onChange={(e) => setDirection(e.target.value)}
              className="w-36"
            >
              <option value="">All Traffic</option>
              <option value="inbound">Inbound</option>
              <option value="outbound">Outbound (Ext)</option>
              <option value="internal">Internal</option>
              <option value="system">System</option>
            </Select>

            <Select
              aria-label="Delivery route"
              value={route}
              onChange={(e) => setRoute(e.target.value)}
              className="w-32"
            >
              <option value="">All Routes</option>
              <option value="direct">Direct MX</option>
            </Select>

            <label className="flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface">
              <input
                type="checkbox"
                checked={compare}
                onChange={(e) => setCompare(e.target.checked)}
              />
              Compare
            </label>

            <button
              type="button"
              onClick={() => setShowCoverage((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 font-mono text-[11px] text-on-surface-variant hover:border-primary hover:text-on-surface"
              title="Inspect telemetry coverage and rollup freshness"
            >
              <Info className="h-3.5 w-3.5 text-primary" />
              Data Quality
            </button>
          </div>
        </div>

        {/* Expandable Data Quality & Telemetry Coverage Disclosure */}
        {showCoverage && cov && (
          <div className="mt-3 rounded border border-outline-variant/80 bg-surface-container-lowest p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 font-mono text-[11px] uppercase text-on-surface-variant">
              <span>Telemetry Coverage & Freshness Diagnostics</span>
              <span>
                Last Reconcile:{' '}
                <strong className="text-on-surface">
                  {cov.last_reconcile_at ? new Date(cov.last_reconcile_at).toLocaleString() : 'Pending'}
                </strong>{' '}
                · Dirty Queue: {cov.pending_dirty_hours}h
              </span>
            </div>
            <div className="grid gap-3 sm:grid-cols-4">
              <div>
                <div className="text-on-surface-variant">Raw Ledger Rows in Range</div>
                <div className="font-mono font-semibold text-on-surface">{cov.raw_ledger_messages.toLocaleString()}</div>
              </div>
              <div>
                <div className="text-on-surface-variant">Unconfirmed Relay Handoffs</div>
                <div className="font-mono font-semibold text-primary">{cov.relay_unconfirmed_count.toLocaleString()}</div>
              </div>
              <div>
                <div className="text-on-surface-variant">Pending / In-Flight</div>
                <div className="font-mono font-semibold text-warning">{cov.pending_unresolved_count.toLocaleString()}</div>
              </div>
              <div>
                <div className="text-on-surface-variant">Auth Header Telemetry</div>
                <div className="font-mono font-semibold text-on-surface">{cov.auth_coverage_pct.toFixed(1)}%</div>
              </div>
            </div>
            {(cov.notes ?? []).length > 0 && (
              <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-on-surface-variant">
                {(cov.notes ?? []).map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </Card>

      {overviewQ.isError && (
        <AlertBanner tone="danger" title="Failed to load analytics overview">
          {(overviewQ.error as Error)?.message ?? 'Unexpected API error'}
        </AlertBanner>
      )}

      {/* TAB 1: TRAFFIC & DELIVERABILITY OVERVIEW */}
      {subTab === 'traffic' && (
        <div className="space-y-5">
          {/* Primary 4 Executive KPI Cards — Uncluttered, Exact Denominators */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card noPadding className="p-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase text-on-surface-variant">
                  Confirmed Delivery (Resolved)
                </span>
                <DeltaBadge delta={deltas?.confirmed_delivered} />
              </div>
              <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-success">
                {rates?.has_delivery_data ? `${(rates.confirmed_delivery_pct ?? 0).toFixed(1)}%` : '—'}
              </div>
              <div className="mt-1 text-xs text-on-surface-variant">
                {rates?.has_delivery_data
                  ? `${sum?.confirmed_delivered ?? 0} of ${rates.confirmed_denominator} resolved (${sum?.bounced_hard ?? 0} hard bounced)`
                  : 'No finalized direct/webhook deliveries yet'}
              </div>
              {(sum?.relayed_handoff ?? 0) > 0 && (
                <div className="mt-1.5 inline-flex items-center gap-1 rounded bg-primary/10 px-2 py-0.5 font-mono text-[10px] text-primary">
                  +{sum?.relayed_handoff} relayed (awaiting webhook) · {(rates?.accepted_or_relayed_pct ?? 0).toFixed(1)}% accepted+relayed
                </div>
              )}
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase text-on-surface-variant">
                  Message & Recipient Volume
                </span>
                <DeltaBadge delta={deltas?.messages} />
              </div>
              <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-on-surface">
                {fmtCompact(sum?.messages_total ?? 0)}
                <span className="ml-2 text-xs font-normal text-on-surface-variant">
                  ({fmtCompact(sum?.unique_recipients ?? 0)} rcpts)
                </span>
              </div>
              <div className="mt-1 text-xs text-on-surface-variant">
                {sum?.inbound_messages ?? 0} in · {sum?.outbound_messages ?? 0} ext out · {sum?.internal_messages ?? 0} internal
              </div>
              <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
                Payload volume: {fmtBytes(sum?.total_size_bytes ?? 0)}
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase text-on-surface-variant">
                  Terminal Bounces / Deferrals
                </span>
                <DeltaBadge delta={deltas?.bounced} invertGood />
              </div>
              <div className="mt-1.5 flex items-baseline gap-3 font-mono text-2xl font-bold tabular-nums">
                <span className="text-error">{sum?.bounced_hard ?? 0}</span>
                <span className="text-sm text-on-surface-variant">/</span>
                <span className="text-warning">{sum?.deferred_active ?? 0}</span>
              </div>
              <div className="mt-1 text-xs text-on-surface-variant">
                {rates?.has_accepted_handoff_data
                  ? `Hard Bounce ${rates.hard_bounce_rate_pct.toFixed(1)}% · Retrying Deferrals ${rates.deferral_rate_pct.toFixed(1)}%`
                  : 'Zero delivery failures'}
              </div>
              <div className="mt-1 text-[11px] text-on-surface-variant">
                Filtered: {(sum?.blocked_policy ?? 0) + (sum?.blocked_spam ?? 0)} blocked · Pending: {rates?.pending_count ?? 0}
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase text-on-surface-variant">
                  Delivery Latency (p50 / p95)
                </span>
                <Badge tone={!lat || lat.source === 'none' || (lat.p95_bounded && lat.p99_bounded) ? 'neutral' : 'warn'}>
                  {lat?.source === 'exact'
                    ? 'Exact'
                    : lat && (!lat.p95_bounded || !lat.p99_bounded)
                      ? 'Open-Ended >=5m'
                      : 'Bucket Est.'}
                </Badge>
              </div>
              <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-on-surface">
                {lat && lat.source !== 'none'
                  ? `${!lat.p50_bounded ? '>= ' : ''}${fmtDurationMs(lat.p50_ms, true)}`
                  : '—'}
                {lat && lat.source !== 'none' && (
                  <span className="ml-2 text-sm font-normal text-primary">
                    p95 {!lat.p95_bounded ? '>= ' : ''}{fmtDurationMs(lat.p95_ms, true)}
                  </span>
                )}
              </div>
              <div className="mt-1 text-xs text-on-surface-variant">
                {lat && lat.source !== 'none'
                  ? `p99: ${!lat.p99_bounded ? '>= ' : ''}${fmtDurationMs(lat.p99_ms, true)} · ${lat.sample_count.toLocaleString()} timed`
                  : 'No completed delivery timings in range'}
              </div>
              {lat?.censored_note ? (
                <div className="mt-1 font-mono text-[10px] text-warning">{lat.censored_note}</div>
              ) : (
                <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
                  First-attempt OK (resolved): {rates?.has_delivery_data ? `${rates.first_attempt_success_pct.toFixed(1)}%` : '—'}
                </div>
              )}
            </Card>
          </div>

          {/* Primary Interactive Time-Series Chart */}
          <Card
            title="Traffic & Delivery Outcomes Timeline"
            subtitle={
              tsQ.data
                ? `${tsQ.data.granularity.toUpperCase()} buckets in ${tsQ.data.timezone}`
                : 'Loading historical buckets...'
            }
            action={
              <div className="flex items-center gap-1 rounded border border-outline-variant p-0.5">
                <button
                  type="button"
                  onClick={() => setChartMode('outcomes')}
                  className={`rounded px-2.5 py-1 text-xs ${
                    chartMode === 'outcomes'
                      ? 'bg-primary font-semibold text-on-primary'
                      : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  Outcomes
                </button>
                <button
                  type="button"
                  onClick={() => setChartMode('direction')}
                  className={`rounded px-2.5 py-1 text-xs ${
                    chartMode === 'direction'
                      ? 'bg-primary font-semibold text-on-primary'
                      : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  In / Out / Internal
                </button>
              </div>
            }
          >
            {tsQ.isError ? (
              <AlertBanner tone="danger" title="Failed to load timeline">
                {(tsQ.error as Error)?.message ?? 'Unexpected error loading time-series data'}
              </AlertBanner>
            ) : tsQ.isLoading ? (
              <SkeletonRows count={4} />
            ) : (
              <TimeSeriesStackedChart
                points={tsQ.data?.points ?? []}
                previousPoints={tsQ.data?.previous_points ?? []}
                granularity={tsQ.data?.granularity ?? ov?.window?.granularity ?? 'day'}
                mode={chartMode}
                showCompare={compare}
                onSelectBucket={() => onDrillToLedger?.({ domain: domain || undefined })}
              />
            )}
          </Card>

          {/* Funnel + Latency Distribution & Auth Posture */}
          <div className="grid gap-5 lg:grid-cols-2">
            <Card
              title="Recipient Outcome Funnel"
              subtitle="Strict separation of confirmed deliveries, unconfirmed relay handoffs, retries, bounces, and blocks"
            >
              <OutcomeFunnelBar
                confirmedDelivered={sum?.confirmed_delivered ?? 0}
                relayedHandoff={sum?.relayed_handoff ?? 0}
                deferredActive={sum?.deferred_active ?? 0}
                bouncedHard={sum?.bounced_hard ?? 0}
                blockedPolicy={sum?.blocked_policy ?? 0}
                blockedSpam={sum?.blocked_spam ?? 0}
                pendingUnknown={sum?.pending_unknown ?? 0}
              />
            </Card>

            <div className="space-y-5">
              <Card
                title="Delivery Latency Distribution & Retry Behavior"
                subtitle={
                  lat?.source === 'exact'
                    ? 'p50/p95/p99 from exact queue-to-terminal timings; bars show bucket counts'
                    : 'Estimated from durable hourly histograms across historical window'
                }
              >
                <LatencyHistogramBar
                  histLt500={sum?.hist_lt_500 ?? 0}
                  hist500To2s={sum?.hist_500_to_2s ?? 0}
                  hist2sTo10s={sum?.hist_2s_to_10s ?? 0}
                  hist10sTo60s={sum?.hist_10s_to_60s ?? 0}
                  hist60sTo5m={sum?.hist_60s_to_5m ?? 0}
                  histGt5m={sum?.hist_gt_5m ?? 0}
                />
                <div className="mt-3 grid grid-cols-3 gap-2 border-t border-outline-variant/60 pt-3 text-xs">
                  <div>
                    <div className="text-on-surface-variant">First-Attempt OK</div>
                    <div className="font-mono font-semibold text-success">
                      {sum?.first_attempt_delivered ?? 0}
                    </div>
                  </div>
                  <div>
                    <div className="text-on-surface-variant">Retried &amp; Delivered</div>
                    <div className="font-mono font-semibold text-primary">
                      {sum?.retried_delivered ?? 0}
                    </div>
                  </div>
                  <div>
                    <div className="text-on-surface-variant">Avg Attempts / Rcpt</div>
                    <div className="font-mono font-semibold text-on-surface">
                      {rates?.has_accepted_handoff_data ? rates.avg_delivery_attempts.toFixed(2) : '—'}
                    </div>
                  </div>
                </div>
              </Card>

              <Card
                title="Transport & Auth Quick Summary"
                action={
                  <Button variant="ghost" size="sm" onClick={() => setSubTab('security')}>
                    Security Details <ArrowUpRight className="h-3.5 w-3.5" />
                  </Button>
                }
              >
                <div className="grid grid-cols-4 gap-3 text-center text-xs">
                  <div className="rounded border border-outline-variant/60 bg-surface-container-lowest/70 p-2.5">
                    <div className="text-on-surface-variant">TLS</div>
                    <div className="mt-1 font-mono text-sm font-bold text-on-surface">
                      {(sum?.messages_total ?? 0) > 0 ? `${rates?.tls_encryption_pct.toFixed(0)}%` : '—'}
                    </div>
                  </div>
                  <div className="rounded border border-outline-variant/60 bg-surface-container-lowest/70 p-2.5">
                    <div className="text-on-surface-variant">SPF Pass</div>
                    <div className="mt-1 font-mono text-sm font-bold text-on-surface">
                      {(sum?.spf_pass ?? 0) + (sum?.spf_fail ?? 0) > 0 ? `${rates?.spf_pass_pct.toFixed(0)}%` : '—'}
                    </div>
                  </div>
                  <div className="rounded border border-outline-variant/60 bg-surface-container-lowest/70 p-2.5">
                    <div className="text-on-surface-variant">DKIM Pass</div>
                    <div className="mt-1 font-mono text-sm font-bold text-on-surface">
                      {(sum?.dkim_pass ?? 0) + (sum?.dkim_fail ?? 0) > 0 ? `${rates?.dkim_pass_pct.toFixed(0)}%` : '—'}
                    </div>
                  </div>
                  <div className="rounded border border-outline-variant/60 bg-surface-container-lowest/70 p-2.5">
                    <div className="text-on-surface-variant">DMARC</div>
                    <div className="mt-1 font-mono text-sm font-bold text-on-surface">
                      {(sum?.dmarc_pass ?? 0) + (sum?.dmarc_fail ?? 0) > 0 ? `${rates?.dmarc_pass_pct.toFixed(0)}%` : '—'}
                    </div>
                  </div>
                </div>
              </Card>
            </div>
          </div>
        </div>
      )}

      {subTab === 'domains' && <DomainsAndMailboxesTab q={commonQuery} />}
      {subTab === 'providers' && <ProvidersAndSmtpTab q={commonQuery} />}
      {subTab === 'security' && (
        <SecurityAndAuthTab q={commonQuery} rates={rates} ruleBlocks={ov?.rule_blocks ?? []} />
      )}
      {subTab === 'infrastructure' && <InfrastructureHistoryTab q={commonQuery} />}
      {subTab === 'intelligence' && <IntelligenceAndReportsTab q={commonQuery} />}
    </div>
  )
}

function DeltaBadge({
  delta,
  invertGood = false,
}: {
  delta?: { delta_pct: number; comparable: boolean }
  invertGood?: boolean
}) {
  if (!delta) return null
  if (!delta.comparable) {
    return <span className="font-mono text-[10px] text-on-surface-variant">baseline n/a</span>
  }
  const val = delta.delta_pct
  if (Math.abs(val) < 0.5) {
    return <span className="font-mono text-[10px] text-on-surface-variant">0%</span>
  }
  const isUp = val > 0
  const good = invertGood ? !isUp : isUp
  return (
    <span
      className={`inline-flex items-center gap-0.5 font-mono text-[11px] font-semibold ${
        good ? 'text-success' : 'text-error'
      }`}
    >
      {isUp ? <ArrowUpRight className="h-3 w-3" /> : <ArrowDownRight className="h-3 w-3" />}
      {Math.abs(val).toFixed(1)}%
    </span>
  )
}
