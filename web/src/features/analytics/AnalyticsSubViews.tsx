import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  ArrowUpRight,
  Bell,
  CheckCircle2,
  Cpu,
  Download,
  FileSpreadsheet,
  FileText,
  HardDrive,
  Mail,
  Network,
  Plus,
  RefreshCw,
  Server,
  Trash2,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { NavTab } from '@/navigation'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  SearchInput,
  Select,
  SkeletonRows,
} from '@/components/ui'
import { MiniLineSparkChart, fmtBytes, fmtDurationMs } from './AnalyticsCharts'

export interface AnalyticsCommonQuery {
  from: string
  to: string
  tz: string
  domain: string
  direction: string
  route: string
  userRole: string
  canWrite: boolean
  isGlobalAdmin: boolean
  onNavigate?: (tab: NavTab, subTab?: string) => void
  onSelectDomain?: (domain: string) => void
  onDrillToLedger?: (opts: { domain?: string; status?: string; search?: string }) => void
}

export function DomainsAndMailboxesTab({ q }: { q: AnalyticsCommonQuery }) {
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState<'volume' | 'bounces' | 'rate'>('volume')

  const domainsQ = useQuery({
    queryKey: ['analytics-domains', q.from, q.to, q.tz, q.direction],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/domains', {
          params: {
            query: {
              from: q.from,
              to: q.to,
              tz: q.tz,
              direction: q.direction || undefined,
              limit: 200,
            },
          },
        }),
      ),
  })

  const mailboxesQ = useQuery({
    queryKey: ['analytics-mailboxes', q.from, q.to, q.tz, q.domain, q.direction],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/mailboxes', {
          params: {
            query: {
              from: q.from,
              to: q.to,
              tz: q.tz,
              domain: q.domain || undefined,
              direction: q.direction || undefined,
              limit: 200,
            },
          },
        }),
      ),
  })

  const domains = useMemo(() => {
    const raw = [...(domainsQ.data?.items ?? [])].filter((d) =>
      !search ? true : d.domain_name.toLowerCase().includes(search.toLowerCase()),
    )
    raw.sort((a, b) => {
      if (sortBy === 'bounces') return b.bounced_hard + b.deferred_active - (a.bounced_hard + a.deferred_active)
      if (sortBy === 'rate') {
        if (a.has_confirmed_data !== b.has_confirmed_data) {
          return a.has_confirmed_data ? -1 : 1
        }
        return a.confirmed_rate_pct - b.confirmed_rate_pct
      }
      return b.messages_total - a.messages_total
    })
    return raw
  }, [domainsQ.data, search, sortBy])

  const mailboxes = useMemo(() => {
    return (mailboxesQ.data?.items ?? []).filter((m) =>
      !search
        ? true
        : m.mailbox_email.toLowerCase().includes(search.toLowerCase()) ||
          m.domain_name.toLowerCase().includes(search.toLowerCase()),
    )
  }, [mailboxesQ.data, search])

  return (
    <div className="space-y-5">
      {(domainsQ.isError || mailboxesQ.isError) && (
        <AlertBanner tone="danger" title="Failed to load domain or mailbox analytics">
          {((domainsQ.error || mailboxesQ.error) as Error)?.message ?? 'Unexpected API error'}
        </AlertBanner>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Filter domains or mailbox addresses..."
          ariaLabel="Filter domains or mailboxes"
          className="min-w-[240px] max-w-sm flex-1"
        />
        <div className="flex items-center gap-2">
          <span className="font-mono text-[11px] uppercase text-on-surface-variant">Sort Domains:</span>
          <Select
            aria-label="Sort domains by"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'volume' | 'bounces' | 'rate')}
            className="w-44"
          >
            <option value="volume">Highest Traffic</option>
            <option value="bounces">Most Failures / Deferrals</option>
            <option value="rate">Lowest Deliverability</option>
          </Select>
        </div>
      </div>

      <Card
        title="Domain Performance Breakdown"
        subtitle="Includes deleted historical domains preserved in analytics rollups within tenant scope"
      >
        {domainsQ.isLoading ? (
          <SkeletonRows count={4} />
        ) : domains.length === 0 ? (
          <EmptyState
            icon={Mail}
            title="No domain traffic recorded"
            description="Adjust your time range or verify mail hooks are receiving traffic for your hosted domains."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-3">Domain</th>
                  <th className="px-2 py-2 text-right">Messages</th>
                  <th className="px-2 py-2 text-right">In / Out</th>
                  <th className="px-2 py-2 text-right">Confirmed %</th>
                  <th className="px-2 py-2 text-right">Relayed</th>
                  <th className="px-2 py-2 text-right">Deferred</th>
                  <th className="px-2 py-2 text-right">Bounced</th>
                  <th className="px-2 py-2 text-right">Blocked</th>
                  <th className="px-2 py-2 text-right">DKIM / SPF</th>
                  <th className="px-2 py-2 text-right">Volume</th>
                  <th className="py-2 pl-2 text-right">Drill-down</th>
                </tr>
              </thead>
              <tbody>
                {domains.map((d) => {
                  const selected = q.domain.toLowerCase() === d.domain_name.toLowerCase()
                  return (
                    <tr
                      key={d.domain_name}
                      className={`border-b border-outline-variant/40 transition-colors hover:bg-surface-container-high/40 ${
                        selected ? 'bg-primary/10' : ''
                      }`}
                    >
                      <td className="py-2.5 pr-3 font-medium">
                        <button
                          type="button"
                          onClick={() => q.onSelectDomain?.(selected ? '' : d.domain_name)}
                          className="text-left font-mono text-xs font-semibold text-on-surface hover:text-primary"
                          title="Filter dashboard to this domain"
                        >
                          {d.domain_name}
                        </button>
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums">{d.messages_total.toLocaleString()}</td>
                      <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums text-on-surface-variant">
                        {d.inbound_messages} / {d.outbound_messages}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums">
                        {d.has_confirmed_data ? (
                          <span className={d.confirmed_rate_pct < 90 ? 'text-warning' : 'text-success'}>
                            {d.confirmed_rate_pct.toFixed(1)}%
                          </span>
                        ) : (
                          <span className="text-on-surface-variant">—</span>
                        )}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums text-primary">{d.relayed_handoff}</td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums text-warning">{d.deferred_active}</td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums text-error">{d.bounced_hard}</td>
                      <td className="px-2 py-2.5 text-right font-mono tabular-nums text-info">{d.blocked_total}</td>
                      <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums text-on-surface-variant">
                        {d.dkim_pass_pct > 0 || d.spf_pass_pct > 0
                          ? `${d.dkim_pass_pct.toFixed(0)}% / ${d.spf_pass_pct.toFixed(0)}%`
                          : '—'}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums text-on-surface-variant">
                        {fmtBytes(d.total_size_bytes)}
                      </td>
                      <td className="py-2.5 pl-2 text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => q.onDrillToLedger?.({ domain: d.domain_name })}
                        >
                          Activity <ArrowUpRight className="h-3 w-3" />
                        </Button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card
        title={q.domain ? `Mailbox Activity — ${q.domain}` : 'Top Active & Problem Mailboxes'}
        subtitle="Sender and receiver mailbox metrics across accepted, bounced, and filtered transactions"
      >
        {mailboxesQ.isLoading ? (
          <SkeletonRows count={4} />
        ) : mailboxes.length === 0 ? (
          <EmptyState
            icon={Mail}
            title="No mailbox-attributed events in range"
            description="System DSN/DMARC telemetry or domain filters may exclude individual mailbox attributions."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-3">Mailbox</th>
                  <th className="px-2 py-2 text-right">Total</th>
                  <th className="px-2 py-2 text-right">Inbound</th>
                  <th className="px-2 py-2 text-right">Outbound</th>
                  <th className="px-2 py-2 text-right">Confirmed</th>
                  <th className="px-2 py-2 text-right">Relayed</th>
                  <th className="px-2 py-2 text-right">Bounced</th>
                  <th className="px-2 py-2 text-right">Blocked</th>
                  <th className="px-2 py-2 text-right">Avg Latency</th>
                  <th className="px-2 py-2 text-right">Size</th>
                  <th className="py-2 pl-2 text-right">Trace</th>
                </tr>
              </thead>
              <tbody>
                {mailboxes.map((m) => (
                  <tr key={m.mailbox_email} className="border-b border-outline-variant/40 hover:bg-surface-container-high/40">
                    <td className="py-2.5 pr-3 font-mono text-xs text-on-surface">{m.mailbox_email}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums">{m.messages_total.toLocaleString()}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums">{m.inbound_messages}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums">{m.outbound_messages}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-success">{m.confirmed_delivered}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-primary">{m.relayed_handoff}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-error">{m.bounced_hard}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-info">{m.blocked_total}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-on-surface-variant">
                      {fmtDurationMs(m.avg_latency_ms)}
                    </td>
                    <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums text-on-surface-variant">
                      {fmtBytes(m.total_size_bytes)}
                    </td>
                    <td className="py-2.5 pl-2 text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => q.onDrillToLedger?.({ search: m.mailbox_email, domain: m.domain_name })}
                      >
                        Trace <ArrowUpRight className="h-3 w-3" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

export function ProvidersAndSmtpTab({ q }: { q: AnalyticsCommonQuery }) {
  const [search, setSearch] = useState('')
  const provQ = useQuery({
    queryKey: ['analytics-providers', q.from, q.to, q.tz, q.route],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/providers', {
          params: {
            query: {
              from: q.from,
              to: q.to,
              tz: q.tz,
              route: q.route || undefined,
              limit: 200,
            },
          },
        }),
      ),
  })

  const providers = useMemo(() => {
    return (provQ.data?.providers ?? []).filter((p) =>
      !search
        ? true
        : p.recipient_domain.toLowerCase().includes(search.toLowerCase()) ||
          p.primary_mx_host.toLowerCase().includes(search.toLowerCase()) ||
          p.route_used.toLowerCase().includes(search.toLowerCase()),
    )
  }, [provQ.data, search])

  const smtpErrors = useMemo(() => {
    return (provQ.data?.smtp_errors ?? []).filter((e) =>
      !search
        ? true
        : String(e.smtp_code).includes(search) ||
          e.enhanced_code.includes(search) ||
          e.sample_diagnostic.toLowerCase().includes(search.toLowerCase()) ||
          e.sample_recipient_domain.toLowerCase().includes(search.toLowerCase()),
    )
  }, [provQ.data, search])

  return (
    <div className="space-y-5">
      {provQ.isError && (
        <AlertBanner tone="danger" title="Failed to load provider & SMTP telemetry">
          {(provQ.error as Error)?.message ?? 'Unexpected API error'}
        </AlertBanner>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search destination domain, MX host, route, SMTP code..."
          ariaLabel="Search providers and SMTP errors"
          className="min-w-[240px] max-w-md flex-1"
        />
        {q.isGlobalAdmin && (
          <div className="flex items-center gap-3">
            <Badge tone={(provQ.data?.queue_depth ?? 0) > 20 ? 'warn' : 'neutral'}>
              Active Queue Depth: {provQ.data?.queue_depth ?? 0}
            </Badge>
            <Button variant="secondary" size="sm" onClick={() => q.onNavigate?.('queue')}>
              Open Mail Queue <ArrowUpRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        )}
      </div>

      <Card
        title="Destination Domains, MX Hosts & Delivery Routes"
        subtitle="External provider deliverability, retry pressure, 4xx/5xx counts, and latency by destination domain and route"
      >
        {provQ.isLoading ? (
          <SkeletonRows count={4} />
        ) : providers.length === 0 ? (
          <EmptyState
            icon={Network}
            title="No outbound destination provider telemetry"
            description="Outbound delivery events will populate destination domains, MX hosts, and SMTP response codes automatically."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-3">Destination Domain</th>
                  <th className="px-2 py-2">Primary MX Host</th>
                  <th className="px-2 py-2">Route</th>
                  <th className="px-2 py-2 text-right">Recipients</th>
                  <th className="px-2 py-2 text-right">Confirmed %</th>
                  <th className="px-2 py-2 text-right">Relayed</th>
                  <th className="px-2 py-2 text-right">Deferred</th>
                  <th className="px-2 py-2 text-right">Bounced</th>
                  <th className="px-2 py-2 text-right">4xx / 5xx</th>
                  <th className="px-2 py-2 text-right">Avg / Max Lat</th>
                  <th className="py-2 pl-2 text-right">Logs</th>
                </tr>
              </thead>
              <tbody>
                {providers.map((p) => (
                  <tr
                    key={`${p.recipient_domain}|${p.primary_mx_host}|${p.route_used}`}
                    className="border-b border-outline-variant/40 hover:bg-surface-container-high/40"
                  >
                    <td className="py-2.5 pr-3 font-mono text-xs font-semibold text-on-surface">{p.recipient_domain}</td>
                    <td className="px-2 py-2.5 font-mono text-[11px] text-on-surface-variant">
                      {p.primary_mx_host || '—'}
                    </td>
                    <td className="px-2 py-2.5">
                      <Badge tone={p.route_used === 'direct' ? 'neutral' : 'info'}>{p.route_used}</Badge>
                    </td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums">{p.recipients_total.toLocaleString()}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums">
                      {p.has_confirmed_data ? (
                        <span className={p.confirmed_rate_pct < 90 ? 'text-warning' : 'text-success'}>
                          {p.confirmed_rate_pct.toFixed(1)}%
                        </span>
                      ) : (
                        <span className="text-on-surface-variant">—</span>
                      )}
                    </td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-primary">{p.relayed_handoff}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-warning">{p.deferred_count}</td>
                    <td className="px-2 py-2.5 text-right font-mono tabular-nums text-error">{p.bounced_count}</td>
                    <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums">
                      <span className="text-warning">{p.smtp_4xx_count}</span> /{' '}
                      <span className="text-error">{p.smtp_5xx_count}</span>
                    </td>
                    <td className="px-2 py-2.5 text-right font-mono text-[11px] tabular-nums text-on-surface-variant">
                      {fmtDurationMs(p.avg_latency_ms)} / {fmtDurationMs(p.max_latency_ms)}
                    </td>
                    <td className="py-2.5 pl-2 text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => q.onDrillToLedger?.({ search: p.recipient_domain })}
                      >
                        Inspect <ArrowUpRight className="h-3 w-3" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card
        title="SMTP Response & Failure Diagnostics"
        subtitle="Top 4xx temporary deferrals, 5xx hard bounces, and enhanced RFC 3463 status codes"
      >
        {provQ.isLoading ? (
          <SkeletonRows count={3} />
        ) : smtpErrors.length === 0 ? (
          <div className="py-6 text-center text-xs text-on-surface-variant">
            No SMTP errors or deferrals recorded in this time range.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-3">Dir</th>
                  <th className="px-2 py-2">SMTP / Enhanced</th>
                  <th className="px-2 py-2">Outcome</th>
                  <th className="px-2 py-2">Sample Target</th>
                  <th className="px-2 py-2">Diagnostic Sample</th>
                  <th className="py-2 pl-2 text-right">Events</th>
                </tr>
              </thead>
              <tbody>
                {smtpErrors.map((e, i) => (
                  <tr key={`${e.direction}-${e.smtp_code}-${e.enhanced_code}-${i}`} className="border-b border-outline-variant/40">
                    <td className="py-2 pr-3 font-mono text-[11px] uppercase text-on-surface-variant">{e.direction}</td>
                    <td className="px-2 py-2 font-mono font-semibold text-on-surface">
                      {e.smtp_code > 0 ? e.smtp_code : '—'}
                      {e.enhanced_code && <span className="ml-1.5 text-[11px] text-primary">{e.enhanced_code}</span>}
                    </td>
                    <td className="px-2 py-2">
                      <Badge tone={e.outcome_status === 'bounced' ? 'danger' : 'warn'}>{e.outcome_status}</Badge>
                    </td>
                    <td className="px-2 py-2 font-mono text-[11px] text-on-surface-variant">
                      {e.sample_recipient_domain || '—'}
                    </td>
                    <td className="max-w-md truncate px-2 py-2 font-mono text-[11px] text-on-surface-variant" title={e.sample_diagnostic}>
                      {e.sample_diagnostic || '—'}
                    </td>
                    <td className="py-2 pl-2 text-right font-mono font-semibold tabular-nums">
                      {e.event_count.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

export function SecurityAndAuthTab({
  q,
  rates,
  ruleBlocks,
}: {
  q: AnalyticsCommonQuery
  rates?: {
    tls_encryption_pct: number
    spf_pass_pct: number
    dkim_pass_pct: number
    dmarc_pass_pct: number
  }
  ruleBlocks: Array<{ rule_name: string; direction: string; final_status: string; hit_count: number }>
}) {
  const secQ = useQuery({
    queryKey: ['analytics-security', q.from, q.to, q.tz, q.domain],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/security', {
          params: {
            query: {
              from: q.from,
              to: q.to,
              tz: q.tz,
              domain: q.domain || undefined,
            },
          },
        }),
      ),
  })

  const sum = secQ.data?.summary
  const ts = secQ.data?.timeseries ?? []

  return (
    <div className="space-y-5">
      {secQ.isError && (
        <AlertBanner tone="danger" title="Failed to load security telemetry">
          {(secQ.error as Error)?.message ?? 'Unexpected API error'}
        </AlertBanner>
      )}
      {/* Auth & Security Posture */}
      {sum?.using_rollups && (
        <AlertBanner tone="info">
          Long-term daily security rollups active ({sum.ts_granularity} resolution across {sum.aggregate_retention_days === 0 ? 'unlimited' : `${sum.aggregate_retention_days}d`} history). Sensitive raw IP and per-account logs are pruned after {sum.raw_retention_days === 0 ? 'unlimited' : `${sum.raw_retention_days}d`}.
        </AlertBanner>
      )}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card noPadding className="p-4">
          <div className="font-mono text-[11px] uppercase text-on-surface-variant">Authentication Compliance</div>
          <div className="mt-2 space-y-1.5 text-xs">
            <ComplianceRow label="TLS Encrypted" pct={rates?.tls_encryption_pct ?? 0} />
            <ComplianceRow label="SPF Pass" pct={rates?.spf_pass_pct ?? 0} />
            <ComplianceRow label="DKIM Pass" pct={rates?.dkim_pass_pct ?? 0} />
            <ComplianceRow label="DMARC Pass" pct={rates?.dmarc_pass_pct ?? 0} />
          </div>
        </Card>
        <Card noPadding className="p-4">
          <div className="font-mono text-[11px] uppercase text-on-surface-variant">Auth Failures & Brute-Force</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-error">
            {(sum?.auth_failed ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-on-surface-variant">
            vs {(sum?.auth_success ?? 0).toLocaleString()} successful logins
          </div>
          {sum?.using_rollups && (
            <div className="mt-1 font-mono text-[10px] text-primary">Historical daily rollup active</div>
          )}
        </Card>
        <Card noPadding className="p-4">
          <div className="font-mono text-[11px] uppercase text-on-surface-variant">Automatic Auth Bans</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-warning">
            {((sum?.auth_bans ?? 0) + (sum?.fail2ban_bans ?? 0)).toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-on-surface-variant">
            {sum?.unique_attacking_ips ?? 0} distinct attacking source IPs
          </div>
        </Card>
        <Card noPadding className="p-4">
          <div className="font-mono text-[11px] uppercase text-on-surface-variant">Targeted Accounts & TLS Errors</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-on-surface">
            {(sum?.unique_targeted_accounts ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-on-surface-variant">
            SMTP connections: {(sum?.smtp_connections ?? 0).toLocaleString()} · TLS errs: {sum?.smtp_tls_errors ?? 0}
          </div>
        </Card>
      </div>

      {/* Security Event Sparklines */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Authentication Failures Over Time" subtitle={`SMTP/IMAP failed logins (${sum?.ts_granularity === 'day' ? 'daily rollup buckets' : 'hourly buckets'})`}>
          <MiniLineSparkChart
            values={ts.map((p) => p.auth_failed)}
            labels={ts.map((p) => p.bucket_ts)}
            color="#E11D48"
          />
        </Card>
        <Card title="Successful Authentications Over Time" subtitle="Legitimate client & submission logins">
          <MiniLineSparkChart
            values={ts.map((p) => p.auth_success)}
            labels={ts.map((p) => p.bucket_ts)}
            color="#10B981"
          />
        </Card>
      </div>

      {/* Attacking IPs & Targeted Mailboxes */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card
          title="Top Attacking Source IPs"
          subtitle={
            q.isGlobalAdmin
              ? 'IPs generating repeated authentication failures or bans'
              : 'Masked CIDR prefixes for privacy isolation (full IPs visible to server administrators only)'
          }
          action={
            q.isGlobalAdmin && (
              <Button variant="secondary" size="sm" onClick={() => q.onNavigate?.('firewall')}>
                Firewall & Bans <ArrowUpRight className="h-3.5 w-3.5" />
              </Button>
            )
          }
        >
          {(secQ.data?.top_attacking_ips ?? []).length === 0 ? (
            <div className="py-6 text-center text-xs text-on-surface-variant">
              No brute-force or auth failure events detected in this range.
            </div>
          ) : (
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-2">Source IP / Prefix</th>
                  <th className="px-2 py-2 text-right">Failures</th>
                  <th className="px-2 py-2 text-right">Bans</th>
                  <th className="pl-2 py-2 text-right">Targets</th>
                </tr>
              </thead>
              <tbody>
                {(secQ.data?.top_attacking_ips ?? []).map((ip) => (
                  <tr key={ip.remote_ip} className="border-b border-outline-variant/40">
                    <td className="py-2 pr-2 font-mono text-on-surface">{ip.remote_ip}</td>
                    <td className="px-2 py-2 text-right font-mono text-error tabular-nums">{ip.fail_count}</td>
                    <td className="px-2 py-2 text-right font-mono text-warning tabular-nums">{ip.ban_count}</td>
                    <td className="pl-2 py-2 text-right font-mono tabular-nums">{ip.targeted_accounts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Most Targeted Accounts" subtitle="Mailboxes experiencing password spray or credential stuffing">
          {(secQ.data?.targeted_accounts ?? []).length === 0 ? (
            <div className="py-6 text-center text-xs text-on-surface-variant">
              No targeted mailbox login failures recorded.
            </div>
          ) : (
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                  <th className="py-2 pr-2">Account</th>
                  <th className="px-2 py-2 text-right">Failed</th>
                  <th className="px-2 py-2 text-right">Success</th>
                  <th className="pl-2 py-2 text-right">Distinct IPs</th>
                </tr>
              </thead>
              <tbody>
                {(secQ.data?.targeted_accounts ?? []).map((ac) => (
                  <tr key={ac.username} className="border-b border-outline-variant/40">
                    <td className="py-2 pr-2 font-mono text-on-surface">{ac.username}</td>
                    <td className="px-2 py-2 text-right font-mono text-error tabular-nums">{ac.fail_count}</td>
                    <td className="px-2 py-2 text-right font-mono text-success tabular-nums">{ac.success_count}</td>
                    <td className="pl-2 py-2 text-right font-mono tabular-nums">{ac.distinct_ips}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      {/* Sending Policy & Rule Triggers */}
      <Card
        title="Sending Policy, Rule & Anti-Spam Enforcement"
        subtitle="Top policy rules and spam controls blocking or quarantining messages"
        action={
          <Button variant="secondary" size="sm" onClick={() => q.onNavigate?.('rules')}>
            Filters & Rules <ArrowUpRight className="h-3.5 w-3.5" />
          </Button>
        }
      >
        {ruleBlocks.length === 0 ? (
          <div className="py-5 text-center text-xs text-on-surface-variant">
            No policy or spam blocks recorded in this period.
          </div>
        ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-outline-variant font-mono text-[11px] uppercase text-on-surface-variant">
                <th className="py-2 pr-3">Rule / Engine</th>
                <th className="px-2 py-2">Direction</th>
                <th className="px-2 py-2">Action Taken</th>
                <th className="py-2 pl-2 text-right">Hits</th>
              </tr>
            </thead>
            <tbody>
              {ruleBlocks.map((r, i) => (
                <tr key={`${r.rule_name}-${i}`} className="border-b border-outline-variant/40">
                  <td className="py-2 pr-3 font-medium text-on-surface">{r.rule_name}</td>
                  <td className="px-2 py-2 font-mono text-[11px] uppercase text-on-surface-variant">{r.direction}</td>
                  <td className="px-2 py-2">
                    <Badge tone={r.final_status === 'quarantined' ? 'warn' : 'danger'}>{r.final_status}</Badge>
                  </td>
                  <td className="py-2 pl-2 text-right font-mono font-semibold tabular-nums">{r.hit_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function ComplianceRow({ label, pct }: { label: string; pct: number }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-on-surface-variant">{label}</span>
      <span className="font-mono font-semibold tabular-nums text-on-surface">
        {pct > 0 ? `${pct.toFixed(1)}%` : '—'}
      </span>
    </div>
  )
}

export function InfrastructureHistoryTab({ q }: { q: AnalyticsCommonQuery }) {
  const infraQ = useQuery({
    queryKey: ['analytics-infrastructure', q.from, q.to],
    enabled: q.isGlobalAdmin,
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/infrastructure', {
          params: { query: { from: q.from, to: q.to } },
        }),
      ),
  })

  if (!q.isGlobalAdmin) {
    return (
      <AlertBanner tone="warn">
        Host infrastructure metrics are restricted to global server administrators.
      </AlertBanner>
    )
  }

  const pts = infraQ.data?.points ?? []
  const latest = infraQ.data?.latest
  const infraRes = infraQ.data?.resolution

  return (
    <div className="space-y-5">
      {infraQ.isError && (
        <AlertBanner tone="danger" title="Failed to load infrastructure telemetry">
          {(infraQ.error as Error)?.message ?? 'Unexpected API error'}
        </AlertBanner>
      )}
      {infraQ.isLoading && <SkeletonRows count={3} />}
      {(infraRes === 'daily_rollups' || infraRes === 'hourly_samples') && (
        <AlertBanner tone="info">
          {infraRes === 'daily_rollups'
            ? `Displaying daily infrastructure rollups (${infraQ.data?.aggregate_retention_days === 0 ? 'unlimited' : `${infraQ.data?.aggregate_retention_days}d`} aggregate history; 1-minute samples retain ${infraQ.data?.raw_retention_days === 0 ? 'unlimited' : `${infraQ.data?.raw_retention_days}d`}).`
            : `Displaying hourly downsampled host telemetry across the selected multi-day window (1-minute raw samples retained for ${infraQ.data?.raw_retention_days === 0 ? 'unlimited' : `${infraQ.data?.raw_retention_days}d`}).`}
        </AlertBanner>
      )}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card noPadding className="p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase text-on-surface-variant">
            <Cpu className="h-3.5 w-3.5 text-primary" /> CPU & Load
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-on-surface">
            {latest ? `${latest.cpu_percent.toFixed(1)}%` : '—'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
            Load 1m: {latest ? latest.load_1m.toFixed(2) : '—'} · 5m: {latest ? latest.load_5m.toFixed(2) : '—'}
          </div>
        </Card>
        <Card noPadding className="p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase text-on-surface-variant">
            <Activity className="h-3.5 w-3.5 text-info" /> Memory Utilization
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-on-surface">
            {latest && latest.mem_total_mb > 0
              ? `${Math.round((latest.mem_used_mb * 100) / latest.mem_total_mb)}%`
              : '—'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
            {latest ? `${latest.mem_used_mb} / ${latest.mem_total_mb} MB` : 'Awaiting agent sample'}
          </div>
        </Card>
        <Card noPadding className="p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase text-on-surface-variant">
            <HardDrive className="h-3.5 w-3.5 text-success" /> Root Storage (/)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-on-surface">
            {latest ? `${latest.disk_used_gb.toFixed(0)} / ${latest.disk_total_gb.toFixed(0)} GB` : '—'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
            Net RX: {latest ? fmtBytes(latest.net_rx_bps) + '/s' : '—'} · TX:{' '}
            {latest ? fmtBytes(latest.net_tx_bps) + '/s' : '—'}
          </div>
        </Card>
        <Card noPadding className="p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase text-on-surface-variant">
            <Server className="h-3.5 w-3.5 text-warning" /> Queue & Fail2ban
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-on-surface">
            {latest ? `${latest.mail_queue_depth} queued` : '—'}
          </div>
          <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
            Banned IPs: {latest?.fail2ban_banned_count ?? 0}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Historical CPU Utilization (%)" subtitle="1-minute sampled host CPU busy percentage">
          <MiniLineSparkChart
            values={pts.map((p) => p.cpu_percent)}
            labels={pts.map((p) => p.sampled_at)}
            color="#FAC921"
            unit="%"
          />
        </Card>
        <Card title="Memory Utilization (%)" subtitle="Used RAM ratio from host agent /proc/meminfo">
          <MiniLineSparkChart
            values={pts.map((p) => (p.mem_total_mb > 0 ? (p.mem_used_mb * 100) / p.mem_total_mb : 0))}
            labels={pts.map((p) => p.sampled_at)}
            color="#0EA5E9"
            unit="%"
          />
        </Card>
        <Card title="Mail Queue Depth History" subtitle="Queued outgoing & retry messages">
          <MiniLineSparkChart
            values={pts.map((p) => p.mail_queue_depth)}
            labels={pts.map((p) => p.sampled_at)}
            color="#D97706"
          />
        </Card>
        <Card title="Network Egress Throughput (KB/s)" subtitle="Outbound network transmit rate">
          <MiniLineSparkChart
            values={pts.map((p) => p.net_tx_bps / 1024)}
            labels={pts.map((p) => p.sampled_at)}
            color="#10B981"
            unit=" KB/s"
          />
        </Card>
      </div>

      {latest?.services_status && Object.keys(latest.services_status).length > 0 && (
        <Card
          title="Latest Service States"
          action={
            <Button variant="secondary" size="sm" onClick={() => q.onNavigate?.('system')}>
              Manage Services <ArrowUpRight className="h-3.5 w-3.5" />
            </Button>
          }
        >
          <div className="flex flex-wrap gap-2">
            {Object.entries(latest.services_status).map(([name, st]) => (
              <Badge key={name} tone={st === 'active' ? 'success' : 'danger'}>
                {name}: {st}
              </Badge>
            ))}
          </div>
        </Card>
      )}
    </div>
  )
}

export function IntelligenceAndReportsTab({ q }: { q: AnalyticsCommonQuery }) {
  const qc = useQueryClient()
  const [statusFilter, setStatusFilter] = useState<'open' | 'acknowledged' | 'resolved' | ''>('open')
  const [reportType, setReportType] = useState('executive')
  const [schedName, setSchedName] = useState('')
  const [schedType, setSchedType] = useState('executive')
  const [schedCadence, setSchedCadence] = useState('weekly')
  const [schedFormat, setSchedFormat] = useState('html')
  const [schedRcpts, setSchedRcpts] = useState('')
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const alertsQ = useQuery({
    queryKey: ['analytics-alerts', statusFilter],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/analytics/alerts', {
          params: { query: { status: statusFilter || undefined, limit: 50 } },
        }),
      ),
  })

  const reportsQ = useQuery({
    queryKey: ['analytics-reports'],
    queryFn: async () => unwrap(await api.GET('/api/v1/analytics/reports')),
  })

  const settingsQ = useQuery({
    queryKey: ['analytics-settings'],
    enabled: q.isGlobalAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/analytics/settings')),
  })

  const [retDraft, setRetDraft] = useState<{
    analytics_retention_days: number
    infra_retention_days: number
    security_events_retention_days: number
    anomaly_alerts_enabled: boolean
    anomaly_min_volume: number
    anomaly_bounce_pct_threshold: number
    anomaly_deferral_pct_threshold: number
    anomaly_auth_fail_per_hour_threshold: number
  } | null>(null)

  const effectiveSettings = retDraft ?? settingsQ.data

  const ackMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/analytics/alerts/{id}/acknowledge', { params: { path: { id } } })),
    onSuccess: () => {
      setErrorMsg(null)
      void qc.invalidateQueries({ queryKey: ['analytics-alerts'] })
      void qc.invalidateQueries({ queryKey: ['analytics-overview'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const resolveMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/analytics/alerts/{id}/resolve', { params: { path: { id } } })),
    onSuccess: () => {
      setErrorMsg(null)
      void qc.invalidateQueries({ queryKey: ['analytics-alerts'] })
      void qc.invalidateQueries({ queryKey: ['analytics-overview'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const reconcileMut = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST('/api/v1/analytics/reconcile', { body: { from: q.from, to: q.to } })),
    onSuccess: (res) => {
      setErrorMsg(null)
      setFeedback(`Rollups reconciled (${res.pending_dirty_hours} pending hours remaining).`)
      void qc.invalidateQueries({ queryKey: ['analytics-overview'] })
      void qc.invalidateQueries({ queryKey: ['analytics-timeseries'] })
      void qc.invalidateQueries({ queryKey: ['analytics-alerts'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const saveSettingsMut = useMutation({
    mutationFn: async () => {
      if (!effectiveSettings) throw new Error('settings not loaded')
      const clamped = {
        ...effectiveSettings,
        analytics_retention_days: Math.max(0, Math.trunc(effectiveSettings.analytics_retention_days)),
        infra_retention_days: Math.max(0, Math.trunc(effectiveSettings.infra_retention_days)),
        security_events_retention_days: Math.max(0, Math.trunc(effectiveSettings.security_events_retention_days)),
        anomaly_min_volume: Math.max(5, Math.trunc(effectiveSettings.anomaly_min_volume)),
        anomaly_bounce_pct_threshold: Math.max(0.5, effectiveSettings.anomaly_bounce_pct_threshold),
        anomaly_deferral_pct_threshold: Math.max(1, effectiveSettings.anomaly_deferral_pct_threshold),
        anomaly_auth_fail_per_hour_threshold: Math.max(5, Math.trunc(effectiveSettings.anomaly_auth_fail_per_hour_threshold)),
      }
      if (clamped.analytics_retention_days > 0 && clamped.analytics_retention_days < 365) {
        throw new Error('Analytics rollups retention must be 0 (keep forever) or at least 365 days (12 months).')
      }
      return unwrap(await api.PUT('/api/v1/analytics/settings', { body: clamped }))
    },
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Analytics retention and anomaly detection thresholds saved.')
      setRetDraft(null)
      void qc.invalidateQueries({ queryKey: ['analytics-settings'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const createSchedMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/analytics/reports', {
          body: {
            name: schedName.trim(),
            report_type: schedType,
            cadence: schedCadence,
            format: schedFormat,
            timezone: q.tz,
            domain_filter: q.domain,
            recipients: schedRcpts
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
            enabled: true,
          },
        }),
      ),
    onSuccess: () => {
      setErrorMsg(null)
      setSchedName('')
      setSchedRcpts('')
      setFeedback('Scheduled analytics report created.')
      void qc.invalidateQueries({ queryKey: ['analytics-reports'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const delSchedMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/analytics/reports/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setErrorMsg(null)
      void qc.invalidateQueries({ queryKey: ['analytics-reports'] })
    },
    onError: (e) => setErrorMsg((e as Error).message),
  })

  const exportUrl = (format: 'csv' | 'json' | 'html') => {
    const sp = new URLSearchParams({
      format,
      report_type: reportType,
      from: q.from,
      to: q.to,
      tz: q.tz,
    })
    if (q.domain) sp.set('domain', q.domain)
    if (q.direction) sp.set('direction', q.direction)
    if (q.route) sp.set('route', q.route)
    return `/api/v1/analytics/export?${sp.toString()}`
  }

  return (
    <div className="space-y-6">
      {(errorMsg || alertsQ.isError || reportsQ.isError || settingsQ.isError) && (
        <AlertBanner tone="danger" title="Analytics action failed" onDismiss={() => setErrorMsg(null)}>
          {errorMsg ||
            ((alertsQ.error || reportsQ.error || settingsQ.error) as Error)?.message ||
            'Unexpected API error'}
        </AlertBanner>
      )}
      {feedback && (
        <AlertBanner tone="success" title="Updated" onDismiss={() => setFeedback(null)}>
          {feedback}
        </AlertBanner>
      )}

      {/* Proactive Operational Alerts */}
      <Card
        title="Explainable Anomalies & Operational Alerts"
        subtitle="Statistical baseline deviations, provider degradation, queue buildups, and auth attacks (never takes destructive actions automatically)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            {(['open', 'acknowledged', 'resolved', ''] as const).map((st) => (
              <button
                key={st || 'all'}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded px-2.5 py-1 font-mono text-[11px] uppercase transition-colors ${
                  statusFilter === st
                    ? 'bg-primary text-on-primary font-semibold'
                    : 'bg-surface-container-high text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {st || 'All'}
              </button>
            ))}
          </div>
        }
      >
        {alertsQ.isLoading ? (
          <SkeletonRows count={3} />
        ) : (alertsQ.data?.items ?? []).length === 0 ? (
          <EmptyState
            icon={Bell}
            title="No alerts match this filter"
            description="Automated baseline monitoring checks bounce spikes, deferrals, provider errors, volume surges, and auth attacks."
          />
        ) : (
          <div className="space-y-3">
            {(alertsQ.data?.items ?? []).map((a) => (
              <div
                key={a.id}
                className="flex flex-col justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-lowest/70 p-4 lg:flex-row lg:items-start"
              >
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={a.severity === 'critical' ? 'danger' : a.severity === 'warning' ? 'warn' : 'info'}>
                      {a.severity.toUpperCase()}
                    </Badge>
                    <Badge tone="neutral">{a.category}</Badge>
                    {a.domain_name && <Badge tone="neutral">{a.domain_name}</Badge>}
                    <span className="font-mono text-[11px] text-on-surface-variant">
                      Seen {a.occurrence_count}x · Last {new Date(a.last_seen_at).toLocaleString()}
                    </span>
                  </div>
                  <h4 className="text-sm font-semibold text-on-surface">{a.title}</h4>
                  <p className="text-xs text-on-surface-variant">{a.summary}</p>
                  {a.recommendation && (
                    <p className="rounded bg-surface-container-high/50 px-2.5 py-1.5 text-xs text-on-surface">
                      <strong>Recommended check:</strong> {a.recommendation}
                    </p>
                  )}
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {a.status === 'open' && q.canWrite && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={ackMut.isPending}
                      onClick={() => ackMut.mutate(a.id)}
                    >
                      Acknowledge
                    </Button>
                  )}
                  {(a.status === 'open' || a.status === 'acknowledged') && q.canWrite && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={resolveMut.isPending}
                      onClick={() => resolveMut.mutate(a.id)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5 text-success" /> Resolve
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Reports & Exports */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card
          title="Export Report (Current Scope & Filters)"
          subtitle="Formula-safe CSV, machine-readable JSON, or printable PDF/HTML report"
        >
          <div className="space-y-4">
            <div>
              <label className="mb-1 block font-mono text-[11px] uppercase text-on-surface-variant">
                Report Focus
              </label>
              <Select value={reportType} onChange={(e) => setReportType(e.target.value)}>
                <option value="executive">Executive Summary (All Sections)</option>
                <option value="deliverability">Deliverability & Latency Report</option>
                <option value="domains">Domain & Mailbox Report</option>
                <option value="providers">Destination Providers & SMTP Errors</option>
                <option value="security">Security, Auth & Attack Report</option>
              </Select>
            </div>
            <div className="flex flex-wrap gap-2.5">
              <a
                href={exportUrl('csv')}
                className="inline-flex items-center gap-1.5 rounded bg-primary px-3 py-2 text-xs font-semibold text-on-primary transition-opacity hover:opacity-90"
              >
                <FileSpreadsheet className="h-3.5 w-3.5" /> Download CSV
              </a>
              <a
                href={exportUrl('html')}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-2 text-xs font-semibold text-on-surface hover:border-primary"
              >
                <FileText className="h-3.5 w-3.5" /> Printable HTML / PDF
              </a>
              <a
                href={exportUrl('json')}
                className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-2 text-xs font-semibold text-on-surface hover:border-primary"
              >
                <Download className="h-3.5 w-3.5" /> Export JSON
              </a>
            </div>
          </div>
        </Card>

        <Card
          title="Scheduled Email Reports"
          subtitle="Automated recurring analytics summaries dispatched via Stalwart"
        >
          <div className="space-y-3">
            {(reportsQ.data?.items ?? []).length > 0 && (
              <div className="space-y-2">
                {(reportsQ.data?.items ?? []).map((rp) => (
                  <div
                    key={rp.id}
                    className="flex items-center justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest/60 px-3 py-2 text-xs"
                  >
                    <div>
                      <div className="font-medium text-on-surface">{rp.name}</div>
                      <div className="font-mono text-[11px] text-on-surface-variant">
                        {rp.cadence} · {rp.report_type} ({rp.format}) → {(rp.recipients ?? []).join(', ')}
                      </div>
                    </div>
                    {q.canWrite && (
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={`Delete schedule ${rp.name}`}
                        onClick={() => delSchedMut.mutate(rp.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5 text-error" />
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}

            {q.canWrite && (
              <div className="space-y-2.5 border-t border-outline-variant/60 pt-3">
                <div className="grid gap-2 sm:grid-cols-2">
                  <Input
                    placeholder="Report Name (e.g. Weekly Ops)"
                    value={schedName}
                    onChange={(e) => setSchedName(e.target.value)}
                  />
                  <Input
                    placeholder="Recipients (comma-separated emails)"
                    value={schedRcpts}
                    onChange={(e) => setSchedRcpts(e.target.value)}
                  />
                </div>
                <div className="grid gap-2 sm:grid-cols-3">
                  <Select value={schedType} onChange={(e) => setSchedType(e.target.value)}>
                    <option value="executive">Executive</option>
                    <option value="deliverability">Deliverability</option>
                    <option value="domains">Domains</option>
                    <option value="providers">Providers</option>
                    <option value="security">Security</option>
                  </Select>
                  <Select value={schedCadence} onChange={(e) => setSchedCadence(e.target.value)}>
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                    <option value="monthly">Monthly</option>
                  </Select>
                  <Select value={schedFormat} onChange={(e) => setSchedFormat(e.target.value)}>
                    <option value="html">HTML Report</option>
                    <option value="csv">CSV Attachment</option>
                    <option value="json">JSON Attachment</option>
                  </Select>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!schedName.trim() || !schedRcpts.trim() || createSchedMut.isPending}
                  onClick={() => createSchedMut.mutate()}
                >
                  <Plus className="h-3.5 w-3.5" /> Add Schedule
                </Button>
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Admin Retention & Intelligence Controls */}
      {q.isGlobalAdmin && effectiveSettings && (
        <Card
          title="Analytics Retention, Sensitivity & Rollup Maintenance"
          subtitle="Independent retention windows preserve 12+ months of rollups even when raw Mail Ledger retention is shorter"
          action={
            <Button
              variant="secondary"
              size="sm"
              disabled={reconcileMut.isPending}
              onClick={() => reconcileMut.mutate()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${reconcileMut.isPending ? 'animate-spin' : ''}`} /> Reconcile Window
            </Button>
          }
        >
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Input
              label="Analytics Rollups (days, >=365 or 0=keep)"
              type="number"
              min={0}
              value={effectiveSettings.analytics_retention_days}
              onChange={(e) =>
                setRetDraft({ ...effectiveSettings, analytics_retention_days: Number(e.target.value) || 0 })
              }
            />
            <Input
              label="Security Events (days, 0=keep)"
              type="number"
              min={0}
              value={effectiveSettings.security_events_retention_days}
              onChange={(e) =>
                setRetDraft({ ...effectiveSettings, security_events_retention_days: Number(e.target.value) || 0 })
              }
            />
            <Input
              label="Host Infra Metrics (days, 0=keep)"
              type="number"
              min={0}
              value={effectiveSettings.infra_retention_days}
              onChange={(e) =>
                setRetDraft({ ...effectiveSettings, infra_retention_days: Number(e.target.value) || 0 })
              }
            />
            <Input
              label="Min Volume for Anomalies"
              type="number"
              min={5}
              value={effectiveSettings.anomaly_min_volume}
              onChange={(e) =>
                setRetDraft({ ...effectiveSettings, anomaly_min_volume: Number(e.target.value) || 0 })
              }
            />
            <Input
              label="Hard Bounce Alert (%)"
              type="number"
              step="0.5"
              value={effectiveSettings.anomaly_bounce_pct_threshold}
              onChange={(e) =>
                setRetDraft({
                  ...effectiveSettings,
                  anomaly_bounce_pct_threshold: Number(e.target.value) || 0,
                })
              }
            />
            <Input
              label="Deferral Alert (%)"
              type="number"
              step="0.5"
              value={effectiveSettings.anomaly_deferral_pct_threshold}
              onChange={(e) =>
                setRetDraft({
                  ...effectiveSettings,
                  anomaly_deferral_pct_threshold: Number(e.target.value) || 0,
                })
              }
            />
            <Input
              label="Auth Attack Alert (fails/hr)"
              type="number"
              min={5}
              value={effectiveSettings.anomaly_auth_fail_per_hour_threshold}
              onChange={(e) =>
                setRetDraft({
                  ...effectiveSettings,
                  anomaly_auth_fail_per_hour_threshold: Number(e.target.value) || 0,
                })
              }
            />
            <div className="flex items-end">
              <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant px-3 py-2 text-xs text-on-surface">
                <input
                  type="checkbox"
                  checked={effectiveSettings.anomaly_alerts_enabled}
                  onChange={(e) =>
                    setRetDraft({ ...effectiveSettings, anomaly_alerts_enabled: e.target.checked })
                  }
                />
                Enable Proactive Alerts
              </label>
            </div>
          </div>
          <div className="mt-4 flex justify-end">
            <Button
              variant="primary"
              size="sm"
              disabled={!retDraft || saveSettingsMut.isPending}
              onClick={() => saveSettingsMut.mutate()}
            >
              Save Analytics Configuration
            </Button>
          </div>
        </Card>
      )}
    </div>
  )
}
