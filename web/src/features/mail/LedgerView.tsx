import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  Clock,
  Filter,
  Globe,
  MinusCircle,
  Radio,
  RotateCcw,
  RotateCw,
  Route,
  ScrollText,
  Search,
  ShieldAlert,
  X,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import {
  DateRangePicker,
  type DateRangeSelection,
  type TimePresetId,
  VALID_TIME_PRESETS,
  formatDateRangeLabel,
  resolveDateRangeQuery,
} from '@/components/DateRangePicker'
import { FilterDropdown } from '@/components/FilterDropdown'
import { formatPanelDateTime, formatPanelShortDateTime, formatPanelTimeOnly, getShortTimeZoneLabel, resolvePanelTimeZone } from '@/lib/time'
import { AlertBanner, Badge, Button, Card, CopyChip, Drawer, EmptyState, PageHeader, Pagination, SkeletonRows, TabLink, buttonClasses } from '@/components/ui'
import type { NavTab } from '@/navigation'

type SourceMode = 'mailbox' | 'server' | 'all'
type DirectionFilter = '' | 'inbound' | 'outbound'
type SummaryKey = 'all' | 'delivered' | 'relayed' | 'queued' | 'bounced' | 'blocked'

const VALID_SOURCES = new Set<SourceMode>(['mailbox', 'server', 'all'])
const VALID_DIRECTIONS = new Set<DirectionFilter>(['', 'inbound', 'outbound'])
const VALID_PAGE_SIZES = new Set([25, 50, 100, 200])

const STATUS_TABS: Array<{ value: string; label: string; summaryKey: SummaryKey }> = [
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

const VALID_STATUS_VALUES = new Set(STATUS_TABS.map((t) => t.value))
const YMD_RE = /^\d{4}-\d{2}-\d{2}$/

const LEGACY_SINCE_TO_PRESET: Record<string, TimePresetId> = {
  '1': '1h',
  '24': '24h',
  '168': '7d',
  '720': '30d',
}

const STATUS_LABELS: Record<string, string> = {
  delivered: 'Delivered',
  released: 'Released',
  relayed: 'Relayed',
  deferred: 'Retrying',
  queued: 'Queued',
  delivering: 'Sending',
  accepted: 'Accepted',
  bounced: 'Bounced',
  partial: 'Partial',
  quarantined: 'Quarantined',
  blocked: 'Blocked',
  discarded: 'Discarded',
  rate_limited: 'Rate Limited',
  rejected_quarantine: 'Rejected',
  spam_complaint: 'Spam Report',
}

function formatStatusLabel(st: string): string {
  return STATUS_LABELS[st] ?? st.replace(/_/g, ' ')
}

function formatRouteLabel(route?: string | null, compact = false): string {
  const raw = (route ?? '').trim()
  if (!raw || raw === 'direct') {
    return compact ? 'Direct' : 'Direct (Server IP)'
  }
  if (raw === 'quarantine_release') {
    return 'Quarantine Release'
  }
  const idx = raw.indexOf(':')
  if (idx > 0) {
    const prefix = raw.slice(0, idx)
    const name = raw.slice(idx + 1)
    if (prefix === 'smarthost') {
      return compact ? name : `Smarthost · ${name}`
    }
    if (compact) return name || prefix
    return name && name.toLowerCase() !== prefix.toLowerCase() ? `${name} (${prefix})` : name || prefix
  }
  return raw
}

function readInitialLedgerURL(initialQuery?: string | null) {
  const emptyDate: DateRangeSelection = { preset: '', fromYMD: '', toYMD: '' }
  if (typeof window === 'undefined' || initialQuery) {
    return {
      source: 'mailbox' as SourceMode,
      dir: '' as DirectionFilter,
      domain: '',
      route: '',
      dateRange: emptyDate,
      status: '',
      q: initialQuery ?? '',
      page: 1,
      size: 25,
    }
  }
  const sp = new URLSearchParams(window.location.search)
  let rawSource = (sp.get('source') ?? '') as SourceMode
  let rawDir = (sp.get('dir') ?? '') as DirectionFilter
  // Backward compatibility if an older ?traffic=... bookmark is opened
  if (!rawSource) {
    const legacy = sp.get('traffic') ?? ''
    if (legacy === 'server') rawSource = 'server'
    else if (legacy === 'all') rawSource = 'all'
    else {
      rawSource = 'mailbox'
      if (legacy === 'mailbox_in') rawDir = 'inbound'
      else if (legacy === 'mailbox_out') rawDir = 'outbound'
    }
  }
  const rawStatus = sp.get('status') ?? ''
  const rawTf = (sp.get('tf') ?? '') as TimePresetId
  const rawFrom = (sp.get('from') ?? '').trim()
  const rawTo = (sp.get('to') ?? '').trim()
  const legacySince = (sp.get('since') ?? '').trim()

  let dateRange: DateRangeSelection = emptyDate
  if (YMD_RE.test(rawFrom) && YMD_RE.test(rawTo)) {
    const [fromYMD, toYMD] = rawFrom <= rawTo ? [rawFrom, rawTo] : [rawTo, rawFrom]
    const preset: TimePresetId = VALID_TIME_PRESETS.has(rawTf) && rawTf ? rawTf : 'custom'
    dateRange = { preset, fromYMD, toYMD }
  } else if (VALID_TIME_PRESETS.has(rawTf) && rawTf && rawTf !== 'custom') {
    dateRange = { preset: rawTf, fromYMD: '', toYMD: '' }
  } else if (LEGACY_SINCE_TO_PRESET[legacySince]) {
    dateRange = { preset: LEGACY_SINCE_TO_PRESET[legacySince], fromYMD: '', toYMD: '' }
  }

  const rawPage = Number(sp.get('page') ?? '1')
  const rawSize = Number(sp.get('size') ?? '25')
  return {
    source: VALID_SOURCES.has(rawSource) ? rawSource : 'mailbox',
    dir: VALID_DIRECTIONS.has(rawDir) ? rawDir : '',
    domain: (sp.get('domain') ?? '').trim(),
    route: (sp.get('route') ?? '').trim(),
    dateRange,
    status: VALID_STATUS_VALUES.has(rawStatus) ? rawStatus : '',
    q: sp.get('q') ?? '',
    page: Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1,
    size: VALID_PAGE_SIZES.has(rawSize) ? rawSize : 25,
  }
}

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
    case 'quarantine':
      return 'Open Quarantine'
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

  const initialURL = useMemo(() => readInitialLedgerURL(initialQuery), [])
  const [sourceMode, setSourceMode] = useState<SourceMode>(initialURL.source)
  const [dirFilter, setDirFilter] = useState<DirectionFilter>(initialURL.dir)
  const [domainFilter, setDomainFilter] = useState(initialURL.domain)
  const [routeFilter, setRouteFilter] = useState(initialURL.route)
  const [dateRange, setDateRange] = useState<DateRangeSelection>(initialURL.dateRange)
  const [status, setStatus] = useState(initialURL.status)
  const [inputQuery, setInputQuery] = useState(initialURL.q)
  const [debouncedQuery, setDebouncedQuery] = useState(initialURL.q.trim())
  const [page, setPage] = useState(initialURL.page)
  const [pageSize, setPageSize] = useState(initialURL.size)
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
      setDebouncedQuery(initialQuery.trim())
      setDomainFilter('')
      setStatus('')
      setPage(1)
      onClearInitialQuery?.()
    }
  }, [initialQuery, onClearInitialQuery])

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(inputQuery.trim()), 260)
    return () => clearTimeout(t)
  }, [inputQuery])

  const effectiveDirections = useMemo(() => {
    if (!isGlobalAdmin) {
      return dirFilter || 'inbound,outbound'
    }
    if (sourceMode === 'server') {
      return 'system'
    }
    if (sourceMode === 'all') {
      return dirFilter || ''
    }
    return dirFilter || 'inbound,outbound'
  }, [isGlobalAdmin, sourceMode, dirFilter])

  const dateQuery = useMemo(() => resolveDateRangeQuery(dateRange, displayTz), [dateRange, displayTz])

  const didMountFiltersRef = useRef(false)
  useEffect(() => {
    if (!didMountFiltersRef.current) {
      didMountFiltersRef.current = true
      return
    }
    setPage(1)
  }, [effectiveDirections, domainFilter, routeFilter, dateRange.preset, dateRange.fromYMD, dateRange.toYMD, status, debouncedQuery, pageSize])

  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    const setOrDel = (key: string, val: string, def = '') => {
      if (val && val !== def) url.searchParams.set(key, val)
      else url.searchParams.delete(key)
    }
    url.searchParams.delete('traffic')
    url.searchParams.delete('since')
    setOrDel('source', isGlobalAdmin ? sourceMode : 'mailbox', 'mailbox')
    setOrDel('dir', sourceMode === 'server' ? '' : dirFilter)
    setOrDel('domain', domainFilter)
    setOrDel('route', routeFilter)
    setOrDel('tf', dateRange.preset)
    if (dateRange.preset === 'custom' && dateRange.fromYMD && dateRange.toYMD) {
      url.searchParams.set('from', dateRange.fromYMD)
      url.searchParams.set('to', dateRange.toYMD)
    } else {
      url.searchParams.delete('from')
      url.searchParams.delete('to')
    }
    setOrDel('status', status)
    setOrDel('q', debouncedQuery)
    setOrDel('page', String(page), '1')
    setOrDel('size', String(pageSize), '25')
    const next = url.pathname + url.search + url.hash
    if (window.location.pathname + window.location.search + window.location.hash !== next) {
      window.history.replaceState(null, '', next)
    }
  }, [isGlobalAdmin, sourceMode, dirFilter, domainFilter, routeFilter, dateRange, status, debouncedQuery, page, pageSize])

  const ledgerQ = useQuery({
    queryKey: [
      'mail-ledger',
      effectiveDirections,
      domainFilter,
      routeFilter,
      dateRange.preset,
      dateRange.fromYMD,
      dateRange.toYMD,
      displayTz,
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
              since_hours: dateQuery.sinceHours,
              from: dateQuery.fromISO,
              to: dateQuery.toISO,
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
      dateRange.preset ||
      status ||
      sourceMode !== 'mailbox' ||
      dirFilter !== '',
  )

  const resetAllFilters = () => {
    setSourceMode('mailbox')
    setDirFilter('')
    setDomainFilter('')
    setRouteFilter('')
    setDateRange({ preset: '', fromYMD: '', toYMD: '' })
    setStatus('')
    setInputQuery('')
    setDebouncedQuery('')
    setPage(1)
  }

  const routeOptions = useMemo(() => {
    const map = new Map<string, string>()
    map.set('direct', 'Direct (Server IP)')
    const relayNames = new Set<string>()
    for (const r of relaysQ.data?.items ?? []) {
      const value = r.provider && r.name ? `${r.provider}:${r.name}` : r.name || r.provider
      if (!value) continue
      if (r.name) relayNames.add(r.name.toLowerCase())
      map.set(value, formatRouteLabel(value))
    }
    for (const row of ledgerQ.data?.items ?? []) {
      const rt = (row.route_used ?? '').trim()
      if (!rt || rt === 'direct' || map.has(rt)) continue
      // Avoid listing a duplicate "smarthost:<name>" entry alongside the configured relay unless actively selected
      if (rt.startsWith('smarthost:') && relayNames.has(rt.slice('smarthost:'.length).toLowerCase()) && routeFilter !== rt) {
        continue
      }
      map.set(rt, formatRouteLabel(rt))
    }
    return Array.from(map.entries())
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => (a.value === 'direct' ? -1 : b.value === 'direct' ? 1 : a.label.localeCompare(b.label)))
  }, [relaysQ.data?.items, ledgerQ.data?.items, routeFilter])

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
        subtitle="Live transaction trace of delivered, relayed, queued, bounced, and blocked messages"
        meta={
          <Badge tone={sseState === 'connected' ? 'success' : sseState === 'connecting' ? 'warn' : 'danger'}>
            <Radio className={`h-3 w-3 ${sseState === 'connected' ? 'animate-pulse' : ''}`} />
            {sseState === 'connected' ? 'Live' : sseState === 'connecting' ? 'Connecting...' : 'Reconnecting...'}
          </Badge>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {isGlobalAdmin && (
              <div
                className="inline-flex rounded-md border border-outline-variant bg-surface-container p-0.5 text-xs"
                role="group"
                aria-label="Mail source scope"
              >
                {([
                  { id: 'mailbox', label: 'Mailbox Mail' },
                  { id: 'server', label: 'Server Mail' },
                  { id: 'all', label: 'All Traffic' },
                ] as Array<{ id: SourceMode; label: string }>).map((opt) => {
                  const active = sourceMode === opt.id
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => {
                        setSourceMode(opt.id)
                        if (opt.id === 'server') setDirFilter('')
                      }}
                      className={`rounded px-2.5 py-1 font-medium transition ${
                        active
                          ? 'bg-primary text-on-primary shadow-sm'
                          : 'text-on-surface-variant hover:text-on-surface'
                      }`}
                    >
                      {opt.label}
                    </button>
                  )
                })}
              </div>
            )}
            <Button
              size="sm"
              variant="secondary"
              disabled={ledgerQ.isFetching}
              onClick={() => void qc.invalidateQueries({ queryKey: ['mail-ledger'] })}
            >
              <RotateCw className={`h-3.5 w-3.5 ${ledgerQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
          </div>
        }
      />

      <Card noPadding>
        {/* Underline Status Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-outline-variant px-4">
          <div className="-mb-px flex flex-wrap items-center gap-1 overflow-x-auto">
            {STATUS_TABS.map((tab) => {
              const count = summary ? summary[tab.summaryKey] : undefined
              const active = status === tab.value
              return (
                <button
                  key={tab.label}
                  type="button"
                  onClick={() => setStatus(tab.value)}
                  className={`inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-medium transition ${
                    active
                      ? 'border-primary text-primary'
                      : 'border-transparent text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  <span>{tab.label}</span>
                  {count !== undefined && (
                    <span
                      className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                        active ? 'bg-primary/15 text-primary' : 'bg-surface-container text-on-surface-variant'
                      }`}
                    >
                      {count}
                    </span>
                  )}
                </button>
              )
            })}
          </div>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetAllFilters}
              className="inline-flex shrink-0 items-center gap-1 py-1.5 text-xs font-medium text-on-surface-variant hover:text-primary"
            >
              <RotateCcw className="h-3 w-3" /> Reset filters
            </button>
          )}
        </div>

        {/* Modern Toolbar Filter Strip */}
        <div className="flex flex-wrap items-center gap-2 border-b border-outline-variant bg-surface-container-low/60 px-4 py-2.5">
          <div className="relative min-w-[230px] flex-1">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
            <input
              value={inputQuery}
              onChange={(e) => setInputQuery(e.target.value)}
              placeholder="Search sender, recipient, subject, error, Queue ID, Message-ID..."
              aria-label="Search mail ledger"
              className="h-[30px] w-full rounded border border-outline-variant bg-surface-container-lowest pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
            />
            {inputQuery && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => {
                  setInputQuery('')
                  setDebouncedQuery('')
                }}
                className="absolute top-1.5 right-2 rounded p-0.5 text-on-surface-variant hover:text-on-surface"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <DateRangePicker
            value={dateRange}
            onChange={setDateRange}
            timeZone={displayTz}
            tzLabel={shortTzLabel}
          />

          <FilterDropdown
            value={sourceMode === 'server' ? '' : dirFilter}
            onChange={(next) => setDirFilter(next as DirectionFilter)}
            allLabel="All Directions"
            disabled={sourceMode === 'server'}
            disabledLabel="System Outbound"
            icon={<ArrowLeftRight className="h-3.5 w-3.5" />}
            options={[
              { value: 'inbound', label: 'Incoming' },
              { value: 'outbound', label: 'Outgoing' },
            ]}
          />

          <FilterDropdown
            value={domainFilter}
            onChange={setDomainFilter}
            allLabel="All Domains"
            searchable
            searchPlaceholder="Filter domains..."
            mono
            icon={<Globe className="h-3.5 w-3.5" />}
            options={(domainsQ.data?.items ?? []).map((d) => ({
              value: d.name,
              label: d.name,
            }))}
          />

          <FilterDropdown
            value={routeFilter}
            onChange={setRouteFilter}
            allLabel="All Routes"
            searchable={routeOptions.length > 5}
            searchPlaceholder="Filter routes..."
            icon={<Route className="h-3.5 w-3.5" />}
            options={routeOptions}
          />
        </div>

        {/* Active Filter Chips */}
        {hasActiveFilters && (
          <div className="flex flex-wrap items-center gap-1.5 border-b border-outline-variant bg-surface-container-lowest/70 px-4 py-2 text-[11px]">
            <span className="mr-1 font-mono uppercase tracking-wide text-on-surface-variant">Active:</span>
            {isGlobalAdmin && sourceMode !== 'mailbox' && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface">
                Scope: {sourceMode === 'server' ? 'Server Mail' : 'All Traffic'}
                <button
                  type="button"
                  aria-label="Reset scope filter"
                  onClick={() => setSourceMode('mailbox')}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {status && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface">
                Status: {STATUS_TABS.find((t) => t.value === status)?.label ?? status}
                <button
                  type="button"
                  aria-label="Clear status filter"
                  onClick={() => setStatus('')}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {dateRange.preset && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface">
                Date: {formatDateRangeLabel(dateRange, displayTz)}
                <button
                  type="button"
                  aria-label="Clear date filter"
                  onClick={() => setDateRange({ preset: '', fromYMD: '', toYMD: '' })}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {sourceMode !== 'server' && dirFilter && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface">
                Direction: {dirFilter === 'inbound' ? 'Incoming' : 'Outgoing'}
                <button
                  type="button"
                  aria-label="Clear direction filter"
                  onClick={() => setDirFilter('')}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {domainFilter && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-mono font-medium text-on-surface">
                Domain: {domainFilter}
                <button
                  type="button"
                  aria-label="Clear domain filter"
                  onClick={() => setDomainFilter('')}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {routeFilter && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface">
                Route: {formatRouteLabel(routeFilter, true)}
                <button
                  type="button"
                  aria-label="Clear route filter"
                  onClick={() => setRouteFilter('')}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            {debouncedQuery && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-mono font-medium text-on-surface">
                Search: &ldquo;{debouncedQuery}&rdquo;
                <button
                  type="button"
                  aria-label="Clear query filter"
                  onClick={() => {
                    setInputQuery('')
                    setDebouncedQuery('')
                  }}
                  className="text-on-surface-variant hover:text-on-surface"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
            <button
              type="button"
              onClick={resetAllFilters}
              className="ml-auto font-medium text-primary hover:underline"
            >
              Clear all
            </button>
          </div>
        )}

        {/* Ledger Table */}
        {ledgerQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={6} />
          </div>
        ) : ledgerQ.isError ? (
          <div className="p-4">
            <AlertBanner tone="danger">{(ledgerQ.error as Error).message}</AlertBanner>
          </div>
        ) : rows.length === 0 ? (
          <div className="p-6">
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
            <div className={`overflow-x-auto transition-opacity ${ledgerQ.isPlaceholderData && ledgerQ.isFetching ? 'opacity-65' : ''}`}>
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
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] tabular-nums text-on-surface-variant">
                          {formatPanelShortDateTime(row.created_at, displayTz)}
                        </td>
                        <td
                          className="max-w-[240px] truncate px-4 py-2.5 font-mono text-[11px] text-on-surface"
                          title={row.from_addr || '(bounce)'}
                        >
                          {row.from_addr || '(bounce)'}
                        </td>
                        <td
                          className="max-w-[240px] px-4 py-2.5 font-mono text-[11px] text-on-surface"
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
                        <td className="max-w-md px-4 py-2.5">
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
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-primary" title={row.route_used || 'direct'}>
                          {formatRouteLabel(row.route_used, true)}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right" title={row.final_status}>
                          <Badge tone={toneFor(row.final_status)}>{formatStatusLabel(row.final_status)}</Badge>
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
              <div className="space-y-2.5 rounded border border-outline-variant bg-surface-container-low p-3.5 text-xs text-on-surface-variant">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1 font-mono text-[11px]">
                    <div className="truncate text-on-surface" title={eventsQ.data.entry.from_addr || '(bounce)'}>
                      <span className="text-on-surface-variant">From: </span>
                      <span className="font-semibold">{eventsQ.data.entry.from_addr || '(bounce)'}</span>
                    </div>
                    <div className="break-all text-on-surface">
                      <span className="text-on-surface-variant">To: </span>
                      {(eventsQ.data.entry.to_addrs ?? []).join(', ') || '—'}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <Badge tone={eventsQ.data.entry.direction === 'system' ? 'warn' : eventsQ.data.entry.direction === 'inbound' ? 'info' : 'neutral'}>
                      {directionLabel(eventsQ.data.entry.direction)}
                    </Badge>
                    <Badge tone={toneFor(eventsQ.data.entry.final_status)}>
                      {formatStatusLabel(eventsQ.data.entry.final_status)}
                    </Badge>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-outline-variant/60 pt-2 font-mono text-[11px]">
                  <span>
                    <span className="text-on-surface">Recorded:</span>{' '}
                    {formatPanelDateTime(eventsQ.data.entry.created_at, displayTz, { includeSeconds: true })}
                  </span>
                  <span>
                    <span className="text-on-surface">Route:</span> {formatRouteLabel(eventsQ.data.entry.route_used)}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  {eventsQ.data.entry.stalwart_queue_id && (
                    <span className="inline-flex items-center gap-1">
                      <span className="text-on-surface">Queue ID:</span>
                      <CopyChip value={eventsQ.data.entry.stalwart_queue_id} label={eventsQ.data.entry.stalwart_queue_id} />
                    </span>
                  )}
                  {eventsQ.data.entry.message_id && (
                    <span className="inline-flex max-w-full items-center gap-1 truncate">
                      <span className="text-on-surface">Message-ID:</span>
                      <CopyChip value={eventsQ.data.entry.message_id} label={eventsQ.data.entry.message_id} />
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-0.5 font-sans">
                  {eventsQ.data.entry.from_addr && (
                    <button
                      type="button"
                      onClick={() => {
                        const from = eventsQ.data!.entry.from_addr
                        setInputQuery(from)
                        setDebouncedQuery(from)
                        if (eventsQ.data!.entry.direction === 'system') {
                          setSourceMode('server')
                          setDirFilter('')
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
                  {eventsQ.data.entry.final_status === 'quarantined' && onNavigate && (
                    <TabLink
                      tab="quarantine"
                      onNavigate={(t) => {
                        setSelectedID(null)
                        onNavigate(t)
                      }}
                      className="inline-flex items-center gap-1 rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] font-medium text-warning hover:bg-warning/20"
                    >
                      <ShieldAlert className="h-3 w-3" /> Open Quarantine →
                    </TabLink>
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
                        <TabLink
                          tab={eventsQ.data.flowchart.diagnosis.action_tab as NavTab}
                          onNavigate={(t) => {
                            setSelectedID(null)
                            onNavigate(t)
                          }}
                          className={buttonClasses('secondary', 'sm')}
                        >
                          {actionTabLabel(eventsQ.data.flowchart.diagnosis.action_tab)}
                          <ArrowRight className="h-3.5 w-3.5" />
                        </TabLink>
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
                          <Badge tone={toneFor(r.status)}>{formatStatusLabel(r.status)}</Badge>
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
                        <Badge tone={toneFor(ev.status)}>{formatStatusLabel(ev.status)}</Badge>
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
