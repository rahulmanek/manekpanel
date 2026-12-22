import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Eye, GitBranch, RefreshCw, RotateCcw, Search, ShieldCheck, Trash2, X } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { formatPanelDateTime, formatPanelShortDateTime, getShortTimeZoneLabel, resolvePanelTimeZone } from '@/lib/time'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopyChip,
  EmptyState,
  PageHeader,
  Pagination,
  SkeletonRows,
} from '@/components/ui'

type QuarantineItem = components['schemas']['QuarantineItemDTO']
type DirectionFilter = '' | 'inbound' | 'outbound'

const STATUS_TABS: Array<{ value: string; label: string }> = [
  { value: 'pending', label: 'Pending Review' },
  { value: 'approved', label: 'Approved' },
  { value: 'rejected', label: 'Rejected' },
  { value: '', label: 'All' },
]

const VALID_STATUSES = new Set(STATUS_TABS.map((t) => t.value))
const VALID_DIRECTIONS = new Set<DirectionFilter>(['', 'inbound', 'outbound'])
const VALID_PAGE_SIZES = new Set([25, 50, 100, 200])

function readInitialQuarantineURL() {
  if (typeof window === 'undefined') {
    return { status: 'pending', direction: '' as DirectionFilter, q: '', page: 1, size: 25 }
  }
  const sp = new URLSearchParams(window.location.search)
  const rawStatus = sp.get('status') ?? 'pending'
  const rawDir = (sp.get('direction') ?? '') as DirectionFilter
  const rawPage = Number(sp.get('page') ?? '1')
  const rawSize = Number(sp.get('size') ?? '25')
  return {
    status: VALID_STATUSES.has(rawStatus) ? rawStatus : 'pending',
    direction: VALID_DIRECTIONS.has(rawDir) ? rawDir : '',
    q: sp.get('q') ?? '',
    page: Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1,
    size: VALID_PAGE_SIZES.has(rawSize) ? rawSize : 25,
  }
}

function quarantineStatusLabel(status: string): string {
  switch (status) {
    case 'pending':
      return 'Pending'
    case 'approved':
      return 'Approved'
    case 'rejected':
      return 'Rejected'
    default:
      return status
  }
}

function directionLabel(dir: string): string {
  if (dir === 'inbound') return 'Inbound'
  if (dir === 'outbound') return 'Outbound'
  return dir
}

export function QuarantineView({ onInspectLedger }: { onInspectLedger?: (ledgerID: string) => void } = {}) {
  const qc = useQueryClient()
  const initialURL = useMemo(() => readInitialQuarantineURL(), [])
  const [statusFilter, setStatusFilter] = useState(initialURL.status)
  const [dirFilter, setDirFilter] = useState<DirectionFilter>(initialURL.direction)
  const [inputSearch, setInputSearch] = useState(initialURL.q)
  const [debouncedSearch, setDebouncedSearch] = useState(initialURL.q.trim())
  const [page, setPage] = useState(initialURL.page)
  const [pageSize, setPageSize] = useState(initialURL.size)
  const [selectedID, setSelectedID] = useState<string | null>(null)
  const [rejectTarget, setRejectTarget] = useState<QuarantineItem | null>(null)
  const [actionErr, setActionErr] = useState('')
  const [modalErr, setModalErr] = useState('')
  const [actionMsg, setActionMsg] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isReadOnly = (authQ.data?.role ?? '').toLowerCase() === 'readonly'
  const displayTz = resolvePanelTimeZone(authQ.data?.server_timezone, authQ.data?.user_timezone)
  const shortTzLabel = useMemo(() => getShortTimeZoneLabel(displayTz), [displayTz])

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(inputSearch.trim()), 260)
    return () => clearTimeout(t)
  }, [inputSearch])

  const didMountFiltersRef = useRef(false)
  useEffect(() => {
    if (!didMountFiltersRef.current) {
      didMountFiltersRef.current = true
      return
    }
    setPage(1)
  }, [statusFilter, dirFilter, debouncedSearch, pageSize])

  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    const setOrDel = (key: string, val: string, def = '') => {
      if (val && val !== def) url.searchParams.set(key, val)
      else url.searchParams.delete(key)
    }
    setOrDel('status', statusFilter, 'pending')
    setOrDel('direction', dirFilter)
    setOrDel('q', debouncedSearch)
    setOrDel('page', String(page), '1')
    setOrDel('size', String(pageSize), '25')
    const next = url.pathname + url.search + url.hash
    if (window.location.pathname + window.location.search + window.location.hash !== next) {
      window.history.replaceState(null, '', next)
    }
  }, [statusFilter, dirFilter, debouncedSearch, page, pageSize])

  const listQ = useQuery({
    queryKey: ['mail-quarantine', statusFilter, dirFilter, debouncedSearch, page, pageSize],
    placeholderData: keepPreviousData,
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/quarantine', {
          params: {
            query: {
              status: statusFilter || undefined,
              direction: dirFilter || undefined,
              q: debouncedSearch || undefined,
              limit: pageSize,
              offset: (page - 1) * pageSize,
            },
          },
        }),
      ),
  })

  const previewQ = useQuery({
    queryKey: ['mail-quarantine-preview', selectedID],
    enabled: Boolean(selectedID),
    queryFn: async () =>
      unwrap(await api.GET('/api/v1/mail/quarantine/{id}/preview', { params: { path: { id: selectedID! } } })),
  })

  const approveMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/quarantine/{id}/approve', { params: { path: { id } } })),
    onSuccess: () => {
      setActionErr('')
      setActionMsg('Message approved and released for delivery.')
      setSelectedID(null)
      void qc.invalidateQueries({ queryKey: ['mail-quarantine'] })
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setActionMsg('')
      setActionErr((e as Error).message)
    },
  })

  const rejectMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/quarantine/{id}/reject', { params: { path: { id } } })),
    onSuccess: () => {
      setActionErr('')
      setModalErr('')
      setActionMsg('Quarantined message rejected and permanently removed.')
      setRejectTarget(null)
      setSelectedID(null)
      void qc.invalidateQueries({ queryKey: ['mail-quarantine'] })
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setActionMsg('')
      setModalErr((e as Error).message)
    },
  })

  const items = listQ.data?.items ?? []
  const total = listQ.data?.total ?? items.length
  const selectedItem = items.find((i) => i.id === selectedID) ?? previewQ.data?.item ?? null
  const hasActiveFilters = Boolean(inputSearch.trim() || dirFilter || statusFilter !== 'pending')

  const resetAllFilters = () => {
    setStatusFilter('pending')
    setDirFilter('')
    setInputSearch('')
    setDebouncedSearch('')
    setSelectedID(null)
    setPage(1)
  }

  return (
    <div className="space-y-4 p-6">
      <PageHeader
        title="Quarantine"
        subtitle="Inspect messages held by rules before releasing them for delivery or permanently deleting them"
        actions={
          <Button variant="secondary" size="sm" onClick={() => void listQ.refetch()} disabled={listQ.isFetching}>
            <RefreshCw className={`h-3.5 w-3.5 ${listQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </Button>
        }
      />

      {actionErr && <AlertBanner tone="danger">{actionErr}</AlertBanner>}
      {actionMsg && <AlertBanner tone="success">{actionMsg}</AlertBanner>}

      <Card noPadding>
        {/* Status Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-outline-variant px-4">
          <div className="-mb-px flex flex-wrap items-center gap-1 overflow-x-auto">
            {STATUS_TABS.map((tab) => {
              const active = statusFilter === tab.value
              return (
                <button
                  key={tab.label}
                  type="button"
                  onClick={() => {
                    setStatusFilter(tab.value)
                    setSelectedID(null)
                  }}
                  className={`inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-medium transition ${
                    active
                      ? 'border-primary text-primary'
                      : 'border-transparent text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  <span>{tab.label}</span>
                  {active && (
                    <span className="rounded-full bg-primary/15 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-primary">
                      {total}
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

        {/* Search & Direction Filter Strip */}
        <div className="flex flex-wrap items-center gap-2 bg-surface-container-low/60 px-4 py-2.5">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
            <input
              value={inputSearch}
              onChange={(e) => setInputSearch(e.target.value)}
              placeholder="Search subject, sender, recipient, or domain..."
              aria-label="Search quarantined messages"
              className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
            />
            {inputSearch && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => {
                  setInputSearch('')
                  setDebouncedSearch('')
                }}
                className="absolute top-2 right-2 rounded p-0.5 text-on-surface-variant hover:text-on-surface"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <select
            aria-label="Filter direction"
            value={dirFilter}
            onChange={(e) => {
              setDirFilter(e.target.value as DirectionFilter)
              setSelectedID(null)
            }}
            className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
          >
            <option value="">All Directions</option>
            <option value="inbound">Inbound</option>
            <option value="outbound">Outbound</option>
          </select>
        </div>
      </Card>

      <div className="grid gap-5 lg:grid-cols-12">
        <Card title={`Messages (${total})`} className="lg:col-span-5" noPadding>
          {listQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={5} />
            </div>
          ) : listQ.isError ? (
            <div className="p-4">
              <AlertBanner tone="danger">{(listQ.error as Error).message}</AlertBanner>
            </div>
          ) : items.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={ShieldCheck}
                title="Quarantine queue clear"
                description={
                  hasActiveFilters
                    ? 'No quarantined messages match your current filters.'
                    : 'No messages waiting for review right now.'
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
              <div
                className={`divide-y divide-outline-variant transition-opacity ${
                  listQ.isPlaceholderData && listQ.isFetching ? 'opacity-65' : ''
                }`}
              >
                {items.map((item) => (
                  <div
                    key={item.id}
                    onClick={() => setSelectedID(item.id)}
                    className={`cursor-pointer border-l-2 px-4 py-3 transition ${
                      selectedID === item.id ? 'border-l-primary bg-surface-container' : 'border-l-transparent hover:bg-surface-container/60'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Badge tone={item.direction === 'inbound' ? 'info' : 'warn'}>{directionLabel(item.direction)}</Badge>
                        <Badge tone={item.status === 'pending' ? 'warn' : item.status === 'approved' ? 'success' : 'danger'}>
                          {quarantineStatusLabel(item.status)}
                        </Badge>
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-on-surface-variant">
                        {formatPanelShortDateTime(item.created_at, displayTz)}
                      </span>
                    </div>
                    <div className="mt-1.5 truncate text-[13px] font-medium text-on-surface">
                      {item.subject || '(no subject)'}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-on-surface-variant">
                      {item.from_addr} → {(item.to_addrs ?? []).join(', ')}
                    </div>
                  </div>
                ))}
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
                disabled={listQ.isFetching}
              />
            </>
          )}
        </Card>

        <Card
          title="Message Inspector"
          className="lg:col-span-7"
          action={
            selectedItem && (
              <>
                {selectedItem.ledger_id && onInspectLedger && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => onInspectLedger(selectedItem.ledger_id)}
                  >
                    <GitBranch className="h-3.5 w-3.5" /> Trace
                  </Button>
                )}
                {selectedItem.status === 'pending' && (
                  <>
                    <Button size="sm" onClick={() => approveMut.mutate(selectedItem.id)} disabled={isReadOnly || approveMut.isPending}>
                      <Check className="h-3.5 w-3.5" /> Approve &amp; Release
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={isReadOnly}
                      onClick={() => {
                        setModalErr('')
                        setRejectTarget(selectedItem)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Reject &amp; Delete
                    </Button>
                  </>
                )}
              </>
            )
          }
        >
          {!selectedID ? (
            <EmptyState
              icon={Eye}
              title="Select a quarantined message"
              description="Click any held message on the left to inspect its headers, raw MIME content, and delivery trace."
            />
          ) : previewQ.isLoading ? (
            <SkeletonRows count={5} />
          ) : previewQ.isError ? (
            <AlertBanner tone="danger">Failed to load preview: {(previewQ.error as Error).message}</AlertBanner>
          ) : (
            <div className="space-y-3">
              {selectedItem && (
                <div className="space-y-1.5 rounded border border-outline-variant bg-surface-container px-3.5 py-2.5 font-mono text-xs text-on-surface-variant">
                  <div className="break-all">
                    <span className="text-on-surface">From:</span> {selectedItem.from_addr}
                  </div>
                  <div className="break-all">
                    <span className="text-on-surface">To:</span> {(selectedItem.to_addrs ?? []).join(', ')}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-0.5 text-[11px]">
                    <span>
                      <span className="text-on-surface">Held ({shortTzLabel}):</span>{' '}
                      {formatPanelDateTime(selectedItem.created_at, displayTz, { includeSeconds: true })}
                    </span>
                    <span>
                      <span className="text-on-surface">Size:</span>{' '}
                      {Math.max(1, Math.round((selectedItem.size_bytes ?? 0) / 1024))} KB
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="text-on-surface">ID:</span>
                      <CopyChip value={selectedItem.id} label={selectedItem.id.slice(0, 8)} />
                    </span>
                  </div>
                </div>
              )}
              <pre className="h-[460px] overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3.5 font-mono text-xs text-on-surface">
                {previewQ.data?.raw_eml ?? 'No raw content available.'}
              </pre>
            </div>
          )}
        </Card>
      </div>

      <ConfirmDialog
        open={Boolean(rejectTarget)}
        onClose={() => {
          setModalErr('')
          setRejectTarget(null)
        }}
        onConfirm={() => rejectTarget && rejectMut.mutate(rejectTarget.id)}
        title="Reject & Permanently Delete?"
        description={`Deletes the quarantined message "${rejectTarget?.subject || '(no subject)'}" and wipes its .eml file from disk.`}
        confirmLabel="Reject & Delete"
        isPending={rejectMut.isPending}
        error={modalErr}
      />
    </div>
  )
}
