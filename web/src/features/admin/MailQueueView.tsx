import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GitBranch, Mail, RefreshCw, RotateCcw, Search, Trash2, X } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { classifyQueuedItem } from '@/lib/mail'
import { formatPanelDateTime, formatRetrySchedule, getShortTimeZoneLabel, resolvePanelTimeZone } from '@/lib/time'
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

type QueueItem = components['schemas']['QueueItemDTO']

function formatRecipients(rcpts: unknown): string {
  if (!rcpts || typeof rcpts !== 'object') return '—'
  return Object.keys(rcpts as Record<string, unknown>).join(', ') || '—'
}

export function MailQueueView({ onInspectLedger }: { onInspectLedger?: (ledgerID: string) => void }) {
  const qc = useQueryClient()
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const [pendingRetryID, setPendingRetryID] = useState<string | null>(null)
  const [delTarget, setDelTarget] = useState<QueueItem | null>(null)
  const [err, setErr] = useState('')
  const [delErr, setDelErr] = useState('')
  const [msg, setMsg] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const displayTz = resolvePanelTimeZone(authQ.data?.server_timezone, authQ.data?.user_timezone)
  const shortTzLabel = useMemo(() => getShortTimeZoneLabel(displayTz), [displayTz])

  const queueQ = useQuery({
    queryKey: ['mail-queue'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/queue')),
    refetchInterval: 15_000,
  })

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase()
    const list = queueQ.data?.items ?? []
    if (!q) return list
    return list.filter(
      (item) =>
        item.id.toLowerCase().includes(q) ||
        (item.returnPath ?? '').toLowerCase().includes(q) ||
        (item.subject ?? '').toLowerCase().includes(q) ||
        (item.last_error ?? '').toLowerCase().includes(q) ||
        formatRecipients(item.recipients).toLowerCase().includes(q),
    )
  }, [queueQ.data?.items, search])

  useEffect(() => {
    setPage(1)
  }, [search, pageSize])

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / pageSize))
  useEffect(() => {
    if (page > totalPages) setPage(totalPages)
  }, [page, totalPages])

  const pagedItems = useMemo(() => {
    const start = (page - 1) * pageSize
    return filteredItems.slice(start, start + pageSize)
  }, [filteredItems, page, pageSize])

  const retryMut = useMutation({
    mutationFn: async (id: string) => {
      setPendingRetryID(id)
      return unwrap(await api.POST('/api/v1/mail/queue/{id}/retry', { params: { path: { id } } }))
    },
    onSuccess: (_, id) => {
      setPendingRetryID(null)
      setErr('')
      setMsg(`Retry dispatched for queued message ${id}.`)
      void qc.invalidateQueries({ queryKey: ['mail-queue'] })
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setPendingRetryID(null)
      setMsg('')
      setErr((e as Error).message)
    },
  })

  const retryAllMut = useMutation({
    mutationFn: async (ids: string[]) => {
      for (const id of ids) {
        await unwrap(await api.POST('/api/v1/mail/queue/{id}/retry', { params: { path: { id } } }))
      }
    },
    onSuccess: (_, ids) => {
      setErr('')
      setMsg(`Triggered retry across ${ids.length} queued message(s).`)
      void qc.invalidateQueries({ queryKey: ['mail-queue'] })
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setMsg('')
      setErr((e as Error).message)
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/mail/queue/{id}', { params: { path: { id } } })),
    onSuccess: (_, id) => {
      setDelTarget(null)
      setDelErr('')
      setErr('')
      setMsg(`Removed queued message ${id} from delivery queue.`)
      void qc.invalidateQueries({ queryKey: ['mail-queue'] })
      void qc.invalidateQueries({ queryKey: ['mail-ledger'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setMsg('')
      setDelErr((e as Error).message)
    },
  })

  return (
    <div className="space-y-4 p-6">
      <PageHeader
        title={`Outbound Mail Queue (${(queueQ.data?.items ?? []).length})`}
        subtitle="Outbound and deferred emails waiting to deliver or retry"
        actions={
          <>
            {(queueQ.data?.items ?? []).length > 0 && (
              <Button
                variant="secondary"
                size="sm"
                disabled={retryAllMut.isPending}
                onClick={() => retryAllMut.mutate((queueQ.data?.items ?? []).map((i) => i.id))}
              >
                <RotateCcw className={`h-3.5 w-3.5 ${retryAllMut.isPending ? 'animate-spin' : ''}`} /> Retry All
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={() => void queueQ.refetch()} disabled={queueQ.isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${queueQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
          </>
        }
      />

      {err && <AlertBanner tone="danger">{err}</AlertBanner>}
      {msg && <AlertBanner tone="success">{msg}</AlertBanner>}

      <Card noPadding>
        {/* Filter Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-outline-variant bg-surface-container-low/60 px-4 py-2.5">
          <div className="relative min-w-[240px] max-w-md flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Queue ID, sender, recipient, subject, or error..."
              aria-label="Search outbound mail queue"
              className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
            />
            {search && (
              <button
                type="button"
                aria-label="Clear queue search"
                onClick={() => setSearch('')}
                className="absolute top-2 right-2 rounded p-0.5 text-on-surface-variant hover:text-on-surface"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <span className="font-mono text-[11px] tabular-nums text-on-surface-variant">
            {filteredItems.length} queued message{filteredItems.length === 1 ? '' : 's'}
          </span>
        </div>

        {queueQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={4} />
          </div>
        ) : queueQ.isError ? (
          <div className="p-4">
            <AlertBanner tone="danger">{(queueQ.error as Error).message}</AlertBanner>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={Mail}
              title="Mail queue is clear"
              description={
                search.trim()
                  ? 'No deferred or waiting emails match your search.'
                  : 'No deferred or waiting outbound emails right now.'
              }
              action={
                search.trim() ? (
                  <Button size="sm" variant="secondary" onClick={() => setSearch('')}>
                    Clear Search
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
                    <th className="px-4 py-2.5">Queue ID</th>
                    <th className="px-4 py-2.5">Return Path → Recipients</th>
                    <th className="px-4 py-2.5">Size</th>
                    <th className="whitespace-nowrap px-4 py-2.5">Queued / Next Run ({shortTzLabel})</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {pagedItems.map((item) => {
                    const isRetrying = pendingRetryID === item.id
                    const info = classifyQueuedItem(item.returnPath)
                    return (
                      <tr key={item.id} className="hover:bg-surface-container/50">
                        <td className="px-4 py-3">
                          <div className="flex flex-col items-start gap-1">
                            <Badge tone={info.badgeTone}>{info.badgeLabel}</Badge>
                            <CopyChip value={item.id} label={item.id} />
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-on-surface">
                          <div className="break-all">
                            From: <span className="text-primary">{item.returnPath || '<>'}</span>
                          </div>
                          <div className="mt-0.5 break-all text-on-surface-variant">→ {formatRecipients(item.recipients)}</div>
                          {item.subject ? (
                            <div className="mt-0.5 max-w-md truncate font-sans text-on-surface" title={item.subject}>
                              {item.subject}
                            </div>
                          ) : (
                            info.kind !== 'mail' && <div className="mt-0.5 font-sans text-[11px] text-on-surface-variant">{info.headline}</div>
                          )}
                          {item.last_error && (
                            <div className="mt-0.5 max-w-md truncate font-mono text-[11px] text-warning" title={item.last_error}>
                              {item.last_error}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums text-on-surface-variant">
                          {Math.max(1, Math.round((item.size ?? 0) / 1024))} KB
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] tabular-nums text-on-surface-variant">
                          <div>Queued: {formatPanelDateTime(item.createdAt, displayTz)}</div>
                          <div>
                            {info.timeLabel}: {formatRetrySchedule(item.nextRetry, displayTz)}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            {item.ledger_id && onInspectLedger && (
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => onInspectLedger(item.ledger_id!)}
                              >
                                <GitBranch className="h-3.5 w-3.5" /> Trace
                              </Button>
                            )}
                            <Button variant="secondary" size="sm" disabled={isRetrying} onClick={() => retryMut.mutate(item.id)}>
                              <RotateCcw className={`h-3.5 w-3.5 ${isRetrying ? 'animate-spin' : ''}`} />
                              {isRetrying ? 'Retrying...' : 'Retry Now'}
                            </Button>
                            <Button
                              variant="danger"
                              size="sm"
                              aria-label={`Delete queued message ${item.id}`}
                              onClick={() => {
                                setDelErr('')
                                setDelTarget(item)
                              }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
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
              total={filteredItems.length}
              onPageChange={setPage}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize)
                setPage(1)
              }}
              itemLabel="queued"
              disabled={queueQ.isFetching}
            />
          </>
        )}
      </Card>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => {
          setDelErr('')
          setDelTarget(null)
        }}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Delete Queued Message ${delTarget?.id ?? ''}?`}
        description="Removes this message permanently from the delivery queue without retrying."
        confirmLabel="Delete Queued Mail"
        isPending={delMut.isPending}
        error={delErr}
      />
    </div>
  )
}
