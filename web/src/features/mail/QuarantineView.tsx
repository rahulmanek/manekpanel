import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Eye, RefreshCw, Search, ShieldCheck, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  PageHeader,
  SkeletonRows,
} from '@/components/ui'

type QuarantineItem = components['schemas']['QuarantineItemDTO']

export function QuarantineView() {
  const qc = useQueryClient()
  const [statusFilter, setStatusFilter] = useState('pending')
  const [dirFilter, setDirFilter] = useState<'all' | 'inbound' | 'outbound'>('all')
  const [search, setSearch] = useState('')
  const [selectedID, setSelectedID] = useState<string | null>(null)
  const [rejectTarget, setRejectTarget] = useState<QuarantineItem | null>(null)
  const [actionErr, setActionErr] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isReadOnly = (authQ.data?.role ?? '').toLowerCase() === 'readonly'

  const listQ = useQuery({
    queryKey: ['mail-quarantine', statusFilter],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/quarantine', {
          params: { query: { status: statusFilter || undefined } },
        }),
      ),
  })

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (listQ.data?.items ?? []).filter((item) => {
      if (dirFilter !== 'all' && item.direction !== dirFilter) return false
      if (
        q &&
        !`${item.subject} ${item.from_addr} ${(item.to_addrs ?? []).join(' ')}`.toLowerCase().includes(q)
      ) {
        return false
      }
      return true
    })
  }, [listQ.data?.items, dirFilter, search])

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
      setSelectedID(null)
      void qc.invalidateQueries({ queryKey: ['mail-quarantine'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setActionErr((e as Error).message),
  })

  const rejectMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/quarantine/{id}/reject', { params: { path: { id } } })),
    onSuccess: () => {
      setActionErr('')
      setRejectTarget(null)
      setSelectedID(null)
      void qc.invalidateQueries({ queryKey: ['mail-quarantine'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setActionErr((e as Error).message),
  })

  const selectedItem = filteredItems.find((i) => i.id === selectedID) ?? previewQ.data?.item ?? null

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Quarantine Queue"
        subtitle="Inspect raw RFC-5322 headers/body for messages held by inbound or outbound rules, then Release or Delete"
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search subject or sender..."
                className="w-48 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value)
                setSelectedID(null)
              }}
              className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
            >
              <option value="pending">Pending Review</option>
              <option value="approved">Approved / Released</option>
              <option value="rejected">Rejected / Deleted</option>
              <option value="">All Statuses</option>
            </select>
            <select
              value={dirFilter}
              onChange={(e) => setDirFilter(e.target.value as 'all' | 'inbound' | 'outbound')}
              className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
            >
              <option value="all">All Directions</option>
              <option value="inbound">Inbound</option>
              <option value="outbound">Outbound</option>
            </select>
            <Button variant="secondary" size="sm" onClick={() => void listQ.refetch()} disabled={listQ.isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${listQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
            </Button>
          </>
        }
      />

      {actionErr && !rejectTarget && <AlertBanner tone="danger">{actionErr}</AlertBanner>}

      <div className="grid gap-6 lg:grid-cols-12">
        <Card title={`Messages (${filteredItems.length})`} className="lg:col-span-5" noPadding>
          {listQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={4} />
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="p-5">
              <EmptyState
                icon={ShieldCheck}
                title="Quarantine queue clear"
                description={
                  statusFilter === 'pending'
                    ? 'No messages waiting for review right now.'
                    : 'No quarantined messages match your current filters.'
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {filteredItems.map((item) => (
                <div
                  key={item.id}
                  onClick={() => setSelectedID(item.id)}
                  className={`cursor-pointer px-4 py-3 transition ${
                    selectedID === item.id ? 'border-l-2 border-primary bg-surface-container' : 'hover:bg-surface-container/60'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <Badge tone={item.direction === 'inbound' ? 'info' : 'warn'}>{item.direction}</Badge>
                      <Badge tone={item.status === 'pending' ? 'warn' : item.status === 'approved' ? 'success' : 'danger'}>
                        {item.status}
                      </Badge>
                    </div>
                    <span className="font-mono text-[11px] text-on-surface-variant">
                      {new Date(item.created_at).toLocaleString()}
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
          )}
        </Card>

        <Card
          title="Raw RFC-5322 Message Inspector"
          className="lg:col-span-7"
          action={
            selectedItem &&
            selectedItem.status === 'pending' && (
              <>
                <Button size="sm" onClick={() => approveMut.mutate(selectedItem.id)} disabled={isReadOnly || approveMut.isPending}>
                  <Check className="h-3.5 w-3.5" /> Approve &amp; Release
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  disabled={isReadOnly}
                  onClick={() => {
                    setActionErr('')
                    setRejectTarget(selectedItem)
                  }}
                >
                  <Trash2 className="h-3.5 w-3.5" /> Reject &amp; Delete
                </Button>
              </>
            )
          }
        >
          {!selectedID ? (
            <EmptyState
              icon={Eye}
              title="Select a quarantined message"
              description="Click any message on the left to inspect its full RFC-5322 headers, attachments, and body."
            />
          ) : previewQ.isLoading ? (
            <SkeletonRows count={5} />
          ) : previewQ.isError ? (
            <AlertBanner tone="danger">Failed to load preview: {(previewQ.error as Error).message}</AlertBanner>
          ) : (
            <div className="space-y-3">
              {selectedItem && (
                <div className="rounded border border-outline-variant bg-surface-container px-3.5 py-2.5 font-mono text-xs text-on-surface-variant">
                  <div>
                    <span className="text-on-surface">From:</span> {selectedItem.from_addr}
                  </div>
                  <div>
                    <span className="text-on-surface">To:</span> {(selectedItem.to_addrs ?? []).join(', ')}
                  </div>
                  <div>
                    <span className="text-on-surface">Size:</span> {Math.max(1, Math.round((selectedItem.size_bytes ?? 0) / 1024))} KB
                  </div>
                </div>
              )}
              <pre className="h-96 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3.5 font-mono text-xs text-on-surface">
                {previewQ.data?.raw_eml ?? 'No raw content available.'}
              </pre>
            </div>
          )}
        </Card>
      </div>

      <ConfirmDialog
        open={Boolean(rejectTarget)}
        onClose={() => setRejectTarget(null)}
        onConfirm={() => rejectTarget && rejectMut.mutate(rejectTarget.id)}
        title="Reject & Permanently Delete?"
        description={`Deletes the quarantined message "${rejectTarget?.subject || '(no subject)'}" and wipes its .eml file from disk.`}
        confirmLabel="Reject & Delete"
        isPending={rejectMut.isPending}
        error={actionErr}
      />
    </div>
  )
}
