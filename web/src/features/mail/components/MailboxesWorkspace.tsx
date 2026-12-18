import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Forward,
  Globe,
  Mail,
  Plus,
  Search,
  Settings2,
  Trash2,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  BareInput,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'
import { AliasesWorkspace } from './AliasesWorkspace'
import { MailboxInspectorDrawer } from './MailboxInspectorDrawer'
import { formatUsage, generateStrongPassword, parseAutoresponder } from './mailboxHelpers'

type MailboxDTO = components['schemas']['MailboxDTO']
type DomainDTO = components['schemas']['DomainDTO']

type MailboxFilterMode = 'all' | 'suspended' | 'autoresponder' | 'near_quota' | 'direct' | 'relay'
type MailboxSortMode = 'email_asc' | 'usage_desc'

export function MailboxesWorkspace({
  domains,
  selectedDomainID,
  lockedDomainID,
  onSelectDomainID,
  subTab,
  onSubTabChange,
  initialSearch = '',
  panelHost,
  isAdmin,
  isReadOnly,
  onOpenDomainDNS,
}: {
  domains: DomainDTO[]
  selectedDomainID: string | null
  lockedDomainID?: string
  onSelectDomainID?: (id: string | null) => void
  subTab: 'accounts' | 'aliases'
  onSubTabChange: (t: 'accounts' | 'aliases') => void
  initialSearch?: string
  panelHost?: string
  isAdmin: boolean
  isReadOnly: boolean
  onOpenDomainDNS?: (domainID: string) => void
}) {
  const qc = useQueryClient()
  const scopedDomainID = lockedDomainID ?? selectedDomainID
  const scopedDomain = useMemo(
    () => (scopedDomainID ? domains.find((d) => d.id === scopedDomainID) ?? null : null),
    [domains, scopedDomainID],
  )

  // List filters, sorting & pagination
  const [search, setSearch] = useState(initialSearch)
  const [statusFilter, setStatusFilter] = useState<MailboxFilterMode>('all')
  const [sortBy, setSortBy] = useState<MailboxSortMode>('email_asc')
  const [pageSize, setPageSize] = useState(25)
  const [page, setPage] = useState(1)

  // Selection & bulk action state
  const [selectedIDs, setSelectedIDs] = useState<Record<string, boolean>>({})
  const [bulkQuotaGB, setBulkQuotaGB] = useState('2')
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkConfirmDeleteOpen, setBulkConfirmDeleteOpen] = useState(false)

  // Create drawer state
  const [createDrawerOpen, setCreateDrawerOpen] = useState(false)
  const [createDomainID, setCreateDomainID] = useState('')
  const [localPart, setLocalPart] = useState('')
  const [password, setPassword] = useState('')
  const [quotaGB, setQuotaGB] = useState('1')
  const [outboundMode, setOutboundMode] = useState<'direct' | 'relay'>('direct')
  const [relayID, setRelayID] = useState('')
  const [selectedPolicyIDs, setSelectedPolicyIDs] = useState<string[]>([])

  // Row & inspector feedback
  const [err, setErr] = useState('')
  const [rowErr, setRowErr] = useState('')
  const [rowNotice, setRowNotice] = useState('')
  const [savedID, setSavedID] = useState<string | null>(null)
  const [pendingRouteID, setPendingRouteID] = useState<string | null>(null)
  const [pendingSsoID, setPendingSsoID] = useState<string | null>(null)
  const [inspectorTarget, setInspectorTarget] = useState<MailboxDTO | null>(null)

  useEffect(() => {
    if (initialSearch) setSearch(initialSearch)
  }, [initialSearch])

  useEffect(() => {
    setPage(1)
    setSelectedIDs({})
    setRowErr('')
  }, [scopedDomainID, search, statusFilter, sortBy, pageSize])

  const relaysQ = useQuery({
    queryKey: ['admin-relays'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays')),
  })
  const mbsQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })
  const policiesQ = useQuery({
    queryKey: ['mail-policies'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/policies')),
  })

  const relays = relaysQ.data?.items ?? []
  const policies = policiesQ.data?.items ?? []
  const allMailboxes = mbsQ.data?.items ?? []

  const domainMailboxes = useMemo(() => {
    if (!scopedDomainID) return allMailboxes
    return allMailboxes.filter((mb) => mb.domain_id === scopedDomainID)
  }, [allMailboxes, scopedDomainID])

  const filteredMailboxes = useMemo(() => {
    const q = search.trim().toLowerCase()
    const rows = domainMailboxes.filter((mb) => {
      if (q && !mb.email.toLowerCase().includes(q)) return false
      const ar = parseAutoresponder(mb.autoresponder_json)
      const usage = formatUsage(mb.used_bytes ?? 0, mb.quota_bytes)
      if (statusFilter === 'suspended' && mb.is_active) return false
      if (statusFilter === 'autoresponder' && !ar.enabled) return false
      if (statusFilter === 'near_quota' && !usage.nearLimit) return false
      if (statusFilter === 'direct' && mb.outbound_mode === 'relay') return false
      if (statusFilter === 'relay' && mb.outbound_mode !== 'relay') return false
      return true
    })
    rows.sort((a, b) => {
      if (sortBy === 'usage_desc') {
        return (b.used_bytes ?? 0) - (a.used_bytes ?? 0) || a.email.localeCompare(b.email)
      }
      return a.email.localeCompare(b.email)
    })
    return rows
  }, [domainMailboxes, search, statusFilter, sortBy])

  const totalPages = Math.max(1, Math.ceil(filteredMailboxes.length / pageSize))
  const safePage = Math.min(page, totalPages)
  const pagedMailboxes = useMemo(() => {
    const start = (safePage - 1) * pageSize
    return filteredMailboxes.slice(start, start + pageSize)
  }, [filteredMailboxes, safePage, pageSize])

  const activeCreateDomainID = scopedDomainID || createDomainID || domains[0]?.id || ''
  const activeCreateDomainName = useMemo(
    () => domains.find((d) => d.id === activeCreateDomainID)?.name ?? 'domain.com',
    [domains, activeCreateDomainID],
  )

  const selectedList = useMemo(
    () => domainMailboxes.filter((mb) => selectedIDs[mb.id]),
    [domainMailboxes, selectedIDs],
  )
  const allOnPageSelected =
    pagedMailboxes.length > 0 && pagedMailboxes.every((mb) => Boolean(selectedIDs[mb.id]))

  const toggleCreatePolicy = (id: string) => {
    setSelectedPolicyIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const createMut = useMutation({
    mutationFn: async () => {
      const gb = Number(quotaGB)
      const quotaBytes = Number.isFinite(gb) && gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0
      return unwrap(
        await api.POST('/api/v1/mail/mailboxes', {
          body: {
            domain_id: activeCreateDomainID,
            local_part: localPart.trim().replace(/@.*/, ''),
            password,
            quota_bytes: quotaBytes,
            outbound_mode: outboundMode,
            relay_profile_id: outboundMode === 'relay' && relayID ? relayID : undefined,
            max_sends_per_hour: 0,
            policy_ids: selectedPolicyIDs,
          },
        }),
      )
    },
    onSuccess: () => {
      setLocalPart('')
      setPassword('')
      setSelectedPolicyIDs([])
      setErr('')
      setCreateDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const updateRouteMut = useMutation({
    mutationFn: async ({ mb, routeVal }: { mb: MailboxDTO; routeVal: string }) => {
      setPendingRouteID(mb.id)
      const ar = parseAutoresponder(mb.autoresponder_json)
      return unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}', {
          params: { path: { id: mb.id } },
          body: {
            outbound_mode: routeVal === 'direct' ? 'direct' : 'relay',
            relay_profile_id: routeVal === 'direct' ? undefined : routeVal,
            quota_bytes: mb.quota_bytes,
            is_active: mb.is_active,
            max_sends_per_hour: mb.max_sends_per_hour,
            autoresponder_json: ar,
          },
        }),
      )
    },
    onSuccess: (_res, vars) => {
      setPendingRouteID(null)
      setRowErr('')
      setSavedID(vars.mb.id)
      setTimeout(() => setSavedID((prev) => (prev === vars.mb.id ? null : prev)), 2000)
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
    },
    onError: (e) => {
      setPendingRouteID(null)
      setRowErr((e as Error).message)
    },
  })

  const runBulkUpdate = async (
    label: string,
    buildBody: (mb: MailboxDTO) => {
      outbound_mode: 'direct' | 'relay'
      relay_profile_id?: string
      quota_bytes: number
      is_active: boolean
      max_sends_per_hour: number
      autoresponder_json: ReturnType<typeof parseAutoresponder>
    },
  ) => {
    if (selectedList.length === 0 || isReadOnly) return
    setBulkBusy(true)
    setRowErr('')
    setRowNotice('')
    let ok = 0
    let fail = 0
    for (const mb of selectedList) {
      try {
        await unwrap(
          await api.PUT('/api/v1/mail/mailboxes/{id}', {
            params: { path: { id: mb.id } },
            body: buildBody(mb),
          }),
        )
        ok++
      } catch {
        fail++
      }
    }
    setBulkBusy(false)
    setSelectedIDs({})
    void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
    if (fail > 0) {
      setRowErr(`${label}: updated ${ok}, failed ${fail}.`)
    } else {
      setRowNotice(`${label}: updated ${ok} mailbox${ok === 1 ? '' : 'es'}.`)
      setTimeout(() => setRowNotice(''), 3000)
    }
  }

  const runBulkDelete = async () => {
    if (selectedList.length === 0 || isReadOnly) return
    setBulkBusy(true)
    setRowErr('')
    setRowNotice('')
    let ok = 0
    let fail = 0
    for (const mb of selectedList) {
      try {
        await unwrap(await api.DELETE('/api/v1/mail/mailboxes/{id}', { params: { path: { id: mb.id } } }))
        ok++
      } catch {
        fail++
      }
    }
    setBulkBusy(false)
    setBulkConfirmDeleteOpen(false)
    setSelectedIDs({})
    void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
    void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    if (fail > 0) {
      setRowErr(`Deleted ${ok}, failed ${fail}.`)
    } else {
      setRowNotice(`Deleted ${ok} mailbox${ok === 1 ? '' : 'es'}.`)
      setTimeout(() => setRowNotice(''), 3000)
    }
  }

  const openWebmailSSO = async (mb: MailboxDTO) => {
    setRowErr('')
    setPendingSsoID(mb.id)
    const popup = window.open('about:blank', '_blank')
    try {
      const res = unwrap(
        await api.POST('/api/v1/mail/mailboxes/{id}/webmail-sso', {
          params: { path: { id: mb.id } },
        }),
      )
      if (popup && !popup.closed) {
        popup.location.assign(res.launch_url)
      } else {
        window.open(res.launch_url, '_blank')
      }
    } catch (e) {
      if (popup && !popup.closed) popup.close()
      setRowErr((e as Error).message)
    } finally {
      setPendingSsoID(null)
    }
  }

  return (
    <div className="space-y-4">
      {/* Domain Context Bar + Sub-Tab Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2.5">
          {scopedDomain ? (
            <>
              <Globe className="h-4 w-4 shrink-0 text-primary" />
              <span className="font-mono text-sm font-semibold text-on-surface">{scopedDomain.name}</span>
              <Badge tone={scopedDomain.mail_routing === 'remote' ? 'warn' : 'success'}>
                {scopedDomain.mail_routing === 'remote' ? 'Remote MX' : 'Local MX'}
              </Badge>
              <Badge tone={scopedDomain.catch_all_email ? 'info' : 'neutral'}>
                Catch-all: {scopedDomain.catch_all_email ? scopedDomain.catch_all_email : 'Off'}
              </Badge>
              {onOpenDomainDNS && (
                <button
                  type="button"
                  onClick={() => onOpenDomainDNS(scopedDomain.id)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  DNS &amp; Routing <ArrowRight className="h-3 w-3" />
                </button>
              )}
            </>
          ) : (
            <>
              <Mail className="h-4 w-4 shrink-0 text-primary" />
              <span className="text-sm font-semibold text-on-surface">All Domains</span>
              <Badge tone="neutral">{domains.length} domains</Badge>
            </>
          )}
        </div>

        <div className="inline-flex rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
          <button
            type="button"
            onClick={() => onSubTabChange('accounts')}
            className={`rounded-sm px-3 py-1 font-medium transition ${
              subTab === 'accounts'
                ? 'bg-primary text-on-primary font-semibold'
                : 'text-on-surface-variant hover:text-on-surface'
            }`}
          >
            Email Accounts ({domainMailboxes.length})
          </button>
          <button
            type="button"
            onClick={() => onSubTabChange('aliases')}
            className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1 font-medium transition ${
              subTab === 'aliases'
                ? 'bg-primary text-on-primary font-semibold'
                : 'text-on-surface-variant hover:text-on-surface'
            }`}
          >
            <Forward className="h-3.5 w-3.5" /> Forwarders &amp; Aliases
          </button>
        </div>
      </div>

      {subTab === 'aliases' ? (
        <AliasesWorkspace
          domains={domains}
          selectedDomainID={scopedDomainID}
          lockedDomainID={lockedDomainID}
          onSelectDomainID={(id) => onSelectDomainID?.(id)}
          isReadOnly={isReadOnly}
        />
      ) : (
        <Card
          title={scopedDomain ? `Mailboxes on ${scopedDomain.name} (${filteredMailboxes.length})` : `All Mailboxes (${filteredMailboxes.length})`}
          action={
            <>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search email..."
                  className="w-44 rounded border border-outline-variant bg-surface-container-lowest py-1 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
              <select
                aria-label="Filter mailboxes"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as MailboxFilterMode)}
                className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                <option value="all">Filter: All</option>
                <option value="suspended">Suspended Only</option>
                <option value="autoresponder">With Auto-Reply</option>
                <option value="near_quota">Near Quota (≥85%)</option>
                <option value="direct">Route: Direct IP</option>
                <option value="relay">Route: SMTP Relay</option>
              </select>
              <select
                aria-label="Sort mailboxes"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as MailboxSortMode)}
                className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                <option value="email_asc">Sort: Email A–Z</option>
                <option value="usage_desc">Sort: Storage High–Low</option>
              </select>
              <Button
                size="sm"
                disabled={isReadOnly || domains.length === 0}
                onClick={() => {
                  setErr('')
                  if (scopedDomainID) setCreateDomainID(scopedDomainID)
                  setCreateDrawerOpen(true)
                }}
              >
                <Plus className="h-3.5 w-3.5" /> Create Email Account
              </Button>
            </>
          }
          noPadding
        >
          {rowErr && (
            <div className="border-b border-outline-variant p-4">
              <AlertBanner tone="danger">{rowErr}</AlertBanner>
            </div>
          )}
          {rowNotice && (
            <div className="border-b border-outline-variant p-4">
              <AlertBanner tone="success">{rowNotice}</AlertBanner>
            </div>
          )}

          {/* Bulk Action Bar */}
          {selectedList.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-primary/40 bg-primary-container/25 px-4 py-2.5">
              <div className="flex items-center gap-2 text-xs">
                <Badge tone="info">{selectedList.length} selected</Badge>
                <button
                  type="button"
                  onClick={() => setSelectedIDs({})}
                  className="text-on-surface-variant hover:text-on-surface hover:underline"
                >
                  Clear selection
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Bulk switch outbound route"
                  disabled={bulkBusy || isReadOnly}
                  defaultValue=""
                  onChange={(e) => {
                    const val = e.target.value
                    if (!val) return
                    e.target.value = ''
                    void runBulkUpdate(
                      val === 'direct' ? 'Route Direct IP' : 'Route SMTP Relay',
                      (mb) => ({
                        outbound_mode: val === 'direct' ? 'direct' : 'relay',
                        relay_profile_id: val === 'direct' ? undefined : val,
                        quota_bytes: mb.quota_bytes,
                        is_active: mb.is_active,
                        max_sends_per_hour: mb.max_sends_per_hour,
                        autoresponder_json: parseAutoresponder(mb.autoresponder_json),
                      }),
                    )
                  }}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
                >
                  <option value="">Switch Route...</option>
                  <option value="direct">Set Direct (Server IP)</option>
                  {relays.map((rp) => (
                    <option key={rp.id} value={rp.id}>
                      Set Relay: {rp.name}
                    </option>
                  ))}
                </select>

                <div className="flex items-center gap-1">
                  <input
                    type="number"
                    min="0"
                    step="0.5"
                    value={bulkQuotaGB}
                    onChange={(e) => setBulkQuotaGB(e.target.value)}
                    aria-label="Bulk quota GB"
                    className="w-16 rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-xs text-on-surface"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={bulkBusy || isReadOnly}
                    onClick={() => {
                      const gb = Number(bulkQuotaGB)
                      const qb = Number.isFinite(gb) && gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0
                      void runBulkUpdate(`Set quota ${gb > 0 ? `${gb} GB` : 'Unlimited'}`, (mb) => ({
                        outbound_mode: mb.outbound_mode === 'relay' ? 'relay' : 'direct',
                        relay_profile_id: mb.relay_profile_id || undefined,
                        quota_bytes: qb,
                        is_active: mb.is_active,
                        max_sends_per_hour: mb.max_sends_per_hour,
                        autoresponder_json: parseAutoresponder(mb.autoresponder_json),
                      }))
                    }}
                  >
                    Set GB
                  </Button>
                </div>

                <Button
                  variant="secondary"
                  size="sm"
                  disabled={bulkBusy || isReadOnly}
                  onClick={() =>
                    void runBulkUpdate('Suspend', (mb) => ({
                      outbound_mode: mb.outbound_mode === 'relay' ? 'relay' : 'direct',
                      relay_profile_id: mb.relay_profile_id || undefined,
                      quota_bytes: mb.quota_bytes,
                      is_active: false,
                      max_sends_per_hour: mb.max_sends_per_hour,
                      autoresponder_json: parseAutoresponder(mb.autoresponder_json),
                    }))
                  }
                >
                  Suspend
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={bulkBusy || isReadOnly}
                  onClick={() =>
                    void runBulkUpdate('Activate', (mb) => ({
                      outbound_mode: mb.outbound_mode === 'relay' ? 'relay' : 'direct',
                      relay_profile_id: mb.relay_profile_id || undefined,
                      quota_bytes: mb.quota_bytes,
                      is_active: true,
                      max_sends_per_hour: mb.max_sends_per_hour,
                      autoresponder_json: parseAutoresponder(mb.autoresponder_json),
                    }))
                  }
                >
                  Activate
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  disabled={bulkBusy || isReadOnly}
                  onClick={() => setBulkConfirmDeleteOpen(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" /> Delete
                </Button>
              </div>
            </div>
          )}

          {mbsQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={4} />
            </div>
          ) : filteredMailboxes.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={Mail}
                title={
                  search || statusFilter !== 'all'
                    ? 'No matching mailboxes'
                    : scopedDomain
                      ? `No mailboxes on ${scopedDomain.name}`
                      : 'No email accounts yet'
                }
                description={
                  domains.length === 0
                    ? 'Add a mail domain first before creating mailbox accounts.'
                    : 'Create an email account with dedicated quota and Direct IP or SMTP relay routing.'
                }
                action={
                  domains.length > 0 &&
                  !search &&
                  statusFilter === 'all' && (
                    <Button
                      size="sm"
                      onClick={() => {
                        if (scopedDomainID) setCreateDomainID(scopedDomainID)
                        setCreateDrawerOpen(true)
                      }}
                    >
                      <Plus className="h-3.5 w-3.5" /> Create Email Account
                    </Button>
                  )
                }
              />
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container/70 font-mono text-[11px] uppercase tracking-wider text-on-surface-variant">
                    <tr>
                      <th className="w-10 px-4 py-2.5">
                        <input
                          type="checkbox"
                          aria-label="Select all mailboxes on page"
                          checked={allOnPageSelected}
                          onChange={(e) => {
                            const checked = e.target.checked
                            setSelectedIDs((prev) => {
                              const next = { ...prev }
                              for (const mb of pagedMailboxes) {
                                if (checked) next[mb.id] = true
                                else delete next[mb.id]
                              }
                              return next
                            })
                          }}
                          className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                        />
                      </th>
                      <th className="px-4 py-2.5">Mailbox</th>
                      <th className="w-48 px-4 py-2.5">Storage</th>
                      <th className="w-48 px-4 py-2.5">Outbound Route</th>
                      <th className="w-44 px-4 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-outline-variant">
                    {pagedMailboxes.map((mb) => {
                      const ar = parseAutoresponder(mb.autoresponder_json)
                      const usage = formatUsage(mb.used_bytes ?? 0, mb.quota_bytes)
                      const atIdx = mb.email.indexOf('@')
                      const local = atIdx > 0 ? mb.email.slice(0, atIdx) : mb.email
                      const domPart = atIdx > 0 ? mb.email.slice(atIdx) : ''
                      return (
                        <tr
                          key={mb.id}
                          className={`transition hover:bg-surface-container/40 ${
                            !mb.is_active ? 'opacity-75' : ''
                          }`}
                        >
                          <td className="px-4 py-3">
                            <input
                              type="checkbox"
                              aria-label={`Select ${mb.email}`}
                              checked={Boolean(selectedIDs[mb.id])}
                              onChange={(e) => {
                                const checked = e.target.checked
                                setSelectedIDs((prev) => {
                                  const next = { ...prev }
                                  if (checked) next[mb.id] = true
                                  else delete next[mb.id]
                                  return next
                                })
                              }}
                              className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                            />
                          </td>

                          <td className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                onClick={() => setInspectorTarget(mb)}
                                className="text-left font-mono text-[13px] hover:underline"
                              >
                                <span className="font-semibold text-on-surface">{local}</span>
                                <span className="text-on-surface-variant">{domPart}</span>
                              </button>
                              {!mb.is_active && <Badge tone="danger">Suspended</Badge>}
                              {mb.max_sends_per_hour > 0 && <Badge tone="info">{mb.max_sends_per_hour}/hr</Badge>}
                              {ar.enabled && <Badge tone="warn">Auto-Reply</Badge>}
                              {savedID === mb.id && (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-on-success-container">
                                  <Check className="h-3 w-3" /> Saved
                                </span>
                              )}
                            </div>
                          </td>

                          <td className="px-4 py-3">
                            <div className="space-y-1">
                              <div className="h-1.5 w-32 overflow-hidden rounded-full bg-surface-container-high">
                                <div
                                  className={`h-full ${usage.nearLimit ? 'bg-error' : 'bg-primary'}`}
                                  style={{ width: `${usage.pct}%` }}
                                />
                              </div>
                              <div
                                className={`font-mono text-[11px] tabular-nums ${
                                  usage.nearLimit ? 'text-on-error-container' : 'text-on-surface-variant'
                                }`}
                              >
                                {usage.text}
                              </div>
                            </div>
                          </td>

                          <td className="px-4 py-3">
                            <select
                              aria-label={`Outbound route for ${mb.email}`}
                              value={mb.outbound_mode === 'relay' && mb.relay_profile_id ? mb.relay_profile_id : 'direct'}
                              disabled={isReadOnly || pendingRouteID === mb.id}
                              onChange={(e) =>
                                updateRouteMut.mutate({ mb, routeVal: e.target.value })
                              }
                              className="w-44 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none disabled:opacity-50"
                            >
                              <option value="direct">Direct (Server IP)</option>
                              {mb.outbound_mode === 'relay' &&
                                mb.relay_profile_id &&
                                !relays.some((rp) => rp.id === mb.relay_profile_id) && (
                                  <option value={mb.relay_profile_id}>
                                    {isAdmin ? 'Unavailable Relay — switch to Direct' : 'Assigned SMTP Relay'}
                                  </option>
                                )}
                              {relays.map((rp) => (
                                <option key={rp.id} value={rp.id}>
                                  {rp.name} ({rp.provider})
                                </option>
                              ))}
                            </select>
                          </td>

                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={isReadOnly || !mb.is_active || pendingSsoID === mb.id}
                                title={mb.is_active ? `Open Webmail as ${mb.email}` : 'Activate mailbox to open Webmail'}
                                onClick={() => void openWebmailSSO(mb)}
                              >
                                <ExternalLink className="h-3.5 w-3.5" />
                                {pendingSsoID === mb.id ? 'Opening...' : 'Webmail'}
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => setInspectorTarget(mb)}
                              >
                                <Settings2 className="h-3.5 w-3.5" /> Manage
                              </Button>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>

              {/* Pagination Footer */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-outline-variant bg-surface-container-low px-4 py-2.5 text-xs text-on-surface-variant">
                <span>
                  Showing{' '}
                  <strong className="font-mono text-on-surface">
                    {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filteredMailboxes.length)}
                  </strong>{' '}
                  of <strong className="font-mono text-on-surface">{filteredMailboxes.length}</strong>
                </span>
                <div className="flex items-center gap-3">
                  <select
                    aria-label="Rows per page"
                    value={pageSize}
                    onChange={(e) => setPageSize(Number(e.target.value))}
                    className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 text-xs text-on-surface"
                  >
                    <option value={25}>25 / page</option>
                    <option value={50}>50 / page</option>
                    <option value={100}>100 / page</option>
                  </select>
                  <div className="inline-flex items-center gap-1">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={safePage <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                    </Button>
                    <span className="px-2 font-mono text-xs text-on-surface">
                      {safePage} / {totalPages}
                    </span>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={safePage >= totalPages}
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      <ChevronRight className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              </div>
            </>
          )}
        </Card>
      )}

      {/* Slide-Over Create Mailbox Drawer */}
      <Drawer
        open={createDrawerOpen}
        onClose={() => setCreateDrawerOpen(false)}
        title="Create Email Account"
        subtitle="Provisions mailbox credentials, quota, outbound routing, and optional filter policies"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          {!lockedDomainID ? (
            <Select
              label="Domain"
              value={activeCreateDomainID}
              onChange={(e) => setCreateDomainID(e.target.value)}
              required
            >
              {domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </Select>
          ) : (
            <div className="rounded border border-outline-variant bg-surface-container-low px-3 py-2 text-xs">
              Domain: <span className="font-mono font-semibold text-on-surface">{activeCreateDomainName}</span>
            </div>
          )}

          <label className="block space-y-1.5 text-xs">
            <span className="font-medium text-on-surface-variant">Username</span>
            <div className="flex overflow-hidden rounded border border-outline-variant bg-surface-container-lowest focus-within:border-primary">
              <BareInput
                noAutofill
                name="create_mailbox_local"
                required
                value={localPart}
                onChange={(e) => setLocalPart(e.target.value.replace(/@.*/, ''))}
                placeholder="sales"
                className="w-full bg-transparent px-3 py-2 font-mono text-[13px] text-on-surface outline-none placeholder:text-outline"
              />
              <span className="flex items-center border-l border-outline-variant bg-surface-container px-2.5 font-mono text-xs text-on-surface-variant">
                @{activeCreateDomainName}
              </span>
            </div>
          </label>

          <PasswordInput
            label="Password"
            name="create_mailbox_secret"
            required
            minLength={8}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onGenerate={() => setPassword(generateStrongPassword())}
            placeholder="Min 8 characters"
          />

          <Input
            label="Storage Quota (GB, 0 = Unlimited)"
            type="number"
            min="0"
            step="0.5"
            required
            value={quotaGB}
            onChange={(e) => setQuotaGB(e.target.value)}
            placeholder="1"
          />

          <Select
            label="Outbound Mail Routing"
            value={outboundMode}
            onChange={(e) => setOutboundMode(e.target.value as 'direct' | 'relay')}
          >
            <option value="direct">Direct (Server IP)</option>
            <option value="relay">SMTP Relay (External)</option>
          </Select>

          {outboundMode === 'relay' && (
            <Select label="Relay Profile" value={relayID} onChange={(e) => setRelayID(e.target.value)} required>
              <option value="">Select relay...</option>
              {relays.map((rp) => (
                <option key={rp.id} value={rp.id}>
                  {rp.name} ({rp.provider})
                </option>
              ))}
            </Select>
          )}

          {policies.length > 0 && (
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-on-surface-variant">Filter Policies (optional)</span>
              <div className="max-h-32 space-y-1 overflow-y-auto rounded border border-outline-variant bg-surface-container-low p-2.5">
                {policies.map((p) => (
                  <label key={p.id} className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
                    <input
                      type="checkbox"
                      checked={selectedPolicyIDs.includes(p.id)}
                      onChange={() => toggleCreatePolicy(p.id)}
                      className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                    />
                    <span className="truncate">{p.name}</span>
                    <span className="font-mono text-[10px] text-on-surface-variant">({p.rule_count} rules)</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setCreateDrawerOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createMut.isPending || !activeCreateDomainID}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Creating...' : 'Create Email Account'}
            </Button>
          </div>
        </form>
      </Drawer>

      {/* Unified Slide-Over Inspector Drawer */}
      <MailboxInspectorDrawer
        mailbox={inspectorTarget}
        panelHost={panelHost}
        relays={relays}
        policies={policies}
        isAdmin={isAdmin}
        isReadOnly={isReadOnly}
        onClose={() => setInspectorTarget(null)}
        onSaved={(id) => {
          setSavedID(id)
          setTimeout(() => setSavedID((prev) => (prev === id ? null : prev)), 2000)
        }}
        onDeleted={() => {
          setInspectorTarget(null)
        }}
      />

      {/* Bulk Delete Confirmation */}
      <ConfirmDialog
        open={bulkConfirmDeleteOpen}
        onClose={() => setBulkConfirmDeleteOpen(false)}
        onConfirm={() => void runBulkDelete()}
        title={`Delete ${selectedList.length} selected mailbox${selectedList.length === 1 ? '' : 'es'}?`}
        description={`This permanently deletes ${selectedList.map((m) => m.email).slice(0, 5).join(', ')}${
          selectedList.length > 5 ? ` and ${selectedList.length - 5} more` : ''
        } and wipes stored emails.`}
        confirmLabel={`Delete ${selectedList.length} Mailboxes`}
        isPending={bulkBusy}
      />
    </div>
  )
}
