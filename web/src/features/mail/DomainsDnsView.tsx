import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Search,
  Trash2,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { useViewSubTab } from '@/search'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Drawer,
  EmptyState,
  Input,
  PageHeader,
  Select,
  SkeletonRows,
} from '@/components/ui'
import { DomainDeleteModal, DomainTarget } from './DomainDeleteModal'

export function DomainsDnsView() {
  const qc = useQueryClient()
  const [domainTab, setDomainTab] = useViewSubTab<'active' | 'trash'>('domains', 'active')
  const [search, setSearch] = useState('')
  const [selectedDomainID, setSelectedDomainID] = useState<string | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<DomainTarget | null>(null)
  const [copiedKey, setCopiedKey] = useState('')
  const [showOptionalDNS, setShowOptionalDNS] = useState(false)

  // Add Domain Drawer state
  const [addDrawerOpen, setAddDrawerOpen] = useState(false)
  const [name, setName] = useState('')

  // Selected Domain Settings state
  const [catchAll, setCatchAll] = useState('')
  const [mailRouting, setMailRouting] = useState<'local' | 'remote'>('local')
  const [mtaStsEnabled, setMtaStsEnabled] = useState(false)
  const [settingsSaved, setSettingsSaved] = useState(false)
  const [err, setErr] = useState('')
  const [detailErr, setDetailErr] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isReadOnly = (authQ.data?.role ?? '').toLowerCase() === 'readonly'

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })

  const trashedQ = useQuery({
    queryKey: ['mail-domains-trashed'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains/trashed')),
  })

  const activeDomains = useMemo(() => {
    const q = search.trim().toLowerCase()
    const items = domainsQ.data?.items ?? []
    if (!q) return items
    return items.filter((d) => d.name.toLowerCase().includes(q))
  }, [domainsQ.data?.items, search])

  const selectedDomain =
    activeDomains.find((d) => d.id === selectedDomainID) ??
    (domainsQ.data?.items ?? []).find((d) => d.id === selectedDomainID) ??
    activeDomains[0] ??
    null
  const activeDomID = selectedDomain?.id ?? null

  useEffect(() => {
    const first = domainsQ.data?.items?.[0]?.id
    if (!selectedDomainID && first) {
      setSelectedDomainID(first)
    }
  }, [domainsQ.data?.items, selectedDomainID])

  useEffect(() => {
    setSettingsSaved(false)
    setDetailErr('')
  }, [activeDomID])

  useEffect(() => {
    if (selectedDomain) {
      setCatchAll(selectedDomain.catch_all_email ?? '')
      setMailRouting(selectedDomain.mail_routing === 'remote' ? 'remote' : 'local')
      setMtaStsEnabled(Boolean(selectedDomain.mta_sts_enabled))
    }
  }, [selectedDomain?.id, selectedDomain?.catch_all_email, selectedDomain?.mail_routing, selectedDomain?.mta_sts_enabled])

  const dnsQ = useQuery({
    queryKey: ['mail-domain-dns', activeDomID],
    enabled: Boolean(activeDomID),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/domains/{id}/dns', {
          params: { path: { id: activeDomID! } },
        }),
      ),
  })

  const createMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/mail/domains', {
          body: {
            name: name.trim(),
            mail_routing: 'local',
          },
        }),
      ),
    onSuccess: (dom) => {
      setName('')
      setErr('')
      setAddDrawerOpen(false)
      setDomainTab('active')
      setSelectedDomainID(dom.id)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const verifyMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.POST('/api/v1/mail/domains/{id}/dns/sync', {
          params: { path: { id } },
          body: { verify: true },
        }),
      ),
    onSuccess: () => {
      setDetailErr('')
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', activeDomID] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setDetailErr((e as Error).message),
  })

  const restoreMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/domains/{id}/restore', { params: { path: { id } } })),
    onSuccess: (dom) => {
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domains-trashed'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
      setDomainTab('active')
      setSelectedDomainID(dom.id)
    },
    onError: (e) => setDetailErr((e as Error).message),
  })

  const rotateMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST('/api/v1/mail/domains/{id}/dkim/rotate', { params: { path: { id } } })),
    onSuccess: () => {
      setDetailErr('')
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', activeDomID] })
    },
    onError: (e) => setDetailErr((e as Error).message),
  })

  const settingsMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.PUT('/api/v1/mail/domains/{id}/settings', {
          params: { path: { id } },
          body: {
            catch_all_email: catchAll.trim(),
            mail_routing: mailRouting,
            mta_sts_enabled: mtaStsEnabled,
          },
        }),
      ),
    onSuccess: () => {
      setDetailErr('')
      setSettingsSaved(true)
      setTimeout(() => setSettingsSaved(false), 2000)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', activeDomID] })
    },
    onError: (e) => setDetailErr((e as Error).message),
  })

  const copyText = (key: string, value: string) => {
    void navigator.clipboard.writeText(value)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey((prev) => (prev === key ? '' : prev)), 1500)
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Domains & DNS"
        subtitle="Configure mail domains, verify core DNS records, and manage delivery routing"
        meta={
          <div className="inline-flex rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setDomainTab('active')}
              className={`rounded-sm px-2.5 py-1 font-medium transition ${
                domainTab === 'active' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Active ({(domainsQ.data?.items ?? []).length})
            </button>
            <button
              type="button"
              onClick={() => setDomainTab('trash')}
              className={`rounded-sm px-2.5 py-1 font-medium transition ${
                domainTab === 'trash' ? 'bg-error text-on-error font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Trash ({(trashedQ.data?.items ?? []).length})
            </button>
          </div>
        }
        actions={
          <>
            {domainTab === 'active' && (
              <div className="relative">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter domains..."
                  className="w-48 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
            )}
            <Button
              size="sm"
              disabled={isReadOnly}
              onClick={() => {
                setErr('')
                setAddDrawerOpen(true)
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Add Mail Domain
            </Button>
          </>
        }
      />

      {domainTab === 'trash' ? (
        <Card
          title="Deleted Domains (Trash)"
          subtitle="Logins & delivery are locked immediately. Restore within the retention window or empty permanently."
        >
          {detailErr && <AlertBanner tone="danger">{detailErr}</AlertBanner>}
          {trashedQ.isLoading ? (
            <SkeletonRows count={2} />
          ) : (trashedQ.data?.items ?? []).length === 0 ? (
            <EmptyState
              icon={Trash2}
              title="Trash is empty"
              description="Soft-deleted domains appear here for temporary recovery before automatic scheduled purge."
            />
          ) : (
            <div className="divide-y divide-outline-variant">
              {(trashedQ.data?.items ?? []).map((d) => (
                <div key={d.id} className="flex flex-wrap items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-mono text-sm font-medium text-on-surface">
                      <Globe className="h-4 w-4 text-on-surface-variant" />
                      {d.name}
                    </div>
                    <p className="mt-0.5 text-xs text-on-surface-variant">
                      Trashed: {d.deleted_at ? new Date(d.deleted_at).toLocaleString() : 'Recently'}
                    </p>
                    {d.delete_error && (
                      <p className="mt-1 rounded bg-error-container px-2 py-1 font-mono text-[11px] text-on-error-container">
                        Cleanup error: {d.delete_error}
                      </p>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <Button variant="secondary" size="sm" disabled={isReadOnly || restoreMut.isPending} onClick={() => restoreMut.mutate(d.id)}>
                      <RotateCcw className="h-3.5 w-3.5" /> Restore
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={isReadOnly}
                      onClick={() =>
                        setDeleteTarget({
                          id: d.id,
                          name: d.name,
                          status: d.status,
                          delete_error: d.delete_error,
                          isTrashed: true,
                        })
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Empty Forever
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      ) : (
        <div className="space-y-5">
          {domainsQ.isLoading ? (
            <Card noPadding>
              <div className="p-5">
                <SkeletonRows count={4} />
              </div>
            </Card>
          ) : activeDomains.length === 0 ? (
            <Card>
              <EmptyState
                icon={Globe}
                title={search ? 'No matching domains' : 'No mail domains yet'}
                description={
                  search
                    ? `No domain matches "${search}".`
                    : 'Add your first domain to generate DKIM keys and required DNS records.'
                }
                action={
                  !search && (
                    <Button size="sm" disabled={isReadOnly} onClick={() => setAddDrawerOpen(true)}>
                      <Plus className="h-3.5 w-3.5" /> Add Mail Domain
                    </Button>
                  )
                }
              />
            </Card>
          ) : (
            <>
              {/* Clean Multi-Domain Switcher (only shown when > 1 domain) */}
              {activeDomains.length > 1 && (
                <div className="flex flex-wrap items-center gap-2">
                  {activeDomains.length > 6 ? (
                    <select
                      aria-label="Select active domain"
                      value={selectedDomain?.id ?? ''}
                      onChange={(e) => setSelectedDomainID(e.target.value)}
                      className="rounded-md border border-outline-variant bg-surface-container-low px-3 py-1.5 font-mono text-xs font-medium text-on-surface focus:border-primary focus:outline-none"
                    >
                      {activeDomains.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name} ({d.mail_routing === 'remote' ? 'Remote MX' : 'Local MX'})
                        </option>
                      ))}
                    </select>
                  ) : (
                    activeDomains.map((d) => {
                      const isSel = selectedDomain?.id === d.id
                      return (
                        <button
                          key={d.id}
                          type="button"
                          onClick={() => setSelectedDomainID(d.id)}
                          className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-xs transition ${
                            isSel
                              ? 'border-primary bg-primary/10 font-semibold text-primary'
                              : 'border-outline-variant bg-surface-container-low text-on-surface-variant hover:border-outline hover:text-on-surface'
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              d.mail_routing === 'remote' ? 'bg-warning' : 'bg-success'
                            }`}
                          />
                          <span>{d.name}</span>
                        </button>
                      )
                    })
                  )}
                </div>
              )}

              {detailErr && <AlertBanner tone="danger">{detailErr}</AlertBanner>}

              {/* Unified Domain Workspace Card */}
              {selectedDomain &&
                (() => {
                  const allRecords = dnsQ.data?.recommended ?? []
                  const checks = dnsQ.data?.checks ?? []
                  const requiredRecords = allRecords.filter((r) => !r.optional)
                  const optionalRecords = allRecords.filter((r) => Boolean(r.optional))
                  const requiredVerifiedCount = requiredRecords.filter((r) =>
                    checks.some((c) => c.record_type === r.type && c.record_name === r.name && c.is_valid),
                  ).length
                  const allCoreReady =
                    requiredRecords.length > 0 && requiredVerifiedCount === requiredRecords.length

                  const getPurposeTag = (rec: { type: string; name: string }) => {
                    if (rec.type === 'TXT') {
                      if (rec.name.includes('._domainkey.')) return 'DKIM'
                      if (rec.name.startsWith('_dmarc.')) return 'DMARC'
                      if (rec.name.startsWith('_mta-sts.')) return 'MTA-STS'
                      return 'SPF'
                    }
                    return ''
                  }

                  const renderRecordRows = (rows: typeof allRecords) =>
                    rows.map((rec) => {
                      const check = checks.find(
                        (c) => c.record_type === rec.type && c.record_name === rec.name,
                      )
                      const valKey = `${rec.type}-${rec.name}-val`
                      const nameKey = `${rec.type}-${rec.name}-name`
                      const purpose = getPurposeTag(rec)
                      return (
                        <tr key={`${rec.type}-${rec.name}`} className="align-middle transition hover:bg-surface-container/30">
                          <td className="px-5 py-3.5">
                            <div className="flex items-center gap-1.5">
                              <Badge tone="info">{rec.type}</Badge>
                              {rec.priority !== undefined && (
                                <span className="rounded bg-surface-container px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                                  {rec.priority}
                                </span>
                              )}
                              {purpose && (
                                <span className="font-mono text-[11px] font-semibold text-on-surface-variant">
                                  {purpose}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-5 py-3.5">
                            <div className="flex items-center gap-1.5">
                              <span className="break-all font-mono text-xs font-medium text-on-surface">
                                {rec.name}
                              </span>
                              <button
                                type="button"
                                onClick={() => copyText(nameKey, rec.name)}
                                className="shrink-0 rounded p-1 text-on-surface-variant transition hover:bg-surface-container hover:text-on-surface"
                                title="Copy host"
                                aria-label={`Copy record name ${rec.name}`}
                              >
                                {copiedKey === nameKey ? (
                                  <Check className="h-3.5 w-3.5 text-success" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </div>
                          </td>
                          <td className="px-5 py-3.5">
                            <div className="flex items-start gap-2">
                              <div className="min-w-0 flex-1 space-y-1">
                                <p className="break-all font-mono text-xs text-on-surface-variant">
                                  {rec.content}
                                </p>
                                {check?.actual && !check.is_valid && (
                                  <p className="break-all font-mono text-[11px] text-warning">
                                    Live: {check.actual}
                                  </p>
                                )}
                              </div>
                              <button
                                type="button"
                                onClick={() => copyText(valKey, rec.content)}
                                className="shrink-0 rounded p-1 text-on-surface-variant transition hover:bg-surface-container hover:text-on-surface"
                                title="Copy value"
                                aria-label={`Copy record value for ${rec.name}`}
                              >
                                {copiedKey === valKey ? (
                                  <Check className="h-3.5 w-3.5 text-success" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </div>
                          </td>
                          <td className="px-5 py-3.5 text-right">
                            {check ? (
                              check.is_valid ? (
                                <span className="inline-flex items-center gap-1 font-mono text-xs text-on-success-container">
                                  <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 font-mono text-xs text-on-warning-container">
                                  <XCircle className="h-3.5 w-3.5" /> Pending
                                </span>
                              )
                            ) : (
                              <span className="font-mono text-[11px] text-on-surface-variant">Unchecked</span>
                            )}
                          </td>
                        </tr>
                      )
                    })

                  return (
                    <div className="overflow-hidden rounded-xl border border-outline-variant bg-surface-container-low">
                      {/* Hero Header */}
                      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-outline-variant bg-surface-container-lowest px-5 py-4">
                        <div className="flex flex-wrap items-center gap-3">
                          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-outline-variant bg-surface-container">
                            <Globe className="h-4 w-4 text-primary" />
                          </div>
                          <div>
                            <div className="flex flex-wrap items-center gap-2.5">
                              <h2 className="font-mono text-base font-semibold tracking-tight text-on-surface">
                                {selectedDomain.name}
                              </h2>
                              <Badge tone={selectedDomain.mail_routing === 'remote' ? 'warn' : 'success'}>
                                {selectedDomain.mail_routing === 'remote' ? 'Remote MX' : 'Local MX'}
                              </Badge>
                              {requiredRecords.length > 0 && (
                                <Badge tone={allCoreReady ? 'success' : 'neutral'}>
                                  {requiredVerifiedCount}/{requiredRecords.length} Required Ready
                                </Badge>
                              )}
                              {selectedDomain.delete_error && <Badge tone="danger">Cleanup Error</Badge>}
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => rotateMut.mutate(selectedDomain.id)}
                            disabled={isReadOnly || rotateMut.isPending}
                            title={`Rotate DKIM selector (${selectedDomain.dkim_selector || 'manekpanel'} → next)`}
                          >
                            <RotateCw className={`h-3.5 w-3.5 ${rotateMut.isPending ? 'animate-spin' : ''}`} /> Rotate DKIM
                          </Button>
                          <Button
                            size="sm"
                            onClick={() => verifyMut.mutate(selectedDomain.id)}
                            disabled={verifyMut.isPending}
                          >
                            <RefreshCw className={`h-3.5 w-3.5 ${verifyMut.isPending ? 'animate-spin' : ''}`} /> Verify DNS
                          </Button>
                          <div className="mx-1 h-4 w-px bg-outline-variant" />
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={isReadOnly}
                            aria-label={`Delete ${selectedDomain.name}`}
                            title="Delete domain"
                            onClick={() =>
                              setDeleteTarget({
                                id: selectedDomain.id,
                                name: selectedDomain.name,
                                status: selectedDomain.status,
                                delete_error: selectedDomain.delete_error,
                                isTrashed: false,
                              })
                            }
                          >
                            <Trash2 className="h-4 w-4 text-on-error-container" />
                          </Button>
                        </div>
                      </div>

                      {dnsQ.data?.server_identity && (dnsQ.data.server_identity.warnings?.length ?? 0) > 0 && (
                        <div className="border-b border-outline-variant p-4">
                          <AlertBanner tone="warn">
                            <div className="space-y-1 text-xs">
                              <p className="font-semibold">
                                Server Identity ({dnsQ.data.server_identity.mail_host} · {dnsQ.data.server_identity.ipv4 || '—'}{' '}
                                {dnsQ.data.server_identity.ipv4_fcrdns_ok ? 'PTR ✓' : 'PTR ✗'}):
                              </p>
                              {(dnsQ.data.server_identity.warnings ?? []).map((w, idx) => (
                                <p key={idx}>• {w}</p>
                              ))}
                            </div>
                          </AlertBanner>
                        </div>
                      )}

                      {dnsQ.isLoading ? (
                        <div className="p-5">
                          <SkeletonRows count={4} />
                        </div>
                      ) : dnsQ.isError ? (
                        <div className="p-5">
                          <AlertBanner tone="danger">Failed to load DNS records: {(dnsQ.error as Error).message}</AlertBanner>
                        </div>
                      ) : (
                        <>
                          {/* Required Core DNS Table */}
                          <div className="overflow-x-auto">
                            <table className="w-full text-left text-xs">
                              <thead className="border-b border-outline-variant bg-surface-container/70 font-mono text-[11px] uppercase tracking-wider text-on-surface-variant">
                                <tr>
                                  <th className="w-36 px-5 py-2.5">Type</th>
                                  <th className="w-72 px-5 py-2.5">Host / Name</th>
                                  <th className="px-5 py-2.5">Value</th>
                                  <th className="w-28 px-5 py-2.5 text-right">Status</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-outline-variant">
                                {renderRecordRows(requiredRecords)}
                              </tbody>
                            </table>
                          </div>

                          {/* Optional Auto-Discovery Collapsible Section */}
                          {optionalRecords.length > 0 && (
                            <div className="border-t border-outline-variant bg-surface-container/30">
                              <button
                                type="button"
                                onClick={() => setShowOptionalDNS((prev) => !prev)}
                                className="flex w-full items-center justify-between gap-3 px-5 py-3 text-left transition hover:bg-surface-container/60"
                              >
                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  {showOptionalDNS ? (
                                    <ChevronDown className="h-4 w-4 text-on-surface-variant" />
                                  ) : (
                                    <ChevronRight className="h-4 w-4 text-on-surface-variant" />
                                  )}
                                  <span className="font-medium text-on-surface">
                                    Optional: Client Auto-Discovery ({optionalRecords.length} records)
                                  </span>
                                  <span className="text-on-surface-variant">
                                    · Only for Outlook / Apple Mail / Thunderbird auto-setup; not required for email delivery
                                  </span>
                                </div>
                                <span className="font-mono text-[11px] text-on-surface-variant">
                                  {showOptionalDNS ? 'Hide' : 'Show'}
                                </span>
                              </button>
                              {showOptionalDNS && (
                                <div className="overflow-x-auto border-t border-outline-variant">
                                  <table className="w-full text-left text-xs">
                                    <tbody className="divide-y divide-outline-variant">
                                      {renderRecordRows(optionalRecords)}
                                    </tbody>
                                  </table>
                                </div>
                              )}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )
                })()}

              {/* Card 2: Dedicated Mail Routing & Domain Options */}
              {selectedDomain && (
                <Card
                  title="Mail Routing & Domain Options"
                  subtitle="Local vs remote MX mode, catch-all forwarding, and MTA-STS"
                >
                  <form
                    onSubmit={(e) => {
                      e.preventDefault()
                      settingsMut.mutate(selectedDomain.id)
                    }}
                    className="grid gap-4 sm:grid-cols-12 sm:items-end"
                  >
                    <div className="sm:col-span-5">
                      <Select
                        label="Email Routing"
                        value={mailRouting}
                        onChange={(e) => setMailRouting(e.target.value as 'local' | 'remote')}
                      >
                        <option value="local">Local Mail Exchanger (deliver here)</option>
                        <option value="remote">Remote Mail Exchanger (external MX)</option>
                      </Select>
                    </div>
                    <div className="sm:col-span-5">
                      <Input
                        label="Catch-All Address (optional)"
                        type="email"
                        value={catchAll}
                        onChange={(e) => setCatchAll(e.target.value)}
                        placeholder={`catchall@${selectedDomain.name}`}
                        className="font-mono"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <Button type="submit" size="sm" className="w-full" disabled={isReadOnly || settingsMut.isPending}>
                        {settingsSaved ? 'Saved ✓' : 'Save Settings'}
                      </Button>
                    </div>
                    <div className="sm:col-span-12">
                      <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface-variant">
                        <input
                          type="checkbox"
                          checked={mtaStsEnabled}
                          onChange={(e) => setMtaStsEnabled(e.target.checked)}
                          className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                        />
                        <span>Enable MTA-STS &amp; HTTP Autoconfig subdomains</span>
                      </label>
                    </div>
                  </form>
                </Card>
              )}
            </>
          )}
        </div>
      )}

      {/* Slide-Over Add Mail Domain Drawer */}
      <Drawer
        open={addDrawerOpen}
        onClose={() => setAddDrawerOpen(false)}
        title="Add Mail Domain"
        subtitle="Generates RSA-2048 DKIM keys, adds the domain in Stalwart, and shows the required DNS records"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Domain Name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="example.com"
            className="font-mono"
            autoFocus
          />

          <AlertBanner tone="info">
            After adding the domain, copy the generated MX, SPF, DKIM, DMARC, and SRV records into your DNS provider
            and click <span className="font-semibold">Verify Live DNS</span>.
          </AlertBanner>

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setAddDrawerOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createMut.isPending}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Provisioning...' : 'Add Domain'}
            </Button>
          </div>
        </form>
      </Drawer>

      <DomainDeleteModal
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onDeleted={(id) => {
          if (selectedDomainID === id) setSelectedDomainID(null)
        }}
      />
    </div>
  )
}
