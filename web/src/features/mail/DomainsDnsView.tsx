import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  Mail,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Trash2,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { TITLE_CHANGE_EVENT } from '@/lib/router'
import { formatPanelDateTime, resolvePanelTimeZone } from '@/lib/time'
import { useViewSubTab } from '@/search'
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
  PageHeader,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'
import { DomainDeleteModal, DomainTarget } from './DomainDeleteModal'
import { DomainActivityTab, DomainWebsiteTab } from './components/DomainHubExtras'
import { DomainRail } from './components/DomainRail'
import { MailboxesWorkspace } from './components/MailboxesWorkspace'
import { generateStrongPassword } from './components/mailboxHelpers'

export type DomainHubSection = 'dns' | 'mailboxes' | 'website' | 'activity'

const VALID_SECTIONS = new Set<DomainHubSection>(['dns', 'mailboxes', 'website', 'activity'])

function readInitialURLParams(): { domain?: string; section?: DomainHubSection } {
  if (typeof window === 'undefined') return {}
  const sp = new URLSearchParams(window.location.search)
  const rawSec = (sp.get('section') ?? '').toLowerCase() as DomainHubSection
  const rawDom = (sp.get('domain') ?? '').trim().toLowerCase()
  return {
    domain: rawDom || undefined,
    section: VALID_SECTIONS.has(rawSec) ? rawSec : undefined,
  }
}

function collapseLongDNSValue(content: string): { short: string; collapsible: boolean } {
  if (content.length <= 96) return { short: content, collapsible: false }
  return { short: `${content.slice(0, 42)}…${content.slice(-16)}`, collapsible: true }
}

function nextDKIMSelector(current?: string | null): string {
  const base = (current || 'manekpanel').trim()
  const m = base.match(/^(.*?)(\d+)$/)
  if (!m) return `${base}2`
  return `${m[1]}${Number(m[2]) + 1}`
}

export function DomainsDnsView({
  initialDomainID,
  initialSection,
  onOpenFiles,
  onOpenDatabases,
  onOpenLedger,
  onOpenWebsites,
}: {
  initialDomainID?: string | null
  initialSection?: DomainHubSection
  onOpenFiles?: (path?: string) => void
  onOpenDatabases?: (domainID?: string) => void
  onOpenLedger?: (query?: string) => void
  onOpenWebsites?: () => void
} = {}) {
  const qc = useQueryClient()
  const [urlInit] = useState(readInitialURLParams)
  const [domainTab, setDomainTab] = useViewSubTab<'active' | 'trash'>('domains', 'active')
  const [section, setSection] = useState<DomainHubSection>(initialSection ?? urlInit.section ?? 'dns')
  const [mbSubTab, setMbSubTab] = useState<'accounts' | 'aliases'>('accounts')
  const [selectedDomainID, setSelectedDomainID] = useState<string | null>(initialDomainID ?? null)
  const [deleteTarget, setDeleteTarget] = useState<DomainTarget | null>(null)
  const [rotateTarget, setRotateTarget] = useState<{ id: string; name: string; selector: string } | null>(null)
  const [rotateErr, setRotateErr] = useState('')
  const [copiedKey, setCopiedKey] = useState('')
  const [showOptionalDNS, setShowOptionalDNS] = useState(false)
  const [expandedDNSValues, setExpandedDNSValues] = useState<Set<string>>(() => new Set())
  const [dnsNotice, setDnsNotice] = useState('')

  // Add Domain (+ Optional Website / Initial Mailbox) Drawer state
  const [addDrawerOpen, setAddDrawerOpen] = useState(false)
  const [name, setName] = useState('')
  const [alsoWebsite, setAlsoWebsite] = useState(false)
  const [webRuntime, setWebRuntime] = useState<'static' | 'php' | 'proxy'>('static')
  const [webIssueSSL, setWebIssueSSL] = useState(true)
  const [alsoMailbox, setAlsoMailbox] = useState(false)
  const [mbLocalPart, setMbLocalPart] = useState('info')
  const [mbPassword, setMbPassword] = useState('')

  // Selected Domain Settings state
  const [catchAll, setCatchAll] = useState('')
  const [mailRouting, setMailRouting] = useState<'local' | 'remote'>('local')
  const [mtaStsEnabled, setMtaStsEnabled] = useState(false)
  const [settingsSaved, setSettingsSaved] = useState(false)
  const [err, setErr] = useState('')
  const [detailErr, setDetailErr] = useState('')
  const [partialWarn, setPartialWarn] = useState('')

  useEffect(() => {
    if (initialDomainID) {
      setSelectedDomainID(initialDomainID)
      setDomainTab('active')
    }
    if (initialSection) {
      setSection(initialSection)
    }
  }, [initialDomainID, initialSection, setDomainTab])

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const role = (authQ.data?.role ?? '').toLowerCase()
  const isAdmin = role === 'owner' || role === 'admin'
  const isReadOnly = role === 'readonly'
  const panelTZ = resolvePanelTimeZone(authQ.data?.server_timezone)

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
  const trashedQ = useQuery({
    queryKey: ['mail-domains-trashed'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains/trashed')),
  })
  const mbsQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })
  const ovQ = useQuery({
    queryKey: ['admin-overview'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/overview')),
  })
  const runtimesQ = useQuery({
    queryKey: ['hosting-runtimes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/runtimes')),
  })

  const domains = domainsQ.data?.items ?? []
  const mailboxes = mbsQ.data?.items ?? []
  const phpRuntimes = runtimesQ.data?.php ?? []
  const defaultPHP = phpRuntimes.find((r) => r.active)?.version ?? phpRuntimes[0]?.version ?? ''

  const countsByDomainID = useMemo(() => {
    const map = new Map<string, number>()
    for (const d of domains) map.set(d.id, 0)
    for (const mb of mailboxes) {
      map.set(mb.domain_id, (map.get(mb.domain_id) ?? 0) + 1)
    }
    return map
  }, [domains, mailboxes])

  const failingDomainIDs = useMemo(() => {
    const set = new Set<string>()
    for (const item of ovQ.data?.failing_dns ?? []) {
      if (item.domain_id) set.add(item.domain_id)
    }
    return set
  }, [ovQ.data?.failing_dns])

  const selectedDomain = domains.find((d) => d.id === selectedDomainID) ?? domains[0] ?? null
  const activeDomID = selectedDomain?.id ?? null

  useEffect(() => {
    if (!selectedDomainID && domains.length > 0) {
      const fromURL = urlInit.domain
        ? domains.find((d) => d.name.toLowerCase() === urlInit.domain)?.id
        : undefined
      setSelectedDomainID(fromURL ?? domains[0].id)
    }
  }, [domains, selectedDomainID, urlInit.domain])

  useEffect(() => {
    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    if (domainTab === 'trash') {
      url.searchParams.delete('domain')
      url.searchParams.delete('section')
    } else if (selectedDomain) {
      url.searchParams.set('domain', selectedDomain.name)
      if (section === 'dns') {
        url.searchParams.delete('section')
      } else {
        url.searchParams.set('section', section)
      }
    }
    const next = url.pathname + url.search + url.hash
    if (window.location.pathname + window.location.search + window.location.hash !== next) {
      window.history.replaceState(null, '', next)
    }
    window.dispatchEvent(new Event(TITLE_CHANGE_EVENT))
  }, [domainTab, selectedDomain, section])

  useEffect(() => {
    setSettingsSaved(false)
    setDetailErr('')
    setDnsNotice('')
    setShowOptionalDNS(false)
    setExpandedDNSValues(new Set())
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
    mutationFn: async () => {
      const cleanName = name.trim().toLowerCase()
      const dom = await unwrap(
        await api.POST('/api/v1/mail/domains', {
          body: {
            name: cleanName,
            mail_routing: 'local',
          },
        }),
      )
      const warnings: string[] = []
      if (alsoWebsite) {
        try {
          await unwrap(
            await api.POST('/api/v1/hosting/websites', {
              body: {
                domain: cleanName,
                runtime_type: webRuntime,
                php_version: webRuntime === 'php' ? defaultPHP || undefined : undefined,
                upstream_port: webRuntime === 'proxy' ? 3000 : undefined,
                issue_ssl: webIssueSSL,
              },
            }),
          )
        } catch (e) {
          warnings.push(`Website setup failed: ${(e as Error).message}`)
        }
      }
      if (alsoMailbox && mbLocalPart.trim() && mbPassword) {
        try {
          await unwrap(
            await api.POST('/api/v1/mail/mailboxes', {
              body: {
                domain_id: dom.id,
                local_part: mbLocalPart.trim().replace(/@.*/, ''),
                password: mbPassword,
                quota_bytes: 1024 * 1024 * 1024,
                outbound_mode: 'direct',
                max_sends_per_hour: 0,
              },
            }),
          )
        } catch (e) {
          warnings.push(`Initial mailbox failed: ${(e as Error).message}`)
        }
      }
      return { dom, warnings }
    },
    onSuccess: ({ dom, warnings }) => {
      setName('')
      setAlsoWebsite(false)
      setAlsoMailbox(false)
      setMbLocalPart('info')
      setMbPassword('')
      setErr('')
      setPartialWarn(warnings.join(' · '))
      setAddDrawerOpen(false)
      setDomainTab('active')
      setSection('dns')
      setSelectedDomainID(dom.id)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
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
    onSuccess: (_, id) => {
      setDetailErr('')
      setDnsNotice('Live DNS checked')
      setTimeout(() => setDnsNotice((prev) => (prev === 'Live DNS checked' ? '' : prev)), 2500)
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', id] })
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
    onSuccess: (res, id) => {
      setDetailErr('')
      setRotateErr('')
      setRotateTarget(null)
      const msg = res?.dkim_selector ? `DKIM rotated to ${res.dkim_selector}` : 'DKIM selector rotated'
      setDnsNotice(msg)
      setTimeout(() => setDnsNotice((prev) => (prev === msg ? '' : prev)), 4000)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', id] })
    },
    onError: (e) => setRotateErr((e as Error).message),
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
    onSuccess: (_, id) => {
      setDetailErr('')
      setSettingsSaved(true)
      setTimeout(() => setSettingsSaved(false), 2000)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-domain-dns', id] })
    },
    onError: (e) => setDetailErr((e as Error).message),
  })

  const isSettingsDirty = Boolean(
    selectedDomain &&
      (catchAll.trim() !== (selectedDomain.catch_all_email ?? '') ||
        mailRouting !== (selectedDomain.mail_routing === 'remote' ? 'remote' : 'local') ||
        mtaStsEnabled !== Boolean(selectedDomain.mta_sts_enabled)),
  )

  const toggleExpandedDNS = (key: string) => {
    setExpandedDNSValues((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const trashedItems = trashedQ.data?.items ?? []

  const railScopeToggle = (
    <div role="tablist" aria-label="Domain status filter" className="grid grid-cols-2 gap-1 rounded-lg bg-surface-container-lowest p-0.5 text-xs">
      <button
        type="button"
        role="tab"
        aria-selected={domainTab === 'active'}
        onClick={() => setDomainTab('active')}
        className={`rounded-md px-2 py-1 font-medium transition ${
          domainTab === 'active'
            ? 'bg-surface-container-high text-on-surface shadow-sm'
            : 'text-on-surface-variant hover:text-on-surface'
        }`}
      >
        Active ({domains.length})
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={domainTab === 'trash'}
        onClick={() => setDomainTab('trash')}
        className={`rounded-md px-2 py-1 font-medium transition ${
          domainTab === 'trash'
            ? 'bg-error-container text-on-error-container'
            : 'text-on-surface-variant hover:text-on-surface'
        }`}
      >
        Trash ({trashedItems.length})
      </button>
    </div>
  )

  const copyText = (key: string, value: string) => {
    void navigator.clipboard.writeText(value)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey((prev) => (prev === key ? '' : prev)), 1500)
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Domains Hub"
        subtitle="Manage DNS records, mail routing, mailboxes, website hosting, files, and recent activity per domain"
        actions={
          <Button
            size="sm"
            disabled={isReadOnly}
            onClick={() => {
              setErr('')
              setAddDrawerOpen(true)
            }}
          >
            <Plus className="h-3.5 w-3.5" /> Add Domain
          </Button>
        }
      />

      {partialWarn && (
        <AlertBanner tone="warn" title="Domain created with partial follow-up error" onDismiss={() => setPartialWarn('')}>
          {partialWarn}
        </AlertBanner>
      )}

      {domainsQ.isLoading && domainTab === 'active' ? (
        <SkeletonRows count={4} />
      ) : domains.length === 0 && domainTab === 'active' && trashedItems.length === 0 ? (
        <Card>
          <EmptyState
            icon={Globe}
            title="No domains yet"
            description="Add your first domain to generate DKIM keys, DNS records, and optionally set up its website and first mailbox."
            action={
              <Button size="sm" disabled={isReadOnly} onClick={() => setAddDrawerOpen(true)}>
                <Plus className="h-3.5 w-3.5" /> Add Domain
              </Button>
            }
          />
        </Card>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[260px_minmax(0,1fr)] lg:items-start">
          <DomainRail
            headerSlot={railScopeToggle}
            hideList={domainTab === 'trash'}
            domains={domains}
            selectedID={selectedDomain?.id ?? null}
            onSelect={(id) => id && setSelectedDomainID(id)}
            failingDomainIDs={failingDomainIDs}
            emptyLabel="No matching domains"
          />

          {domainTab === 'trash' ? (
            <div className="min-w-0">
              <Card
                title="Deleted Domains (Trash)"
                subtitle="Logins & delivery are locked immediately. Restore within the retention window or empty permanently."
              >
                {detailErr && <AlertBanner tone="danger">{detailErr}</AlertBanner>}
                {trashedQ.isLoading ? (
                  <SkeletonRows count={2} />
                ) : trashedItems.length === 0 ? (
                  <EmptyState
                    icon={Trash2}
                    title="Trash is empty"
                    description="Soft-deleted domains appear here for temporary recovery before automatic scheduled purge."
                  />
                ) : (
                  <div className="divide-y divide-outline-variant">
                    {trashedItems.map((d) => (
                      <div key={d.id} className="flex flex-wrap items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 font-mono text-sm font-medium text-on-surface">
                            <Globe className="h-4 w-4 text-on-surface-variant" />
                            {d.name}
                          </div>
                          <p className="mt-0.5 text-xs text-on-surface-variant">
                            Trashed: {d.deleted_at ? formatPanelDateTime(d.deleted_at, panelTZ) : 'Recently'}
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
            </div>
          ) : !selectedDomain ? (
            <Card>
              <EmptyState
                icon={Globe}
                title="No active domains"
                description="Restore a domain from Trash or add a new domain."
                action={
                  <Button size="sm" disabled={isReadOnly} onClick={() => setAddDrawerOpen(true)}>
                    <Plus className="h-3.5 w-3.5" /> Add Domain
                  </Button>
                }
              />
            </Card>
          ) : (
            <div className="min-w-0 space-y-4">
              {detailErr && <AlertBanner tone="danger">{detailErr}</AlertBanner>}

              {/* Unified Domain Header + Clean Underline Section Tabs */}
              <div className="overflow-hidden rounded-xl border border-outline-variant bg-surface-container-low">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-outline-variant bg-surface-container-lowest px-5 py-3.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-3">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-outline-variant bg-surface-container">
                      <Globe className="h-4 w-4 text-on-surface-variant" />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-base font-semibold tracking-tight text-on-surface">
                        {selectedDomain.name}
                      </h2>
                      <Badge tone={selectedDomain.mail_routing === 'remote' ? 'warn' : 'success'}>
                        {selectedDomain.mail_routing === 'remote' ? 'Remote MX' : 'Local MX'}
                      </Badge>
                      {failingDomainIDs.has(selectedDomain.id) && (
                        <Badge tone="warn">DNS Check Needed</Badge>
                      )}
                      {selectedDomain.delete_error && <Badge tone="danger">Cleanup Error</Badge>}
                    </div>
                  </div>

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

                {/* Hub Section Underline Tabs (single divider, calm hierarchy) */}
                <div role="tablist" className="flex flex-wrap items-center gap-1 bg-surface-container px-3 text-xs">
                  {(
                    [
                      ['dns', 'DNS & Routing', Network],
                      ['mailboxes', `Mailboxes (${countsByDomainID.get(selectedDomain.id) ?? 0})`, Mail],
                      ['website', 'Website & SSL', AppWindow],
                      ['activity', 'Files & Activity', Activity],
                    ] as const
                  ).map(([key, label, Icon]) => {
                    const active = section === key
                    return (
                      <button
                        key={key}
                        role="tab"
                        aria-selected={active}
                        type="button"
                        onClick={() => setSection(key)}
                        className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2.5 font-medium transition ${
                          active
                            ? 'border-primary text-on-surface font-semibold'
                            : 'border-transparent text-on-surface-variant hover:border-outline hover:text-on-surface'
                        }`}
                      >
                        <Icon className={`h-3.5 w-3.5 ${active ? 'text-primary' : ''}`} />
                        <span>{label}</span>
                      </button>
                    )
                  })}
                </div>
              </div>

              {section === 'dns' &&
                (() => {
                  const allRecords = dnsQ.data?.recommended ?? []
                  const checks = dnsQ.data?.checks ?? []
                  const requiredRecords = allRecords.filter((r) => !r.optional)
                  const optionalRecords = allRecords.filter((r) => Boolean(r.optional))
                  const requiredVerifiedCount = requiredRecords.filter((r) =>
                    checks.some((c) => c.record_type === r.type && c.record_name === r.name && c.is_valid),
                  ).length

                  const getPurposeTag = (rec: { type: string; name: string }) => {
                    if (rec.type === 'TXT') {
                      if (rec.name.includes('._domainkey.')) return 'DKIM'
                      if (rec.name.startsWith('_dmarc.')) return 'DMARC'
                      if (rec.name.startsWith('_mta-sts.')) return 'MTA-STS'
                      return 'SPF'
                    }
                    return ''
                  }

                  const allRequiredVerified = requiredRecords.length > 0 && requiredVerifiedCount === requiredRecords.length

                  const renderRecordRows = (rows: typeof allRecords) =>
                    rows.map((rec) => {
                      const check = checks.find((c) => c.record_type === rec.type && c.record_name === rec.name)
                      const rowKey = `${rec.type}-${rec.name}`
                      const valKey = `${rowKey}-val`
                      const nameKey = `${rowKey}-name`
                      const purpose = getPurposeTag(rec)
                      const { short, collapsible } = collapseLongDNSValue(rec.content)
                      const isExpanded = expandedDNSValues.has(rowKey)
                      return (
                        <tr key={rowKey} className="align-middle transition hover:bg-surface-container/30">
                          <td className="px-5 py-3">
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
                          <td className="px-5 py-3">
                            <div className="flex items-center gap-1.5">
                              <span
                                className="min-w-0 font-mono text-xs font-medium text-on-surface [overflow-wrap:anywhere]"
                                title={rec.name}
                              >
                                {rec.name}
                              </span>
                              <button
                                type="button"
                                onClick={() => copyText(nameKey, rec.name)}
                                className="shrink-0 rounded p-1 text-on-surface-variant transition hover:bg-surface-container hover:text-on-surface"
                                title="Copy host"
                                aria-label={`Copy record name ${rec.name}`}
                              >
                                {copiedKey === nameKey ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
                              </button>
                            </div>
                          </td>
                          <td className="px-5 py-3">
                            <div className="flex items-start gap-2">
                              <div className="min-w-0 flex-1 space-y-1">
                                <p className="break-words font-mono text-xs text-on-surface-variant [overflow-wrap:anywhere]">
                                  {collapsible && !isExpanded ? short : rec.content}
                                  {collapsible && (
                                    <button
                                      type="button"
                                      onClick={() => toggleExpandedDNS(rowKey)}
                                      className="ml-2 inline font-sans text-[11px] font-medium text-primary hover:underline"
                                    >
                                      {isExpanded ? 'Hide' : 'Show full'}
                                    </button>
                                  )}
                                </p>
                                {check?.actual && !check.is_valid && (
                                  <p className="break-words font-mono text-[11px] text-warning [overflow-wrap:anywhere]">
                                    Live: {check.actual}
                                  </p>
                                )}
                              </div>
                              <button
                                type="button"
                                onClick={() => copyText(valKey, rec.content)}
                                className="shrink-0 rounded p-1 text-on-surface-variant transition hover:bg-surface-container hover:text-on-surface"
                                title="Copy full value"
                                aria-label={`Copy record value for ${rec.name}`}
                              >
                                {copiedKey === valKey ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
                              </button>
                            </div>
                          </td>
                          <td className="px-5 py-3 text-right whitespace-nowrap">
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
                    <div className="space-y-4">
                      <Card
                        title={`Required DNS Records (${requiredVerifiedCount}/${requiredRecords.length} Ready)`}
                        subtitle="Copy these records into your DNS provider, then run Verify DNS"
                        action={
                          <div className="flex flex-wrap items-center gap-2">
                            {dnsNotice && (
                              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-on-success-container">
                                <Check className="h-3 w-3" /> {dnsNotice}
                              </span>
                            )}
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => {
                                setRotateErr('')
                                setRotateTarget({
                                  id: selectedDomain.id,
                                  name: selectedDomain.name,
                                  selector: selectedDomain.dkim_selector || 'manekpanel',
                                })
                              }}
                              disabled={isReadOnly || rotateMut.isPending}
                              title={`Rotate DKIM selector (${selectedDomain.dkim_selector || 'manekpanel'} → ${nextDKIMSelector(selectedDomain.dkim_selector)})`}
                            >
                              <RotateCw className={`h-3.5 w-3.5 ${rotateMut.isPending ? 'animate-spin' : ''}`} /> Rotate DKIM
                            </Button>
                            <Button
                              size="sm"
                              variant={allRequiredVerified ? 'secondary' : 'primary'}
                              onClick={() => verifyMut.mutate(selectedDomain.id)}
                              disabled={isReadOnly || verifyMut.isPending}
                            >
                              <RefreshCw className={`h-3.5 w-3.5 ${verifyMut.isPending ? 'animate-spin' : ''}`} /> Verify DNS
                            </Button>
                          </div>
                        }
                        noPadding
                      >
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
                            <div className="overflow-x-auto">
                              <table className="w-full text-left text-xs">
                                <thead className="border-b border-outline-variant bg-surface-container/70 font-mono text-[11px] uppercase tracking-wider text-on-surface-variant">
                                  <tr>
                                    <th className="w-32 px-5 py-2.5">Type</th>
                                    <th className="w-[34%] px-5 py-2.5">Host / Name</th>
                                    <th className="px-5 py-2.5">Value</th>
                                    <th className="w-28 px-5 py-2.5 text-right">Status</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-outline-variant">{renderRecordRows(requiredRecords)}</tbody>
                              </table>
                            </div>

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
                                      <tbody className="divide-y divide-outline-variant">{renderRecordRows(optionalRecords)}</tbody>
                                    </table>
                                  </div>
                                )}
                              </div>
                            )}
                          </>
                        )}
                      </Card>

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
                            <Button
                              type="submit"
                              size="sm"
                              variant={isSettingsDirty ? 'primary' : 'secondary'}
                              className="w-full"
                              disabled={isReadOnly || settingsMut.isPending || (!isSettingsDirty && !settingsSaved)}
                            >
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
                    </div>
                  )
                })()}

              {section === 'mailboxes' && (
                <MailboxesWorkspace
                  domains={domains}
                  selectedDomainID={selectedDomain.id}
                  lockedDomainID={selectedDomain.id}
                  subTab={mbSubTab}
                  onSubTabChange={setMbSubTab}
                  panelHost={authQ.data?.panel_hostname}
                  isAdmin={isAdmin}
                  isReadOnly={isReadOnly}
                />
              )}

              {section === 'website' && (
                <DomainWebsiteTab
                  domain={selectedDomain}
                  isReadOnly={isReadOnly}
                  onOpenFiles={onOpenFiles}
                  onOpenDatabases={onOpenDatabases}
                  onOpenWebsites={onOpenWebsites}
                />
              )}

              {section === 'activity' && (
                <DomainActivityTab
                  domain={selectedDomain}
                  timeZone={panelTZ}
                  onOpenFiles={onOpenFiles}
                  onOpenDatabases={onOpenDatabases}
                  onOpenLedger={onOpenLedger}
                />
              )}
            </div>
          )}
        </div>
      )}

      {/* Slide-Over Add Domain (+ Optional Website & First Mailbox) Drawer */}
      <Drawer
        open={addDrawerOpen}
        onClose={() => setAddDrawerOpen(false)}
        title="Add Domain"
        subtitle="Creates mail domain + DKIM keys, and can launch its website & first inbox in one step"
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

          <div className="space-y-3 rounded-lg border border-outline-variant bg-surface-container-low p-3.5">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-on-surface">
              <input
                type="checkbox"
                checked={alsoWebsite}
                onChange={(e) => setAlsoWebsite(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Also create Website</span>
            </label>
            {alsoWebsite && (
              <div className="space-y-3 border-t border-outline-variant pt-3">
                <Select
                  label="Website Runtime"
                  value={webRuntime}
                  onChange={(e) => setWebRuntime(e.target.value as 'static' | 'php' | 'proxy')}
                >
                  <option value="static">Static HTML / Assets</option>
                  <option value="php">PHP Application {defaultPHP ? `(PHP ${defaultPHP})` : ''}</option>
                  <option value="proxy">Reverse Proxy (:3000)</option>
                </Select>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface-variant">
                  <input
                    type="checkbox"
                    checked={webIssueSSL}
                    onChange={(e) => setWebIssueSSL(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Request HTTPS SSL certificate</span>
                </label>
              </div>
            )}
          </div>

          <div className="space-y-3 rounded-lg border border-outline-variant bg-surface-container-low p-3.5">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-on-surface">
              <input
                type="checkbox"
                checked={alsoMailbox}
                onChange={(e) => setAlsoMailbox(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Also create initial Mailbox</span>
            </label>
            {alsoMailbox && (
              <div className="space-y-3 border-t border-outline-variant pt-3">
                <label className="block space-y-1.5 text-xs">
                  <span className="font-medium text-on-surface-variant">Address</span>
                  <div className="flex overflow-hidden rounded border border-outline-variant bg-surface-container-lowest focus-within:border-primary">
                    <BareInput
                      noAutofill
                      name="add_domain_mb_local"
                      required={alsoMailbox}
                      value={mbLocalPart}
                      onChange={(e) => setMbLocalPart(e.target.value.replace(/@.*/, ''))}
                      placeholder="info"
                      className="w-full bg-transparent px-3 py-2 font-mono text-[13px] text-on-surface outline-none"
                    />
                    <span className="flex items-center border-l border-outline-variant bg-surface-container px-2.5 font-mono text-xs text-on-surface-variant">
                      @{name.trim() || 'domain.com'}
                    </span>
                  </div>
                </label>
                <PasswordInput
                  label="Mailbox Password"
                  name="add_domain_mb_secret"
                  required={alsoMailbox}
                  minLength={8}
                  value={mbPassword}
                  onChange={(e) => setMbPassword(e.target.value)}
                  onGenerate={() => setMbPassword(generateStrongPassword())}
                  placeholder="Min 8 characters"
                />
              </div>
            )}
          </div>

          <AlertBanner tone="info">
            After provisioning, copy the generated MX, SPF, DKIM, and DMARC records into your DNS provider and click{' '}
            <span className="font-semibold">Verify DNS</span>.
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

      <ConfirmDialog
        open={Boolean(rotateTarget)}
        onClose={() => {
          setRotateErr('')
          setRotateTarget(null)
        }}
        onConfirm={() => {
          if (rotateTarget) rotateMut.mutate(rotateTarget.id)
        }}
        title={`Rotate DKIM for ${rotateTarget?.name ?? ''}?`}
        description={`This switches signing immediately from "${rotateTarget?.selector ?? 'manekpanel'}" to "${nextDKIMSelector(rotateTarget?.selector)}". Update the new TXT record in your DNS provider right after rotating so outgoing emails stay DKIM-verified.`}
        confirmLabel="Rotate DKIM Key"
        pendingLabel="Rotating..."
        isPending={rotateMut.isPending}
        error={rotateErr}
        tone="primary"
      />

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
