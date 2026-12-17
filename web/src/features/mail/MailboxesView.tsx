import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Download,
  ExternalLink,
  Forward,
  KeyRound,
  Mail,
  Pencil,
  Plus,
  Search,
  Settings2,
  Trash2,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { ForwardTargetsInput, validateForwardTargets } from '@/components/ForwardTargetsInput'
import type { components } from '@/api/schema'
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
  Modal,
  PageHeader,
  PasswordInput,
  Select,
  SkeletonRows,
  Textarea,
} from '@/components/ui'

type MailboxDTO = components['schemas']['MailboxDTO']
type AliasDTO = components['schemas']['Alias']

interface AutoresponderConfig {
  enabled: boolean
  subject: string
  body: string
}

function parseAutoresponder(raw: unknown): AutoresponderConfig {
  if (!raw || typeof raw !== 'object') return { enabled: false, subject: '', body: '' }
  const obj = raw as Record<string, unknown>
  return {
    enabled: Boolean(obj.enabled),
    subject: typeof obj.subject === 'string' ? obj.subject : '',
    body: typeof obj.body === 'string' ? obj.body : '',
  }
}

function generateStrongPassword(len = 16): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*'
  const buf = new Uint32Array(len)
  crypto.getRandomValues(buf)
  return Array.from(buf, (n) => chars[n % chars.length]).join('')
}

function formatUsage(usedBytes: number, quotaBytes: number): { text: string; pct: number; nearLimit: boolean } {
  const usedGB = usedBytes / (1024 * 1024 * 1024)
  const usedStr = usedGB > 0 && usedGB < 0.01 ? usedGB.toFixed(3) : usedGB.toFixed(2)
  if (quotaBytes <= 0) {
    return { text: `${usedStr} / Unlimited GB`, pct: 12, nearLimit: false }
  }
  const quotaGB = quotaBytes / (1024 * 1024 * 1024)
  const quotaStr = Number.isInteger(quotaGB) ? String(quotaGB) : quotaGB.toFixed(1)
  const pct = Math.min(100, Math.round((usedBytes * 100) / quotaBytes))
  return { text: `${usedStr} / ${quotaStr} GB`, pct, nearLimit: usedBytes / quotaBytes >= 0.85 }
}

export function MailboxesView() {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<'accounts' | 'aliases'>('mailboxes', 'accounts')

  // Accounts filters + Create Drawer state
  const [createDrawerOpen, setCreateDrawerOpen] = useState(false)
  const [domainID, setDomainID] = useState('')
  const [localPart, setLocalPart] = useState('')
  const [password, setPassword] = useState('')
  const [quotaGB, setQuotaGB] = useState('1')
  const [outboundMode, setOutboundMode] = useState<'direct' | 'relay'>('direct')
  const [relayID, setRelayID] = useState('')
  const [selectedPolicyIDs, setSelectedPolicyIDs] = useState<string[]>([])
  const [filterDomainID, setFilterDomainID] = useState('all')
  const [search, setSearch] = useState('')
  const [err, setErr] = useState('')
  const [rowErr, setRowErr] = useState('')
  const [modalErr, setModalErr] = useState('')
  const [savedID, setSavedID] = useState<string | null>(null)
  const [pendingRouteID, setPendingRouteID] = useState<string | null>(null)
  const [pendingSsoID, setPendingSsoID] = useState<string | null>(null)

  // Account Modals
  const [pwTarget, setPwTarget] = useState<MailboxDTO | null>(null)
  const [newPassword, setNewPassword] = useState('')
  const [settingsTarget, setSettingsTarget] = useState<MailboxDTO | null>(null)
  const [settingsQuotaGB, setSettingsQuotaGB] = useState('1')
  const [settingsMaxPerHour, setSettingsMaxPerHour] = useState('0')
  const [settingsOutboundMode, setSettingsOutboundMode] = useState<'direct' | 'relay'>('direct')
  const [settingsRelayID, setSettingsRelayID] = useState('')
  const [settingsActive, setSettingsActive] = useState(true)
  const [arEnabled, setArEnabled] = useState(false)
  const [arSubject, setArSubject] = useState('')
  const [arBody, setArBody] = useState('')
  const [settingsPolicyIDs, setSettingsPolicyIDs] = useState<string[]>([])
  const [deleteTarget, setDeleteTarget] = useState<MailboxDTO | null>(null)

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const role = (authQ.data?.role ?? '').toLowerCase()
  const isAdmin = role === 'owner' || role === 'admin'
  const isReadOnly = role === 'readonly'

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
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

  const settingsPoliciesQ = useQuery({
    queryKey: ['mail-mailbox-policies', settingsTarget?.id],
    enabled: Boolean(settingsTarget?.id),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/mailboxes/{id}/policies', {
          params: { path: { id: settingsTarget!.id } },
        }),
      ),
  })

  useEffect(() => {
    if (settingsTarget && settingsPoliciesQ.data?.items) {
      setSettingsPolicyIDs(settingsPoliciesQ.data.items.map((p) => p.id))
    }
  }, [settingsTarget?.id, settingsPoliciesQ.data?.items])

  const activeDomainID = domainID || domainsQ.data?.items?.[0]?.id || ''
  const activeDomainName = useMemo(() => {
    const dom = (domainsQ.data?.items ?? []).find((d) => d.id === activeDomainID)
    return dom?.name ?? 'domain.com'
  }, [domainsQ.data?.items, activeDomainID])

  const filteredMailboxes = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (mbsQ.data?.items ?? []).filter((mb) => {
      if (filterDomainID !== 'all' && mb.domain_id !== filterDomainID) return false
      if (q && !mb.email.toLowerCase().includes(q)) return false
      return true
    })
  }, [mbsQ.data?.items, filterDomainID, search])

  const toggleCreatePolicy = (id: string) => {
    setSelectedPolicyIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }
  const toggleSettingsPolicy = (id: string) => {
    setSettingsPolicyIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const createMut = useMutation({
    mutationFn: async () => {
      const gb = Number(quotaGB)
      const quotaBytes = Number.isFinite(gb) && gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0
      return unwrap(
        await api.POST('/api/v1/mail/mailboxes', {
          body: {
            domain_id: activeDomainID,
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

  const updateMailboxMut = useMutation({
    mutationFn: async ({
      id,
      body,
      policyIDs,
      fromModal,
    }: {
      id: string
      body: {
        outbound_mode: 'direct' | 'relay'
        relay_profile_id?: string
        quota_bytes?: number
        is_active?: boolean
        max_sends_per_hour?: number
        autoresponder_json?: AutoresponderConfig
      }
      policyIDs?: string[]
      fromModal?: boolean
    }) => {
      if (!fromModal) setPendingRouteID(id)
      const res = await unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}', {
          params: { path: { id } },
          body,
        }),
      )
      if (policyIDs !== undefined) {
        await unwrap(
          await api.PUT('/api/v1/mail/mailboxes/{id}/policies', {
            params: { path: { id } },
            body: { policy_ids: policyIDs },
          }),
        )
      }
      return { res, fromModal }
    },
    onSuccess: (out, vars) => {
      setPendingRouteID(null)
      setRowErr('')
      setModalErr('')
      setSavedID(vars.id)
      setTimeout(() => setSavedID((prev) => (prev === vars.id ? null : prev)), 2000)
      if (out.fromModal) setSettingsTarget(null)
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['mail-mailbox-policies', vars.id] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    },
    onError: (e, vars) => {
      setPendingRouteID(null)
      const msg = (e as Error).message
      if (vars.fromModal) setModalErr(msg)
      else setRowErr(msg)
    },
  })

  const openWebmailSSO = async (mb: MailboxDTO) => {
    setRowErr('')
    setPendingSsoID(mb.id)
    // Open tab synchronously within user click gesture to prevent popup blocking.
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

  const resetPassMut = useMutation({
    mutationFn: async ({ id, pwd }: { id: string; pwd: string }) =>
      unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}/password', {
          params: { path: { id } },
          body: { password: pwd },
        }),
      ),
    onSuccess: () => {
      setPwTarget(null)
      setNewPassword('')
      setModalErr('')
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/mail/mailboxes/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDeleteTarget(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const openSettings = (mb: MailboxDTO) => {
    const ar = parseAutoresponder(mb.autoresponder_json)
    const relayItems = relaysQ.data?.items ?? []
    const hasValidRelay =
      mb.outbound_mode === 'relay' &&
      Boolean(mb.relay_profile_id) &&
      (!isAdmin || relayItems.length === 0 || relayItems.some((r) => r.id === mb.relay_profile_id))
    setModalErr('')
    setSettingsTarget(mb)
    setSettingsQuotaGB(mb.quota_bytes > 0 ? String(Math.round((mb.quota_bytes / (1024 * 1024 * 1024)) * 10) / 10) : '0')
    setSettingsMaxPerHour(String(mb.max_sends_per_hour ?? 0))
    setSettingsOutboundMode(hasValidRelay ? 'relay' : 'direct')
    setSettingsRelayID(hasValidRelay ? mb.relay_profile_id ?? '' : '')
    setSettingsActive(mb.is_active)
    setArEnabled(ar.enabled)
    setArSubject(ar.subject)
    setArBody(ar.body)
    setSettingsPolicyIDs([])
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Email Accounts & Forwarders"
        subtitle="Stalwart mailboxes, storage quotas, per-account Direct vs Brevo routing, autoresponders & client profiles"
        meta={
          <div className="inline-flex rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSubTab('accounts')}
              className={`rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'accounts' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Email Accounts ({(mbsQ.data?.items ?? []).length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('aliases')}
              className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'aliases' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              <Forward className="h-3.5 w-3.5" /> Forwarders &amp; Aliases
            </button>
          </div>
        }
        actions={
          subTab === 'accounts' && (
            <>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search email..."
                  className="w-44 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
              <select
                value={filterDomainID}
                onChange={(e) => setFilterDomainID(e.target.value)}
                className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                <option value="all">All Domains</option>
                {(domainsQ.data?.items ?? []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
              <Button
                size="sm"
                disabled={isReadOnly || (domainsQ.data?.items ?? []).length === 0}
                onClick={() => {
                  setErr('')
                  setCreateDrawerOpen(true)
                }}
              >
                <Plus className="h-3.5 w-3.5" /> Create Email Account
              </Button>
            </>
          )
        }
      />

      {subTab === 'aliases' ? (
        <AliasesPanel domains={domainsQ.data?.items ?? []} isReadOnly={isReadOnly} />
      ) : (
        <Card title={`Mailboxes (${filteredMailboxes.length})`} noPadding>
          {rowErr && (
            <div className="p-4">
              <AlertBanner tone="danger">{rowErr}</AlertBanner>
            </div>
          )}
          {mbsQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={4} />
            </div>
          ) : filteredMailboxes.length === 0 ? (
            <div className="p-5">
              <EmptyState
                icon={Mail}
                title={search || filterDomainID !== 'all' ? 'No matching mailboxes' : 'No email accounts yet'}
                description={
                  (domainsQ.data?.items ?? []).length === 0
                    ? 'Add a verified mail domain first before creating mailbox accounts.'
                    : 'Create your first email account with dedicated quota and Direct or Brevo relay routing.'
                }
                action={
                  (domainsQ.data?.items ?? []).length > 0 && !search && filterDomainID === 'all' && (
                    <Button size="sm" onClick={() => setCreateDrawerOpen(true)}>
                      <Plus className="h-3.5 w-3.5" /> Create Email Account
                    </Button>
                  )
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {filteredMailboxes.map((mb) => {
                const ar = parseAutoresponder(mb.autoresponder_json)
                const usage = formatUsage(mb.used_bytes ?? 0, mb.quota_bytes)
                return (
                  <div
                    key={mb.id}
                    className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 hover:bg-surface-container/50"
                  >
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[13px] font-medium text-on-surface">{mb.email}</span>
                        <Badge tone={mb.is_active ? 'success' : 'danger'}>{mb.is_active ? 'Active' : 'Suspended'}</Badge>
                        {mb.max_sends_per_hour > 0 && <Badge tone="info">{mb.max_sends_per_hour}/hr</Badge>}
                        {ar.enabled && <Badge tone="warn">Autoresponder</Badge>}
                        {savedID === mb.id && (
                          <span className="inline-flex items-center gap-1 font-mono text-xs text-on-success-container">
                            <Check className="h-3.5 w-3.5" /> Saved
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-3">
                        <div className="h-1.5 w-36 overflow-hidden rounded-full bg-surface-container-high">
                          <div
                            className={`h-full ${usage.nearLimit ? 'bg-error' : 'bg-primary'}`}
                            style={{ width: `${usage.pct}%` }}
                          />
                        </div>
                        <span
                          className={`font-mono text-[11px] tabular-nums ${
                            usage.nearLimit ? 'text-on-error-container' : 'text-on-surface-variant'
                          }`}
                        >
                          {usage.text}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        value={mb.outbound_mode === 'relay' && mb.relay_profile_id ? mb.relay_profile_id : 'direct'}
                        disabled={isReadOnly || pendingRouteID === mb.id}
                        onChange={(e) => {
                          const val = e.target.value
                          updateMailboxMut.mutate({
                            id: mb.id,
                            body: {
                              outbound_mode: val === 'direct' ? 'direct' : 'relay',
                              relay_profile_id: val === 'direct' ? undefined : val,
                              quota_bytes: mb.quota_bytes,
                              is_active: mb.is_active,
                              max_sends_per_hour: mb.max_sends_per_hour,
                              autoresponder_json: ar,
                            },
                          })
                        }}
                        className="w-48 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none disabled:opacity-50"
                      >
                        <option value="direct">Route: Direct (Server IP)</option>
                        {mb.outbound_mode === 'relay' &&
                          mb.relay_profile_id &&
                          !(relaysQ.data?.items ?? []).some((rp) => rp.id === mb.relay_profile_id) && (
                            <option value={mb.relay_profile_id}>
                              {isAdmin ? 'Assigned Relay (Unavailable — switch to Direct)' : 'Route: Assigned SMTP Relay'}
                            </option>
                          )}
                        {(relaysQ.data?.items ?? []).map((rp) => (
                          <option key={rp.id} value={rp.id}>
                            Route: {rp.name} ({rp.provider})
                          </option>
                        ))}
                      </select>

                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={isReadOnly || !mb.is_active || pendingSsoID === mb.id}
                        title={mb.is_active ? `Open Webmail as ${mb.email}` : 'Activate mailbox to open Webmail'}
                        onClick={() => void openWebmailSSO(mb)}
                      >
                        <ExternalLink className="h-3.5 w-3.5" /> {pendingSsoID === mb.id ? 'Opening...' : 'Webmail'}
                      </Button>

                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={isReadOnly}
                        onClick={() => {
                          setModalErr('')
                          setPwTarget(mb)
                          setNewPassword('')
                        }}
                      >
                        <KeyRound className="h-3.5 w-3.5" /> Password
                      </Button>

                      <Button variant="secondary" size="sm" onClick={() => openSettings(mb)}>
                        <Settings2 className="h-3.5 w-3.5" /> Settings
                      </Button>

                      <a
                        href={`/api/v1/mail/mobileconfig?email=${encodeURIComponent(mb.email)}`}
                        className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container-high px-2.5 py-1.5 text-xs text-on-surface-variant hover:border-primary/60 hover:text-on-surface"
                        title="Download Apple Mail / iOS .mobileconfig profile"
                      >
                        <Download className="h-3.5 w-3.5" /> .mobileconfig
                      </a>

                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={isReadOnly}
                        aria-label={`Delete ${mb.email}`}
                        onClick={() => {
                          setModalErr('')
                          setDeleteTarget(mb)
                        }}
                      >
                        <Trash2 className="h-4 w-4 text-on-error-container" />
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      )}

      {/* Slide-Over Create Mailbox Drawer */}
      <Drawer
        open={createDrawerOpen}
        onClose={() => setCreateDrawerOpen(false)}
        title="Create Email Account"
        subtitle="Provisions Stalwart account, quota & outbound routing immediately"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          <Select label="Domain" value={activeDomainID} onChange={(e) => setDomainID(e.target.value)} required>
            {(domainsQ.data?.items ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </Select>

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
                @{activeDomainName}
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
            <option value="relay">SMTP Relay (Brevo / External)</option>
          </Select>

          {outboundMode === 'relay' && (
            <Select label="Relay Profile" value={relayID} onChange={(e) => setRelayID(e.target.value)} required>
              <option value="">Select relay...</option>
              {(relaysQ.data?.items ?? []).map((rp) => (
                <option key={rp.id} value={rp.id}>
                  {rp.name} ({rp.provider})
                </option>
              ))}
            </Select>
          )}

          {(policiesQ.data?.items ?? []).length > 0 && (
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-on-surface-variant">Filter Policies (optional)</span>
              <div className="max-h-32 space-y-1 overflow-y-auto rounded border border-outline-variant bg-surface-container-low p-2.5">
                {(policiesQ.data?.items ?? []).map((p) => (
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
            <Button type="submit" size="sm" disabled={createMut.isPending || !activeDomainID}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Creating...' : 'Create Email Account'}
            </Button>
          </div>
        </form>
      </Drawer>

      {/* Reset Password Modal (errors shown inside modal) */}
      <Modal
        open={Boolean(pwTarget)}
        onClose={() => setPwTarget(null)}
        title={`Reset Password · ${pwTarget?.email ?? ''}`}
        subtitle="Updates PostgreSQL and Stalwart credentials simultaneously."
        maxWidth="max-w-md"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            if (pwTarget) resetPassMut.mutate({ id: pwTarget.id, pwd: newPassword })
          }}
          className="space-y-4"
        >
          <PasswordInput
            label="New Password (min 8 chars)"
            name="reset_mailbox_secret"
            required
            minLength={8}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            onGenerate={() => setNewPassword(generateStrongPassword())}
            placeholder="Enter or generate password"
          />
          {modalErr && <AlertBanner tone="danger">{modalErr}</AlertBanner>}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button type="button" variant="secondary" size="sm" onClick={() => setPwTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={resetPassMut.isPending}>
              {resetPassMut.isPending ? 'Updating...' : 'Update Password'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Account Settings + Assigned Policies Modal */}
      <Modal
        open={Boolean(settingsTarget)}
        onClose={() => setSettingsTarget(null)}
        title={`Account Settings · ${settingsTarget?.email ?? ''}`}
        maxWidth="max-w-lg"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (!settingsTarget || settingsPoliciesQ.isLoading || settingsPoliciesQ.isError) return
            const gb = Number(settingsQuotaGB)
            const quotaBytes = Number.isFinite(gb) && gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0
            updateMailboxMut.mutate({
              id: settingsTarget.id,
              body: {
                outbound_mode: settingsOutboundMode,
                relay_profile_id: settingsOutboundMode === 'relay' && settingsRelayID ? settingsRelayID : undefined,
                quota_bytes: quotaBytes,
                is_active: settingsActive,
                max_sends_per_hour: Math.max(0, Number(settingsMaxPerHour) || 0),
                autoresponder_json: {
                  enabled: arEnabled,
                  subject: arSubject.trim(),
                  body: arBody.trim(),
                },
              },
              policyIDs: settingsPolicyIDs,
              fromModal: true,
            })
          }}
          className="space-y-4"
        >
          {(isAdmin || settingsTarget?.outbound_mode === 'relay') && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Select
                label="Outbound Mail Routing"
                value={settingsOutboundMode}
                onChange={(e) => {
                  const next = e.target.value as 'direct' | 'relay'
                  setSettingsOutboundMode(next)
                  if (next === 'direct') setSettingsRelayID('')
                }}
              >
                <option value="direct">Direct (Server IP)</option>
                {(isAdmin || settingsTarget?.outbound_mode === 'relay') && (
                  <option value="relay">SMTP Relay (External)</option>
                )}
              </Select>
              {settingsOutboundMode === 'relay' && (
                <Select
                  label="Relay Profile"
                  value={settingsRelayID}
                  onChange={(e) => setSettingsRelayID(e.target.value)}
                  required
                >
                  <option value="">Select relay...</option>
                  {settingsRelayID &&
                    !(relaysQ.data?.items ?? []).some((rp) => rp.id === settingsRelayID) && (
                      <option value={settingsRelayID}>
                        {isAdmin ? 'Unavailable Relay (pick another or Direct)' : 'Assigned SMTP Relay'}
                      </option>
                    )}
                  {(relaysQ.data?.items ?? []).map((rp) => (
                    <option key={rp.id} value={rp.id}>
                      {rp.name} ({rp.provider})
                    </option>
                  ))}
                </Select>
              )}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <Input
              label="Storage Quota (GB, 0 = Unlimited)"
              type="number"
              min="0"
              step="0.5"
              value={settingsQuotaGB}
              onChange={(e) => setSettingsQuotaGB(e.target.value)}
            />
            <Input
              label="Hourly Outbound Limit (0 = Unlimited)"
              type="number"
              min="0"
              value={settingsMaxPerHour}
              onChange={(e) => setSettingsMaxPerHour(e.target.value)}
            />
          </div>

          <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
            <input
              type="checkbox"
              checked={settingsActive}
              onChange={(e) => setSettingsActive(e.target.checked)}
              className="rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span>Account Active (uncheck to suspend IMAP/SMTP login &amp; mail delivery)</span>
          </label>

          <div className="space-y-2.5 rounded border border-outline-variant bg-surface-container-low p-3">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-on-surface">
              <input
                type="checkbox"
                checked={arEnabled}
                onChange={(e) => setArEnabled(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Enable Autoresponder / Out-of-Office (7-day per-sender cooldown)</span>
            </label>
            {arEnabled && (
              <div className="space-y-2.5 pt-1">
                <Input
                  label="Auto-Reply Subject"
                  required
                  value={arSubject}
                  onChange={(e) => setArSubject(e.target.value)}
                  placeholder="Out of Office / We received your email"
                />
                <Textarea
                  label="Auto-Reply Message"
                  rows={3}
                  required
                  value={arBody}
                  onChange={(e) => setArBody(e.target.value)}
                  placeholder="Thank you for reaching out..."
                />
              </div>
            )}
          </div>

          {(policiesQ.data?.items ?? []).length > 0 && (
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-on-surface-variant">Assigned Filter Policies</span>
              {settingsPoliciesQ.isLoading ? (
                <p className="rounded border border-outline-variant bg-surface-container-low p-2.5 text-xs text-on-surface-variant">
                  Loading attached policies...
                </p>
              ) : settingsPoliciesQ.isError ? (
                <AlertBanner tone="danger">
                  Failed to load attached filter policies. Close and reopen Settings before saving.
                </AlertBanner>
              ) : (
                <div className="max-h-32 space-y-1 overflow-y-auto rounded border border-outline-variant bg-surface-container-low p-2.5">
                  {(policiesQ.data?.items ?? []).map((p) => (
                    <label key={p.id} className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
                      <input
                        type="checkbox"
                        checked={settingsPolicyIDs.includes(p.id)}
                        onChange={() => toggleSettingsPolicy(p.id)}
                        className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                      />
                      <span className="truncate">{p.name}</span>
                      <span className="font-mono text-[10px] text-on-surface-variant">({p.rule_count} rules)</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          )}

          {modalErr && <AlertBanner tone="danger">{modalErr}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button type="button" variant="secondary" size="sm" onClick={() => setSettingsTarget(null)}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={isReadOnly || updateMailboxMut.isPending || settingsPoliciesQ.isLoading || settingsPoliciesQ.isError}
            >
              {updateMailboxMut.isPending ? 'Saving...' : 'Save Settings'}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && delMut.mutate(deleteTarget.id)}
        title={`Delete Email Account: ${deleteTarget?.email ?? ''}`}
        description="Permanently deletes this mailbox from Stalwart, wipes stored emails, and removes all mailbox-specific rules."
        confirmLabel="Delete Account"
        typedConfirmTarget={deleteTarget?.email}
        isPending={delMut.isPending}
        error={modalErr}
      />
    </div>
  )
}

function AliasesPanel({ domains, isReadOnly }: { domains: Array<{ id: string; name: string }>; isReadOnly: boolean }) {
  const qc = useQueryClient()
  const [domainID, setDomainID] = useState('')
  const [search, setSearch] = useState('')
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [sourceLocal, setSourceLocal] = useState('')
  const [destinationsText, setDestinationsText] = useState('')
  const [editTarget, setEditTarget] = useState<AliasDTO | null>(null)
  const [editDestsText, setEditDestsText] = useState('')
  const [delTarget, setDelTarget] = useState<AliasDTO | null>(null)
  const [err, setErr] = useState('')
  const [listErr, setListErr] = useState('')
  const [modalErr, setModalErr] = useState('')

  const activeDomainID = domainID || domains[0]?.id || ''
  const activeDomainName = domains.find((d) => d.id === activeDomainID)?.name ?? 'domain.com'

  const aliasesQ = useQuery({
    queryKey: ['mail-aliases', activeDomainID],
    enabled: Boolean(activeDomainID),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/aliases', {
          params: { query: { domain_id: activeDomainID } },
        }),
      ),
  })

  const filteredAliases = useMemo(() => {
    const q = search.trim().toLowerCase()
    const items = aliasesQ.data?.items ?? []
    if (!q) return items
    return items.filter(
      (a) =>
        a.source_email.toLowerCase().includes(q) ||
        (a.destination_emails ?? []).some((d) => d.toLowerCase().includes(q)),
    )
  }, [aliasesQ.data?.items, search])

  const createMut = useMutation({
    mutationFn: async () => {
      const local = sourceLocal.trim().replace(/@.*/, '')
      const sourceEmail = `${local}@${activeDomainName}`
      const check = validateForwardTargets(destinationsText, sourceEmail)
      if (check.error) {
        throw new Error(check.error)
      }
      if (check.emails.length === 0) {
        throw new Error('Add at least one destination email address.')
      }
      return unwrap(
        await api.POST('/api/v1/mail/aliases', {
          body: {
            domain_id: activeDomainID,
            source_email: sourceEmail,
            destination_emails: check.emails,
          },
        }),
      )
    },
    onSuccess: () => {
      setSourceLocal('')
      setDestinationsText('')
      setErr('')
      setDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const updateAliasMut = useMutation({
    mutationFn: async ({ id, dests, active }: { id: string; dests: string[]; active: boolean; fromModal?: boolean }) =>
      unwrap(
        await api.PUT('/api/v1/mail/aliases/{id}', {
          params: { path: { id } },
          body: { destination_emails: dests, is_active: active },
        }),
      ),
    onSuccess: () => {
      setEditTarget(null)
      setModalErr('')
      setListErr('')
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e, vars) => {
      const msg = (e as Error).message
      if (vars.fromModal) setModalErr(msg)
      else setListErr(msg)
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/mail/aliases/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  return (
    <div className="space-y-4">
      {listErr && <AlertBanner tone="danger">{listErr}</AlertBanner>}
      <Card
        title={`Forwarders & Aliases (${filteredAliases.length})`}
        action={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search alias or target..."
                className="w-44 rounded border border-outline-variant bg-surface-container-lowest py-1 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            <select
              value={activeDomainID}
              onChange={(e) => setDomainID(e.target.value)}
              className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
            >
              {domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </select>
            <Button
              size="sm"
              disabled={isReadOnly || !activeDomainID}
              onClick={() => {
                setErr('')
                setDrawerOpen(true)
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Create Forwarder / Alias
            </Button>
          </>
        }
        noPadding
      >
        {aliasesQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={3} />
          </div>
        ) : filteredAliases.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={Forward}
              title="No aliases for this domain"
              description="Forward role addresses like info@, support@, or sales@ to one or more recipients."
              action={
                activeDomainID && (
                  <Button size="sm" onClick={() => setDrawerOpen(true)}>
                    <Plus className="h-3.5 w-3.5" /> Create Forwarder / Alias
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-outline-variant">
            {filteredAliases.map((al) => (
              <div key={al.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-surface-container/50">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-mono text-[13px] font-medium text-on-surface">
                    <span>{al.source_email}</span>
                    <Badge tone={al.is_active ? 'success' : 'warn'}>{al.is_active ? 'Active' : 'Paused'}</Badge>
                  </div>
                  <p className="mt-1 font-mono text-xs text-on-surface-variant">→ {(al.destination_emails ?? []).join(', ')}</p>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isReadOnly}
                    onClick={() => {
                      setModalErr('')
                      setEditTarget(al)
                      setEditDestsText((al.destination_emails ?? []).join(', '))
                    }}
                  >
                    <Pencil className="h-3 w-3" /> Edit
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isReadOnly || updateAliasMut.isPending}
                    onClick={() => {
                      setListErr('')
                      updateAliasMut.mutate({
                        id: al.id,
                        dests: al.destination_emails ?? [],
                        active: !al.is_active,
                      })
                    }}
                  >
                    {al.is_active ? 'Pause' : 'Enable'}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={isReadOnly}
                    aria-label={`Delete ${al.source_email}`}
                    onClick={() => {
                      setModalErr('')
                      setDelTarget(al)
                    }}
                  >
                    <Trash2 className="h-4 w-4 text-on-error-container" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Create Forwarder / Alias"
        subtitle="Synced directly to Stalwart as a forwarder/list address"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          <Select label="Domain" value={activeDomainID} onChange={(e) => setDomainID(e.target.value)} required>
            {domains.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </Select>

          <label className="block space-y-1.5 text-xs">
            <span className="font-medium text-on-surface-variant">Alias Address</span>
            <div className="flex overflow-hidden rounded border border-outline-variant bg-surface-container-lowest focus-within:border-primary">
              <BareInput
                noAutofill
                name="create_alias_local"
                required
                value={sourceLocal}
                onChange={(e) => setSourceLocal(e.target.value.replace(/@.*/, ''))}
                placeholder="info"
                className="w-full bg-transparent px-3 py-2 font-mono text-[13px] text-on-surface outline-none placeholder:text-outline"
              />
              <span className="flex items-center border-l border-outline-variant bg-surface-container px-2.5 font-mono text-xs text-on-surface-variant">
                @{activeDomainName}
              </span>
            </div>
          </label>

          <ForwardTargetsInput
            label="Forward To Email(s)"
            required
            value={destinationsText}
            onChange={setDestinationsText}
            selfEmail={sourceLocal.trim() ? `${sourceLocal.trim().replace(/@.*/, '')}@${activeDomainName}` : undefined}
            placeholder={`alias@${activeDomainName}, team@example.com`}
            helperText="Press Enter or comma (,) to add multiple recipients. Forward-only address (no separate inbox)."
          />

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createMut.isPending || !activeDomainID}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Creating...' : 'Create Forwarder / Alias'}
            </Button>
          </div>
        </form>
      </Drawer>

      <Modal
        open={Boolean(editTarget)}
        onClose={() => setEditTarget(null)}
        title={`Edit Destinations · ${editTarget?.source_email ?? ''}`}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (!editTarget) return
            const check = validateForwardTargets(editDestsText, editTarget.source_email)
            if (check.error) {
              setModalErr(check.error)
              return
            }
            if (check.emails.length === 0) {
              setModalErr('Add at least one destination email address.')
              return
            }
            updateAliasMut.mutate({ id: editTarget.id, dests: check.emails, active: editTarget.is_active, fromModal: true })
          }}
          className="space-y-4"
        >
          <ForwardTargetsInput
            label="Destination Email(s)"
            required
            value={editDestsText}
            onChange={(val) => {
              setEditDestsText(val)
              if (modalErr) setModalErr('')
            }}
            selfEmail={editTarget?.source_email}
            helperText="Press Enter or comma (,) to add multiple recipients."
          />
          {modalErr && <AlertBanner tone="danger">{modalErr}</AlertBanner>}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button type="button" variant="secondary" size="sm" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={updateAliasMut.isPending}>
              {updateAliasMut.isPending ? 'Saving...' : 'Save Changes'}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title="Delete Forwarder / Alias?"
        description={`Removes ${delTarget?.source_email ?? ''} from Stalwart and PostgreSQL.`}
        confirmLabel="Delete Alias"
        isPending={delMut.isPending}
        error={modalErr}
      />
    </div>
  )
}
