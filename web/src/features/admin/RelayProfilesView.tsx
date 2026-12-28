import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Route,
  Server,
  Sparkles,
  Trash2,
  Webhook,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { usePagination } from '@/lib/usePagination'
import { useViewSubTab } from '@/search'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  PageHeader,
  PageTabs,
  Pagination,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'

type RelayDTO = components['schemas']['RelayProfileDTO']
type RelayProvider = components['schemas']['RelayProfileCreateBody']['provider']

const PROVIDER_DEFAULTS: Record<string, { host: string; port: string }> = {
  brevo: { host: 'smtp-relay.brevo.com', port: '587' },
  mailjet: { host: 'in-v3.mailjet.com', port: '587' },
  ses: { host: 'email-smtp.us-east-1.amazonaws.com', port: '587' },
  postmark: { host: 'smtp.postmarkapp.com', port: '587' },
  sendgrid: { host: 'smtp.sendgrid.net', port: '587' },
  mailgun: { host: 'smtp.mailgun.org', port: '587' },
  smarthost: { host: '', port: '587' },
  direct: { host: '', port: '25' },
}

type RelaySubTab = 'profiles' | 'webhooks'

const BREVO_EVENTS_ENABLE = [
  'Delivered',
  'Hard Bounced',
  'Soft Bounced',
  'Deferred',
  'Blocked',
  'Invalid',
  'Complaint',
  'Error',
]

function BrevoWebhookGuide({ compact = false }: { compact?: boolean }) {
  return (
    <div
      className={`rounded border border-outline-variant bg-surface-container-low ${
        compact ? 'mt-2 p-2' : 'p-3'
      } space-y-2 text-[11px]`}
    >
      <div className="flex flex-wrap items-center justify-between gap-1">
        <span className="font-semibold text-on-surface">
          Brevo Webhook Toggles <span className="font-normal text-on-surface-variant">(Transactional → Settings → Webhooks)</span>
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-1">
        <span className="mr-1 font-medium text-success">Turn ON:</span>
        {BREVO_EVENTS_ENABLE.map((label) => (
          <span
            key={label}
            className="rounded border border-success/35 bg-success/10 px-1.5 py-0.5 font-mono text-[10px] text-success"
          >
            ✓ {label}
          </span>
        ))}
      </div>
      <div className="text-[10px] text-on-surface-variant">
        <span className="font-medium text-on-surface">Optional:</span> Sent ·{' '}
        <span className="font-medium text-on-surface">Leave OFF:</span> Opened, Unique opened, First opening, Clicked, Loaded by proxy, Unsubscribed
      </div>
    </div>
  )
}

export function RelayProfilesView() {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<RelaySubTab>('relays', 'profiles')
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editingRelay, setEditingRelay] = useState<RelayDTO | null>(null)
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<RelayProvider>('brevo')
  const [host, setHost] = useState('smtp-relay.brevo.com')
  const [port, setPort] = useState('587')
  const [tlsMode, setTlsMode] = useState<'starttls' | 'tls' | 'none'>('starttls')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')
  const [webhookSecret, setWebhookSecret] = useState('')
  const [isFallback, setIsFallback] = useState(false)
  const [isActive, setIsActive] = useState(true)
  const [err, setErr] = useState('')
  const [rowStatus, setRowStatus] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const [testingID, setTestingID] = useState<string | null>(null)
  const [delTarget, setDelTarget] = useState<RelayDTO | null>(null)
  const [delErr, setDelErr] = useState('')
  const [copiedRelayID, setCopiedRelayID] = useState<string | null>(null)
  const [revealedURLs, setRevealedURLs] = useState<Record<string, string>>({})
  const [webhookBusyID, setWebhookBusyID] = useState<string | null>(null)
  const [webhookBanner, setWebhookBanner] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const [showSupportedCatalog, setShowSupportedCatalog] = useState(false)
  const [copiedDrawerURL, setCopiedDrawerURL] = useState(false)

  const relaysQ = useQuery({
    queryKey: ['admin-relays'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays')),
  })

  const mailboxesQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })

  const mailboxUsageByRelay = useMemo(() => {
    const counts = new Map<string, number>()
    for (const m of mailboxesQ.data?.items ?? []) {
      if (m.outbound_mode === 'relay' && m.relay_profile_id) {
        counts.set(m.relay_profile_id, (counts.get(m.relay_profile_id) ?? 0) + 1)
      }
    }
    return counts
  }, [mailboxesQ.data?.items])

  const providersQ = useQuery({
    queryKey: ['admin-relay-providers'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays/providers')),
  })

  const providerById = useMemo(() => {
    const map = new Map<string, components['schemas']['ProviderInfo']>()
    for (const p of providersQ.data?.items ?? []) {
      map.set(p.id, p)
    }
    return map
  }, [providersQ.data?.items])

  const generateWebhookSecret = () => {
    const bytes = new Uint8Array(16)
    crypto.getRandomValues(bytes)
    setWebhookSecret(Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''))
  }

  const copySavedWebhookURL = async (relayID: string, toggleReveal = false) => {
    setWebhookBusyID(relayID)
    setWebhookBanner(null)
    try {
      const info = unwrap(
        await api.GET('/api/v1/admin/relays/{id}/webhook-url', { params: { path: { id: relayID } } }),
      )
      if (!info.configured) {
        setWebhookBanner({ tone: 'danger', text: 'Webhook secret not configured yet. Click Enable Webhook first.' })
        return
      }
      if (toggleReveal) {
        setRevealedURLs((prev) => ({ ...prev, [relayID]: info.webhook_url }))
        return
      }
      await navigator.clipboard.writeText(info.webhook_url)
      setRevealedURLs((prev) => ({ ...prev, [relayID]: info.webhook_url }))
      setCopiedRelayID(relayID)
      setTimeout(() => setCopiedRelayID(null), 1800)
    } catch (e) {
      setWebhookBanner({ tone: 'danger', text: (e as Error).message })
    } finally {
      setWebhookBusyID(null)
    }
  }

  const enableOrRotateWebhookMut = useMutation({
    mutationFn: async (rp: RelayDTO) => {
      setWebhookBusyID(rp.id)
      const res = unwrap(
        await api.POST('/api/v1/admin/relays/{id}/webhook-secret', { params: { path: { id: rp.id } } }),
      )
      return { rp, res }
    },
    onSuccess: ({ rp, res }) => {
      setWebhookBusyID(null)
      setRevealedURLs((prev) => ({ ...prev, [rp.id]: res.webhook_url }))
      void navigator.clipboard.writeText(res.webhook_url).catch(() => {})
      setCopiedRelayID(rp.id)
      setTimeout(() => setCopiedRelayID(null), 2200)
      setWebhookBanner({
        tone: 'success',
        text: `Webhook enabled for "${rp.name}" and full callback URL copied to clipboard.`,
      })
      void qc.invalidateQueries({ queryKey: ['admin-relays'] })
    },
    onError: (e) => {
      setWebhookBusyID(null)
      setWebhookBanner({ tone: 'danger', text: (e as Error).message })
    },
  })

  const cbPg = usePagination(25)

  const webhookEventsQ = useQuery({
    queryKey: ['admin-relay-webhook-events', cbPg.pageSize, cbPg.offset],
    enabled: subTab === 'webhooks',
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/relays/webhook-events', {
          params: { query: { limit: cbPg.pageSize, offset: cbPg.offset } },
        }),
      ),
    placeholderData: keepPreviousData,
  })

  const cbItems = webhookEventsQ.data?.items ?? []
  const cbTotal = webhookEventsQ.data?.total ?? cbItems.length
  useEffect(() => {
    if (webhookEventsQ.data) cbPg.clampToTotal(cbTotal)
  }, [webhookEventsQ.data, cbTotal, cbPg.clampToTotal])

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-panel-host'

  const openCreateDrawer = () => {
    setEditingRelay(null)
    setName('')
    setProvider('brevo')
    setHost('smtp-relay.brevo.com')
    setPort('587')
    setTlsMode('starttls')
    setUsername('')
    setSecret('')
    setWebhookSecret('')
    setIsFallback(false)
    setIsActive(true)
    setErr('')
    setDrawerOpen(true)
  }

  const openEditDrawer = (rp: RelayDTO) => {
    setEditingRelay(rp)
    setName(rp.name)
    setProvider(rp.provider as RelayProvider)
    setHost(rp.host)
    setPort(String(rp.port || 587))
    setTlsMode((rp.tls_mode as 'starttls' | 'tls' | 'none') || 'starttls')
    setUsername(rp.username || '')
    setSecret('')
    setWebhookSecret('')
    setIsFallback(rp.is_default_smarthost)
    setIsActive(rp.is_active)
    setErr('')
    setDrawerOpen(true)
  }

  const saveMut = useMutation({
    mutationFn: async () => {
      const body: components['schemas']['RelayProfileCreateBody'] = {
        name: name.trim(),
        provider,
        host: host.trim(),
        port: Number(port) || 587,
        username: username.trim(),
        secret: secret || undefined,
        webhook_secret: webhookSecret || undefined,
        tls_mode: tlsMode,
        is_default_smarthost: isFallback,
        is_active: isActive,
      }
      if (editingRelay) {
        return unwrap(await api.PUT('/api/v1/admin/relays/{id}', { params: { path: { id: editingRelay.id } }, body }))
      }
      return unwrap(await api.POST('/api/v1/admin/relays', { body }))
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingRelay)
      setEditingRelay(null)
      setSecret('')
      setWebhookSecret('')
      setErr('')
      setDrawerOpen(false)
      setRowStatus({
        tone: 'success',
        text: wasEdit
          ? `Updated relay "${saved.name}" and synced all assigned mailboxes automatically.`
          : `Created relay "${saved.name}" and synced mail route.`,
      })
      void qc.invalidateQueries({ queryKey: ['admin-relays'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const testMut = useMutation({
    mutationFn: async (rp: RelayDTO) => {
      setTestingID(rp.id)
      return {
        name: rp.name,
        res: unwrap(await api.POST('/api/v1/admin/relays/{id}/test', { params: { path: { id: rp.id } } })),
      }
    },
    onSuccess: ({ name: rName, res }) => {
      setTestingID(null)
      setRowStatus({
        tone: res.ok ? 'success' : 'danger',
        text: `${rName} (${res.latency_ms}ms): ${res.message}`,
      })
    },
    onError: (e) => {
      setTestingID(null)
      setRowStatus({ tone: 'danger', text: (e as Error).message })
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/relays/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setDelErr('')
      void qc.invalidateQueries({ queryKey: ['admin-relays'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setDelErr((e as Error).message),
  })

  const sysMailMut = useMutation({
    mutationFn: async (relayID: string) =>
      unwrap(
        await api.PUT('/api/v1/admin/relays/system-mail', {
          body: { relay_profile_id: relayID },
        }),
      ),
    onSuccess: (res) => {
      const chosen = (relaysQ.data?.items ?? []).find((r) => r.id === res.system_mail_relay_profile_id)
      setRowStatus({
        tone: 'success',
        text: chosen
          ? `Server mail (bounces, DMARC & TLS reports) now routes through "${chosen.name}". Verify @${res.hostname || 'your server hostname'} as a sender in ${chosen.provider}.`
          : 'Server mail (bounces, DMARC & TLS reports) reverted to Direct SMTP (Server IP).',
      })
      void qc.invalidateQueries({ queryKey: ['admin-relays'] })
    },
    onError: (e) => setRowStatus({ tone: 'danger', text: (e as Error).message }),
  })

  const systemMailRelayID = relaysQ.data?.system_mail_relay_profile_id ?? ''
  const activeRelaysForSystem = useMemo(
    () => (relaysQ.data?.items ?? []).filter((r) => r.is_active && Boolean(r.host)),
    [relaysQ.data?.items],
  )

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Outbound Relays & Webhooks"
        subtitle="SMTP relay providers and live delivery webhook callbacks"
        tabs={
          <PageTabs<RelaySubTab>
            value={subTab}
            onChange={setSubTab}
            tabs={[
              { id: 'profiles', label: 'Relay Profiles', icon: <Route className="h-3.5 w-3.5" /> },
              { id: 'webhooks', label: 'Provider Webhooks', icon: <Webhook className="h-3.5 w-3.5" /> },
            ]}
          />
        }
        actions={
          subTab === 'profiles' ? (
            <Button size="sm" onClick={openCreateDrawer}>
              <Plus className="h-3.5 w-3.5" /> Add Relay Profile
            </Button>
          ) : (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void webhookEventsQ.refetch()}
              disabled={webhookEventsQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${webhookEventsQ.isFetching ? 'animate-spin' : ''}`} /> Refresh Callbacks
            </Button>
          )
        }
      />

      {/* TAB 1: RELAY PROFILES */}
      {subTab === 'profiles' && (
        <div className="space-y-4">
          {rowStatus && <AlertBanner tone={rowStatus.tone}>{rowStatus.text}</AlertBanner>}

          {/* System / Server Mail Route Assignment Strip */}
          <div className="flex flex-col gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-on-surface">
                <Server className="h-3.5 w-3.5 text-primary" />
                <span>Server / System Mail Route</span>
              </div>
              <p className="text-[11px] text-on-surface-variant">
                Used for bounces, DMARC/TLS reports, and system notices. Unmatched domains keep using Direct SMTP unless a Fallback Smarthost is set below.
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Select
                aria-label="Server and system mail outbound relay"
                value={systemMailRelayID}
                disabled={relaysQ.isLoading || sysMailMut.isPending}
                onChange={(e) => sysMailMut.mutate(e.target.value)}
                className="min-w-[230px]"
              >
                <option value="">Direct SMTP (Server IP)</option>
                {activeRelaysForSystem.map((rp) => (
                  <option key={rp.id} value={rp.id}>
                    {rp.name} ({rp.provider} · {rp.host}:{rp.port})
                  </option>
                ))}
              </Select>
            </div>
          </div>

          <Card
            title={`Configured Outbound Relays (${(relaysQ.data?.items ?? []).length})`}
            subtitle="Editing a relay updates credentials, host, port, or active status across all assigned mailboxes without touching domains."
            noPadding
          >
            {relaysQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={3} />
              </div>
            ) : relaysQ.isError ? (
              <div className="p-4">
                <AlertBanner tone="danger">{(relaysQ.error as Error).message}</AlertBanner>
              </div>
            ) : (relaysQ.data?.items ?? []).length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={Route}
                  title="No outbound relay profiles configured"
                  description="Add Brevo, Mailjet, Amazon SES, Postmark, SendGrid, Mailgun, or a Custom Smarthost."
                  action={
                    <Button size="sm" onClick={openCreateDrawer}>
                      <Plus className="h-3.5 w-3.5" /> Add Relay Profile
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                    <tr>
                      <th className="px-4 py-2.5">Profile &amp; Provider</th>
                      <th className="px-4 py-2.5">SMTP Endpoint</th>
                      <th className="px-4 py-2.5">Username &amp; Usage</th>
                      <th className="px-4 py-2.5">Credentials &amp; Webhook</th>
                      <th className="px-4 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-outline-variant">
                    {(relaysQ.data?.items ?? []).map((rp) => {
                      const mbCount = mailboxUsageByRelay.get(rp.id) ?? 0
                      const isTesting = testingID === rp.id
                      return (
                        <tr key={rp.id} className="hover:bg-surface-container/50">
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-semibold text-on-surface">{rp.name}</span>
                              <Badge tone="info">{rp.provider}</Badge>
                              {rp.is_default_smarthost && <Badge tone="warn">Fallback Smarthost</Badge>}
                              {rp.id === systemMailRelayID && <Badge tone="primary">System Mail</Badge>}
                              <Badge tone={rp.is_active ? 'success' : 'neutral'}>
                                {rp.is_active ? 'Active' : 'Paused'}
                              </Badge>
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-on-surface-variant">
                            {rp.host || 'direct'}:{rp.port} · {rp.tls_mode.toUpperCase()}
                          </td>
                          <td className="px-4 py-3 text-xs text-on-surface-variant">
                            <div className="font-mono">{rp.username || '—'}</div>
                            <div className="mt-0.5 text-[11px]">
                              {mbCount === 0
                                ? 'Not assigned to mailboxes'
                                : `${mbCount} mailbox${mbCount === 1 ? '' : 'es'} routed here`}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap gap-1.5">
                              <Badge tone={rp.has_secret ? 'success' : 'neutral'}>
                                <Lock className="h-3 w-3" /> {rp.has_secret ? 'Encrypted ✓' : 'Unset'}
                              </Badge>
                              <Badge tone={rp.has_webhook_secret ? 'primary' : 'neutral'}>
                                {rp.has_webhook_secret ? 'Webhook Protected' : 'No Webhook Secret'}
                              </Badge>
                            </div>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={isTesting || !rp.host}
                                onClick={() => testMut.mutate(rp)}
                                title="Test SMTP TCP/TLS connection & credentials"
                              >
                                <PlugZap className={`h-3.5 w-3.5 ${isTesting ? 'animate-pulse' : ''}`} />
                                {isTesting ? 'Testing...' : 'Test'}
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => openEditDrawer(rp)}
                                aria-label={`Edit relay ${rp.name}`}
                              >
                                <Pencil className="h-3.5 w-3.5" /> Edit
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                aria-label={`Delete relay ${rp.name}`}
                                onClick={() => {
                                  setDelErr('')
                                  setDelTarget(rp)
                                }}
                              >
                                <Trash2 className="h-4 w-4 text-on-error-container" />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: PROVIDER WEBHOOKS (STRIPE/VERCEL-GRADE CLARITY) */}
      {subTab === 'webhooks' && (
        <div className="space-y-5">
          {webhookBanner && (
            <AlertBanner tone={webhookBanner.tone} onDismiss={() => setWebhookBanner(null)}>
              {webhookBanner.text}
            </AlertBanner>
          )}

          <Card
            title="Relay Delivery Webhooks"
            subtitle="Track final delivered, deferred, or bounced outcomes from your configured SMTP relays."
          >
            {relaysQ.isLoading || providersQ.isLoading ? (
              <SkeletonRows count={2} />
            ) : (relaysQ.data?.items ?? []).length === 0 ? (
              <EmptyState
                icon={Webhook}
                title="No outbound relays configured yet"
                description="Add a relay profile first under Relay Profiles to get a live webhook callback URL."
                action={
                  <Button
                    size="sm"
                    onClick={() => {
                      setSubTab('profiles')
                      openCreateDrawer()
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" /> Add Relay Profile
                  </Button>
                }
              />
            ) : (
              <div className="space-y-4">
                {(relaysQ.data?.items ?? []).map((rp) => {
                  const pInfo = providerById.get(rp.provider)
                  const supportsWebhook = Boolean(pInfo?.webhook_ready)
                  const revealedURL = revealedURLs[rp.id]
                  const isBusy = webhookBusyID === rp.id
                  const isCopied = copiedRelayID === rp.id
                  const fallbackMaskedURL = `${origin}${pInfo?.webhook_path ?? `/webhooks/relay/${rp.provider}`}?secret=••••••••••••••••••••`

                  return (
                    <div
                      key={rp.id}
                      className="rounded-lg border border-outline-variant bg-surface-container-lowest p-4 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="text-sm font-semibold text-on-surface">{rp.name}</span>
                          <Badge tone="info">{pInfo?.label ?? rp.provider}</Badge>
                          <span className="font-mono text-[11px] text-on-surface-variant">
                            {rp.host || 'direct'}:{rp.port}
                          </span>
                          {!rp.is_active && <Badge tone="neutral">Paused</Badge>}
                        </div>

                        <div className="flex items-center gap-2">
                          {supportsWebhook ? (
                            rp.has_webhook_secret ? (
                              <>
                                <Badge tone="success">Connected ✓</Badge>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  disabled={isBusy}
                                  onClick={() => enableOrRotateWebhookMut.mutate(rp)}
                                  title="Replace the webhook secret and copy the new URL"
                                >
                                  <KeyRound className="h-3.5 w-3.5" /> Rotate
                                </Button>
                              </>
                            ) : (
                              <>
                                <Badge tone="warn">Setup Needed</Badge>
                                <Button
                                  size="sm"
                                  disabled={isBusy}
                                  onClick={() => enableOrRotateWebhookMut.mutate(rp)}
                                >
                                  <Sparkles className="h-3.5 w-3.5" />
                                  {isBusy ? 'Generating...' : 'Enable Webhook'}
                                </Button>
                              </>
                            )
                          ) : (
                            <Badge tone="neutral">SMTP Only</Badge>
                          )}
                        </div>
                      </div>

                      {supportsWebhook ? (
                        <div className="space-y-2.5">
                          {rp.has_webhook_secret ? (
                            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-outline-variant bg-surface-container-low px-3 py-2">
                              <code className="min-w-0 flex-1 break-all font-mono text-[11px] text-primary">
                                {revealedURL || fallbackMaskedURL}
                              </code>
                              <div className="flex shrink-0 items-center gap-1.5">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => {
                                    if (revealedURL) {
                                      setRevealedURLs((prev) => {
                                        const next = { ...prev }
                                        delete next[rp.id]
                                        return next
                                      })
                                    } else {
                                      void copySavedWebhookURL(rp.id, true)
                                    }
                                  }}
                                  className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container px-2 py-1 text-[11px] font-medium text-on-surface-variant hover:text-on-surface"
                                  title={revealedURL ? 'Hide secret' : 'Reveal full URL'}
                                >
                                  {revealedURL ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                                  <span>{revealedURL ? 'Hide' : 'Reveal'}</span>
                                </button>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void copySavedWebhookURL(rp.id)}
                                  className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/15 px-2.5 py-1 text-[11px] font-semibold text-primary hover:bg-primary/25"
                                >
                                  {isCopied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                                  <span>{isCopied ? 'Copied' : 'Copy URL'}</span>
                                </button>
                              </div>
                            </div>
                          ) : (
                            <p className="text-xs text-on-surface-variant">
                              Click <strong className="text-on-surface">Enable Webhook</strong> to generate your private callback URL and copy it straight into Brevo.
                            </p>
                          )}

                          {rp.provider === 'brevo' && <BrevoWebhookGuide compact />}
                        </div>
                      ) : (
                        <p className="text-xs text-on-surface-variant">
                          Outbound mail delivers via {pInfo?.label ?? rp.provider} SMTP (`relayed`). Inbound webhooks aren&apos;t active for this provider.
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </Card>

          <Card title={`Recent Delivery Callbacks (${cbTotal})`} noPadding>
            {webhookEventsQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={3} />
              </div>
            ) : cbItems.length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={Webhook}
                  title="No provider callbacks received yet"
                  description="Delivered and bounced status events appear here as soon as your provider posts to the webhook URL."
                />
              </div>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                      <tr>
                        <th className="px-4 py-2.5">Received</th>
                        <th className="px-4 py-2.5">Route &amp; Status</th>
                        <th className="px-4 py-2.5">Message</th>
                        <th className="px-4 py-2.5">Message-ID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-outline-variant">
                      {cbItems.map((ev) => (
                        <tr key={ev.id} className="hover:bg-surface-container/50">
                          <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-on-surface-variant">
                            {new Date(ev.occurred_at).toLocaleString()}
                          </td>
                          <td className="whitespace-nowrap px-4 py-3">
                            <div className="flex items-center gap-1.5">
                              <Badge tone="info">{ev.route_used || 'relay'}</Badge>
                              <Badge
                                tone={
                                  ev.status === 'delivered'
                                    ? 'success'
                                    : ev.status === 'deferred'
                                      ? 'warn'
                                      : 'danger'
                                }
                              >
                                {ev.status}
                              </Badge>
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <div className="font-mono text-[11px] text-on-surface">
                              {ev.from_addr} → {(ev.to_addrs ?? []).join(', ')}
                            </div>
                            <div className="text-on-surface-variant">{ev.subject || '(no subject)'}</div>
                          </td>
                          <td className="max-w-xs truncate px-4 py-3 font-mono text-[11px] text-on-surface-variant">
                            {ev.message_id || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pagination
                  page={cbPg.page}
                  pageSize={cbPg.pageSize}
                  total={cbTotal}
                  onPageChange={cbPg.setPage}
                  onPageSizeChange={cbPg.setPageSize}
                  itemLabel="callbacks"
                  disabled={webhookEventsQ.isFetching}
                />
              </>
            )}
          </Card>

          {/* Compact Collapsible Provider Support Matrix */}
          <div className="rounded-lg border border-outline-variant bg-surface-container-low">
            <button
              type="button"
              onClick={() => setShowSupportedCatalog((v) => !v)}
              className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-medium text-on-surface-variant hover:text-on-surface"
            >
              <span className="flex items-center gap-2">
                {showSupportedCatalog ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                <span>Supported SMTP Relays &amp; Webhook Availability ({(providersQ.data?.items ?? []).length})</span>
              </span>
              <span className="font-mono text-[11px] text-outline">
                {showSupportedCatalog ? 'Hide' : 'View all'}
              </span>
            </button>
            {showSupportedCatalog && (
              <div className="border-t border-outline-variant overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                    <tr>
                      <th className="px-4 py-2">Provider</th>
                      <th className="px-4 py-2">Default SMTP</th>
                      <th className="px-4 py-2">Telemetry Mode</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-outline-variant">
                    {(providersQ.data?.items ?? []).map((p) => (
                      <tr key={p.id}>
                        <td className="px-4 py-2.5 font-medium text-on-surface">{p.label}</td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">
                          {p.default_host || 'custom'}:{p.default_port}
                        </td>
                        <td className="px-4 py-2.5">
                          <Badge tone={p.webhook_ready ? 'success' : 'neutral'}>
                            {p.webhook_ready ? 'SMTP + Live Webhook' : 'SMTP Relay Only'}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      <Drawer
        open={drawerOpen}
        onClose={() => {
          setDrawerOpen(false)
          setEditingRelay(null)
        }}
        title={editingRelay ? `Edit Relay Profile: ${editingRelay.name}` : 'Add Relay Profile'}
        subtitle={
          editingRelay
            ? 'Updates sync live across all mailboxes assigned to this relay.'
            : 'Credentials are encrypted with AES-256-GCM and synced automatically'
        }
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            saveMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Profile Name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="brevo-main"
            className="font-mono"
          />

          <Select
            label="Provider"
            value={provider}
            onChange={(e) => {
              const p = e.target.value as RelayProvider
              setProvider(p)
              if (!editingRelay) {
                const defs = PROVIDER_DEFAULTS[p]
                if (defs) {
                  setHost(defs.host)
                  setPort(defs.port)
                }
              }
            }}
          >
            <option value="brevo">Brevo (SMTP + Live Webhooks)</option>
            <option value="mailjet">Mailjet (SMTP only)</option>
            <option value="ses">Amazon SES (SMTP only)</option>
            <option value="postmark">Postmark (SMTP only)</option>
            <option value="sendgrid">SendGrid (SMTP only)</option>
            <option value="mailgun">Mailgun (SMTP only)</option>
            <option value="smarthost">Custom Smarthost (SMTP only)</option>
            <option value="direct">Direct (Port 25)</option>
          </Select>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <Input label="SMTP Host" value={host} onChange={(e) => setHost(e.target.value)} className="font-mono" />
            </div>
            <Input
              label="Port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="font-mono"
            />
          </div>

          <Select label="TLS Mode" value={tlsMode} onChange={(e) => setTlsMode(e.target.value as 'starttls' | 'tls' | 'none')}>
            <option value="starttls">STARTTLS (587)</option>
            <option value="tls">Implicit TLS (465)</option>
            <option value="none">None (Plain)</option>
          </Select>

          <Input
            label="SMTP Username"
            noAutofill
            name="relay_smtp_user"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="font-mono"
          />

          <PasswordInput
            label={
              editingRelay?.has_secret
                ? 'SMTP Password / API Key (saved ✓ — leave blank to keep)'
                : 'SMTP Password / API Key'
            }
            name="relay_smtp_secret"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />

          {providerById.get(provider)?.webhook_ready ? (
            <div className="space-y-2">
              <PasswordInput
                label={
                  editingRelay?.has_webhook_secret
                    ? `Webhook Secret (saved ✓ — leave blank to keep)`
                    : `Webhook Secret (Required for Delivered/Bounced tracking)`
                }
                name="relay_webhook_secret"
                value={webhookSecret}
                onChange={(e) => setWebhookSecret(e.target.value)}
              />
              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" size="sm" variant="secondary" onClick={generateWebhookSecret}>
                  Generate Webhook Secret
                </Button>
                {(webhookSecret.trim() || editingRelay?.has_webhook_secret) && (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      if (webhookSecret.trim()) {
                        const url = `${origin}/webhooks/relay/${provider}?secret=${encodeURIComponent(webhookSecret.trim())}`
                        void navigator.clipboard.writeText(url)
                        setCopiedDrawerURL(true)
                        setTimeout(() => setCopiedDrawerURL(false), 1800)
                      } else if (editingRelay) {
                        void copySavedWebhookURL(editingRelay.id)
                        setCopiedDrawerURL(true)
                        setTimeout(() => setCopiedDrawerURL(false), 1800)
                      }
                    }}
                  >
                    {copiedDrawerURL ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedDrawerURL ? 'Copied Full Webhook URL!' : 'Copy Full URL (?secret=...)'}
                  </Button>
                )}
              </div>
              {(webhookSecret.trim() || editingRelay?.has_webhook_secret) && (
                <div className="rounded border border-outline-variant bg-surface-container-low p-2 font-mono text-[11px] text-on-surface-variant break-all">
                  Paste this URL in {provider} Transactional Webhooks:{' '}
                  <span className="text-primary">
                    {webhookSecret.trim()
                      ? `${origin}/webhooks/relay/${provider}?secret=${encodeURIComponent(webhookSecret.trim())}`
                      : `${origin}/webhooks/relay/${provider}?secret=•••••••• (click Copy Full URL above)`}
                  </span>
                </div>
              )}
              {provider === 'brevo' && <BrevoWebhookGuide />}
            </div>
          ) : (
            <div className="rounded border border-outline-variant bg-surface-container-low px-3 py-2 text-[11px] text-on-surface-variant">
              This provider routes outbound mail over SMTP (`relayed` status). Live webhook callbacks are not yet available.
            </div>
          )}

          <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
            <input
              type="checkbox"
              checked={isFallback}
              onChange={(e) => setIsFallback(e.target.checked)}
              className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span>Use as fallback Smarthost for Direct mailboxes (optional safety net when Port 25 is blocked)</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
            <input
              type="checkbox"
              checked={isActive}
              onChange={(e) => setIsActive(e.target.checked)}
              className="rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span>Profile Active (enabled for outbound delivery)</span>
          </label>

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setDrawerOpen(false)
                setEditingRelay(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveMut.isPending}>
              {saveMut.isPending ? 'Saving...' : editingRelay ? 'Save Changes' : 'Save Relay'}
            </Button>
          </div>
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Delete Relay Profile: ${delTarget?.name ?? ''}?`}
        description="Mailboxes using this relay will need to be reassigned or will use the default route."
        confirmLabel="Delete Relay"
        isPending={delMut.isPending}
        error={delErr}
      />
    </div>
  )
}
