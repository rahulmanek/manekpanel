import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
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
  ShieldCheck,
  Sparkles,
  Trash2,
  Webhook,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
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

type RelaySubTab = 'profiles' | 'webhooks' | 'direct-guard'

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
  const [netMsg, setNetMsg] = useState('')
  const [netErr, setNetErr] = useState('')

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

  const webhookEventsQ = useQuery({
    queryKey: ['admin-relay-webhook-events'],
    enabled: subTab === 'webhooks',
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays/webhook-events', { params: { query: { limit: 30 } } })),
  })

  const outboundNetQ = useQuery({
    queryKey: ['admin-outbound-network'],
    enabled: subTab === 'direct-guard',
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/outbound-network')),
  })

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
          : `Created relay "${saved.name}" and registered Stalwart route.`,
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

  const outboundMut = useMutation({
    mutationFn: async (vars: { mode: 'auto' | 'ipv4_only' | 'dual_stack'; resync?: boolean }) =>
      unwrap(
        await api.PUT('/api/v1/admin/outbound-network', {
          body: {
            outbound_ip_mode: vars.mode,
            resync_webhook: vars.resync ?? false,
          },
        }),
      ),
    onSuccess: (res) => {
      setNetErr('')
      setNetMsg(
        `Synced outbound mode=${res.outbound_ip_mode} · Stalwart MX ipLookupStrategy=${res.stalwart_mx_strategy}`,
      )
      void qc.invalidateQueries({ queryKey: ['admin-outbound-network'] })
    },
    onError: (e) => setNetErr((e as Error).message),
  })

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Outbound Relays & Delivery Settings"
        subtitle="SMTP relay providers, webhook receivers, and IPv4/IPv6 outbound settings"
        actions={
          subTab === 'profiles' ? (
            <Button size="sm" onClick={openCreateDrawer}>
              <Plus className="h-3.5 w-3.5" /> Add Relay Profile
            </Button>
          ) : subTab === 'webhooks' ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void webhookEventsQ.refetch()}
              disabled={webhookEventsQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${webhookEventsQ.isFetching ? 'animate-spin' : ''}`} /> Refresh Callbacks
            </Button>
          ) : (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void outboundNetQ.refetch()}
              disabled={outboundNetQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${outboundNetQ.isFetching ? 'animate-spin' : ''}`} /> Run Live Check
            </Button>
          )
        }
      />

      {/* Explicit Section Switcher */}
      <div className="flex flex-wrap gap-2 border-b border-outline-variant pb-3">
        <button
          type="button"
          onClick={() => setSubTab('profiles')}
          className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
            subTab === 'profiles'
              ? 'bg-primary text-on-primary'
              : 'bg-surface-container-low text-on-surface-variant hover:text-on-surface'
          }`}
        >
          <Route className="h-3.5 w-3.5" /> Relay Profiles
        </button>
        <button
          type="button"
          onClick={() => setSubTab('webhooks')}
          className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
            subTab === 'webhooks'
              ? 'bg-primary text-on-primary'
              : 'bg-surface-container-low text-on-surface-variant hover:text-on-surface'
          }`}
        >
          <Webhook className="h-3.5 w-3.5" /> Provider Webhooks
        </button>
        <button
          type="button"
          onClick={() => setSubTab('direct-guard')}
          className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
            subTab === 'direct-guard'
              ? 'bg-primary text-on-primary'
              : 'bg-surface-container-low text-on-surface-variant hover:text-on-surface'
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5" /> Direct IP Settings
        </button>
      </div>

      {/* TAB 1: RELAY PROFILES */}
      {subTab === 'profiles' && (
        <div className="space-y-4">
          {rowStatus && <AlertBanner tone={rowStatus.tone}>{rowStatus.text}</AlertBanner>}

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

      {/* TAB 2: PROVIDER WEBHOOKS (CLEAN YOUR-RELAYS-FIRST UX) */}
      {subTab === 'webhooks' && (
        <div className="space-y-5">
          {webhookBanner && (
            <AlertBanner tone={webhookBanner.tone} onDismiss={() => setWebhookBanner(null)}>
              {webhookBanner.text}
            </AlertBanner>
          )}

          {/* Crisp 1-line explainer for why webhooks exist */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3 text-xs">
            <p className="text-on-surface-variant">
              <strong className="text-on-surface">Why connect a webhook?</strong> Without one, relayed mail stops at{' '}
              <span className="font-mono text-on-surface">relayed</span>. Connecting your provider lets ManekPanel update{' '}
              <strong className="text-on-surface">Track Delivery</strong> to{' '}
              <span className="font-mono text-success">delivered</span> or{' '}
              <span className="font-mono text-error">bounced</span> automatically.
            </p>
          </div>

          {/* Primary Card: YOUR Configured Relay Profiles Only */}
          <Card
            title="Your Relay Webhook Connections"
            subtitle="Only outbound relays configured on this server appear here — copy the callback URL and paste it in your provider dashboard."
          >
            {relaysQ.isLoading || providersQ.isLoading ? (
              <SkeletonRows count={2} />
            ) : (relaysQ.data?.items ?? []).length === 0 ? (
              <EmptyState
                icon={Webhook}
                title="No outbound relays configured yet"
                description="Add a Brevo or other SMTP relay profile under Relay Profiles first, then connect its delivery webhook here."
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
                      {/* Relay Card Header */}
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-on-surface">{rp.name}</span>
                            <Badge tone="info">{pInfo?.label ?? rp.provider}</Badge>
                            {!rp.is_active && <Badge tone="neutral">Paused</Badge>}
                            {supportsWebhook ? (
                              rp.has_webhook_secret ? (
                                <Badge tone="success">Webhook Connected ✓</Badge>
                              ) : (
                                <Badge tone="warn">Setup Needed</Badge>
                              )
                            ) : (
                              <Badge tone="neutral">SMTP Only (No Webhook)</Badge>
                            )}
                          </div>
                          <div className="mt-1 font-mono text-[11px] text-on-surface-variant">
                            {rp.host || 'direct'}:{rp.port} · {mailboxUsageByRelay.get(rp.id) ?? 0} mailbox(es)
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {supportsWebhook && !rp.has_webhook_secret && (
                            <Button
                              size="sm"
                              disabled={isBusy}
                              onClick={() => enableOrRotateWebhookMut.mutate(rp)}
                            >
                              <Sparkles className="h-3.5 w-3.5" />
                              {isBusy ? 'Enabling...' : 'Enable Webhook & Copy URL'}
                            </Button>
                          )}
                          {supportsWebhook && rp.has_webhook_secret && (
                            <>
                              <Button
                                size="sm"
                                disabled={isBusy}
                                onClick={() => void copySavedWebhookURL(rp.id)}
                              >
                                {isCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                                {isCopied ? 'Copied Full URL!' : 'Copy Full URL'}
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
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
                                title={revealedURL ? 'Hide secret in URL' : 'Show full URL'}
                              >
                                {revealedURL ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                                {revealedURL ? 'Hide' : 'Reveal'}
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={isBusy}
                                onClick={() => enableOrRotateWebhookMut.mutate(rp)}
                                title="Generate a fresh webhook secret and copy the new URL"
                              >
                                <KeyRound className="h-3.5 w-3.5" /> Rotate Secret
                              </Button>
                            </>
                          )}
                          <Button size="sm" variant="secondary" onClick={() => openEditDrawer(rp)}>
                            <Pencil className="h-3.5 w-3.5" /> Edit Relay
                          </Button>
                        </div>
                      </div>

                      {/* Connection URL + Provider Instructions */}
                      {supportsWebhook ? (
                        <div className="space-y-2.5 pt-1">
                          {rp.has_webhook_secret ? (
                            <div className="rounded border border-outline-variant bg-surface-container-low px-3 py-2 font-mono text-[11px] break-all">
                              <span className="text-on-surface-variant">Callback URL: </span>
                              <span className="text-primary">{revealedURL || fallbackMaskedURL}</span>
                            </div>
                          ) : (
                            <div className="rounded border border-warning/40 bg-warning-container/15 px-3 py-2 text-xs text-on-surface-variant">
                              Click <strong className="text-primary">Enable Webhook &amp; Copy URL</strong> above to generate a unique secret token and copy your ready-to-paste callback URL in one step.
                            </div>
                          )}

                          {rp.provider === 'brevo' && <BrevoWebhookGuide compact />}
                        </div>
                      ) : (
                        <p className="text-xs text-on-surface-variant">
                          Outbound email delivers cleanly via {pInfo?.label ?? rp.provider} SMTP, and Track Delivery logs{' '}
                          <span className="font-mono text-on-surface">relayed</span> handoffs. Live webhook callbacks are not yet enabled for this provider.
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </Card>

          {/* Recent Callbacks Table */}
          <Card title={`Recent Delivery Callbacks (${(webhookEventsQ.data?.items ?? []).length})`} noPadding>
            {webhookEventsQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={3} />
              </div>
            ) : (webhookEventsQ.data?.items ?? []).length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={Webhook}
                  title="No provider callbacks received yet"
                  description="Once your webhook URL is added inside Brevo, delivered and bounced status updates appear here automatically."
                />
              </div>
            ) : (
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
                    {(webhookEventsQ.data?.items ?? []).map((ev) => (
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
                {showSupportedCatalog ? 'Hide matrix' : 'View all providers'}
              </span>
            </button>
            {showSupportedCatalog && (
              <div className="border-t border-outline-variant overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                    <tr>
                      <th className="px-4 py-2">Provider</th>
                      <th className="px-4 py-2">Default SMTP</th>
                      <th className="px-4 py-2">Webhook Status</th>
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
                            {p.webhook_ready ? 'Live Webhook Ready' : 'SMTP Relay Only'}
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

      {/* TAB 3: DIRECT OUTBOUND GUARD (AUTOMATIC IPV4-ONLY & TELEMETRY) */}
      {subTab === 'direct-guard' && (
        <div className="space-y-4">
          {netErr && <AlertBanner tone="danger">{netErr}</AlertBanner>}
          {netMsg && <AlertBanner tone="success">{netMsg}</AlertBanner>}

          {outboundNetQ.isLoading ? (
            <Card title="Direct SMTP Outbound Policy">
              <SkeletonRows count={4} />
            </Card>
          ) : outboundNetQ.isError ? (
            <AlertBanner tone="danger">{(outboundNetQ.error as Error).message}</AlertBanner>
          ) : outboundNetQ.data ? (
            <>
              <Card
                title="IPv4-Only Outbound Policy (IPv6 PTR Protection)"
                subtitle="Prevents Gmail and Yahoo 550 rejections when Stalwart falls back to IPv6 without reverse DNS (PTR)."
              >
                <div className="space-y-4 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-on-surface-variant">Current Policy:</span>
                    <Badge tone="primary">{outboundNetQ.data.outbound_ip_mode}</Badge>
                    <span className="font-mono text-on-surface-variant">Stalwart MX Route:</span>
                    <Badge tone={outboundNetQ.data.stalwart_mx_strategy === 'v4Only' ? 'success' : 'info'}>
                      {outboundNetQ.data.stalwart_mx_strategy || 'unknown'}
                    </Badge>
                    <span className="font-mono text-on-surface-variant">Port 25 Outbound:</span>
                    <Badge tone={outboundNetQ.data.port25_outbound_open ? 'success' : 'warn'}>
                      {outboundNetQ.data.port25_outbound_open ? 'Open ✓' : 'Blocked / Timeout'}
                    </Badge>
                  </div>

                  <p className="font-mono text-[11px] text-on-surface-variant">
                    {outboundNetQ.data.port25_check_detail}
                  </p>

                  <div className="grid gap-3 md:grid-cols-2">
                    <div className="rounded border border-outline-variant bg-surface-container-low p-3 font-mono text-[11px] space-y-1">
                      <div className="font-semibold text-on-surface">IPv4 Mail Identity</div>
                      <div>A / IP: {outboundNetQ.data.server_identity.ipv4 || '—'}</div>
                      <div>PTR (rDNS): {outboundNetQ.data.server_identity.ipv4_ptr || 'Missing'}</div>
                    </div>
                    <div className="rounded border border-outline-variant bg-surface-container-low p-3 font-mono text-[11px] space-y-1">
                      <div className="font-semibold text-on-surface">IPv6 Mail Identity</div>
                      <div>AAAA / IP: {outboundNetQ.data.server_identity.ipv6 || 'None'}</div>
                      <div>PTR (rDNS): {outboundNetQ.data.server_identity.ipv6_ptr || 'Missing (auto-avoided in Auto mode)'}</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {(['auto', 'ipv4_only', 'dual_stack'] as const).map((m) => (
                      <Button
                        key={m}
                        size="sm"
                        variant={outboundNetQ.data.outbound_ip_mode === m ? 'primary' : 'secondary'}
                        disabled={outboundMut.isPending}
                        onClick={() => outboundMut.mutate({ mode: m })}
                      >
                        {m === 'auto'
                          ? 'Auto (Recommended: v4Only unless IPv6 PTR valid)'
                          : m === 'ipv4_only'
                            ? 'Force IPv4-Only (v4Only)'
                            : 'Allow Dual-Stack (IPv4 + IPv6)'}
                      </Button>
                    ))}
                  </div>
                </div>
              </Card>

              <Card
                title="Stalwart Telemetry Webhook"
                subtitle="Sends MX, TLS, queue deferral, 250 OK, and 550 reject events from Stalwart to Track Delivery."
              >
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="space-y-1 font-mono text-[11px]">
                    <div className="flex items-center gap-2">
                      <Activity className="h-3.5 w-3.5 text-primary" />
                      <Badge tone={outboundNetQ.data.telemetry_webhook.enabled ? 'success' : 'danger'}>
                        {outboundNetQ.data.telemetry_webhook.configured
                          ? outboundNetQ.data.telemetry_webhook.enabled
                            ? `Active · level=${outboundNetQ.data.telemetry_webhook.level} · ${outboundNetQ.data.telemetry_webhook.event_count} events`
                            : 'Configured (Disabled)'
                          : 'Not Registered'}
                      </Badge>
                    </div>
                    <div className="text-on-surface-variant">
                      URL: {outboundNetQ.data.telemetry_webhook.url || 'http://127.0.0.1:8080/internal/hooks/stalwart-telemetry'}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={outboundMut.isPending}
                    onClick={() =>
                      outboundMut.mutate({
                        mode: (outboundNetQ.data.outbound_ip_mode as 'auto' | 'ipv4_only' | 'dual_stack') || 'auto',
                        resync: true,
                      })
                    }
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${outboundMut.isPending ? 'animate-spin' : ''}`} />
                    Resync Webhook &amp; IP Policy
                  </Button>
                </div>
              </Card>
            </>
          ) : null}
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
            ? 'Updates sync live to Stalwart MTA and all mailboxes assigned to this relay.'
            : 'Encrypted via AES-256-GCM at rest and synced directly to Stalwart MTA'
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
            <option value="brevo">Brevo</option>
            <option value="mailjet">Mailjet</option>
            <option value="ses">Amazon SES</option>
            <option value="postmark">Postmark</option>
            <option value="sendgrid">SendGrid</option>
            <option value="mailgun">Mailgun</option>
            <option value="smarthost">Custom Smarthost</option>
            <option value="direct">Direct</option>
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

          <div className="space-y-2">
            <PasswordInput
              label={
                editingRelay?.has_webhook_secret
                  ? `Webhook Secret (saved ✓ — leave blank to keep · /webhooks/relay/${provider})`
                  : `Webhook Secret (Required for Delivered/Bounced tracking · /webhooks/relay/${provider})`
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
