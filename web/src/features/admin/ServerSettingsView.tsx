import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  ArrowUpRight,
  Database,
  Download,
  Globe,
  Image,
  KeyRound,
  Mail,
  RefreshCw,
  RotateCcw,
  Server,
  Sliders,
  Upload,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { buildTimezoneOptions, formatPanelDateTime } from '@/lib/time'
import type { NavTab } from '@/navigation'
import { useViewSubTab } from '@/search'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CopyChip,
  Input,
  Modal,
  PageHeader,
  Select,
  SkeletonRows,
} from '@/components/ui'

type SettingsTab = 'identity' | 'dns' | 'mta' | 'retention'

export function ServerSettingsView({ onNavigate }: { onOpenProfile?: () => void; onNavigate?: (tab: NavTab) => void } = {}) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<SettingsTab>('settings', 'identity')
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false)

  // Hostname, Branding, Timezone, Default DKIM & SSL state
  const [panelHostname, setPanelHostname] = useState('')
  const [panelBrandName, setPanelBrandName] = useState('ManekPanel')
  const [defaultDKIMSelector, setDefaultDKIMSelector] = useState('manekpanel')
  const [serverTimezone, setServerTimezone] = useState('UTC')
  const [panelBasePath, setPanelBasePath] = useState('/manekpanel')
  const [issueHostnameSSL, setIssueHostnameSSL] = useState(true)
  const [rotateTargetSelector, setRotateTargetSelector] = useState('')
  const [hostMsg, setHostMsg] = useState('')
  const [hostErr, setHostErr] = useState('')
  const [portalMsg, setPortalMsg] = useState('')
  const [portalErr, setPortalErr] = useState('')
  const [brandMsg, setBrandMsg] = useState('')
  const [brandErr, setBrandErr] = useState('')

  // Server Mail Identity, Senders & MTA state (backed by Stalwart)
  const [dsnFromLocal, setDsnFromLocal] = useState('mailer-daemon')
  const [dsnFromName, setDsnFromName] = useState('Mail Delivery Subsystem')
  const [dmarcFromLocal, setDmarcFromLocal] = useState('noreply-dmarc')
  const [dmarcFromName, setDmarcFromName] = useState('Report Subsystem')
  const [tlsRptFromLocal, setTlsRptFromLocal] = useState('noreply-tls')
  const [roleCatchAllEmail, setRoleCatchAllEmail] = useState('')
  const [smtpGreetingSuffix, setSmtpGreetingSuffix] = useState('Stalwart ESMTP')
  const [rejectNonFqdnHelo, setRejectNonFqdnHelo] = useState(true)
  const [maxConnections, setMaxConnections] = useState('8192')
  const [authMaxFailures, setAuthMaxFailures] = useState('3')
  const [mustMatchSender, setMustMatchSender] = useState(true)
  const [maxRecipients, setMaxRecipients] = useState('100')
  const [maxMessagesPerConn, setMaxMessagesPerConn] = useState('10')
  const [maxMessageSizeMB, setMaxMessageSizeMB] = useState('100')
  const [remoteQueueExpiryHours, setRemoteQueueExpiryHours] = useState('72')
  const [dsnMaxAttempts, setDsnMaxAttempts] = useState('10')
  const [outboundStartTLS, setOutboundStartTLS] = useState<'optional' | 'require'>('optional')
  const [outboundMtaSts, setOutboundMtaSts] = useState<'optional' | 'disable'>('optional')
  const [outboundDane, setOutboundDane] = useState<'optional' | 'disable'>('optional')
  const [queueQuotaMaxMessages, setQueueQuotaMaxMessages] = useState('100000')
  const [queueQuotaMaxGB, setQueueQuotaMaxGB] = useState('10')
  const [mailMsg, setMailMsg] = useState('')
  const [mailErr, setMailErr] = useState('')
  const [netMsg, setNetMsg] = useState('')
  const [netErr, setNetErr] = useState('')

  // Retention & Maintenance
  const [ledgerDays, setLedgerDays] = useState('90')
  const [auditDays, setAuditDays] = useState('90')
  const [jobDays, setJobDays] = useState('30')
  const [trashDays, setTrashDays] = useState('7')
  const [retMsg, setRetMsg] = useState('')
  const [retErr, setRetErr] = useState('')
  const [maintMsg, setMaintMsg] = useState('')
  const [maintErr, setMaintErr] = useState('')
  const [updChannel, setUpdChannel] = useState<'stable' | 'edge'>('stable')
  const [updChannelTouched, setUpdChannelTouched] = useState(false)
  const [updPolling, setUpdPolling] = useState(false)
  const [seenUpdRunning, setSeenUpdRunning] = useState(false)
  const [updReloading, setUpdReloading] = useState(false)
  const [showUpdateLog, setShowUpdateLog] = useState(false)
  const [updForce, setUpdForce] = useState(false)
  const [updErr, setUpdErr] = useState('')
  const [updMsg, setUpdMsg] = useState('')
  const [preUpdateCommit, setPreUpdateCommit] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const serverSettingsQ = useQuery({
    queryKey: ['admin-server-settings'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/server-settings')),
  })
  const mailSettingsQ = useQuery({
    queryKey: ['admin-mail-server-settings'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/mail-server-settings')),
  })
  const outboundNetQ = useQuery({
    queryKey: ['admin-outbound-network'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/outbound-network')),
  })
  const retentionQ = useQuery({
    queryKey: ['admin-retention-settings'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/retention-settings')),
  })
  const updateStatusQ = useQuery({
    queryKey: ['admin-panel-update-status', updChannel],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/system/update-status', {
          params: { query: { channel: updChannel, check: false } },
        }),
      ),
    enabled: subTab === 'retention',
    refetchInterval: (q) => (updPolling || q.state.data?.running ? 2000 : false),
    retry: updPolling ? 15 : 1,
    retryDelay: 1500,
  })

  useEffect(() => {
    if (serverSettingsQ.data?.panel_hostname) {
      setPanelHostname(serverSettingsQ.data.panel_hostname)
    }
    if (serverSettingsQ.data?.panel_brand_name) {
      setPanelBrandName(serverSettingsQ.data.panel_brand_name)
    }
    if (serverSettingsQ.data?.default_dkim_selector) {
      setDefaultDKIMSelector(serverSettingsQ.data.default_dkim_selector)
    }
    if (serverSettingsQ.data?.server_timezone) {
      setServerTimezone(serverSettingsQ.data.server_timezone)
    }
    if (serverSettingsQ.data?.panel_base_path) {
      setPanelBasePath(serverSettingsQ.data.panel_base_path)
    }
  }, [
    serverSettingsQ.data?.panel_hostname,
    serverSettingsQ.data?.panel_brand_name,
    serverSettingsQ.data?.default_dkim_selector,
    serverSettingsQ.data?.server_timezone,
    serverSettingsQ.data?.panel_base_path,
  ])

  const tzOptions = useMemo(() => {
    let browserTz: string | undefined
    try {
      browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone
    } catch {
      browserTz = undefined
    }
    const base = buildTimezoneOptions(browserTz)
    return serverTimezone && !base.includes(serverTimezone) ? [...base, serverTimezone] : base
  }, [serverTimezone])

  useEffect(() => {
    const m = mailSettingsQ.data?.mail
    if (!m) return
    setDsnFromLocal(m.dsn_from_local || 'mailer-daemon')
    setDsnFromName(m.dsn_from_name || 'Mail Delivery Subsystem')
    setDmarcFromLocal(m.dmarc_from_local || 'noreply-dmarc')
    setDmarcFromName(m.dmarc_from_name || 'Report Subsystem')
    setTlsRptFromLocal(m.tlsrpt_from_local || 'noreply-tls')
    setRoleCatchAllEmail(m.role_catchall_email || '')
    setSmtpGreetingSuffix(m.smtp_greeting_suffix || 'Stalwart ESMTP')
    setRejectNonFqdnHelo(Boolean(m.reject_non_fqdn_helo))
    setMaxConnections(String(m.max_connections || 8192))
    setAuthMaxFailures(String(m.auth_max_failures || 3))
    setMustMatchSender(Boolean(m.must_match_sender))
    setMaxRecipients(String(m.max_recipients || 100))
    setMaxMessagesPerConn(String(m.max_messages_per_conn || 10))
    setMaxMessageSizeMB(String(m.max_message_size_mb || 100))
    setRemoteQueueExpiryHours(String(m.remote_queue_expiry_hours || 72))
    setDsnMaxAttempts(String(m.dsn_max_attempts || 10))
    setOutboundStartTLS((m.outbound_starttls as 'optional' | 'require') || 'optional')
    setOutboundMtaSts((m.outbound_mta_sts as 'optional' | 'disable') || 'optional')
    setOutboundDane((m.outbound_dane as 'optional' | 'disable') || 'optional')
    setQueueQuotaMaxMessages(String(m.queue_quota_max_messages || 100000))
    setQueueQuotaMaxGB(String(m.queue_quota_max_gb || 10))
  }, [mailSettingsQ.data])

  useEffect(() => {
    if (retentionQ.data) {
      setLedgerDays(String(retentionQ.data.ledger_retention_days))
      setAuditDays(String(retentionQ.data.audit_retention_days))
      setJobDays(String(retentionQ.data.job_retention_days))
      setTrashDays(String(retentionQ.data.domain_trash_days))
    }
  }, [retentionQ.data])

  const saveHostMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/server-settings', {
          body: {
            panel_hostname: panelHostname.trim(),
            issue_ssl: issueHostnameSSL,
            panel_brand_name: panelBrandName.trim(),
            default_dkim_selector: defaultDKIMSelector.trim().toLowerCase(),
            server_timezone: serverTimezone.trim(),
          },
        }),
      ),
    onSuccess: (res) => {
      setHostErr('')
      setHostMsg(
        `Saved ${res.panel_hostname} · Brand "${res.panel_brand_name}" · Timezone ${res.server_timezone} · DKIM "${res.default_dkim_selector}"` +
          (res.ssl_enabled ? ' · TLS active' : '') +
          (res.stalwart_sync ? ' · Mail engine synced' : ''),
      )
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
      void qc.invalidateQueries({ queryKey: ['admin-server-settings'] })
      void qc.invalidateQueries({ queryKey: ['admin-mail-server-settings'] })
      void qc.invalidateQueries({ queryKey: ['admin-outbound-network'] })
      void qc.invalidateQueries({ queryKey: ['admin-system'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => {
      setHostMsg('')
      setHostErr((e as Error).message)
    },
  })

  const savePortalMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/portal-settings', {
          body: {
            panel_base_path: panelBasePath.trim(),
          },
        }),
      ),
    onSuccess: (res) => {
      setPortalErr('')
      const cleanBase = res.panel_base_path.replace(/\/+$/, '')
      const curPath = window.location.pathname.replace(/\/+$/, '')
      setPortalMsg(`Saved admin panel path "${cleanBase}/".`)
      void qc.invalidateQueries({ queryKey: ['admin-server-settings'] })
      if (cleanBase && curPath !== cleanBase) {
        window.location.href = `${cleanBase}/#/settings`
      }
    },
    onError: (e) => {
      setPortalMsg('')
      setPortalErr((e as Error).message)
    },
  })

  const saveBrandAssetMut = useMutation({
    mutationFn: async (body: {
      favicon_svg?: string
      logo_light_svg?: string
      logo_dark_svg?: string
      reset_favicon?: boolean
      reset_logo_light?: boolean
      reset_logo_dark?: boolean
    }) =>
      unwrap(
        await api.PUT('/api/v1/admin/branding-assets', {
          body,
        }),
      ),
    onSuccess: () => {
      setBrandErr('')
      setBrandMsg('Branding assets updated for the Control Panel and Webmail.')
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
      void qc.invalidateQueries({ queryKey: ['admin-server-settings'] })
    },
    onError: (e) => {
      setBrandMsg('')
      setBrandErr((e as Error).message)
    },
  })

  const handleSvgUpload = async (
    slot: 'favicon' | 'logo-light' | 'logo-dark',
    file: File | undefined,
  ) => {
    if (!file) return
    if (file.size > 128 * 1024) {
      setBrandMsg('')
      setBrandErr('SVG file exceeds 128 KB size limit.')
      return
    }
    const text = await file.text()
    if (slot === 'favicon') saveBrandAssetMut.mutate({ favicon_svg: text })
    else if (slot === 'logo-light') saveBrandAssetMut.mutate({ logo_light_svg: text })
    else saveBrandAssetMut.mutate({ logo_dark_svg: text })
  }

  const saveMailMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/mail-server-settings', {
          body: {
            dsn_from_local: dsnFromLocal.trim() || 'mailer-daemon',
            dsn_from_name: dsnFromName.trim() || 'Mail Delivery Subsystem',
            dmarc_from_local: dmarcFromLocal.trim() || 'noreply-dmarc',
            dmarc_from_name: dmarcFromName.trim() || 'Report Subsystem',
            tlsrpt_from_local: tlsRptFromLocal.trim() || 'noreply-tls',
            role_catchall_email: roleCatchAllEmail.trim(),
            smtp_greeting_suffix: smtpGreetingSuffix.trim() || 'Stalwart ESMTP',
            reject_non_fqdn_helo: rejectNonFqdnHelo,
            max_connections: Math.max(32, Number(maxConnections) || 8192),
            auth_max_failures: Math.max(1, Number(authMaxFailures) || 3),
            must_match_sender: mustMatchSender,
            max_recipients: Math.max(1, Number(maxRecipients) || 100),
            max_messages_per_conn: Math.max(1, Number(maxMessagesPerConn) || 10),
            max_message_size_mb: Math.max(1, Number(maxMessageSizeMB) || 100),
            remote_queue_expiry_hours: Math.max(1, Number(remoteQueueExpiryHours) || 72),
            dsn_max_attempts: Math.max(1, Number(dsnMaxAttempts) || 10),
            outbound_starttls: outboundStartTLS,
            outbound_mta_sts: outboundMtaSts,
            outbound_dane: outboundDane,
            queue_quota_max_messages: Math.max(100, Number(queueQuotaMaxMessages) || 100000),
            queue_quota_max_gb: Math.max(1, Number(queueQuotaMaxGB) || 10),
          },
        }),
      ),
    onSuccess: () => {
      setMailErr('')
      setMailMsg('Saved and synced live to mail engine.')
      void qc.invalidateQueries({ queryKey: ['admin-mail-server-settings'] })
    },
    onError: (e) => {
      setMailMsg('')
      setMailErr((e as Error).message)
    },
  })

  const syncIdentityMut = useMutation({
    mutationFn: async () => unwrap(await api.POST('/api/v1/admin/mail-server-settings/sync-identity')),
    onSuccess: () => {
      setMailErr('')
      setMailMsg('Server domain, DKIM key, @hostname report identity, and webhook synced.')
      void qc.invalidateQueries({ queryKey: ['admin-mail-server-settings'] })
      void qc.invalidateQueries({ queryKey: ['admin-outbound-network'] })
    },
    onError: (e) => setMailErr((e as Error).message),
  })

  const rotateDkimMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/mail-server-settings/rotate-dkim', {
          params: rotateTargetSelector.trim()
            ? { query: { selector: rotateTargetSelector.trim().toLowerCase() } }
            : undefined,
        }),
      ),
    onSuccess: () => {
      setRotateConfirmOpen(false)
      setRotateTargetSelector('')
      setMailErr('')
      setMailMsg('New 2048-bit Server DKIM key generated! Update the DKIM TXT record in DNS below.')
      void qc.invalidateQueries({ queryKey: ['admin-server-settings'] })
      void qc.invalidateQueries({ queryKey: ['admin-mail-server-settings'] })
    },
    onError: (e) => {
      setRotateConfirmOpen(false)
      setMailErr((e as Error).message)
    },
  })

  const saveRetentionMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/retention-settings', {
          body: {
            ledger_retention_days: Math.max(7, Number(ledgerDays) || 90),
            audit_retention_days: Math.max(7, Number(auditDays) || 90),
            job_retention_days: Math.max(1, Number(jobDays) || 30),
            domain_trash_days: Math.max(1, Number(trashDays) || 7),
          },
        }),
      ),
    onSuccess: (res) => {
      setRetErr('')
      setRetMsg(
        `Saved: Ledger ${res.ledger_retention_days}d · Audit ${res.audit_retention_days}d · Jobs ${res.job_retention_days}d · Trash ${res.domain_trash_days}d`,
      )
      void qc.invalidateQueries({ queryKey: ['admin-retention-settings'] })
    },
    onError: (e) => {
      setRetMsg('')
      setRetErr((e as Error).message)
    },
  })

  useEffect(() => {
    const ch = updateStatusQ.data?.channel
    if (!updChannelTouched && (ch === 'stable' || ch === 'edge') && ch !== updChannel) {
      setUpdChannel(ch)
    }
  }, [updateStatusQ.data?.channel, updChannelTouched, updChannel])

  useEffect(() => {
    if (!updReloading) return
    const timer = window.setTimeout(() => window.location.reload(), 1500)
    return () => window.clearTimeout(timer)
  }, [updReloading])

  useEffect(() => {
    const d = updateStatusQ.data
    if (!d || !updPolling) return
    if (d.running) {
      if (!seenUpdRunning) setSeenUpdRunning(true)
      return
    }
    const commitChanged = Boolean(preUpdateCommit && d.current_commit && d.current_commit !== preUpdateCommit)
    const hasErr = Boolean(d.log_lines?.some((line) => line.includes('[ERR]')))
    if (commitChanged || (seenUpdRunning && !hasErr)) {
      setUpdPolling(false)
      setSeenUpdRunning(false)
      setUpdErr('')
      setUpdMsg(`Updated to v${d.current_version} (${d.current_commit}). Reloading panel...`)
      setUpdReloading(true)
      return
    }
    if (seenUpdRunning && hasErr) {
      setUpdPolling(false)
      setSeenUpdRunning(false)
      setUpdErr('Update stopped with an error. Check the update log below.')
    }
  }, [updateStatusQ.data, updPolling, seenUpdRunning, preUpdateCommit])

  const checkUpdatesMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.GET('/api/v1/admin/system/update-status', {
          params: { query: { channel: updChannel, check: true } },
        }),
      ),
    onSuccess: (res) => {
      setUpdErr('')
      qc.setQueryData(['admin-panel-update-status', updChannel], res)
    },
    onError: (e) => setUpdErr((e as Error).message),
  })

  const startUpdateMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/system/update', {
          body: { channel: updChannel, force: updForce },
        }),
      ),
    onSuccess: () => {
      setUpdErr('')
      setUpdReloading(false)
      setSeenUpdRunning(false)
      setPreUpdateCommit(updateStatusQ.data?.current_commit ?? '')
      setUpdMsg(`Panel update started on the ${updChannel} channel...`)
      setUpdPolling(true)
      void qc.invalidateQueries({ queryKey: ['admin-panel-update-status', updChannel] })
    },
    onError: (e) => {
      setUpdMsg('')
      setUpdErr((e as Error).message)
    },
  })

  const reloadStalwartMut = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST('/api/v1/admin/services/{service}/reload', { params: { path: { service: 'stalwart' } } })),
    onSuccess: () => {
      setMaintErr('')
      setMaintMsg('Mail engine configuration reloaded cleanly.')
      void qc.invalidateQueries({ queryKey: ['admin-system'] })
    },
    onError: (e) => {
      setMaintMsg('')
      setMaintErr((e as Error).message)
    },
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
      setNetMsg(`Updated outbound IP policy (${res.outbound_ip_mode}).`)
      void qc.invalidateQueries({ queryKey: ['admin-outbound-network'] })
    },
    onError: (e) => {
      setNetMsg('')
      setNetErr((e as Error).message)
    },
  })

  const ms = mailSettingsQ.data
  const id = ms?.identity
  const net = outboundNetQ.data
  const browserHost =
    typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : 'mail.example.com'
  const activeHost = ms?.hostname || panelHostname || browserHost
  const activeServerDKIMSel = ms?.mail?.dkim_selector || defaultDKIMSelector || 'manekpanel'
  const ipv6OK = !id?.ipv6 || Boolean(id.ipv6_aaaa_ok && id.ipv6_fcrdns_ok) || Boolean(net?.ipv4_only_active)

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Server Settings"
        subtitle="Core server identity, branding, mail DNS, delivery limits, and updates"
        actions={
          subTab === 'dns' ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void mailSettingsQ.refetch()
                void outboundNetQ.refetch()
              }}
              disabled={mailSettingsQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${mailSettingsQ.isFetching ? 'animate-spin' : ''}`} /> Verify Live DNS
            </Button>
          ) : subTab === 'mta' ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void outboundNetQ.refetch()}
              disabled={outboundNetQ.isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${outboundNetQ.isFetching ? 'animate-spin' : ''}`} /> Run Live Check
            </Button>
          ) : null
        }
      />

      {/* Clean Underline Tab Bar */}
      <div className="flex flex-wrap gap-1 border-b border-outline-variant">
        {(
          [
            ['identity', 'General'],
            ['dns', 'Mail Identity & DNS'],
            ['mta', 'Delivery & Limits'],
            ['retention', 'Updates & Retention'],
          ] as const
        ).map(([tabID, label]) => (
          <button
            key={tabID}
            type="button"
            onClick={() => setSubTab(tabID)}
            className={`-mb-px border-b-2 px-4 py-2 text-xs font-medium transition ${
              subTab === tabID
                ? 'border-primary font-semibold text-primary'
                : 'border-transparent text-on-surface-variant hover:border-outline hover:text-on-surface'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: GENERAL (Server Basics, URL Path & White-Label Brand) */}
      {subTab === 'identity' && (
        <div className="max-w-5xl divide-y divide-outline-variant rounded-xl border border-outline-variant bg-surface-container-low">
          {/* Section 1: Server Hostname, Timezone & SSL */}
          <form
            onSubmit={(e) => {
              e.preventDefault()
              saveHostMut.mutate()
            }}
            className="grid gap-6 p-6 lg:grid-cols-12"
          >
            <div className="space-y-1 lg:col-span-4">
              <h3 className="text-sm font-semibold text-on-surface">Server Identity &amp; Clock</h3>
              <p className="text-xs leading-relaxed text-on-surface-variant">
                Primary FQDN hostname, HTTPS certificate, brand title, and OS timezone used across logs and queues.
              </p>
            </div>
            <div className="space-y-4 lg:col-span-8">
              <div className="grid gap-4 sm:grid-cols-2">
                <Input
                  label="Primary Hostname (FQDN)"
                  required
                  value={panelHostname}
                  onChange={(e) => setPanelHostname(e.target.value)}
                  placeholder="post.example.com"
                  className="font-mono"
                />
                <Input
                  label="Panel & Webmail Brand Name"
                  required
                  value={panelBrandName}
                  onChange={(e) => setPanelBrandName(e.target.value)}
                  placeholder="ManekPanel"
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-on-surface-variant">Server Timezone</span>
                    <button
                      type="button"
                      onClick={() => {
                        const detected = Intl.DateTimeFormat().resolvedOptions().timeZone
                        if (detected) setServerTimezone(detected)
                      }}
                      className="text-[11px] font-medium text-primary hover:underline"
                    >
                      Use browser TZ
                    </button>
                  </div>
                  <Select
                    value={serverTimezone}
                    onChange={(e) => setServerTimezone(e.target.value)}
                    className="font-mono"
                  >
                    {tzOptions.map((tz) => (
                      <option key={tz} value={tz}>
                        {tz}
                      </option>
                    ))}
                  </Select>
                  <p className="text-[11px] text-on-surface-variant">
                    Now: {formatPanelDateTime(new Date().toISOString(), serverTimezone)}
                  </p>
                </div>

                <Input
                  label="Default DKIM Selector"
                  required
                  value={defaultDKIMSelector}
                  onChange={(e) => setDefaultDKIMSelector(e.target.value.toLowerCase())}
                  placeholder="manekpanel"
                  hint="Inherited by new domains"
                  className="font-mono"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface-variant">
                  <input
                    type="checkbox"
                    checked={issueHostnameSSL}
                    onChange={(e) => setIssueHostnameSSL(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Issue Let&apos;s Encrypt SSL &amp; sync Mail TLS on apply</span>
                </label>
                <Button type="submit" size="sm" disabled={saveHostMut.isPending}>
                  <Globe className="h-3.5 w-3.5" /> {saveHostMut.isPending ? 'Applying...' : 'Save Server Identity'}
                </Button>
              </div>
              {hostErr && <AlertBanner tone="danger">{hostErr}</AlertBanner>}
              {hostMsg && <AlertBanner tone="success">{hostMsg}</AlertBanner>}
            </div>
          </form>

          {/* Section 2: Admin Panel Path */}
          <form
            onSubmit={(e) => {
              e.preventDefault()
              savePortalMut.mutate()
            }}
            className="grid gap-6 p-6 lg:grid-cols-12"
          >
            <div className="space-y-1 lg:col-span-4">
              <h3 className="text-sm font-semibold text-on-surface">Admin Panel URL</h3>
              <p className="text-xs leading-relaxed text-on-surface-variant">
                Serves the admin console at a custom path while root <code className="font-mono">/</code> stays public with Webmail at{' '}
                <code className="font-mono">{serverSettingsQ.data?.webmail_base_path || '/mail'}/</code>.
              </p>
            </div>
            <div className="space-y-3 lg:col-span-8">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <div className="flex-1">
                  <Input
                    label="Path Slug"
                    required
                    value={panelBasePath}
                    onChange={(e) => setPanelBasePath(e.target.value.toLowerCase())}
                    placeholder="/manekpanel"
                    hint={`https://${activeHost}${panelBasePath || '/manekpanel'}/`}
                    className="font-mono"
                  />
                </div>
                <div className="flex shrink-0 items-center gap-2 pb-5">
                  <a
                    href="/"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex h-8 items-center gap-1.5 rounded border border-outline-variant bg-surface-container px-2.5 text-xs font-medium text-on-surface hover:border-primary/60 hover:text-primary"
                  >
                    Preview / <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                  <Button type="submit" size="sm" disabled={savePortalMut.isPending}>
                    <Sliders className="h-3.5 w-3.5" /> {savePortalMut.isPending ? 'Saving...' : 'Save Path'}
                  </Button>
                </div>
              </div>
              {portalErr && <AlertBanner tone="danger">{portalErr}</AlertBanner>}
              {portalMsg && <AlertBanner tone="success">{portalMsg}</AlertBanner>}
            </div>
          </form>

          {/* Section 3: White-Label Logos & Favicon */}
          <div className="grid gap-6 p-6 lg:grid-cols-12">
            <div className="space-y-1 lg:col-span-4">
              <h3 className="text-sm font-semibold text-on-surface">Logos &amp; Favicon</h3>
              <p className="text-xs leading-relaxed text-on-surface-variant">
                Optional custom SVG marks (&lt; 128 KB) applied to login, sidebar, browser tab, and Webmail.
              </p>
            </div>
            <div className="space-y-3 lg:col-span-8">
              <div className="grid gap-3 sm:grid-cols-3">
                {[
                  {
                    key: 'favicon' as const,
                    title: 'Favicon',
                    url: `/api/v1/branding/favicon.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                    custom: Boolean(serverSettingsQ.data?.has_custom_favicon),
                    previewBg: 'bg-surface-container',
                    resetBody: { reset_favicon: true },
                  },
                  {
                    key: 'logo-light' as const,
                    title: 'Light Surface',
                    url: `/api/v1/branding/logo-light.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                    custom: Boolean(serverSettingsQ.data?.has_custom_logo_light),
                    previewBg: 'bg-white text-black',
                    resetBody: { reset_logo_light: true },
                  },
                  {
                    key: 'logo-dark' as const,
                    title: 'Dark Surface',
                    url: `/api/v1/branding/logo-dark.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                    custom: Boolean(serverSettingsQ.data?.has_custom_logo_dark),
                    previewBg: 'bg-[#0F1419] text-white',
                    resetBody: { reset_logo_dark: true },
                  },
                ].map((item) => (
                  <div
                    key={item.key}
                    className="flex flex-col gap-2.5 rounded-lg border border-outline-variant bg-surface-container-lowest p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-on-surface">
                        <Image className="h-3.5 w-3.5 text-primary" />
                        {item.title}
                      </span>
                      <Badge tone={item.custom ? 'success' : 'neutral'}>
                        {item.custom ? 'Custom' : 'Default'}
                      </Badge>
                    </div>
                    <div
                      className={`flex h-14 items-center justify-center rounded border border-outline-variant/60 p-2 ${item.previewBg}`}
                    >
                      <img src={item.url} alt={item.title} className="max-h-9 max-w-full object-contain" />
                    </div>
                    <div className="flex items-center justify-between gap-1">
                      <label className="inline-flex cursor-pointer items-center gap-1 rounded border border-outline-variant bg-surface-container px-2 py-1 text-[11px] font-medium text-on-surface hover:border-primary/60 hover:text-primary">
                        <Upload className="h-3 w-3" />
                        <span>Upload</span>
                        <input
                          type="file"
                          accept=".svg,image/svg+xml"
                          className="sr-only"
                          disabled={saveBrandAssetMut.isPending}
                          onChange={(e) => {
                            const file = e.target.files?.[0]
                            void handleSvgUpload(item.key, file)
                            e.currentTarget.value = ''
                          }}
                        />
                      </label>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={!item.custom || saveBrandAssetMut.isPending}
                        onClick={() => saveBrandAssetMut.mutate(item.resetBody)}
                      >
                        <RotateCcw className="h-3 w-3" /> Reset
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
              {brandErr && <AlertBanner tone="danger">{brandErr}</AlertBanner>}
              {brandMsg && <AlertBanner tone="success">{brandMsg}</AlertBanner>}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: MAIL IDENTITY & DNS (Live DNS Checks, System Senders & Public Records) */}
      {subTab === 'dns' && (
        <div className="space-y-5">
          {/* Scoped Server Reputation Strip */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-mono font-semibold text-on-surface">{activeHost}</span>
              <Badge tone={ms?.stalwart_online ? 'success' : 'warn'}>
                Mail Engine {ms?.stalwart_online ? 'Synced' : 'Offline'}
              </Badge>
              <Badge tone={id?.a_record_ok ? 'success' : 'danger'}>A {id?.a_record_ok ? 'OK' : 'Missing'}</Badge>
              <Badge tone={id?.ipv4_fcrdns_ok ? 'success' : 'danger'}>
                IPv4 PTR {id?.ipv4_fcrdns_ok ? 'OK' : 'Mismatch'}
              </Badge>
              {id?.ipv6 && (
                <Badge tone={ipv6OK ? 'success' : 'warn'}>
                  {net?.ipv4_only_active && !(id.ipv6_aaaa_ok && id.ipv6_fcrdns_ok) ? 'IPv6 Bypassed (v4Only)' : ipv6OK ? 'IPv6 OK' : 'IPv6 Needs PTR'}
                </Badge>
              )}
              <Badge tone={id?.mx_ok ? 'success' : 'warn'}>MX {id?.mx_ok ? 'OK' : 'Missing'}</Badge>
              <Badge tone={id?.spf_ok ? 'success' : 'warn'}>SPF {id?.spf_ok ? 'OK' : 'Missing'}</Badge>
              <Badge tone={id?.dkim_ok ? 'success' : 'warn'}>DKIM {id?.dkim_ok ? 'OK' : 'Pending DNS'}</Badge>
              <Badge tone={id?.dmarc_ok ? 'success' : 'warn'}>DMARC {id?.dmarc_ok ? 'OK' : 'Missing'}</Badge>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => syncIdentityMut.mutate()}
              disabled={syncIdentityMut.isPending}
            >
              <RotateCcw className="h-3.5 w-3.5" /> {syncIdentityMut.isPending ? 'Syncing...' : 'Sync Server Identity'}
            </Button>
          </div>

          {mailErr && <AlertBanner tone="danger">{mailErr}</AlertBanner>}
          {mailMsg && <AlertBanner tone="success">{mailMsg}</AlertBanner>}

          {/* System Sender Addresses & SMTP Banner */}
          <Card
            title="System Sender Addresses & SMTP Banner"
            subtitle={`Eliminates @localhost — bounces and compliance reports send as @${activeHost} with DKIM signing`}
            action={
              onNavigate ? (
                <button
                  type="button"
                  onClick={() => onNavigate('relays')}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  System Mail Relay <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              ) : undefined
            }
          >
            {mailSettingsQ.isLoading ? (
              <SkeletonRows count={4} />
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  saveMailMut.mutate()
                }}
                className="space-y-4"
              >
                <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                  <Input
                    label={`Bounce (DSN) Local-Part`}
                    value={dsnFromLocal}
                    onChange={(e) => setDsnFromLocal(e.target.value)}
                    placeholder="mailer-daemon"
                    hint={`${dsnFromLocal || 'mailer-daemon'}@${activeHost}`}
                    className="font-mono"
                  />
                  <Input
                    label="Bounce Display Name"
                    value={dsnFromName}
                    onChange={(e) => setDsnFromName(e.target.value)}
                    placeholder="Mail Delivery Subsystem"
                  />
                  <Input
                    label="Postmaster / Abuse Forward"
                    type="email"
                    value={roleCatchAllEmail}
                    onChange={(e) => setRoleCatchAllEmail(e.target.value)}
                    placeholder="postmaster@example.com (optional)"
                    hint={`Forwards mail to postmaster@ / abuse@${activeHost}`}
                    className="font-mono"
                  />
                  <Input
                    label="DMARC Report Local-Part"
                    value={dmarcFromLocal}
                    onChange={(e) => setDmarcFromLocal(e.target.value)}
                    placeholder="noreply-dmarc"
                    hint={`${dmarcFromLocal || 'noreply-dmarc'}@${activeHost}`}
                    className="font-mono"
                  />
                  <Input
                    label="Report Display Name"
                    value={dmarcFromName}
                    onChange={(e) => setDmarcFromName(e.target.value)}
                    placeholder="Report Subsystem"
                  />
                  <Input
                    label="TLS-RPT Local-Part"
                    value={tlsRptFromLocal}
                    onChange={(e) => setTlsRptFromLocal(e.target.value)}
                    placeholder="noreply-tls"
                    hint={`${tlsRptFromLocal || 'noreply-tls'}@${activeHost}`}
                    className="font-mono"
                  />
                </div>

                <div className="grid gap-4 border-t border-outline-variant pt-4 sm:grid-cols-12 sm:items-end">
                  <div className="sm:col-span-5">
                    <Input
                      label="SMTP Greeting Banner Suffix"
                      value={smtpGreetingSuffix}
                      onChange={(e) => setSmtpGreetingSuffix(e.target.value)}
                      placeholder="ESMTP"
                      hint={`220 ${activeHost} ${smtpGreetingSuffix || 'ESMTP'}`}
                      className="font-mono"
                    />
                  </div>
                  <div className="pb-2 sm:col-span-5">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface-variant">
                      <input
                        type="checkbox"
                        checked={rejectNonFqdnHelo}
                        onChange={(e) => setRejectNonFqdnHelo(e.target.checked)}
                        className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                      />
                      <span>Reject non-FQDN HELO/EHLO on Port 25</span>
                    </label>
                  </div>
                  <div className="sm:col-span-2">
                    <Button type="submit" size="sm" className="w-full" disabled={saveMailMut.isPending}>
                      <Mail className="h-3.5 w-3.5" /> {saveMailMut.isPending ? 'Saving...' : 'Save'}
                    </Button>
                  </div>
                </div>
                <p className="text-[11px] text-on-surface-variant">
                  To route these bounces and reports through an external SMTP provider (Brevo, SES, or Smarthost), configure{' '}
                  {onNavigate ? (
                    <button type="button" onClick={() => onNavigate('relays')} className="font-medium text-primary hover:underline">
                      Server / System Mail Route in Outbound Relays
                    </button>
                  ) : (
                    <span>Server / System Mail Route in Outbound Relays</span>
                  )}
                  .
                </p>
              </form>
            )}
          </Card>

          {/* Public DNS Records */}
          <Card
            title={`Public DNS Records for ${activeHost}`}
            subtitle="Keep these DNS Only (grey cloud) so Gmail, Yahoo, and other providers trust this server"
            action={
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setRotateConfirmOpen(true)}
                disabled={rotateDkimMut.isPending || !ms?.stalwart_online}
              >
                <KeyRound className="h-3.5 w-3.5" /> Rotate Server DKIM Key
              </Button>
            }
            noPadding
          >
            {mailSettingsQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={5} />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                    <tr>
                      <th className="px-4 py-2.5">Status</th>
                      <th className="px-4 py-2.5">Type</th>
                      <th className="px-4 py-2.5">Name / Host</th>
                      <th className="px-4 py-2.5">Value</th>
                      <th className="px-4 py-2.5">Purpose</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-outline-variant">
                    {(ms?.recommended_dns ?? []).map((rec) => (
                      <tr key={`${rec.type}-${rec.host_fqdn}`} className="align-top hover:bg-surface-container/40">
                        <td className="whitespace-nowrap px-4 py-3">
                          <Badge tone={rec.ok ? 'success' : 'warn'}>{rec.ok ? 'Live OK' : 'Missing'}</Badge>
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-primary">
                          {rec.type}
                          {rec.priority ? <span className="ml-1 text-[10px] text-on-surface-variant">({rec.priority})</span> : null}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-medium text-on-surface">{rec.name}</span>
                            <CopyChip value={rec.name} label="Name" />
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">{rec.host_fqdn}</div>
                        </td>
                        <td className="max-w-md px-4 py-3">
                          <div className="flex items-start justify-between gap-2">
                            <code className="break-all font-mono text-[11px] text-on-surface">
                              {rec.value || 'Click Sync Server Identity to generate DKIM key'}
                            </code>
                            {rec.value && <CopyChip value={rec.value} label="Value" />}
                          </div>
                          {rec.observed && !rec.ok && (
                            <div className="mt-1 font-mono text-[10px] text-warning">Observed: {rec.observed}</div>
                          )}
                        </td>
                        <td className="max-w-xs px-4 py-3 text-[11px] text-on-surface-variant">{rec.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 3: DELIVERY & LIMITS (Outbound IP Policy, MTA Limits, TLS & Listeners) */}
      {subTab === 'mta' && (
        <div className="space-y-5">
          {netErr && <AlertBanner tone="danger">{netErr}</AlertBanner>}
          {netMsg && <AlertBanner tone="success">{netMsg}</AlertBanner>}

          {/* Outbound IP Strategy — Clean Selectable Option Cards */}
          {outboundNetQ.isLoading ? (
            <Card title="Outbound IP Policy">
              <SkeletonRows count={3} />
            </Card>
          ) : outboundNetQ.isError ? (
            <AlertBanner tone="danger">{(outboundNetQ.error as Error).message}</AlertBanner>
          ) : outboundNetQ.data ? (
            <Card
              title="Outbound IP Policy"
              subtitle="Controls whether direct SMTP uses IPv4-only, auto-guards missing IPv6 PTR, or dual-stack"
              action={
                <Badge tone={outboundNetQ.data.port25_outbound_open ? 'success' : 'warn'}>
                  Port 25 IPv4: {outboundNetQ.data.port25_outbound_open ? 'Open' : 'Blocked / Timeout'}
                </Badge>
              }
            >
              <div className="space-y-4">
                <div className="grid gap-3 md:grid-cols-3">
                  {(
                    [
                      {
                        id: 'auto' as const,
                        title: 'Auto (Recommended)',
                        desc: 'Uses IPv4-only when IPv6 PTR is missing to prevent Gmail/Yahoo rejects.',
                      },
                      {
                        id: 'ipv4_only' as const,
                        title: 'Force IPv4 Only',
                        desc: 'Always routes direct SMTP over IPv4 (v4Only) regardless of IPv6.',
                      },
                      {
                        id: 'dual_stack' as const,
                        title: 'Dual-Stack (IPv4 + IPv6)',
                        desc: 'Tries IPv4 first then falls back to IPv6 (v4ThenV6) when needed.',
                      },
                    ]
                  ).map((opt) => {
                    const selected = outboundNetQ.data.outbound_ip_mode === opt.id
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        disabled={outboundMut.isPending}
                        onClick={() => outboundMut.mutate({ mode: opt.id })}
                        className={`rounded-lg border p-3.5 text-left transition ${
                          selected
                            ? 'border-primary bg-primary/10'
                            : 'border-outline-variant bg-surface-container-lowest hover:border-outline'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-on-surface">{opt.title}</span>
                          <span
                            className={`h-3.5 w-3.5 rounded-full border ${
                              selected ? 'border-primary bg-primary ring-2 ring-primary/30' : 'border-outline'
                            }`}
                          />
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-on-surface-variant">{opt.desc}</p>
                      </button>
                    )
                  })}
                </div>

                <div className="grid gap-3 border-t border-outline-variant pt-4 text-[11px] md:grid-cols-3">
                  <div className="space-y-0.5 font-mono">
                    <div className="text-on-surface-variant">IPv4 Identity</div>
                    <div className="text-on-surface">{outboundNetQ.data.server_identity.ipv4 || '—'}</div>
                    <div className="text-on-surface-variant">PTR: {outboundNetQ.data.server_identity.ipv4_ptr || 'Missing'}</div>
                  </div>
                  <div className="space-y-0.5 font-mono">
                    <div className="text-on-surface-variant">IPv6 Identity</div>
                    <div className="text-on-surface">{outboundNetQ.data.server_identity.ipv6 || 'None'}</div>
                    <div className="text-on-surface-variant">PTR: {outboundNetQ.data.server_identity.ipv6_ptr || 'Missing'}</div>
                  </div>
                  <div className="space-y-0.5 font-mono">
                    <div className="text-on-surface-variant">Active Strategy</div>
                    <div className="text-primary">{outboundNetQ.data.stalwart_mx_strategy || 'unknown'}</div>
                    <div className="truncate text-on-surface-variant" title={outboundNetQ.data.port25_check_detail}>
                      {outboundNetQ.data.port25_check_detail}
                    </div>
                  </div>
                </div>
              </div>
            </Card>
          ) : null}

          {/* Grouped SMTP Limits & TLS Policy */}
          <Card
            title="SMTP Limits, Queue & Encryption"
            subtitle="Applies global message caps, retry schedule, outbound TLS policy, and sender lock"
          >
            {mailSettingsQ.isLoading ? (
              <SkeletonRows count={4} />
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  saveMailMut.mutate()
                }}
                className="space-y-6"
              >
                <div className="space-y-3">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-variant">
                    Message &amp; Connection Caps
                  </h4>
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <Input
                      label="Max Message Size (MB)"
                      type="number"
                      min={1}
                      max={500}
                      value={maxMessageSizeMB}
                      onChange={(e) => setMaxMessageSizeMB(e.target.value)}
                      hint="1–500 MB incl. attachments"
                      className="font-mono"
                    />
                    <Input
                      label="Max Recipients / Email"
                      type="number"
                      min={1}
                      max={10000}
                      value={maxRecipients}
                      onChange={(e) => setMaxRecipients(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Max Messages / Connection"
                      type="number"
                      min={1}
                      max={1000}
                      value={maxMessagesPerConn}
                      onChange={(e) => setMaxMessagesPerConn(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Max Concurrent Connections"
                      type="number"
                      min={32}
                      max={100000}
                      value={maxConnections}
                      onChange={(e) => setMaxConnections(e.target.value)}
                      className="font-mono"
                    />
                  </div>
                </div>

                <div className="space-y-3 border-t border-outline-variant pt-5">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-variant">
                    Queue Lifetime &amp; Quotas
                  </h4>
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <Input
                      label="Queue Expiry (Hours)"
                      type="number"
                      min={1}
                      max={336}
                      value={remoteQueueExpiryHours}
                      onChange={(e) => setRemoteQueueExpiryHours(e.target.value)}
                      hint="72h = 3 days before bounce"
                      className="font-mono"
                    />
                    <Input
                      label="Bounce Max Retries"
                      type="number"
                      min={1}
                      max={50}
                      value={dsnMaxAttempts}
                      onChange={(e) => setDsnMaxAttempts(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Queue Max Messages"
                      type="number"
                      min={100}
                      max={5000000}
                      value={queueQuotaMaxMessages}
                      onChange={(e) => setQueueQuotaMaxMessages(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Queue Max Disk (GB)"
                      type="number"
                      min={1}
                      max={500}
                      value={queueQuotaMaxGB}
                      onChange={(e) => setQueueQuotaMaxGB(e.target.value)}
                      className="font-mono"
                    />
                  </div>
                </div>

                <div className="space-y-3 border-t border-outline-variant pt-5">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-variant">
                    Encryption &amp; Auth Security
                  </h4>
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <Select
                      label="Outbound STARTTLS"
                      value={outboundStartTLS}
                      onChange={(e) => setOutboundStartTLS(e.target.value as 'optional' | 'require')}
                    >
                      <option value="optional">Opportunistic (Recommended)</option>
                      <option value="require">Require TLS Strictly</option>
                    </Select>
                    <Select
                      label="MTA-STS Verification"
                      value={outboundMtaSts}
                      onChange={(e) => setOutboundMtaSts(e.target.value as 'optional' | 'disable')}
                    >
                      <option value="optional">Enforce When Published</option>
                      <option value="disable">Disable</option>
                    </Select>
                    <Select
                      label="DANE TLSA Verification"
                      value={outboundDane}
                      onChange={(e) => setOutboundDane(e.target.value as 'optional' | 'disable')}
                    >
                      <option value="optional">Verify With DNSSEC</option>
                      <option value="disable">Disable</option>
                    </Select>
                    <Input
                      label="Auth Max Failures"
                      type="number"
                      min={1}
                      max={20}
                      value={authMaxFailures}
                      onChange={(e) => setAuthMaxFailures(e.target.value)}
                      className="font-mono"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 border-t border-outline-variant pt-4">
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface-variant">
                    <input
                      type="checkbox"
                      checked={mustMatchSender}
                      onChange={(e) => setMustMatchSender(e.target.checked)}
                      className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                    />
                    <span>
                      Require authenticated mailbox to match envelope <code className="font-mono text-primary">MAIL FROM</code>
                    </span>
                  </label>
                  <Button type="submit" size="sm" disabled={saveMailMut.isPending}>
                    <Sliders className="h-3.5 w-3.5" /> {saveMailMut.isPending ? 'Applying...' : 'Save Delivery Limits'}
                  </Button>
                </div>

                {mailErr && <AlertBanner tone="danger">{mailErr}</AlertBanner>}
                {mailMsg && <AlertBanner tone="success">{mailMsg}</AlertBanner>}
              </form>
            )}
          </Card>

          {/* Compact Listeners Table */}
          <Card title="Active Port Listeners" noPadding>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                  <tr>
                    <th className="px-4 py-2">Listener</th>
                    <th className="px-4 py-2">Protocol</th>
                    <th className="px-4 py-2">Bind Addresses</th>
                    <th className="px-4 py-2">Encryption</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {(ms?.mail.listeners ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-4 py-4 text-on-surface-variant">
                        Connect the mail engine to inspect live listeners.
                      </td>
                    </tr>
                  ) : (
                    (ms?.mail.listeners ?? []).map((ln) => (
                      <tr key={ln.name}>
                        <td className="px-4 py-2 font-mono font-medium text-on-surface">{ln.name}</td>
                        <td className="px-4 py-2 font-mono text-primary">{ln.protocol}</td>
                        <td className="px-4 py-2 font-mono text-[11px] text-on-surface-variant">
                          {(ln.binds ?? []).join(', ') || '—'}
                        </td>
                        <td className="px-4 py-2">
                          <Badge tone={ln.tls === 'implicit-tls' ? 'success' : 'info'}>{ln.tls}</Badge>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          {/* Slim Internal Telemetry Hook Status Bar */}
          {outboundNetQ.data && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <Activity className="h-3.5 w-3.5 text-primary" />
                <span className="font-sans font-medium text-on-surface">Delivery Telemetry Hook</span>
                <Badge tone={outboundNetQ.data.telemetry_webhook.enabled ? 'success' : 'danger'}>
                  {outboundNetQ.data.telemetry_webhook.configured
                    ? outboundNetQ.data.telemetry_webhook.enabled
                      ? `Active · ${outboundNetQ.data.telemetry_webhook.event_count} events`
                      : 'Disabled'
                    : 'Not Registered'}
                </Badge>
              </div>
              <Button
                size="sm"
                variant="ghost"
                disabled={outboundMut.isPending}
                onClick={() =>
                  outboundMut.mutate({
                    mode: (outboundNetQ.data.outbound_ip_mode as 'auto' | 'ipv4_only' | 'dual_stack') || 'auto',
                    resync: true,
                  })
                }
              >
                <RefreshCw className={`h-3.5 w-3.5 ${outboundMut.isPending ? 'animate-spin' : ''}`} />
                Resync Hook &amp; IP Policy
              </Button>
            </div>
          )}
        </div>
      )}

      {subTab === 'retention' && (
        <div className="space-y-5">
          <Card
            title="ManekPanel Updates"
            subtitle="Version status, release channel & one-click upgrades"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Update release channel"
                  value={updChannel}
                  onChange={(e) => {
                    setUpdChannelTouched(true)
                    setUpdChannel(e.target.value as 'stable' | 'edge')
                  }}
                  disabled={updPolling || Boolean(updateStatusQ.data?.running)}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
                >
                  <option value="stable">Stable</option>
                  <option value="edge">Edge</option>
                </select>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => checkUpdatesMut.mutate()}
                  disabled={checkUpdatesMut.isPending || updPolling || Boolean(updateStatusQ.data?.running)}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${checkUpdatesMut.isPending ? 'animate-spin' : ''}`} />
                  {checkUpdatesMut.isPending ? 'Checking...' : 'Check Updates'}
                </Button>
              </div>
            }
          >
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-outline-variant bg-surface-container-lowest p-3.5">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-on-surface">
                      v{updateStatusQ.data?.current_version ?? '1.0.0'}
                    </span>
                    <Badge tone="neutral">{updateStatusQ.data?.current_commit ?? 'dev'}</Badge>
                    {updateStatusQ.data?.update_available ? (
                      <Badge tone="primary">
                        v{updateStatusQ.data.latest_version} Available
                      </Badge>
                    ) : updateStatusQ.data?.latest_commit ? (
                      <Badge tone="success">Up to date</Badge>
                    ) : null}
                  </div>
                  {updateStatusQ.data?.check_error ? (
                    <p className="text-danger">{updateStatusQ.data.check_error}</p>
                  ) : updateStatusQ.data?.update_available ? (
                    <p className="text-on-surface-variant">
                      New {updChannel} build ({updateStatusQ.data.latest_commit}) ready to install.
                    </p>
                  ) : null}
                  {updateStatusQ.data?.release_notes && updateStatusQ.data.update_available && (
                    <p className="mt-1 whitespace-pre-wrap rounded border border-outline-variant/60 bg-surface-container px-2.5 py-2 font-mono text-[11px] text-on-surface-variant">
                      {updateStatusQ.data.release_notes}
                    </p>
                  )}
                </div>

                {authQ.data?.role === 'owner' && (
                  <div className="flex flex-col items-end gap-1.5">
                    <Button
                      size="sm"
                      onClick={() => startUpdateMut.mutate()}
                      disabled={
                        startUpdateMut.isPending ||
                        updPolling ||
                        updReloading ||
                        Boolean(updateStatusQ.data?.running) ||
                        (!updForce && (updateStatusQ.data?.active_migration_count ?? 0) > 0)
                      }
                    >
                      <Download className="h-3.5 w-3.5" />
                      {updReloading ? 'Reloading...' : updPolling || updateStatusQ.data?.running ? 'Updating...' : 'Update ManekPanel'}
                    </Button>
                    {(updateStatusQ.data?.active_migration_count ?? 0) > 0 && (
                      <span className="text-[11px] text-warning">
                        {updateStatusQ.data?.active_migration_count} migration(s) running
                      </span>
                    )}
                    <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-on-surface-variant">
                      <input
                        type="checkbox"
                        checked={updForce}
                        onChange={(e) => setUpdForce(e.target.checked)}
                        className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                      />
                      <span>Force reinstall</span>
                    </label>
                  </div>
                )}
              </div>

              {updPolling && updateStatusQ.isError && (
                <AlertBanner tone="info">Restarting panel service... reconnecting automatically.</AlertBanner>
              )}
              {updErr && <AlertBanner tone="danger">{updErr}</AlertBanner>}
              {updMsg && <AlertBanner tone="success">{updMsg}</AlertBanner>}

              {(updateStatusQ.data?.log_lines?.length ?? 0) > 0 && (
                <div className="space-y-1.5">
                  <button
                    type="button"
                    onClick={() => setShowUpdateLog((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 font-mono text-[11px] text-on-surface-variant hover:text-on-surface"
                  >
                    <span>{showUpdateLog || updPolling || Boolean(updateStatusQ.data?.running) || Boolean(updErr) ? '▾ Hide Update Log' : '▸ View Update Log'}</span>
                  </button>
                  {(showUpdateLog || updPolling || Boolean(updateStatusQ.data?.running) || Boolean(updErr)) && (
                    <pre className="max-h-56 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3 font-mono text-[11px] text-on-surface">
                      {(updateStatusQ.data?.log_lines ?? []).join('\n')}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </Card>

          <Card
            title="Database & Trash Retention Policy"
            subtitle="Nightly automatic pruning keeps PostgreSQL lean while preserving unresolved Quarantine items"
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveRetentionMut.mutate()
              }}
              className="space-y-4"
            >
              <div className="grid gap-4 sm:grid-cols-5 sm:items-end">
                <Input label="Mail Ledger (days)" type="number" min={7} max={3650} value={ledgerDays} onChange={(e) => setLedgerDays(e.target.value)} className="font-mono" />
                <Input label="Audit Logs (days)" type="number" min={7} max={3650} value={auditDays} onChange={(e) => setAuditDays(e.target.value)} className="font-mono" />
                <Input label="Jobs & Backups (days)" type="number" min={1} max={365} value={jobDays} onChange={(e) => setJobDays(e.target.value)} className="font-mono" />
                <Input label="Domain Trash (days)" type="number" min={1} max={90} value={trashDays} onChange={(e) => setTrashDays(e.target.value)} className="font-mono" />
                <Button type="submit" size="sm" className="w-full" disabled={saveRetentionMut.isPending}>
                  <Database className="h-3.5 w-3.5" /> {saveRetentionMut.isPending ? 'Saving...' : 'Save Policy'}
                </Button>
              </div>
              {retErr && <AlertBanner tone="danger">{retErr}</AlertBanner>}
              {retMsg && <AlertBanner tone="success">{retMsg}</AlertBanner>}
            </form>
          </Card>

          <Card
            title="Mail Server Maintenance"
            subtitle="Safe configuration reload without dropping active panel sessions"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-on-surface-variant">
                Reloads mail engine configuration if TLS certificates or settings changed on disk.
              </p>
              <Button variant="secondary" size="sm" onClick={() => reloadStalwartMut.mutate()} disabled={reloadStalwartMut.isPending}>
                <Server className="h-3.5 w-3.5" /> {reloadStalwartMut.isPending ? 'Reloading...' : 'Reload Mail Configuration'}
              </Button>
            </div>
            {maintErr && <div className="mt-3"><AlertBanner tone="danger">{maintErr}</AlertBanner></div>}
            {maintMsg && <div className="mt-3"><AlertBanner tone="success">{maintMsg}</AlertBanner></div>}
          </Card>
        </div>
      )}

      <Modal
        open={rotateConfirmOpen}
        title="Rotate Server DKIM Key"
        subtitle={`Generates a new 2048-bit RSA DKIM key for ${activeHost} (current selector: ${activeServerDKIMSel})`}
        onClose={() => {
          setRotateConfirmOpen(false)
          setRotateTargetSelector('')
        }}
      >
        <div className="space-y-4">
          <p className="text-xs leading-relaxed text-on-surface-variant">
            Publish the updated DKIM TXT record in your DNS immediately after rotation so outbound server bounces and
            reports continue passing DKIM checks.
          </p>
          <Input
            label="Target DKIM Selector (optional)"
            value={rotateTargetSelector}
            onChange={(e) => setRotateTargetSelector(e.target.value.toLowerCase())}
            placeholder="Leave blank to auto-increment (e.g. dkim → dkim2)"
            hint="Use lowercase letters, digits, or hyphens; updating this also updates the default selector."
            className="font-mono"
          />
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setRotateConfirmOpen(false)
                setRotateTargetSelector('')
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              disabled={rotateDkimMut.isPending}
              onClick={() => rotateDkimMut.mutate()}
            >
              <KeyRound className="h-3.5 w-3.5" /> {rotateDkimMut.isPending ? 'Rotating...' : 'Generate New DKIM Key'}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
