import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Database,
  Download,
  Globe,
  Image,
  KeyRound,
  Mail,
  Network,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  Sliders,
  Upload,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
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
  type QRMatrix,
  Select,
  SkeletonRows,
  TotpQrSvg,
} from '@/components/ui'

type SettingsTab = 'identity' | 'mta' | 'security' | 'retention'

export function ServerSettingsView({ onOpenProfile }: { onOpenProfile?: () => void } = {}) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<SettingsTab>('settings', 'identity')
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false)

  // Hostname, Branding, Default DKIM & SSL state
  const [panelHostname, setPanelHostname] = useState('')
  const [panelBrandName, setPanelBrandName] = useState('ManekPanel')
  const [defaultDKIMSelector, setDefaultDKIMSelector] = useState('manekpanel')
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

  // Outbound Network IP Mode
  const [ipMode, setIpMode] = useState<'auto' | 'ipv4_only' | 'dual_stack'>('auto')
  const [netMsg, setNetMsg] = useState('')
  const [netErr, setNetErr] = useState('')

  // Security, 2FA, Fail2ban, Spam
  const [totpSecret, setTotpSecret] = useState('')
  const [totpUri, setTotpUri] = useState('')
  const [totpQr, setTotpQr] = useState<QRMatrix | undefined>(undefined)
  const [totpCode, setTotpCode] = useState('')
  const [totpPassword, setTotpPassword] = useState('')
  const [totpCurrentCode, setTotpCurrentCode] = useState('')
  const [totpMsg, setTotpMsg] = useState('')
  const [totpErr, setTotpErr] = useState('')
  const [loginMax, setLoginMax] = useState('10')
  const [loginWin, setLoginWin] = useState('5')
  const [f2bMaxRetry, setF2bMaxRetry] = useState('5')
  const [f2bFindMin, setF2bFindMin] = useState('10')
  const [f2bBanMin, setF2bBanMin] = useState('60')
  const [secMsg, setSecMsg] = useState('')
  const [secErr, setSecErr] = useState('')

  const [spamEnabled, setSpamEnabled] = useState(false)
  const [spamScore, setSpamScore] = useState('5')
  const [rejectScore, setRejectScore] = useState('15')
  const [discardScore, setDiscardScore] = useState('0')
  const [trustContacts, setTrustContacts] = useState(true)
  const [trustReplies, setTrustReplies] = useState(true)
  const [spamMsg, setSpamMsg] = useState('')
  const [spamErr, setSpamErr] = useState('')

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
  const secQ = useQuery({
    queryKey: ['admin-security-settings'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/security-settings')),
  })
  const spamQ = useQuery({
    queryKey: ['admin-spam'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/spam')),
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
    if (serverSettingsQ.data?.panel_base_path) {
      setPanelBasePath(serverSettingsQ.data.panel_base_path)
    }
  }, [
    serverSettingsQ.data?.panel_hostname,
    serverSettingsQ.data?.panel_brand_name,
    serverSettingsQ.data?.default_dkim_selector,
    serverSettingsQ.data?.panel_base_path,
  ])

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
    if (outboundNetQ.data?.outbound_ip_mode) {
      setIpMode(outboundNetQ.data.outbound_ip_mode as 'auto' | 'ipv4_only' | 'dual_stack')
    }
  }, [outboundNetQ.data?.outbound_ip_mode])

  useEffect(() => {
    if (secQ.data) {
      setLoginMax(String(secQ.data.login_max_attempts))
      setLoginWin(String(secQ.data.login_window_minutes))
      setF2bMaxRetry(String(secQ.data.fail2ban_maxretry))
      setF2bFindMin(String(secQ.data.fail2ban_findtime_minutes))
      setF2bBanMin(String(secQ.data.fail2ban_bantime_minutes))
    }
  }, [secQ.data])

  useEffect(() => {
    if (spamQ.data) {
      setSpamEnabled(Boolean(spamQ.data.enabled))
      setSpamScore(String(spamQ.data.spam_threshold ?? 5))
      setRejectScore(String(spamQ.data.reject_threshold ?? 15))
      setDiscardScore(String(spamQ.data.discard_threshold ?? 0))
      setTrustContacts(Boolean(spamQ.data.trust_contacts))
      setTrustReplies(Boolean(spamQ.data.trust_replies))
    }
  }, [spamQ.data])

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
          },
        }),
      ),
    onSuccess: (res) => {
      setHostErr('')
      setHostMsg(
        `Saved ${res.panel_hostname} · Brand "${res.panel_brand_name}" · DKIM selector "${res.default_dkim_selector}"` +
          (res.ssl_enabled ? ' · TLS active' : '') +
          (res.stalwart_sync ? ' · Stalwart synced' : ''),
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
      setMailMsg('Saved and synced live to Stalwart Mail Server.')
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

  const saveNetMut = useMutation({
    mutationFn: async (resyncWebhook: boolean) =>
      unwrap(
        await api.PUT('/api/v1/admin/outbound-network', {
          body: { outbound_ip_mode: ipMode, resync_webhook: resyncWebhook },
        }),
      ),
    onSuccess: (res) => {
      setNetErr('')
      setNetMsg(`Saved: ${res.outbound_ip_mode} · Stalwart MX strategy = ${res.stalwart_mx_strategy}`)
      void qc.invalidateQueries({ queryKey: ['admin-outbound-network'] })
      void qc.invalidateQueries({ queryKey: ['admin-mail-server-settings'] })
    },
    onError: (e) => {
      setNetMsg('')
      setNetErr((e as Error).message)
    },
  })

  const saveSecMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/security-settings', {
          body: {
            login_max_attempts: Math.max(3, Number(loginMax) || 10),
            login_window_minutes: Math.max(1, Number(loginWin) || 5),
            fail2ban_maxretry: Math.max(2, Number(f2bMaxRetry) || 5),
            fail2ban_findtime_minutes: Math.max(1, Number(f2bFindMin) || 10),
            fail2ban_bantime_minutes: Math.max(1, Number(f2bBanMin) || 60),
          },
        }),
      ),
    onSuccess: (res) => {
      setSecErr('')
      setSecMsg(
        `Saved: HTTP ${res.login_max_attempts}/${res.login_window_minutes}m · Fail2ban ${res.fail2ban_maxretry}/${res.fail2ban_findtime_minutes}m` +
          (res.fail2ban_synced ? ' · Synced live' : ''),
      )
      void qc.invalidateQueries({ queryKey: ['admin-security-settings'] })
    },
    onError: (e) => {
      setSecMsg('')
      setSecErr((e as Error).message)
    },
  })

  const saveSpamMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/spam', {
          body: {
            enabled: spamEnabled,
            spam_threshold: Number.isFinite(Number(spamScore)) && spamScore.trim() !== '' ? Math.max(0, Number(spamScore)) : 5,
            reject_threshold: Number.isFinite(Number(rejectScore)) && rejectScore.trim() !== '' ? Math.max(0, Number(rejectScore)) : 0,
            discard_threshold: Number.isFinite(Number(discardScore)) && discardScore.trim() !== '' ? Math.max(0, Number(discardScore)) : 0,
            trust_contacts: trustContacts,
            trust_replies: trustReplies,
          },
        }),
      ),
    onSuccess: () => {
      setSpamErr('')
      setSpamMsg('Spam scoring thresholds synced live to Stalwart.')
      void qc.invalidateQueries({ queryKey: ['admin-spam'] })
    },
    onError: (e) => {
      setSpamMsg('')
      setSpamErr((e as Error).message)
    },
  })

  const setupTotpMut = useMutation({
    mutationFn: async () => unwrap(await api.POST('/api/v1/auth/totp/setup')),
    onSuccess: (d) => {
      setTotpErr('')
      setTotpSecret(d.secret)
      setTotpUri(d.otpauth_url ?? '')
      setTotpQr(d.qr_matrix ?? undefined)
    },
    onError: (e) => setTotpErr((e as Error).message),
  })

  const enableTotpMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/auth/totp/enable', {
          body: {
            password: totpPassword,
            code: totpCode,
            current_totp_code: authQ.data?.totp_enabled ? totpCurrentCode : undefined,
          },
        }),
      ),
    onSuccess: () => {
      setTotpErr('')
      setTotpMsg('2FA TOTP enabled on your owner login.')
      setTotpSecret('')
      setTotpUri('')
      setTotpQr(undefined)
      setTotpCode('')
      setTotpPassword('')
      setTotpCurrentCode('')
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
    },
    onError: (e) => setTotpErr((e as Error).message),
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
      setMaintMsg('Stalwart Mail Server configuration reloaded.')
      void qc.invalidateQueries({ queryKey: ['admin-system'] })
    },
    onError: (e) => {
      setMaintMsg('')
      setMaintErr((e as Error).message)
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
        subtitle="Central server-level control for hostname, bounce & report identity, DNS readiness, SMTP/MTA limits, security & retention"
        meta={
          <div className="inline-flex flex-wrap rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            {(
              [
                ['identity', 'Identity, Bounces & DNS'],
                ['mta', 'MTA Limits, Queue & TLS'],
                ['security', 'Security, Spam & 2FA'],
                ['retention', 'Retention & Maintenance'],
              ] as const
            ).map(([tabID, label]) => (
              <button
                key={tabID}
                type="button"
                onClick={() => setSubTab(tabID)}
                className={`rounded-sm px-3 py-1 font-medium transition ${
                  subTab === tabID ? 'bg-primary font-semibold text-on-primary' : 'text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        }
        actions={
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
        }
      />

      {/* Server Reputation Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-outline-variant bg-surface-container-low px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-mono font-semibold text-on-surface">{activeHost}</span>
          <Badge tone={ms?.stalwart_online ? 'success' : 'warn'}>
            Stalwart {ms?.stalwart_online ? 'Synced' : 'Offline'}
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

      {subTab === 'identity' && (
        <div className="space-y-5">
          {mailErr && <AlertBanner tone="danger">{mailErr}</AlertBanner>}
          {mailMsg && <AlertBanner tone="success">{mailMsg}</AlertBanner>}

          {/* Card 1: Hostname, Brand & Default DKIM */}
          <Card
            title="Primary Hostname, Platform Branding & Default DKIM"
            subtitle="Sets OS hostname, Nginx HTTPS vhost, Let's Encrypt SSL, panel/webmail brand name, SMTP HELO/EHLO identity, and DKIM selector"
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveHostMut.mutate()
              }}
              className="space-y-4"
            >
              <div className="grid gap-4 sm:grid-cols-12 sm:items-end">
                <div className="sm:col-span-5">
                  <Input
                    label="Primary FQDN Hostname"
                    required
                    value={panelHostname}
                    onChange={(e) => setPanelHostname(e.target.value)}
                    placeholder="post.example.com"
                    className="font-mono"
                  />
                </div>
                <div className="sm:col-span-4">
                  <Input
                    label="Panel & Webmail Brand Name"
                    required
                    value={panelBrandName}
                    onChange={(e) => setPanelBrandName(e.target.value)}
                    placeholder="ManekPanel"
                  />
                </div>
                <div className="sm:col-span-3">
                  <Input
                    label="Default DKIM Selector"
                    required
                    value={defaultDKIMSelector}
                    onChange={(e) => setDefaultDKIMSelector(e.target.value.toLowerCase())}
                    placeholder="manekpanel"
                    hint="Active selector for server & new domains"
                    className="font-mono"
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-4 border-t border-outline-variant pt-4">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
                  <input
                    type="checkbox"
                    checked={issueHostnameSSL}
                    onChange={(e) => setIssueHostnameSSL(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Issue Let&apos;s Encrypt SSL &amp; sync Mail TLS (on host changes or renewal)</span>
                </label>
                <Button type="submit" size="sm" disabled={saveHostMut.isPending}>
                  <Globe className="h-3.5 w-3.5" /> {saveHostMut.isPending ? 'Applying...' : 'Save & Apply Identity'}
                </Button>
              </div>
              {hostErr && <AlertBanner tone="danger">{hostErr}</AlertBanner>}
              {hostMsg && <AlertBanner tone="success">{hostMsg}</AlertBanner>}
            </form>
          </Card>

          {/* White-Label Logos & Favicon */}
          <Card
            title="White-Label Logos & Favicon (Control Panel & Webmail)"
            subtitle="Upload custom SVG graphics (< 128 KB) for dark/light themes, login screen, browser tab icon, and Webmail"
          >
            <div className="grid gap-4 md:grid-cols-3">
              {[
                {
                  key: 'favicon' as const,
                  title: 'Browser Favicon',
                  url: `/api/v1/branding/favicon.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                  custom: Boolean(serverSettingsQ.data?.has_custom_favicon),
                  previewBg: 'bg-surface-container',
                  resetBody: { reset_favicon: true },
                },
                {
                  key: 'logo-light' as const,
                  title: 'Logo (Light Surface)',
                  url: `/api/v1/branding/logo-light.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                  custom: Boolean(serverSettingsQ.data?.has_custom_logo_light),
                  previewBg: 'bg-white text-black',
                  resetBody: { reset_logo_light: true },
                },
                {
                  key: 'logo-dark' as const,
                  title: 'Logo (Dark Surface)',
                  url: `/api/v1/branding/logo-dark.svg?v=${encodeURIComponent(serverSettingsQ.data?.branding_version || 'default')}`,
                  custom: Boolean(serverSettingsQ.data?.has_custom_logo_dark),
                  previewBg: 'bg-[#0F1419] text-white',
                  resetBody: { reset_logo_dark: true },
                },
              ].map((item) => (
                <div
                  key={item.key}
                  className="flex flex-col justify-between gap-3 rounded border border-outline-variant bg-surface-container-lowest p-3.5"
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
                    className={`flex h-20 items-center justify-center rounded border border-outline-variant/60 p-3 ${item.previewBg}`}
                  >
                    <img src={item.url} alt={item.title} className="max-h-12 max-w-full object-contain" />
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container px-2.5 py-1.5 text-xs font-medium text-on-surface hover:border-primary/60 hover:text-primary">
                      <Upload className="h-3 w-3" />
                      <span>Upload SVG</span>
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
            {brandErr && <div className="mt-3"><AlertBanner tone="danger">{brandErr}</AlertBanner></div>}
            {brandMsg && <div className="mt-3"><AlertBanner tone="success">{brandMsg}</AlertBanner></div>}
          </Card>

          {/* Admin Panel Path */}
          <Card
            title="Admin Panel URL Path"
            subtitle={`Keeps your admin panel at a custom URL while / shows the portal and webmail link (${serverSettingsQ.data?.webmail_base_path || '/mail'}/)`}
            action={
              <a
                href="/"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container px-2.5 py-1 text-xs font-medium text-primary hover:border-primary/60"
              >
                <Globe className="h-3.5 w-3.5" /> Preview /
              </a>
            }
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                savePortalMut.mutate()
              }}
              className="space-y-4"
            >
              <div className="max-w-md">
                <Input
                  label="Control Panel Path Slug"
                  required
                  value={panelBasePath}
                  onChange={(e) => setPanelBasePath(e.target.value.toLowerCase())}
                  placeholder="/manekpanel"
                  hint={`Active URL: https://${activeHost}${panelBasePath || '/manekpanel'}/`}
                  className="font-mono"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-outline-variant pt-4">
                <span className="font-mono text-[11px] text-on-surface-variant">
                  Updating Control Panel Path takes effect immediately without restart.
                </span>
                <Button type="submit" size="sm" disabled={savePortalMut.isPending}>
                  <Sliders className="h-3.5 w-3.5" /> {savePortalMut.isPending ? 'Saving...' : 'Save Panel Path'}
                </Button>
              </div>
              {portalErr && <AlertBanner tone="danger">{portalErr}</AlertBanner>}
              {portalMsg && <AlertBanner tone="success">{portalMsg}</AlertBanner>}
            </form>
          </Card>

          {/* Card 2: Bounce, Report & Role Addresses (Zero @localhost!) */}
          <Card
            title="Server Notification, Bounce & SMTP Banner Identity"
            subtitle={`Eliminates @localhost addresses — every bounce and DMARC/TLS report sends as @${activeHost} with DKIM signing`}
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
                    label={`Bounce (DSN) Local-Part (@${activeHost})`}
                    value={dsnFromLocal}
                    onChange={(e) => setDsnFromLocal(e.target.value)}
                    placeholder="mailer-daemon"
                    hint={`Sends as ${dsnFromLocal || 'mailer-daemon'}@${activeHost}`}
                    className="font-mono"
                  />
                  <Input
                    label="Bounce Sender Display Name"
                    value={dsnFromName}
                    onChange={(e) => setDsnFromName(e.target.value)}
                    placeholder="Mail Delivery Subsystem"
                  />
                  <Input
                    label={`Postmaster / Abuse Forward Target (on ${activeHost})`}
                    type="email"
                    value={roleCatchAllEmail}
                    onChange={(e) => setRoleCatchAllEmail(e.target.value)}
                    placeholder="postmaster@example.com (optional)"
                    hint="Optional: forwards mail sent to postmaster@ or abuse@ this host"
                    className="font-mono"
                  />
                  <Input
                    label={`DMARC Report Local-Part (@${activeHost})`}
                    value={dmarcFromLocal}
                    onChange={(e) => setDmarcFromLocal(e.target.value)}
                    placeholder="noreply-dmarc"
                    hint={`Sends as ${dmarcFromLocal || 'noreply-dmarc'}@${activeHost}`}
                    className="font-mono"
                  />
                  <Input
                    label="Report Sender Display Name"
                    value={dmarcFromName}
                    onChange={(e) => setDmarcFromName(e.target.value)}
                    placeholder="Report Subsystem"
                  />
                  <Input
                    label={`TLS-RPT Local-Part (@${activeHost})`}
                    value={tlsRptFromLocal}
                    onChange={(e) => setTlsRptFromLocal(e.target.value)}
                    placeholder="noreply-tls"
                    hint={`Sends as ${tlsRptFromLocal || 'noreply-tls'}@${activeHost}`}
                    className="font-mono"
                  />
                </div>

                <div className="grid gap-4 border-t border-outline-variant pt-4 sm:grid-cols-12 sm:items-end">
                  <div className="sm:col-span-6">
                    <Input
                      label="SMTP Greeting Banner Suffix (RFC 5321)"
                      value={smtpGreetingSuffix}
                      onChange={(e) => setSmtpGreetingSuffix(e.target.value)}
                      placeholder="Stalwart ESMTP"
                      hint={`220 ${activeHost} ${smtpGreetingSuffix || 'Stalwart ESMTP'}`}
                      className="font-mono"
                    />
                  </div>
                  <div className="pb-2 sm:col-span-4">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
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
                      <Mail className="h-3.5 w-3.5" /> {saveMailMut.isPending ? 'Saving...' : 'Save Identity'}
                    </Button>
                  </div>
                </div>
              </form>
            )}
          </Card>

          {/* Card 3: Server DNS & DKIM Key Table */}
          <Card
            title={`Required Public DNS Records for ${activeHost}`}
            subtitle="Publish these in Cloudflare (DNS Only / grey cloud) so Google, Yahoo, and Rediffmail trust both client mail and server system alerts"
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
                      <th className="px-4 py-2.5">Cloudflare Name / Host</th>
                      <th className="px-4 py-2.5">Value</th>
                      <th className="px-4 py-2.5">Why Required</th>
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

      {subTab === 'mta' && (
        <div className="space-y-5">
          {/* Card 1: Outbound Network Guard */}
          <Card
            title="Outbound Network, IPv4/IPv6 Guard & Port 25"
            subtitle="Controls how Stalwart picks IPv4 vs IPv6 when delivering direct mail and ensures telemetry webhook delivery"
          >
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge tone={net?.port25_outbound_open ? 'success' : 'warn'}>
                  Port 25 Outbound: {net?.port25_outbound_open ? 'Open' : 'Blocked'}
                </Badge>
                <Badge tone={net?.telemetry_webhook?.configured ? 'success' : 'warn'}>
                  Telemetry Webhook: {net?.telemetry_webhook?.configured ? 'Active' : 'Unconfigured'}
                </Badge>
                <span className="font-mono text-[11px] text-on-surface-variant">
                  Active Strategy: {net?.stalwart_mx_strategy || '—'}
                </span>
              </div>
              {net?.port25_check_detail && (
                <p className="font-mono text-[11px] text-on-surface-variant">{net.port25_check_detail}</p>
              )}

              <div className="grid gap-4 sm:grid-cols-12 sm:items-end">
                <div className="sm:col-span-6">
                  <Select
                    label="Outbound IP Policy"
                    value={ipMode}
                    onChange={(e) => setIpMode(e.target.value as 'auto' | 'ipv4_only' | 'dual_stack')}
                  >
                    <option value="auto">Auto (Force IPv4-Only if IPv6 PTR missing — Recommended)</option>
                    <option value="ipv4_only">Force IPv4-Only (v4Only)</option>
                    <option value="dual_stack">Dual-Stack IPv4 + IPv6 (v4ThenV6)</option>
                  </Select>
                </div>
                <div className="flex gap-2 sm:col-span-6">
                  <Button size="sm" onClick={() => saveNetMut.mutate(false)} disabled={saveNetMut.isPending}>
                    <Network className="h-3.5 w-3.5" /> Save IP Policy
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => saveNetMut.mutate(true)}
                    disabled={saveNetMut.isPending}
                  >
                    <RefreshCw className="h-3.5 w-3.5" /> Resync Webhook
                  </Button>
                </div>
              </div>
              {netErr && <AlertBanner tone="danger">{netErr}</AlertBanner>}
              {netMsg && <AlertBanner tone="success">{netMsg}</AlertBanner>}
            </div>
          </Card>

          {/* Card 2: MTA Message Size, Queue & TLS Policy */}
          <Card
            title="Global SMTP Limits, Queue Lifetime & Outbound TLS"
            subtitle="Applies delivery limits and security settings directly in Stalwart"
          >
            {mailSettingsQ.isLoading ? (
              <SkeletonRows count={4} />
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  saveMailMut.mutate()
                }}
                className="space-y-5"
              >
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <Input
                    label="Max Message Size (MB)"
                    type="number"
                    min={1}
                    max={500}
                    value={maxMessageSizeMB}
                    onChange={(e) => setMaxMessageSizeMB(e.target.value)}
                    hint="Max MIME message + attachments (1–500 MB)"
                    className="font-mono"
                  />
                  <Input
                    label="Max Recipients per Email"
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
                  <Input
                    label="Remote Queue Expiry (Hours)"
                    type="number"
                    min={1}
                    max={336}
                    value={remoteQueueExpiryHours}
                    onChange={(e) => setRemoteQueueExpiryHours(e.target.value)}
                    hint="Retry deferred mail before bouncing (72h = 3 days)"
                    className="font-mono"
                  />
                  <Input
                    label="Bounce (DSN) Max Retries"
                    type="number"
                    min={1}
                    max={50}
                    value={dsnMaxAttempts}
                    onChange={(e) => setDsnMaxAttempts(e.target.value)}
                    className="font-mono"
                  />
                  <Input
                    label="Queue Quota Max Messages"
                    type="number"
                    min={100}
                    max={5000000}
                    value={queueQuotaMaxMessages}
                    onChange={(e) => setQueueQuotaMaxMessages(e.target.value)}
                    className="font-mono"
                  />
                  <Input
                    label="Queue Quota Max Size (GB)"
                    type="number"
                    min={1}
                    max={500}
                    value={queueQuotaMaxGB}
                    onChange={(e) => setQueueQuotaMaxGB(e.target.value)}
                    className="font-mono"
                  />
                </div>

                <div className="grid gap-4 border-t border-outline-variant pt-4 sm:grid-cols-2 lg:grid-cols-4">
                  <Select
                    label="Outbound STARTTLS Policy"
                    value={outboundStartTLS}
                    onChange={(e) => setOutboundStartTLS(e.target.value as 'optional' | 'require')}
                  >
                    <option value="optional">Optional / Opportunistic (Recommended)</option>
                    <option value="require">Require TLS Strictly</option>
                  </Select>
                  <Select
                    label="Outbound MTA-STS Verification"
                    value={outboundMtaSts}
                    onChange={(e) => setOutboundMtaSts(e.target.value as 'optional' | 'disable')}
                  >
                    <option value="optional">Enforce When Published (Recommended)</option>
                    <option value="disable">Disable MTA-STS</option>
                  </Select>
                  <Select
                    label="Outbound DANE TLSA Verification"
                    value={outboundDane}
                    onChange={(e) => setOutboundDane(e.target.value as 'optional' | 'disable')}
                  >
                    <option value="optional">Verify When DNSSEC Present</option>
                    <option value="disable">Disable DANE</option>
                  </Select>
                  <Input
                    label="SMTP Auth Max Failures"
                    type="number"
                    min={1}
                    max={20}
                    value={authMaxFailures}
                    onChange={(e) => setAuthMaxFailures(e.target.value)}
                    className="font-mono"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 border-t border-outline-variant pt-4">
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
                    <input
                      type="checkbox"
                      checked={mustMatchSender}
                      onChange={(e) => setMustMatchSender(e.target.checked)}
                      className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                    />
                    <span>
                      Prevent sender spoofing: require authenticated mailbox to match envelope <code className="font-mono text-primary">MAIL FROM</code>
                    </span>
                  </label>
                  <Button type="submit" size="sm" disabled={saveMailMut.isPending}>
                    <Sliders className="h-3.5 w-3.5" /> {saveMailMut.isPending ? 'Applying...' : 'Save MTA Limits'}
                  </Button>
                </div>

                {mailErr && <AlertBanner tone="danger">{mailErr}</AlertBanner>}
                {mailMsg && <AlertBanner tone="success">{mailMsg}</AlertBanner>}
              </form>
            )}
          </Card>

          {/* Card 3: Live Listeners */}
          <Card title="Active Mail Server Port Listeners (Live from Stalwart)" noPadding>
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
                        Connect Stalwart to inspect live listeners.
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
        </div>
      )}

      {subTab === 'security' && (
        <div className="space-y-5">
          {/* Owner 2FA */}
          <Card
            title="Owner Security (2FA TOTP)"
            subtitle="Protect control panel and host configuration access with an authenticator app"
            action={
              <Badge tone={authQ.data?.totp_enabled ? 'success' : 'warn'}>
                {authQ.data?.totp_enabled ? '2FA Enabled' : '2FA Not Set'}
              </Badge>
            }
          >
            <div className="max-w-lg space-y-4">
              {!totpSecret ? (
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="secondary" size="sm" onClick={() => setupTotpMut.mutate()} disabled={setupTotpMut.isPending}>
                    <Shield className="h-3.5 w-3.5" /> {authQ.data?.totp_enabled ? 'Reconfigure TOTP 2FA' : 'Set Up TOTP 2FA'}
                  </Button>
                  {onOpenProfile && (
                    <Button variant="ghost" size="sm" onClick={onOpenProfile}>
                      Manage Password, Sessions &amp; 2FA in Profile →
                    </Button>
                  )}
                </div>
              ) : (
                <div className="space-y-3 rounded border border-outline-variant bg-surface-container-lowest p-4">
                  <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
                    <TotpQrSvg matrix={totpQr} />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-on-surface-variant">Authenticator Secret Key</span>
                        <CopyChip value={totpSecret} label="Copy Secret" />
                      </div>
                      <p className="break-all font-mono text-xs font-semibold text-primary">{totpSecret}</p>
                      {totpUri && <p className="break-all font-mono text-[10px] text-on-surface-variant">URI: {totpUri}</p>}
                    </div>
                  </div>
                  <Input
                    label="Current Account Password"
                    type="password"
                    autoComplete="current-password"
                    value={totpPassword}
                    onChange={(e) => setTotpPassword(e.target.value)}
                    placeholder="Enter your login password"
                  />
                  {authQ.data?.totp_enabled && (
                    <Input
                      label="Current 6-Digit 2FA Code"
                      inputMode="numeric"
                      maxLength={6}
                      value={totpCurrentCode}
                      onChange={(e) => setTotpCurrentCode(e.target.value)}
                      placeholder="Current authenticator code"
                      className="font-mono tracking-widest"
                    />
                  )}
                  <Input
                    label="New 6-Digit Verification Code"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="000000"
                    className="font-mono tracking-widest"
                  />
                  <div className="flex gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setTotpSecret('')
                        setTotpUri('')
                        setTotpQr(undefined)
                        setTotpCode('')
                        setTotpPassword('')
                        setTotpCurrentCode('')
                        setTotpErr('')
                      }}
                    >
                      Cancel
                    </Button>
                    <Button size="sm" onClick={() => enableTotpMut.mutate()} disabled={enableTotpMut.isPending}>
                      Verify &amp; Enable 2FA
                    </Button>
                  </div>
                </div>
              )}
              {totpErr && <AlertBanner tone="danger">{totpErr}</AlertBanner>}
              {totpMsg && <AlertBanner tone="success">{totpMsg}</AlertBanner>}
            </div>
          </Card>

          {/* Brute Force & Fail2ban */}
          <Card
            title="Brute-Force Rate Limits & Fail2ban"
            subtitle="Controls HTTP login lockouts and live SSH/Mail Fail2ban ban thresholds"
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveSecMut.mutate()
              }}
              className="space-y-4"
            >
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5 sm:items-end">
                <Input label="Panel Max Logins" type="number" min={3} max={100} value={loginMax} onChange={(e) => setLoginMax(e.target.value)} className="font-mono" />
                <Input label="Login Window (min)" type="number" min={1} max={120} value={loginWin} onChange={(e) => setLoginWin(e.target.value)} className="font-mono" />
                <Input label="Fail2ban Max Retry" type="number" min={2} max={50} value={f2bMaxRetry} onChange={(e) => setF2bMaxRetry(e.target.value)} className="font-mono" />
                <Input label="Find Window (min)" type="number" min={1} max={1440} value={f2bFindMin} onChange={(e) => setF2bFindMin(e.target.value)} className="font-mono" />
                <Input label="Ban Duration (min)" type="number" min={1} max={10080} value={f2bBanMin} onChange={(e) => setF2bBanMin(e.target.value)} className="font-mono" />
              </div>
              <div className="flex items-center justify-end">
                <Button type="submit" size="sm" disabled={saveSecMut.isPending}>
                  <Shield className="h-3.5 w-3.5" /> {saveSecMut.isPending ? 'Saving...' : 'Save Security Limits'}
                </Button>
              </div>
              {secErr && <AlertBanner tone="danger">{secErr}</AlertBanner>}
              {secMsg && <AlertBanner tone="success">{secMsg}</AlertBanner>}
            </form>
          </Card>

          {/* Global Spam Filter */}
          <Card
            title="Global Spam Filter Defaults (Stalwart)"
            subtitle="Synced directly with Stalwart spam scoring across all hosted mail domains"
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveSpamMut.mutate()
              }}
              className="space-y-4"
            >
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-on-surface">
                <input
                  type="checkbox"
                  checked={spamEnabled}
                  onChange={(e) => setSpamEnabled(e.target.checked)}
                  className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                />
                <span>Enable Built-in Stalwart Spam Scoring</span>
              </label>
              <div className="grid gap-4 sm:grid-cols-3">
                <Input label="Mark as Spam Score" type="number" step="0.5" min={0} value={spamScore} onChange={(e) => setSpamScore(e.target.value)} className="font-mono" />
                <Input label="Auto-Reject Score (0 = Off)" type="number" step="0.5" min={0} value={rejectScore} onChange={(e) => setRejectScore(e.target.value)} className="font-mono" />
                <Input label="Auto-Discard Score (0 = Off)" type="number" step="0.5" min={0} value={discardScore} onChange={(e) => setDiscardScore(e.target.value)} className="font-mono" />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap gap-4 text-xs text-on-surface">
                  <label className="flex cursor-pointer items-center gap-2">
                    <input type="checkbox" checked={trustContacts} onChange={(e) => setTrustContacts(e.target.checked)} className="rounded border-outline-variant text-primary" />
                    <span>Trust known contacts</span>
                  </label>
                  <label className="flex cursor-pointer items-center gap-2">
                    <input type="checkbox" checked={trustReplies} onChange={(e) => setTrustReplies(e.target.checked)} className="rounded border-outline-variant text-primary" />
                    <span>Trust replies to sent emails</span>
                  </label>
                </div>
                <Button type="submit" size="sm" disabled={saveSpamMut.isPending}>
                  {saveSpamMut.isPending ? 'Saving...' : 'Save Spam Defaults'}
                </Button>
              </div>
              {spamErr && <AlertBanner tone="danger">{spamErr}</AlertBanner>}
              {spamMsg && <AlertBanner tone="success">{spamMsg}</AlertBanner>}
            </form>
          </Card>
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
            subtitle="Safe daemon config reload via manekpanel-agent without dropping active panel sessions"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-on-surface-variant">
                Reloads Stalwart configuration if TLS certificates or settings changed on disk.
              </p>
              <Button variant="secondary" size="sm" onClick={() => reloadStalwartMut.mutate()} disabled={reloadStalwartMut.isPending}>
                <Server className="h-3.5 w-3.5" /> {reloadStalwartMut.isPending ? 'Reloading...' : 'Reload Stalwart Daemon'}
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
