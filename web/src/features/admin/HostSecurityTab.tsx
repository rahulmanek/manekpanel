import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Download,
  KeyRound,
  Lock,
  Plus,
  Shield,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import type { NavTab } from '@/navigation'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopyChip,
  EmptyState,
  Input,
  Modal,
  Select,
  SettingsSection,
  SkeletonRows,
  TabLink,
  Textarea,
} from '@/components/ui'

type HostSecurityState = components['schemas']['HostSecurityStateDTO']
type SSHKeyInfo = components['schemas']['SSHKeyInfo']
type SSHKeyGenerated = components['schemas']['SSHKeyGeneratedDTO']

export function HostSecurityTab({ onNavigate }: { onNavigate?: (tab: NavTab) => void }) {
  const qc = useQueryClient()

  const hostSecQ = useQuery({
    queryKey: ['admin-host-security'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/host-security')),
  })

  const data: HostSecurityState | undefined = hostSecQ.data
  const host = data?.host
  const keys = host?.authorized_keys ?? []
  const canManage = Boolean(data?.can_manage && data?.agent_online)

  // SSH Policy state
  const [sshPort, setSshPort] = useState('22')
  const [passwordAuth, setPasswordAuth] = useState(true)
  const [pubkeyAuth, setPubkeyAuth] = useState(true)
  const [permitRoot, setPermitRoot] = useState<'yes' | 'prohibit-password' | 'no'>('prohibit-password')
  const [maxAuthTries, setMaxAuthTries] = useState('3')
  const [graceSec, setGraceSec] = useState('30')
  const [x11Forwarding, setX11Forwarding] = useState(false)
  const [allowTcpFwd, setAllowTcpFwd] = useState(true)
  const [sshConfirmOpen, setSshConfirmOpen] = useState(false)
  const [sshMsg, setSshMsg] = useState('')
  const [sshErr, setSshErr] = useState('')

  // Kernel & OS Hardening state
  const [syncookies, setSyncookies] = useState(true)
  const [disableRedirects, setDisableRedirects] = useState(true)
  const [reversePathFilter, setReversePathFilter] = useState(true)
  const [restrictKernelLogs, setRestrictKernelLogs] = useState(true)
  const [autoUpgrades, setAutoUpgrades] = useState(false)
  const [sysMsg, setSysMsg] = useState('')
  const [sysErr, setSysErr] = useState('')

  // Add Key Modal state
  const [addKeyOpen, setAddKeyOpen] = useState(false)
  const [rawPubKey, setRawPubKey] = useState('')
  const [keyComment, setKeyComment] = useState('')
  const [addKeyErr, setAddKeyErr] = useState('')

  // Generate Keypair Modal state
  const [genKeyOpen, setGenKeyOpen] = useState(false)
  const [genLabel, setGenLabel] = useState('')
  const [genResult, setGenResult] = useState<SSHKeyGenerated | null>(null)
  const [genErr, setGenErr] = useState('')

  // Revoke Key Confirm state
  const [revokeTarget, setRevokeTarget] = useState<SSHKeyInfo | null>(null)
  const [keyMsg, setKeyMsg] = useState('')
  const [keyErr, setKeyErr] = useState('')

  useEffect(() => {
    if (!host) return
    setSshPort(String(host.ssh.port || 22))
    setPasswordAuth(host.ssh.password_authentication)
    setPubkeyAuth(host.ssh.pubkey_authentication)
    const rootMode = host.ssh.permit_root_login
    setPermitRoot(rootMode === 'yes' || rootMode === 'no' ? rootMode : 'prohibit-password')
    setMaxAuthTries(String(host.ssh.max_auth_tries || 6))
    setGraceSec(String(host.ssh.login_grace_time_sec || 120))
    setX11Forwarding(host.ssh.x11_forwarding)
    setAllowTcpFwd(host.ssh.allow_tcp_forwarding)

    setSyncookies(host.sysctl.syncookies)
    setDisableRedirects(host.sysctl.disable_redirects)
    setReversePathFilter(host.sysctl.reverse_path_filter)
    setRestrictKernelLogs(host.sysctl.restrict_kernel_logs)
    setAutoUpgrades(host.unattended_upgrades_enabled)
  }, [host])

  const buildSshBody = () => ({
    port: Math.trunc(Number(sshPort) || 22),
    password_authentication: passwordAuth,
    pubkey_authentication: passwordAuth ? pubkeyAuth : true,
    permit_root_login: permitRoot,
    max_auth_tries: Math.min(10, Math.max(1, Math.trunc(Number(maxAuthTries) || 3))),
    login_grace_time_sec: Math.min(300, Math.max(15, Math.trunc(Number(graceSec) || 30))),
    x11_forwarding: x11Forwarding,
    allow_tcp_forwarding: allowTcpFwd,
  })

  const applySshMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/host-security/ssh', {
          body: buildSshBody(),
        }),
      ),
    onSuccess: (next) => {
      setSshConfirmOpen(false)
      setSshErr('')
      setSshMsg(
        `SSH policy applied cleanly on port ${next.host?.ssh.port ?? sshPort} (` +
          (next.host?.ssh.password_authentication ? 'Password Auth ON' : 'Password Auth OFF · Keys Only') +
          ').',
      )
      qc.setQueryData(['admin-host-security'], next)
      void qc.invalidateQueries({ queryKey: ['admin-firewall'] })
    },
    onError: (e) => {
      setSshConfirmOpen(false)
      setSshMsg('')
      setSshErr((e as Error).message)
    },
  })

  const addKeyMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/host-security/ssh-keys', {
          body: {
            public_key: rawPubKey.trim(),
            comment: keyComment.trim() || undefined,
          },
        }),
      ),
    onSuccess: (res) => {
      setAddKeyOpen(false)
      setRawPubKey('')
      setKeyComment('')
      setAddKeyErr('')
      setKeyErr('')
      setKeyMsg(`Installed SSH key ${res.added_key.fingerprint} (${res.added_key.key_type}).`)
      qc.setQueryData(['admin-host-security'], res.status)
    },
    onError: (e) => setAddKeyErr((e as Error).message),
  })

  const genKeyMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/admin/host-security/ssh-keys/generate', {
          body: {
            comment: genLabel.trim() || undefined,
          },
        }),
      ),
    onSuccess: (res) => {
      setGenErr('')
      setGenResult(res)
      setKeyErr('')
      setKeyMsg(`Generated & installed Ed25519 key ${res.key.fingerprint}.`)
      qc.setQueryData(['admin-host-security'], res.status)
    },
    onError: (e) => setGenErr((e as Error).message),
  })

  const revokeKeyMut = useMutation({
    mutationFn: async (fingerprint: string) =>
      unwrap(
        await api.POST('/api/v1/admin/host-security/ssh-keys/revoke', {
          body: { fingerprint },
        }),
      ),
    onSuccess: (next) => {
      setRevokeTarget(null)
      setKeyErr('')
      setKeyMsg('Revoked SSH public key from /root/.ssh/authorized_keys.')
      qc.setQueryData(['admin-host-security'], next)
    },
    onError: (e) => {
      setRevokeTarget(null)
      setKeyMsg('')
      setKeyErr((e as Error).message)
    },
  })

  const applySysctlMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/admin/host-security/sysctl', {
          body: {
            syncookies: syncookies,
            disable_redirects: disableRedirects,
            reverse_path_filter: reversePathFilter,
            restrict_kernel_logs: restrictKernelLogs,
            enable_unattended_upgrades: host?.unattended_upgrades_installed ? autoUpgrades : undefined,
          },
        }),
      ),
    onSuccess: (next) => {
      setSysErr('')
      setSysMsg('Kernel network protections applied live via sysctl.')
      qc.setQueryData(['admin-host-security'], next)
    },
    onError: (e) => {
      setSysMsg('')
      setSysErr((e as Error).message)
    },
  })

  const fillRecommendedSSH = () => {
    if (keys.length > 0) {
      setPasswordAuth(false)
      setPubkeyAuth(true)
    }
    setPermitRoot('prohibit-password')
    setMaxAuthTries('3')
    setGraceSec('30')
    setX11Forwarding(false)
  }

  const handleSubmitSsh = (e: React.FormEvent) => {
    e.preventDefault()
    setSshErr('')
    const parsedPort = Math.trunc(Number(sshPort) || 22)
    if (parsedPort !== 22 && (parsedPort < 1024 || parsedPort > 65535)) {
      setSshErr(`SSH port must be 22 or between 1024 and 65535 (got ${parsedPort}).`)
      return
    }
    if (!passwordAuth && keys.length === 0 && permitRoot !== 'no') {
      setSshErr('Anti-lockout guard: add or generate at least 1 SSH public key before disabling Password Authentication.')
      return
    }
    const disablingPass = Boolean(
      host && (host.ssh.password_authentication || host.kbd_interactive_enabled) && !passwordAuth,
    )
    const lockingRoot = permitRoot === 'no' && host?.ssh.permit_root_login !== 'no'
    const changingPort = parsedPort !== (host?.ssh.port ?? 22)
    if (disablingPass || lockingRoot || changingPort) {
      setSshConfirmOpen(true)
      return
    }
    applySshMut.mutate()
  }

  const downloadPrivateKey = (pem: string, label: string) => {
    const clean = label
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_]+/g, '-')
      .replace(/^-+|-+$/g, '')
    const blob = new Blob([pem], { type: 'application/x-pem-file' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${clean || 'manekpanel-ssh'}.pem`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  const looksLikePrivateKey = rawPubKey.toUpperCase().includes('PRIVATE KEY')
  const score = data?.security_score ?? 0
  const scoreTone: 'success' | 'warn' | 'danger' = score >= 80 ? 'success' : score >= 50 ? 'warn' : 'danger'
  const livePasswordOff = Boolean(host && !host.ssh.password_authentication && !host.kbd_interactive_enabled)

  if (hostSecQ.isLoading) {
    return (
      <Card title="SSH & Host Security">
        <SkeletonRows count={5} />
      </Card>
    )
  }

  if (hostSecQ.isError || !data) {
    return (
      <AlertBanner tone="danger">
        {(hostSecQ.error as Error | undefined)?.message || 'Failed to load host security posture.'}
      </AlertBanner>
    )
  }

  return (
    <div className="space-y-5">
      {/* Live Host Security Posture Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-on-surface">
            <Shield className="h-4 w-4 text-primary" />
            {data.hostname}
          </span>
          <Badge tone={scoreTone}>Hardening Score {score}%</Badge>
          {host && (
            <>
              <Badge tone={host.sshd_active ? 'success' : 'danger'}>
                SSH {host.sshd_active ? 'Active' : 'Stopped'} (:{host.ssh.port})
              </Badge>
              <Badge tone={livePasswordOff ? 'success' : 'danger'}>
                Password Auth: {livePasswordOff ? 'OFF (Locked)' : 'ON (Exposed)'}
              </Badge>
              <Badge tone={keys.length > 0 ? 'success' : 'warn'}>
                {keys.length} SSH {keys.length === 1 ? 'Key' : 'Keys'}
              </Badge>
              <Badge
                tone={
                  host.ssh.permit_root_login === 'yes'
                    ? 'danger'
                    : host.ssh.permit_root_login === 'no'
                      ? 'success'
                      : 'info'
                }
              >
                Root: {host.ssh.permit_root_login}
              </Badge>
            </>
          )}
        </div>
        {onNavigate && (
          <TabLink
            tab="firewall"
            subTab="limits"
            onNavigate={onNavigate}
            className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
          >
            Firewall &amp; Bans <ArrowUpRight className="h-3.5 w-3.5" />
          </TabLink>
        )}
      </div>

      {!data.agent_online && (
        <AlertBanner tone="warn" title="Host Agent Offline">
          Live SSH configuration, authorized keys, and kernel hardening require <span className="font-mono">manekpanel-agent</span>.{' '}
          {data.agent_error ? `(${data.agent_error})` : ''}
        </AlertBanner>
      )}

      {!data.can_manage && (
        <AlertBanner tone="info" title="Read-Only Security View">
          Signed in as <span className="font-mono">{data.role}</span>. Only the <span className="font-mono">owner</span> account can change root SSH keys, password auth, or kernel hardening settings.
        </AlertBanner>
      )}

      {(host?.warnings ?? []).length > 0 && (
        <AlertBanner tone="warn" title="Host SSH Inspection Notice">
          <ul className="list-disc space-y-1 pl-4">
            {(host?.warnings ?? []).map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </AlertBanner>
      )}

      {/* 6-Point Hacker Audit Checklist */}
      <Card title="Server Security Audit (6 Checks)" subtitle="Evaluated live against OpenSSH, root authorized_keys, sysctl kernel parameters, Fail2ban, and panel 2FA">
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {(data.checks ?? []).map((c) => (
            <div
              key={c.id}
              className={`rounded border p-3 ${
                c.passed
                  ? 'border-success/30 bg-success-container/20'
                  : c.severity === 'critical'
                    ? 'border-error/40 bg-error-container/20'
                    : 'border-warning/40 bg-warning-container/20'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-on-surface">
                  {c.passed ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warning" />
                  )}
                  {c.label}
                </span>
                <Badge tone={c.passed ? 'success' : c.severity === 'critical' ? 'danger' : 'warn'}>
                  {c.passed ? 'Pass' : c.severity === 'critical' ? 'Critical' : 'Hardening'}
                </Badge>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-on-surface-variant">{c.detail}</p>
            </div>
          ))}
        </div>
      </Card>

      {/* Main Unified Settings Card (Matches General tab layout) */}
      <Card noPadding>
        <div className="divide-y divide-outline-variant">
          {/* SECTION 1: SSH PASSWORD AUTH & DAEMON HARDENING */}
          <form onSubmit={handleSubmitSsh}>
            <SettingsSection
              title="SSH Password & Authentication Policy"
              description="Like WHM SSH Password Authorization Tweak, enforced at top drop-in priority (00-manekpanel-security.conf) so cloud-init cannot re-enable passwords silently."
            >
              {/* Prominent WHM-style Password Auth Switch */}
              <div className="flex flex-wrap items-center justify-between gap-4 rounded border border-outline-variant bg-surface-container-lowest p-4">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-on-surface">SSH Password Authentication</span>
                    <Badge tone={passwordAuth ? 'warn' : 'success'}>
                      {passwordAuth ? 'Enabled (Password Allowed)' : 'Disabled (SSH Keys Only)'}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-on-surface-variant">
                    Controls both <span className="font-mono">PasswordAuthentication</span> and{' '}
                    <span className="font-mono">KbdInteractiveAuthentication</span>. Turning this OFF stops SSH password brute-force attacks completely.
                  </p>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={passwordAuth}
                  aria-label="SSH Password Authentication"
                  disabled={!canManage || (passwordAuth && keys.length === 0 && permitRoot !== 'no')}
                  onClick={() => {
                    const next = !passwordAuth
                    setPasswordAuth(next)
                    if (!next) {
                      setPubkeyAuth(true)
                      if (permitRoot === 'yes') {
                        setPermitRoot('prohibit-password')
                      }
                    }
                  }}
                  className={`relative inline-flex h-7 w-14 shrink-0 cursor-pointer items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                    passwordAuth
                      ? 'border-warning/60 bg-warning/25'
                      : 'border-success/60 bg-success/25'
                  }`}
                >
                  <span
                    className={`inline-block h-5 w-5 transform rounded-full transition-transform ${
                      passwordAuth ? 'translate-x-8 bg-warning' : 'translate-x-1 bg-success'
                    }`}
                  />
                </button>
              </div>

              {keys.length === 0 && passwordAuth && (
                <AlertBanner tone="warn" title="Anti-Lockout Guard Active">
                  Add or generate at least <strong>1 SSH Public Key</strong> in the section below before turning off Password Authentication.
                </AlertBanner>
              )}

              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Input
                  label="SSH Port"
                  type="number"
                  min={22}
                  max={65535}
                  required
                  disabled={!canManage}
                  value={sshPort}
                  onChange={(e) => setSshPort(e.target.value)}
                  hint="Syncs nftables & Fail2ban"
                  className="font-mono"
                />

                <Select
                  label="Root SSH Login"
                  disabled={!canManage}
                  value={permitRoot}
                  onChange={(e) => setPermitRoot(e.target.value as 'yes' | 'prohibit-password' | 'no')}
                >
                  <option value="prohibit-password">Key-Only (Recommended)</option>
                  <option value="no">Disable Root SSH</option>
                  <option value="yes" disabled={!passwordAuth}>
                    Allow Password &amp; Key
                  </option>
                </Select>

                <Input
                  label="Max Auth Tries"
                  type="number"
                  min={1}
                  max={10}
                  required
                  disabled={!canManage}
                  value={maxAuthTries}
                  onChange={(e) => setMaxAuthTries(e.target.value)}
                  hint="Rec: 3 tries / conn"
                  className="font-mono"
                />

                <Input
                  label="Login Grace Time (s)"
                  type="number"
                  min={15}
                  max={300}
                  required
                  disabled={!canManage}
                  value={graceSec}
                  onChange={(e) => setGraceSec(e.target.value)}
                  hint="Rec: 30s"
                  className="font-mono"
                />
              </div>

              <div className="grid gap-2.5 sm:grid-cols-3">
                <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs text-on-surface-variant">
                  <input
                    type="checkbox"
                    checked={pubkeyAuth}
                    disabled={!canManage || !passwordAuth}
                    onChange={(e) => setPubkeyAuth(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Public Key Auth</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs text-on-surface-variant">
                  <input
                    type="checkbox"
                    checked={!x11Forwarding}
                    disabled={!canManage}
                    onChange={(e) => setX11Forwarding(!e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Disable X11 Forwarding</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs text-on-surface-variant">
                  <input
                    type="checkbox"
                    checked={allowTcpFwd}
                    disabled={!canManage}
                    onChange={(e) => setAllowTcpFwd(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Allow TCP Forwarding</span>
                </label>
              </div>

              {host && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-on-surface-variant">
                  <Badge tone={host.managed_dropin_active ? 'success' : 'neutral'}>
                    {host.managed_dropin_active ? '00-manekpanel-security.conf Active' : 'Using System Default sshd_config'}
                  </Badge>
                  {host.socket_activated && (
                    <Badge tone="info">systemd ssh.socket handled automatically</Badge>
                  )}
                  {(host.overridden_dropins ?? []).length > 0 && (
                    <Badge tone="info">Overriding {(host.overridden_dropins ?? []).join(', ')}</Badge>
                  )}
                  <span>Panel SFTP (:2022) &amp; cPanel migration remain unaffected.</span>
                </div>
              )}

              {sshErr && <AlertBanner tone="danger">{sshErr}</AlertBanner>}
              {sshMsg && <AlertBanner tone="success">{sshMsg}</AlertBanner>}

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={!canManage}
                  onClick={fillRecommendedSSH}
                >
                  <Sparkles className="h-3.5 w-3.5" /> Fill Recommended Lockdown
                </Button>
                <Button type="submit" size="sm" disabled={!canManage || applySshMut.isPending}>
                  <Lock className="h-3.5 w-3.5" /> {applySshMut.isPending ? 'Validating & Applying...' : 'Apply SSH Policy'}
                </Button>
              </div>
            </SettingsSection>
          </form>

          {/* SECTION 2: AUTHORIZED SSH KEYS MANAGER */}
          <SettingsSection
            title="Authorized SSH Keys (Root)"
            description={`Manages ${host?.authorized_keys_path || '/root/.ssh/authorized_keys'} with strict 0700 / 0600 permissions, SHA-256 fingerprints, and Ed25519 key generation.`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={keys.length > 0 ? 'success' : 'warn'}>{keys.length} Installed</Badge>
                {host && (
                  <Badge tone={host.ssh_dir_perm_ok && host.auth_keys_perm_ok ? 'success' : 'warn'}>
                    {host.ssh_dir_perm_ok && host.auth_keys_perm_ok ? 'Permissions 0700/0600 OK' : 'Permissions Need Fix'}
                  </Badge>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={!canManage}
                  onClick={() => {
                    setAddKeyErr('')
                    setRawPubKey('')
                    setKeyComment('')
                    setAddKeyOpen(true)
                  }}
                >
                  <Plus className="h-3.5 w-3.5" /> Add Public Key
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={!canManage}
                  onClick={() => {
                    setGenErr('')
                    setGenResult(null)
                    setGenLabel('')
                    setGenKeyOpen(true)
                  }}
                >
                  <KeyRound className="h-3.5 w-3.5" /> Generate Keypair
                </Button>
              </div>
            </div>

            {keyErr && <AlertBanner tone="danger">{keyErr}</AlertBanner>}
            {keyMsg && <AlertBanner tone="success">{keyMsg}</AlertBanner>}

            {keys.length === 0 ? (
              <EmptyState
                icon={KeyRound}
                title="No SSH public keys authorized yet"
                description="Generate an Ed25519 keypair or paste an existing public key (.pub) to enable passwordless key-only SSH login."
              />
            ) : (
              <div className="divide-y divide-outline-variant rounded border border-outline-variant bg-surface-container-lowest">
                {keys.map((k) => {
                  const lastKeyLocked = keys.length <= 1 && livePasswordOff
                  return (
                    <div
                      key={k.fingerprint}
                      className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-3"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={k.weak ? 'danger' : 'info'}>
                            {k.key_type.replace('ssh-', '').toUpperCase()}
                            {k.bits > 0 ? ` ${k.bits}` : ''}
                          </Badge>
                          {k.weak && <Badge tone="danger">Weak Key</Badge>}
                          <span className="truncate text-xs font-semibold text-on-surface">
                            {k.comment || 'Unnamed Key'}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-on-surface-variant">
                          <span>{k.fingerprint}</span>
                          <CopyChip value={k.fingerprint} label="Fingerprint" />
                        </div>
                        <div className="truncate font-mono text-[11px] text-outline" title={k.public_key}>
                          {k.preview}
                        </div>
                      </div>

                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={!canManage || lastKeyLocked || revokeKeyMut.isPending}
                        title={
                          lastKeyLocked
                            ? 'Cannot delete the last SSH key while Password Authentication is OFF'
                            : 'Revoke SSH Key'
                        }
                        onClick={() => setRevokeTarget(k)}
                      >
                        <Trash2 className="h-4 w-4 text-on-error-container" />
                      </Button>
                    </div>
                  )
                })}
              </div>
            )}
          </SettingsSection>

          {/* SECTION 3: KERNEL NETWORK & OS HARDENING */}
          <SettingsSection
            title="Kernel Network & OS Hardening"
            description="Persisted cleanly via /etc/sysctl.d/99-manekpanel-hardening.conf and applied live without reboot."
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <input
                  type="checkbox"
                  checked={syncookies}
                  disabled={!canManage}
                  onChange={(e) => setSyncookies(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant text-primary"
                />
                <span>
                  <strong className="block text-on-surface">SYN Flood Protection</strong>
                  <span className="text-[11px] text-on-surface-variant">
                    Enables <code className="font-mono">tcp_syncookies = 1</code> to defend HTTP &amp; Mail ports against SYN floods.
                  </span>
                </span>
              </label>

              <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <input
                  type="checkbox"
                  checked={disableRedirects}
                  disabled={!canManage}
                  onChange={(e) => setDisableRedirects(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant text-primary"
                />
                <span>
                  <strong className="block text-on-surface">Block ICMP Redirects &amp; Source Routing</strong>
                  <span className="text-[11px] text-on-surface-variant">
                    Stops network route-hijacking &amp; MITM redirection on IPv4/IPv6.
                  </span>
                </span>
              </label>

              <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <input
                  type="checkbox"
                  checked={reversePathFilter}
                  disabled={!canManage}
                  onChange={(e) => setReversePathFilter(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant text-primary"
                />
                <span>
                  <strong className="block text-on-surface">Strict Anti-Spoofing (rp_filter)</strong>
                  <span className="text-[11px] text-on-surface-variant">
                    Drops packets with forged source IP addresses at kernel ingress.
                  </span>
                </span>
              </label>

              <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <input
                  type="checkbox"
                  checked={restrictKernelLogs}
                  disabled={!canManage}
                  onChange={(e) => setRestrictKernelLogs(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant text-primary"
                />
                <span>
                  <strong className="block text-on-surface">Hide Kernel Logs &amp; Pointers</strong>
                  <span className="text-[11px] text-on-surface-variant">
                    Sets <code className="font-mono">dmesg_restrict = 1</code> &amp; <code className="font-mono">kptr_restrict = 1</code> against local leaks.
                  </span>
                </span>
              </label>
            </div>

            {host && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-outline-variant bg-surface-container-lowest px-3.5 py-2.5 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2 font-medium text-on-surface">
                    <span>Automatic OS Security Updates (unattended-upgrades)</span>
                    <Badge tone={!host.unattended_upgrades_installed ? 'neutral' : autoUpgrades ? 'success' : 'warn'}>
                      {!host.unattended_upgrades_installed ? 'Not Installed' : autoUpgrades ? 'Enabled' : 'Disabled'}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-on-surface-variant">
                    Applies daily Ubuntu/Debian security patches automatically without manual apt runs.
                  </p>
                </div>
                {host.unattended_upgrades_installed && (
                  <input
                    type="checkbox"
                    aria-label="Enable unattended-upgrades"
                    checked={autoUpgrades}
                    disabled={!canManage}
                    onChange={(e) => setAutoUpgrades(e.target.checked)}
                    className="h-4 w-4 rounded border-outline-variant text-primary"
                  />
                )}
              </div>
            )}

            {sysErr && <AlertBanner tone="danger">{sysErr}</AlertBanner>}
            {sysMsg && <AlertBanner tone="success">{sysMsg}</AlertBanner>}

            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={!canManage}
                onClick={() => {
                  setSyncookies(true)
                  setDisableRedirects(true)
                  setReversePathFilter(true)
                  setRestrictKernelLogs(true)
                  if (host?.unattended_upgrades_installed) setAutoUpgrades(true)
                }}
              >
                <Sparkles className="h-3.5 w-3.5" /> Select All Recommended
              </Button>
              <Button
                type="button"
                size="sm"
                disabled={!canManage || applySysctlMut.isPending}
                onClick={() => applySysctlMut.mutate()}
              >
                <ShieldCheck className="h-3.5 w-3.5" /> {applySysctlMut.isPending ? 'Applying...' : 'Apply Kernel Hardening'}
              </Button>
            </div>
          </SettingsSection>

          {/* SECTION 4: PERIMETER, BRUTE-FORCE & ADMIN 2FA LINKS */}
          <SettingsSection
            title="Perimeter, Brute-Force & Admin 2FA"
            description="Quick posture overview linking directly to Panel 2FA, HTTP & Mail Fail2ban thresholds, and Network Firewall rules."
          >
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="flex flex-col justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-on-surface">Admin 2FA (TOTP)</span>
                    <Badge tone={data.panel.totp_enabled ? 'success' : 'danger'}>
                      {data.panel.totp_enabled ? 'Enabled' : 'Disabled'}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-on-surface-variant">
                    Protects panel login with authenticator app codes.
                  </p>
                </div>
                {onNavigate && (
                  <TabLink
                    tab="profile"
                    subTab="security"
                    onNavigate={onNavigate}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
                  >
                    Manage 2FA <ArrowUpRight className="h-3 w-3" />
                  </TabLink>
                )}
              </div>

              <div className="flex flex-col justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-on-surface">Brute-Force &amp; Fail2ban</span>
                    <Badge tone={host?.fail2ban_sshd_active ? 'success' : 'warn'}>
                      {host?.fail2ban_sshd_active ? `${host.fail2ban_sshd_banned} SSH banned` : 'Check Jails'}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-on-surface-variant">
                    HTTP: {data.panel.login_max_attempts} tries/{data.panel.login_window_minutes}m · Mail: {data.panel.fail2ban_maxretry} tries
                  </p>
                </div>
                {onNavigate && (
                  <TabLink
                    tab="firewall"
                    subTab="limits"
                    onNavigate={onNavigate}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
                  >
                    Configure Limits <ArrowUpRight className="h-3 w-3" />
                  </TabLink>
                )}
              </div>

              <div className="flex flex-col justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-on-surface">Network Firewall (nft)</span>
                    <Badge tone="info">{data.panel.firewall_rule_count} rules</Badge>
                  </div>
                  <p className="text-[11px] text-on-surface-variant">
                    SSH anti-lockout port: <span className="font-mono">:{host?.active_firewall_ssh_port ?? 22}</span>
                  </p>
                </div>
                {onNavigate && (
                  <TabLink
                    tab="firewall"
                    subTab="nft"
                    onNavigate={onNavigate}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
                  >
                    Firewall Rules <ArrowUpRight className="h-3 w-3" />
                  </TabLink>
                )}
              </div>
            </div>
          </SettingsSection>
        </div>
      </Card>

      {/* ADD PUBLIC KEY MODAL */}
      <Modal
        open={addKeyOpen}
        onClose={() => setAddKeyOpen(false)}
        title="Add SSH Public Key"
        subtitle="Installs one OpenSSH public key into /root/.ssh/authorized_keys"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            addKeyMut.mutate()
          }}
          className="space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-on-surface-variant">Paste your <code className="font-mono">.pub</code> key or load from file:</span>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container px-2.5 py-1 text-xs font-medium text-on-surface hover:border-primary/60 hover:text-primary">
              <Upload className="h-3.5 w-3.5" />
              <span>Choose .pub file</span>
              <input
                type="file"
                accept=".pub,.txt,text/plain"
                className="sr-only"
                onChange={async (e) => {
                  const file = e.target.files?.[0]
                  if (!file) return
                  const txt = await file.text()
                  setRawPubKey(txt.trim())
                  if (!keyComment.trim()) {
                    setKeyComment(file.name.replace(/\.pub$/i, ''))
                  }
                  e.currentTarget.value = ''
                }}
              />
            </label>
          </div>

          <Textarea
            label="Public Key (.pub)"
            required
            rows={4}
            value={rawPubKey}
            onChange={(e) => setRawPubKey(e.target.value)}
            placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... rahul@laptop"
            className="font-mono text-xs"
          />

          {looksLikePrivateKey && (
            <AlertBanner tone="danger" title="Private Key Detected">
              Never paste your private key here! Only paste your public key (starts with{' '}
              <code className="font-mono">ssh-ed25519</code>, <code className="font-mono">ssh-rsa</code>, or{' '}
              <code className="font-mono">ecdsa-sha2-nistp256</code>).
            </AlertBanner>
          )}

          <Input
            label="Label / Comment (optional)"
            value={keyComment}
            onChange={(e) => setKeyComment(e.target.value)}
            placeholder="rahul-macbook"
          />

          {addKeyErr && <AlertBanner tone="danger">{addKeyErr}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setAddKeyOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={addKeyMut.isPending || looksLikePrivateKey || !rawPubKey.trim()}
            >
              <Plus className="h-3.5 w-3.5" /> {addKeyMut.isPending ? 'Installing...' : 'Install Public Key'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* GENERATE KEYPAIR MODAL */}
      <Modal
        open={genKeyOpen}
        onClose={() => {
          setGenKeyOpen(false)
          setGenResult(null)
        }}
        title={genResult ? 'Download Your New Private Key' : 'Generate Ed25519 SSH Keypair'}
        subtitle={
          genResult
            ? 'Save this private key now — ManekPanel does not store private keys on the server'
            : 'Creates a modern 256-bit Ed25519 keypair and authorizes the public key immediately'
        }
        maxWidth="max-w-xl"
      >
        {!genResult ? (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              genKeyMut.mutate()
            }}
            className="space-y-4"
          >
            <Input
              label="Key Label / Device Name"
              value={genLabel}
              onChange={(e) => setGenLabel(e.target.value)}
              placeholder="rahul-office-pc"
              hint="Embedded in the key comment and .pem download filename"
            />
            {genErr && <AlertBanner tone="danger">{genErr}</AlertBanner>}
            <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
              <Button type="button" variant="secondary" size="sm" onClick={() => setGenKeyOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={genKeyMut.isPending}>
                <KeyRound className="h-3.5 w-3.5" /> {genKeyMut.isPending ? 'Generating...' : 'Generate & Authorize'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            <AlertBanner tone="warn" title="One-Time Private Key Display">
              Download or copy this private key now. Once you close this window, it cannot be recovered (only the public half stays on the server).
            </AlertBanner>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-on-surface-variant">SSH Login Command</span>
                <CopyChip value={genResult.ssh_command} label="Copy Command" />
              </div>
              <pre className="overflow-x-auto rounded border border-outline-variant bg-surface-container-lowest p-2.5 font-mono text-xs text-primary">
                {genResult.ssh_command}
              </pre>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-on-surface-variant">
                  OpenSSH Private Key ({genResult.key.fingerprint})
                </span>
                <CopyChip value={genResult.private_key_pem} label="Copy Key" />
              </div>
              <pre className="max-h-52 overflow-auto rounded border border-outline-variant bg-surface-container-lowest p-3 font-mono text-[11px] text-on-surface">
                {genResult.private_key_pem}
              </pre>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-outline-variant pt-4">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => downloadPrivateKey(genResult.private_key_pem, genResult.key.comment || 'manekpanel-ssh')}
              >
                <Download className="h-3.5 w-3.5" /> Download .pem Key File
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setGenKeyOpen(false)
                  setGenResult(null)
                }}
              >
                Done
              </Button>
            </div>
          </div>
        )}
      </Modal>

      {/* CONFIRM CRITICAL SSH LOCKDOWN / PORT CHANGE */}
      <ConfirmDialog
        open={sshConfirmOpen}
        onClose={() => setSshConfirmOpen(false)}
        onConfirm={() => applySshMut.mutate()}
        title="Apply Critical SSH Policy Change?"
        description={`Applying: Port ${sshPort} · Password Auth ${passwordAuth ? 'ON' : 'OFF (Keys Only)'} · Root Login "${permitRoot}" (${keys.length} authorized key(s) on server). Keep your current SSH terminal or VPS console open until you verify login in a new terminal. The panel's Server Console also remains available as backup.`}
        confirmLabel="Apply SSH Policy"
        pendingLabel="Applying SSH Policy..."
        tone="primary"
        isPending={applySshMut.isPending}
      />

      {/* CONFIRM REVOKE SSH KEY */}
      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => revokeTarget && revokeKeyMut.mutate(revokeTarget.fingerprint)}
        title="Revoke Authorized SSH Key?"
        description={`Removes ${revokeTarget?.comment || 'this key'} (${revokeTarget?.fingerprint ?? ''}) from /root/.ssh/authorized_keys. Existing open SSH sessions stay connected, but new logins with this key will be rejected immediately.`}
        confirmLabel="Revoke Key"
        pendingLabel="Revoking..."
        isPending={revokeKeyMut.isPending}
      />
    </div>
  )
}
