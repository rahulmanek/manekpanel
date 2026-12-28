import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Bell,
  CheckCircle2,
  Clock,
  Globe,
  KeyRound,
  Laptop,
  Lock,
  Mail,
  Monitor,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
  UserCheck,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { buildTimezoneOptions } from '@/lib/time'
import { usePagination } from '@/lib/usePagination'
import { NavTab, getAllowedNavItems } from '@/navigation'
import { toSearchTargetId, useViewSubTab } from '@/search'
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
  PageHeader,
  PageTabs,
  Pagination,
  PasswordInput,
  type QRMatrix,
  Select,
  SkeletonRows,
  TabLink,
  TotpQrSvg,
  buttonClasses,
} from '@/components/ui'

type ProfileSubTab = 'identity' | 'security' | 'sessions' | 'activity'

function initialsFrom(displayName: string, email: string): string {
  const src = (displayName || email || 'OP').trim()
  const parts = src.split(/[\s@._-]+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase()
  }
  return src.slice(0, 2).toUpperCase()
}

function formatDateTime(iso: string | undefined | null, tz: string): string {
  if (!iso) return 'Never'
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: tz || 'UTC',
    }).format(new Date(iso))
  } catch {
    return new Date(iso).toLocaleString()
  }
}

function formatRelativeAge(iso: string | undefined | null): string {
  if (!iso) return 'Initial setup'
  const diffMs = Date.now() - new Date(iso).getTime()
  const mins = Math.max(0, Math.floor(diffMs / 60000))
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  return `${days}d ago`
}

function formatQuotaBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return 'Unlimited'
  const gb = bytes / (1024 * 1024 * 1024)
  return gb >= 1 ? `${gb.toFixed(1)} GB` : `${Math.round(bytes / (1024 * 1024))} MB`
}

function evaluatePasswordStrength(pw: string): {
  score: number
  label: string
  tone: 'danger' | 'warn' | 'info' | 'success'
  byteLen: number
  byteOK: boolean
} {
  const byteLen = new TextEncoder().encode(pw).length
  const byteOK = byteLen >= 8 && byteLen <= 72
  if (!pw) return { score: 0, label: 'Enter password', tone: 'danger', byteLen, byteOK: false }
  let score = 0
  if (byteLen >= 8) score++
  if (byteLen >= 14) score++
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++
  if (/\d/.test(pw)) score++
  if (/[^a-zA-Z0-9]/.test(pw)) score++
  if (byteLen > 72) return { score: 1, label: 'Exceeds 72-byte bcrypt limit', tone: 'danger', byteLen, byteOK: false }
  if (score <= 2) return { score: 1, label: 'Weak', tone: 'danger', byteLen, byteOK }
  if (score === 3) return { score: 2, label: 'Fair', tone: 'warn', byteLen, byteOK }
  if (score === 4) return { score: 3, label: 'Strong', tone: 'info', byteLen, byteOK }
  return { score: 4, label: 'Very Strong', tone: 'success', byteLen, byteOK }
}

function generateStrongPassword(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_'
  const arr = new Uint32Array(20)
  crypto.getRandomValues(arr)
  return Array.from(arr, (n) => chars[n % chars.length]).join('')
}

function ToggleRow({
  label,
  description,
  checked,
  disabled,
  onChange,
}: {
  label: string
  description: string
  checked: boolean
  disabled?: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <label
      data-search-target={toSearchTargetId(label)}
      className={`flex items-start justify-between gap-4 rounded border border-outline-variant bg-surface-container-lowest px-3.5 py-2.5 ${disabled ? 'opacity-60' : 'cursor-pointer hover:border-primary/40'}`}
    >
      <div className="min-w-0">
        <div className="text-xs font-medium text-on-surface">{label}</div>
        <div className="mt-0.5 text-[11px] text-on-surface-variant">{description}</div>
      </div>
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-1 h-4 w-4 shrink-0 accent-primary"
      />
    </label>
  )
}

export function ProfileView({ onNavigate }: { onNavigate: (tab: NavTab) => void }) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<ProfileSubTab>('profile', 'identity')

  // Identity & Preferences form state
  const [email, setEmail] = useState('')
  const [emailConfirmPassword, setEmailConfirmPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [company, setCompany] = useState('')
  const [jobTitle, setJobTitle] = useState('')
  const [recoveryEmail, setRecoveryEmail] = useState('')
  const [timezone, setTimezone] = useState('UTC')
  const [landingTab, setLandingTab] = useState('overview')
  const [uiDensity, setUiDensity] = useState<'comfortable' | 'compact'>('comfortable')
  const [notifySec, setNotifySec] = useState(true)
  const [notifyLoginFail, setNotifyLoginFail] = useState(true)
  const [notifyQuarantine, setNotifyQuarantine] = useState(false)
  const [notifyBackup, setNotifyBackup] = useState(true)
  const [notifyCert, setNotifyCert] = useState(true)
  const [profileMsg, setProfileMsg] = useState('')
  const [profileErr, setProfileErr] = useState('')

  // Password rotation state
  const [curPw, setCurPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [revokeOthersOnPw, setRevokeOthersOnPw] = useState(true)
  const [pwMsg, setPwMsg] = useState('')
  const [pwErr, setPwErr] = useState('')

  // TOTP 2FA setup & disable state
  const [totpSecret, setTotpSecret] = useState('')
  const [totpUri, setTotpUri] = useState('')
  const [totpQr, setTotpQr] = useState<QRMatrix | undefined>(undefined)
  const [totpEnablePw, setTotpEnablePw] = useState('')
  const [totpCurCode, setTotpCurCode] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [totpMsg, setTotpMsg] = useState('')
  const [totpErr, setTotpErr] = useState('')
  const [disableModalOpen, setDisableModalOpen] = useState(false)
  const [disablePw, setDisablePw] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [disableErr, setDisableErr] = useState('')

  // Session revocation state
  const [revokeTarget, setRevokeTarget] = useState<{ id: string; label: string; isCurrent: boolean } | null>(null)
  const [revokeAllConfirmOpen, setRevokeAllConfirmOpen] = useState(false)
  const [sessMsg, setSessMsg] = useState('')
  const [sessErr, setSessErr] = useState('')

  const profileQ = useQuery({
    queryKey: ['profile'],
    queryFn: async () => unwrap(await api.GET('/api/v1/profile')),
  })

  const sessionsQ = useQuery({
    queryKey: ['profile-sessions'],
    queryFn: async () => unwrap(await api.GET('/api/v1/profile/sessions')),
    enabled: subTab === 'sessions' || subTab === 'security',
  })

  const actPg = usePagination(25)

  const activityQ = useQuery({
    queryKey: ['profile-activity', actPg.pageSize, actPg.offset],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/profile/activity', {
          params: { query: { limit: actPg.pageSize, offset: actPg.offset } },
        }),
      ),
    enabled: subTab === 'activity',
    placeholderData: keepPreviousData,
  })

  const activityRows = activityQ.data?.items ?? []
  const activityTotal = activityQ.data?.total ?? activityRows.length
  useEffect(() => {
    if (activityQ.data) actPg.clampToTotal(activityTotal)
  }, [activityQ.data, activityTotal, actPg.clampToTotal])

  const p = profileQ.data
  useEffect(() => {
    if (!p) return
    setEmail(p.email ?? '')
    setDisplayName(p.display_name ?? '')
    setCompany(p.company ?? '')
    setJobTitle(p.job_title ?? '')
    setRecoveryEmail(p.recovery_email ?? '')
    setTimezone(p.timezone || 'UTC')
    setLandingTab(p.default_landing_tab || 'overview')
    setUiDensity(p.ui_density === 'compact' ? 'compact' : 'comfortable')
    setNotifySec(p.notify_security_alerts)
    setNotifyLoginFail(p.notify_failed_logins)
    setNotifyQuarantine(p.notify_quarantine_digest)
    setNotifyBackup(p.notify_backup_reports)
    setNotifyCert(p.notify_cert_expiry)
  }, [p])

  const isReadOnly = (p?.role ?? '').toLowerCase() === 'readonly'
  const isAdmin = p?.role === 'owner' || p?.role === 'admin'
  const emailChanged = Boolean(p && email.trim().toLowerCase() !== (p.email ?? '').toLowerCase())

  const landingOptions = useMemo(() => {
    const items = getAllowedNavItems(p?.role).filter((i) => i.id !== 'webmail')
    return items.length > 0 ? items : []
  }, [p?.role])

  const tzOptions = useMemo(() => {
    let browserTz: string | undefined
    try {
      browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone
    } catch {
      browserTz = undefined
    }
    const base = buildTimezoneOptions(browserTz)
    return timezone && !base.includes(timezone) ? [...base, timezone] : base
  }, [timezone])

  const saveProfileMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT('/api/v1/profile', {
          body: {
            email: email.trim(),
            current_password: emailChanged ? emailConfirmPassword : undefined,
            display_name: displayName.trim(),
            company: company.trim(),
            job_title: jobTitle.trim(),
            recovery_email: recoveryEmail.trim(),
            timezone,
            default_landing_tab: landingTab,
            ui_density: uiDensity,
            notify_security_alerts: notifySec,
            notify_failed_logins: notifyLoginFail,
            notify_quarantine_digest: notifyQuarantine,
            notify_backup_reports: notifyBackup,
            notify_cert_expiry: notifyCert,
          },
        }),
      ),
    onSuccess: () => {
      setProfileErr('')
      setEmailConfirmPassword('')
      setProfileMsg('Profile and preferences saved.')
      void qc.invalidateQueries({ queryKey: ['profile'] })
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
    },
    onError: (e) => {
      setProfileMsg('')
      setProfileErr((e as Error).message)
    },
  })

  const pwStrength = useMemo(() => evaluatePasswordStrength(newPw), [newPw])
  const pwMismatch = confirmPw.length > 0 && confirmPw !== newPw

  const changePwMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/profile/password', {
          body: {
            current_password: curPw,
            new_password: newPw,
            revoke_other_sessions: revokeOthersOnPw,
          },
        }),
      ),
    onSuccess: (res) => {
      setPwErr('')
      setCurPw('')
      setNewPw('')
      setConfirmPw('')
      setPwMsg(
        res.revoked_other_devices
          ? 'Password updated and all other sessions signed out.'
          : 'Password updated.',
      )
      void qc.invalidateQueries({ queryKey: ['profile'] })
      void qc.invalidateQueries({ queryKey: ['profile-sessions'] })
    },
    onError: (e) => {
      setPwMsg('')
      setPwErr((e as Error).message)
    },
  })

  const setupTotpMut = useMutation({
    mutationFn: async () => unwrap(await api.POST('/api/v1/auth/totp/setup')),
    onSuccess: (d) => {
      setTotpErr('')
      setTotpMsg('')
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
            password: totpEnablePw,
            code: totpCode,
            current_totp_code: p?.totp_enabled ? totpCurCode : undefined,
          },
        }),
      ),
    onSuccess: () => {
      setTotpErr('')
      setTotpMsg('2FA authenticator enabled and synced to your login.')
      setTotpSecret('')
      setTotpUri('')
      setTotpQr(undefined)
      setTotpEnablePw('')
      setTotpCurCode('')
      setTotpCode('')
      void qc.invalidateQueries({ queryKey: ['profile'] })
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
    },
    onError: (e) => setTotpErr((e as Error).message),
  })

  const disableTotpMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/auth/totp/disable', {
          body: { password: disablePw, code: disableCode },
        }),
      ),
    onSuccess: () => {
      setDisableErr('')
      setDisablePw('')
      setDisableCode('')
      setDisableModalOpen(false)
      setTotpMsg('Two-factor authentication has been disabled for your account.')
      void qc.invalidateQueries({ queryKey: ['profile'] })
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
    },
    onError: (e) => setDisableErr((e as Error).message),
  })

  const revokeSessMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/profile/sessions/{id}', { params: { path: { id } } })),
    onSuccess: (res) => {
      setSessErr('')
      setRevokeTarget(null)
      if (res.was_current) {
        void qc.invalidateQueries({ queryKey: ['auth-status'] })
        return
      }
      setSessMsg('Session signed out.')
      void qc.invalidateQueries({ queryKey: ['profile-sessions'] })
      void qc.invalidateQueries({ queryKey: ['profile'] })
    },
    onError: (e) => setSessErr((e as Error).message),
  })

  const revokeOthersMut = useMutation({
    mutationFn: async () => unwrap(await api.POST('/api/v1/profile/sessions/revoke-others')),
    onSuccess: () => {
      setSessErr('')
      setRevokeAllConfirmOpen(false)
      setSessMsg('All other active sessions were signed out.')
      void qc.invalidateQueries({ queryKey: ['profile-sessions'] })
      void qc.invalidateQueries({ queryKey: ['profile'] })
    },
    onError: (e) => setSessErr((e as Error).message),
  })

  if (profileQ.isLoading) {
    return (
      <div className="mx-auto max-w-6xl space-y-5 p-6">
        <SkeletonRows count={5} />
      </div>
    )
  }

  if (profileQ.error || !p) {
    return (
      <div className="mx-auto max-w-6xl p-6">
        <AlertBanner tone="danger" title="Failed to load profile">
          {(profileQ.error as Error)?.message ?? 'Unable to load profile'}
        </AlertBanner>
      </div>
    )
  }

  const activeTz = p.timezone || 'UTC'
  const sessions = sessionsQ.data?.items ?? []
  const roleTone = p.role === 'owner' ? 'primary' : p.role === 'admin' ? 'info' : 'neutral'

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Profile & Security"
        subtitle="Manage your account details, preferences, 2FA security, and active device sessions"
        tabs={
          <PageTabs<ProfileSubTab>
            value={subTab}
            onChange={setSubTab}
            tabs={[
              { id: 'identity', label: 'Identity & Preferences' },
              { id: 'security', label: 'Security & 2FA' },
              { id: 'sessions', label: `Sessions (${p.active_sessions_count})` },
              { id: 'activity', label: 'Activity & Mail Access' },
            ]}
          />
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void profileQ.refetch()
              void sessionsQ.refetch()
              void activityQ.refetch()
            }}
            disabled={profileQ.isFetching}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${profileQ.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </Button>
        }
      />

      {/* Profile Summary Header */}
      <div className="rounded border border-outline-variant bg-surface-container-low p-4 sm:p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-4">
            <div className="flex h-13 w-13 shrink-0 items-center justify-center rounded border border-primary/40 bg-primary-container font-mono text-base font-bold tracking-wider text-primary">
              {initialsFrom(p.display_name, p.email)}
            </div>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-on-surface">
                  {p.display_name || p.email.split('@')[0]}
                </h2>
                <Badge tone={roleTone}>{p.role.toUpperCase()}</Badge>
                {p.tenant && <Badge tone="neutral">{p.tenant.name}</Badge>}
                {isReadOnly && <Badge tone="warn">Read-Only Account</Badge>}
              </div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-on-surface-variant">
                <span>{p.email}</span>
                <CopyChip value={p.email} label="Email" />
                {(p.job_title || p.company) && (
                  <span className="text-outline">
                    · {[p.job_title, p.company].filter(Boolean).join(' @ ')}
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Security Summary Cards */}
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <button
              type="button"
              onClick={() => setSubTab('security')}
              className="rounded border border-outline-variant bg-surface-container px-3 py-2 text-left transition hover:border-primary/50"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                <span>2FA Security</span>
                {p.totp_enabled ? (
                  <ShieldCheck className="h-3.5 w-3.5 text-success" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5 text-warning" />
                )}
              </div>
              <div className={`mt-1 font-mono text-xs font-semibold ${p.totp_enabled ? 'text-success' : 'text-warning'}`}>
                {p.totp_enabled ? 'TOTP Active' : 'Not Enabled'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSubTab('sessions')}
              className="rounded border border-outline-variant bg-surface-container px-3 py-2 text-left transition hover:border-primary/50"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                <span>Sessions</span>
                <Laptop className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-xs font-semibold text-on-surface">
                {p.active_sessions_count} Active
              </div>
            </button>

            <div className="rounded border border-outline-variant bg-surface-container px-3 py-2">
              <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                <span>Current IP</span>
                <Globe className="h-3.5 w-3.5 text-info" />
              </div>
              <div className="mt-1 truncate font-mono text-xs font-semibold text-on-surface">
                {p.current_ip || 'Local'}
              </div>
            </div>

            <button
              type="button"
              onClick={() => setSubTab('security')}
              className="rounded border border-outline-variant bg-surface-container px-3 py-2 text-left transition hover:border-primary/50"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                <span>Password</span>
                <KeyRound className="h-3.5 w-3.5 text-on-surface-variant" />
              </div>
              <div className="mt-1 font-mono text-xs font-semibold text-on-surface">
                {formatRelativeAge(p.password_changed_at)}
              </div>
            </button>
          </div>
        </div>
      </div>

      {isReadOnly && (
        <AlertBanner tone="info" title="Read-Only Account">
          You can view your profile, active sessions, mail client settings, and activity log. Editing your profile, password, or 2FA requires an Owner, Admin, or Tenant account.
        </AlertBanner>
      )}

      {/* TAB 1: Profile & Preferences */}
      {subTab === 'identity' && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-5 lg:col-span-8">
            {profileErr && <AlertBanner tone="danger">{profileErr}</AlertBanner>}
            {profileMsg && <AlertBanner tone="success">{profileMsg}</AlertBanner>}

            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveProfileMut.mutate()
              }}
              className="space-y-5"
            >
              <Card
                title="Account Identity & Contact Info"
                subtitle="Shown in activity logs and used for security and recovery alerts"
              >
                <div className="space-y-4">
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Input
                      label="Display Name"
                      value={displayName}
                      disabled={isReadOnly}
                      onChange={(e) => setDisplayName(e.target.value)}
                    />
                    <Input
                      label="Login Email"
                      type="email"
                      required
                      disabled={isReadOnly}
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@domain.com"
                      className="font-mono"
                    />
                  </div>

                  {emailChanged && !isReadOnly && (
                    <div className="rounded border border-warning/50 bg-warning-container p-3.5 space-y-2">
                      <div className="text-xs font-semibold text-on-warning-container">
                        Confirm Password to Change Login Email
                      </div>
                      <p className="text-[11px] text-on-warning-container/90">
                        Changing your primary sign-in email requires verifying your current account password.
                      </p>
                      <PasswordInput
                        label="Current Account Password"
                        value={emailConfirmPassword}
                        onChange={(e) => setEmailConfirmPassword(e.target.value)}
                        placeholder="Enter current password"
                        required
                      />
                    </div>
                  )}

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Input
                      label="Recovery / Alert Email (Optional)"
                      type="email"
                      disabled={isReadOnly}
                      value={recoveryEmail}
                      onChange={(e) => setRecoveryEmail(e.target.value)}
                      placeholder="alerts@external-domain.com"
                      hint="Secondary email address for lockout recovery & security notices"
                      className="font-mono"
                    />
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-on-surface-variant">Timezone</span>
                        {!isReadOnly && (
                          <button
                            type="button"
                            onClick={() => {
                              const detected = Intl.DateTimeFormat().resolvedOptions().timeZone
                              if (detected) setTimezone(detected)
                            }}
                            className="text-[11px] font-medium text-primary hover:underline"
                          >
                            Detect browser TZ
                          </button>
                        )}
                      </div>
                      <Select
                        disabled={isReadOnly}
                        value={timezone}
                        onChange={(e) => setTimezone(e.target.value)}
                        className="font-mono"
                      >
                        {tzOptions.map((tz) => (
                          <option key={tz} value={tz}>
                            {tz}
                          </option>
                        ))}
                      </Select>
                    </div>
                  </div>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Input
                      label="Company / Organization"
                      disabled={isReadOnly}
                      value={company}
                      onChange={(e) => setCompany(e.target.value)}
                      placeholder="Organization Name"
                    />
                    <Input
                      label="Role / Job Title"
                      disabled={isReadOnly}
                      value={jobTitle}
                      onChange={(e) => setJobTitle(e.target.value)}
                      placeholder="Principal Systems Administrator"
                    />
                  </div>
                </div>
              </Card>

              <Card
                title="Preferences & Notifications"
                subtitle="Set your default landing screen, table density, and email alert preferences"
              >
                <div className="space-y-4">
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Select
                      label="Default Landing Screen after Sign-In"
                      disabled={isReadOnly}
                      value={landingTab}
                      onChange={(e) => setLandingTab(e.target.value)}
                    >
                      {landingOptions.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.label}
                        </option>
                      ))}
                    </Select>

                    <div className="space-y-1.5">
                      <span className="block text-xs font-medium text-on-surface-variant">Interface Density</span>
                      <div className="grid grid-cols-2 gap-2">
                        {(
                          [
                            ['comfortable', 'Comfortable', 'Balanced spacing'],
                            ['compact', 'Compact', 'Dense telemetry rows'],
                          ] as const
                        ).map(([val, title, desc]) => {
                          const active = uiDensity === val
                          return (
                            <button
                              key={val}
                              type="button"
                              disabled={isReadOnly}
                              onClick={() => setUiDensity(val)}
                              className={`rounded border px-3 py-1.5 text-left transition ${
                                active
                                  ? 'border-primary bg-primary-container text-on-primary-container'
                                  : 'border-outline-variant bg-surface-container-lowest text-on-surface-variant hover:border-primary/40'
                              }`}
                            >
                              <div className="text-xs font-semibold">{title}</div>
                              <div className="text-[10px] opacity-80">{desc}</div>
                            </button>
                          )
                        })}
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2 pt-1">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-on-surface-variant">
                      <Bell className="h-3.5 w-3.5 text-primary" /> Notification Preferences
                    </div>
                    <div className="grid gap-2.5 sm:grid-cols-2">
                      <ToggleRow
                        label="Critical Security Alerts"
                        description="2FA modifications, password resets, and SSH/API boundary alerts"
                        checked={notifySec}
                        disabled={isReadOnly}
                        onChange={setNotifySec}
                      />
                      <ToggleRow
                        label="Failed Login Lockout Warnings"
                        description="Alerts when brute-force thresholds trigger Fail2ban or HTTP blocks"
                        checked={notifyLoginFail}
                        disabled={isReadOnly}
                        onChange={setNotifyLoginFail}
                      />
                      <ToggleRow
                        label="Quarantine Hold Digest"
                        description="Summary of inbound or outbound messages awaiting manual approval"
                        checked={notifyQuarantine}
                        disabled={isReadOnly}
                        onChange={setNotifyQuarantine}
                      />
                      <ToggleRow
                        label="SSL Certificate Expiry Notices"
                        description="Proactive alerts when Let's Encrypt auto-renewal requires attention"
                        checked={notifyCert}
                        disabled={isReadOnly}
                        onChange={setNotifyCert}
                      />
                      {isAdmin && (
                        <ToggleRow
                          label="Scheduled Restic Backup Reports"
                          description="Daily snapshot completion and storage health notifications"
                          checked={notifyBackup}
                          disabled={isReadOnly}
                          onChange={setNotifyBackup}
                        />
                      )}
                    </div>
                  </div>

                  {!isReadOnly && (
                    <div className="flex justify-end border-t border-outline-variant pt-3">
                      <Button type="submit" disabled={saveProfileMut.isPending}>
                        <UserCheck className="h-4 w-4" />
                        {saveProfileMut.isPending ? 'Saving Changes...' : 'Save Profile & Preferences'}
                      </Button>
                    </div>
                  )}
                </div>
              </Card>
            </form>
          </div>

          {/* Right Column: Tenant Allocation & Account Metadata */}
          <div className="space-y-5 lg:col-span-4">
            <Card title="Account Scope & Quotas" subtitle="Live resource footprint in this tenant">
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Account Role</span>
                  <Badge tone={roleTone}>{p.role}</Badge>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Workspace</span>
                  <span className="font-mono font-medium text-on-surface">{p.tenant?.name ?? 'Default'}</span>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Domains Used</span>
                  <span className="font-mono text-on-surface">
                    {p.tenant?.domains_used ?? 0} / {p.tenant?.max_domains ? p.tenant.max_domains : 'Unlimited'}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Mailboxes Used</span>
                  <span className="font-mono text-on-surface">
                    {p.tenant?.mailboxes_used ?? 0} / {p.tenant?.max_mailboxes ? p.tenant.max_mailboxes : 'Unlimited'}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Websites</span>
                  <span className="font-mono text-on-surface">{p.tenant?.websites_used ?? 0}</span>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Databases</span>
                  <span className="font-mono text-on-surface">
                    {p.tenant?.databases_used ?? 0} / {p.tenant?.max_databases ? p.tenant.max_databases : 'Unlimited'}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-outline-variant pb-2">
                  <span className="text-on-surface-variant">Storage Allocation</span>
                  <span className="font-mono text-on-surface">{formatQuotaBytes(p.tenant?.quota_bytes ?? 0)}</span>
                </div>
                <div className="flex items-center justify-between pt-1">
                  <span className="text-on-surface-variant">Member Since</span>
                  <span className="font-mono text-[11px] text-on-surface-variant">{formatDateTime(p.created_at, activeTz)}</span>
                </div>
              </div>
            </Card>

            <Card title="Quick Links" subtitle="Go to security and session tools">
              <div className="space-y-2">
                <Button variant="secondary" size="sm" className="w-full justify-between" onClick={() => setSubTab('security')}>
                  <span className="inline-flex items-center gap-2"><Lock className="h-3.5 w-3.5 text-primary" /> Change Password &amp; 2FA</span>
                  <span className="font-mono text-[10px] text-on-surface-variant">Security</span>
                </Button>
                <Button variant="secondary" size="sm" className="w-full justify-between" onClick={() => setSubTab('sessions')}>
                  <span className="inline-flex items-center gap-2"><Laptop className="h-3.5 w-3.5 text-info" /> Review Active Devices</span>
                  <span className="font-mono text-[10px] text-on-surface-variant">{p.active_sessions_count}</span>
                </Button>
                {isAdmin && (
                  <TabLink
                    tab="settings"
                    onNavigate={onNavigate}
                    className={buttonClasses('secondary', 'sm', 'w-full justify-between')}
                  >
                    <span className="inline-flex items-center gap-2"><Shield className="h-3.5 w-3.5 text-warning" /> Server &amp; Fail2ban Limits</span>
                    <span className="font-mono text-[10px] text-on-surface-variant">Admin</span>
                  </TabLink>
                )}
              </div>
            </Card>
          </div>
        </div>
      )}

      {/* TAB 2: Password Change & TOTP 2FA */}
      {subTab === 'security' && (
        <div className="grid gap-5 lg:grid-cols-2">
          {/* Card 1: Change Password */}
          <Card
            title="Change Password"
            subtitle="Strong password required (8–72 characters). Confirms your current password before updating."
            action={
              p.password_changed_at ? (
                <Badge tone="success">Changed {formatRelativeAge(p.password_changed_at)}</Badge>
              ) : (
                <Badge tone="warn">Initial Password</Badge>
              )
            }
          >
            <form
              onSubmit={(e) => {
                e.preventDefault()
                changePwMut.mutate()
              }}
              className="space-y-4"
            >
              {pwErr && <AlertBanner tone="danger">{pwErr}</AlertBanner>}
              {pwMsg && <AlertBanner tone="success">{pwMsg}</AlertBanner>}

              <PasswordInput
                label="Current Password"
                required
                disabled={isReadOnly}
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                placeholder="Enter current password"
              />

              <div className="space-y-2">
                <PasswordInput
                  label="New Password (8–72 characters)"
                  required
                  disabled={isReadOnly}
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                  onGenerate={() => {
                    const gen = generateStrongPassword()
                    setNewPw(gen)
                    setConfirmPw(gen)
                  }}
                  placeholder="Minimum 8 characters"
                />
                {newPw.length > 0 && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="text-on-surface-variant">
                        Strength: <strong className="text-on-surface">{pwStrength.label}</strong>
                      </span>
                      <span className={pwStrength.byteLen > 72 ? 'text-error' : 'text-on-surface-variant'}>
                        {pwStrength.byteLen}/72 bytes
                      </span>
                    </div>
                    <div className="grid grid-cols-4 gap-1">
                      {[1, 2, 3, 4].map((step) => (
                        <div
                          key={step}
                          className={`h-1 rounded-full ${
                            pwStrength.score >= step
                              ? pwStrength.tone === 'danger'
                                ? 'bg-error'
                                : pwStrength.tone === 'warn'
                                  ? 'bg-warning'
                                  : pwStrength.tone === 'info'
                                    ? 'bg-info'
                                    : 'bg-success'
                              : 'bg-surface-container-highest'
                          }`}
                        />
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <PasswordInput
                label="Confirm New Password"
                required
                disabled={isReadOnly}
                value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                placeholder="Re-enter new password"
              />
              {pwMismatch && <AlertBanner tone="danger">New passwords do not match.</AlertBanner>}

              <ToggleRow
                label="Sign out all other active devices"
                description="Immediately invalidates every other session cookie while keeping this browser logged in"
                checked={revokeOthersOnPw}
                disabled={isReadOnly}
                onChange={setRevokeOthersOnPw}
              />

              <div className="flex justify-end pt-1">
                <Button
                  type="submit"
                  disabled={
                    isReadOnly ||
                    changePwMut.isPending ||
                    !curPw ||
                    !pwStrength.byteOK ||
                    newPw !== confirmPw
                  }
                >
                  <KeyRound className="h-4 w-4" />
                  {changePwMut.isPending ? 'Updating Password...' : 'Update Password'}
                </Button>
              </div>
            </form>
          </Card>

          {/* Card 2: Two-Factor Authentication with QR SVG */}
          <Card
            title="Two-Factor Authentication (TOTP 2FA)"
            subtitle="Protect your sign-in with 6-digit codes from Google Authenticator, 1Password, or Apple Passwords."
            action={
              <Badge tone={p.totp_enabled ? 'success' : 'warn'}>
                {p.totp_enabled ? '2FA Enabled' : '2FA Not Set'}
              </Badge>
            }
          >
            <div className="space-y-4">
              {totpErr && <AlertBanner tone="danger">{totpErr}</AlertBanner>}
              {totpMsg && <AlertBanner tone="success">{totpMsg}</AlertBanner>}

              {!totpSecret ? (
                <div className="space-y-4">
                  <div className="rounded border border-outline-variant bg-surface-container-lowest p-4 text-xs space-y-2">
                    <div className="flex items-center gap-2 font-semibold text-on-surface">
                      {p.totp_enabled ? (
                        <>
                          <CheckCircle2 className="h-4 w-4 text-success" /> Authenticator app is active on this account
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-4 w-4 text-warning" /> Protect this login with an authenticator app
                        </>
                      )}
                    </div>
                    <p className="text-on-surface-variant leading-relaxed">
                      {p.totp_enabled
                        ? 'Each 30-second verification code can only be used once. Resetting your 2FA secret requires both your current password and current 2FA code.'
                        : 'Generates an encrypted secret and scannable QR code directly on this server.'}
                    </p>
                  </div>

                  {!isReadOnly && (
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant={p.totp_enabled ? 'secondary' : 'primary'}
                        size="sm"
                        onClick={() => setupTotpMut.mutate()}
                        disabled={setupTotpMut.isPending}
                      >
                        <Shield className="h-3.5 w-3.5" />
                        {p.totp_enabled ? 'Reset / Reconfigure 2FA' : 'Set Up Authenticator 2FA'}
                      </Button>
                      {p.totp_enabled && (
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => {
                            setDisableErr('')
                            setDisablePw('')
                            setDisableCode('')
                            setDisableModalOpen(true)
                          }}
                        >
                          Disable 2FA
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    enableTotpMut.mutate()
                  }}
                  className="space-y-4 rounded border border-outline-variant bg-surface-container-lowest p-4"
                >
                  <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
                    <TotpQrSvg matrix={totpQr} label="Scan with authenticator app" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-on-surface">1. Scan QR or Copy Secret</span>
                        <CopyChip value={totpSecret} label="Copy Secret" />
                      </div>
                      <p className="break-all rounded border border-outline-variant bg-surface-container px-2.5 py-1.5 font-mono text-xs font-semibold text-primary">
                        {totpSecret}
                      </p>
                      {totpUri && (
                        <div className="flex items-center justify-between gap-2 pt-1">
                          <span className="truncate font-mono text-[10px] text-on-surface-variant">{totpUri}</span>
                          <CopyChip value={totpUri} label="URI" />
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="space-y-3 border-t border-outline-variant pt-3">
                    <PasswordInput
                      label="Current Account Password"
                      required
                      value={totpEnablePw}
                      onChange={(e) => setTotpEnablePw(e.target.value)}
                      placeholder="Confirm your account password"
                    />
                    {p.totp_enabled && (
                      <Input
                        label="Current 6-Digit 2FA Code"
                        required
                        inputMode="numeric"
                        maxLength={6}
                        value={totpCurCode}
                        onChange={(e) => setTotpCurCode(e.target.value)}
                        placeholder="Active authenticator code"
                        className="font-mono tracking-widest"
                      />
                    )}
                    <Input
                      label="New 6-Digit Verification Code"
                      required
                      inputMode="numeric"
                      maxLength={6}
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="000000"
                      className="font-mono tracking-widest"
                    />
                  </div>

                  <div className="flex justify-end gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setTotpSecret('')
                        setTotpUri('')
                        setTotpQr(undefined)
                        setTotpEnablePw('')
                        setTotpCurCode('')
                        setTotpCode('')
                        setTotpErr('')
                      }}
                    >
                      Cancel
                    </Button>
                    <Button type="submit" size="sm" disabled={enableTotpMut.isPending}>
                      {enableTotpMut.isPending ? 'Verifying...' : 'Verify & Activate 2FA'}
                    </Button>
                  </div>
                </form>
              )}
            </div>
          </Card>
        </div>
      )}

      {/* TAB 3: Active Sessions & Device Control */}
      {subTab === 'sessions' && (
        <div className="space-y-4">
          {sessErr && <AlertBanner tone="danger">{sessErr}</AlertBanner>}
          {sessMsg && <AlertBanner tone="success">{sessMsg}</AlertBanner>}

          <Card
            title="Active Browser & API Sessions"
            subtitle="Review signed-in devices on this account and revoke unfamiliar or old sessions"
            action={
              !isReadOnly &&
              sessions.length > 1 && (
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setRevokeAllConfirmOpen(true)}
                  disabled={revokeOthersMut.isPending}
                >
                  Sign Out Other Devices ({sessions.length - 1})
                </Button>
              )
            }
          >
            {sessionsQ.isLoading ? (
              <SkeletonRows count={3} />
            ) : sessions.length === 0 ? (
              <EmptyState
                icon={Laptop}
                title="No active sessions found"
                description="Sign in sessions will appear here with browser fingerprint, IP address, and expiry."
              />
            ) : (
              <div className="divide-y divide-outline-variant">
                {sessions.map((s) => {
                  const Icon = s.os === 'iOS' || s.os === 'Android' ? Smartphone : s.browser === 'API / CLI Client' ? Terminal : Monitor
                  return (
                    <div key={s.id} className="flex flex-col gap-3 py-3.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex items-start gap-3 min-w-0">
                        <div className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded border ${s.is_current ? 'border-primary/50 bg-primary-container text-primary' : 'border-outline-variant bg-surface-container text-on-surface-variant'}`}>
                          <Icon className="h-4 w-4" />
                        </div>
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-semibold text-on-surface">{s.device_label}</span>
                            {s.is_current && <Badge tone="primary">This Device</Badge>}
                            <Badge tone="neutral">{s.ip_addr || 'Unknown IP'}</Badge>
                          </div>
                          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-on-surface-variant">
                            <span>Signed in: {formatDateTime(s.created_at, activeTz)}</span>
                            <span>Expires: {formatDateTime(s.expires_at, activeTz)}</span>
                          </div>
                          {s.user_agent && (
                            <p className="truncate font-mono text-[10px] text-outline" title={s.user_agent}>
                              {s.user_agent}
                            </p>
                          )}
                        </div>
                      </div>

                      {!isReadOnly && (
                        <div className="flex shrink-0 items-center justify-end">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => setRevokeTarget({ id: s.id, label: `${s.device_label} (${s.ip_addr || 'Unknown IP'})`, isCurrent: s.is_current })}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-error" /> {s.is_current ? 'Sign Out' : 'Revoke'}
                          </Button>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 4: Personal Security Activity & Protocol Access */}
      {subTab === 'activity' && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="lg:col-span-8">
            <Card
              title={`Personal Audit & Security Activity (${activityTotal})`}
              subtitle={`Timestamps displayed in ${activeTz} for actions executed by ${p.email}`}
              action={
                <Button variant="secondary" size="sm" onClick={() => void activityQ.refetch()} disabled={activityQ.isFetching}>
                  <RefreshCw className={`h-3.5 w-3.5 ${activityQ.isFetching ? 'animate-spin' : ''}`} /> Reload
                </Button>
              }
              noPadding
            >
              {activityQ.isLoading ? (
                <div className="p-4">
                  <SkeletonRows count={5} />
                </div>
              ) : activityRows.length === 0 ? (
                <div className="p-4">
                  <EmptyState
                    icon={Activity}
                    title="No personal audit records yet"
                    description="Sign-ins, password changes, 2FA updates, and resource actions executed under your login appear here."
                  />
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                        <tr>
                          <th className="px-4 py-2.5">When</th>
                          <th className="px-4 py-2.5">Event</th>
                          <th className="px-4 py-2.5">Target</th>
                          <th className="px-4 py-2.5">IP Address</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-outline-variant">
                        {activityRows.map((ev) => {
                          const isAuth = ev.action.startsWith('auth.') || ev.action.startsWith('profile.')
                          return (
                            <tr key={ev.id} className="hover:bg-surface-container-lowest">
                              <td className="px-4 py-2.5 whitespace-nowrap font-mono text-[11px] text-on-surface-variant">
                                <span className="inline-flex items-center gap-1">
                                  <Clock className="h-3 w-3 text-outline" />
                                  {formatDateTime(ev.created_at, activeTz)}
                                </span>
                              </td>
                              <td className="px-4 py-2.5">
                                <Badge tone={isAuth ? 'primary' : 'neutral'}>{ev.action}</Badge>
                              </td>
                              <td className="px-4 py-2.5 font-mono text-[11px] text-on-surface">
                                {ev.target_type ? `${ev.target_type}:${ev.target_id?.slice(0, 8) || '-'}` : '-'}
                              </td>
                              <td className="px-4 py-2.5 font-mono text-[11px] text-on-surface-variant">
                                {ev.ip_addr || '—'}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                  <Pagination
                    page={actPg.page}
                    pageSize={actPg.pageSize}
                    total={activityTotal}
                    onPageChange={actPg.setPage}
                    onPageSizeChange={actPg.setPageSize}
                    itemLabel="events"
                    disabled={activityQ.isFetching}
                  />
                </>
              )}
            </Card>
          </div>

          <div className="space-y-5 lg:col-span-4">
            <Card
              title="Mail Client & Server Endpoints"
              subtitle="Verified connection settings for Outlook, Thunderbird, Apple Mail, and JMAP"
            >
              <div className="space-y-3 text-xs">
                <div className="rounded border border-outline-variant bg-surface-container-lowest p-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-on-surface-variant">JMAP Webmail</span>
                    <a href="/mail/" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 font-mono text-[11px] text-primary hover:underline">
                      <Mail className="h-3 w-3" /> Open Webmail
                    </a>
                  </div>
                  <div className="font-mono text-xs text-on-surface">/mail/</div>
                </div>

                {[
                  ['Mail Host (IMAP / POP / SMTP)', p.mail_host || window.location.hostname],
                  ['Incoming IMAPS', `${p.mail_host || window.location.hostname}:993 (SSL/TLS)`],
                  ['Outgoing SMTPS', `${p.mail_host || window.location.hostname}:465 (SSL/TLS)`],
                  ['Submission STARTTLS', `${p.mail_host || window.location.hostname}:587 (STARTTLS)`],
                ].map(([label, value]) => (
                  <div key={label} className="flex items-center justify-between gap-2 border-b border-outline-variant pb-2 last:border-b-0 last:pb-0">
                    <div className="min-w-0">
                      <div className="text-[11px] text-on-surface-variant">{label}</div>
                      <div className="truncate font-mono text-xs text-on-surface">{value}</div>
                    </div>
                    <CopyChip value={value} />
                  </div>
                ))}
              </div>
            </Card>

            <Card title="Account IDs" subtitle="Reference IDs for support and logs">
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-on-surface-variant">User UUID</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[11px] text-on-surface">{p.id.slice(0, 12)}…</span>
                    <CopyChip value={p.id} label="ID" />
                  </div>
                </div>
                {p.tenant && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-on-surface-variant">Tenant UUID</span>
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[11px] text-on-surface">{p.tenant.id.slice(0, 12)}…</span>
                      <CopyChip value={p.tenant.id} label="ID" />
                    </div>
                  </div>
                )}
              </div>
            </Card>
          </div>
        </div>
      )}

      {/* Disable 2FA Modal (requires Password + Active TOTP code) */}
      <Modal
        open={disableModalOpen}
        onClose={() => setDisableModalOpen(false)}
        title="Disable Two-Factor Authentication"
        subtitle="Requires both your current password and active 6-digit authenticator code"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            disableTotpMut.mutate()
          }}
          className="space-y-4"
        >
          <AlertBanner tone="warn">
            Disabling 2FA leaves this account protected only by your password. You can set it up again anytime.
          </AlertBanner>
          {disableErr && <AlertBanner tone="danger">{disableErr}</AlertBanner>}
          <PasswordInput
            label="Current Password"
            required
            value={disablePw}
            onChange={(e) => setDisablePw(e.target.value)}
            placeholder="Enter login password"
          />
          <Input
            label="Current 6-Digit Authenticator Code"
            required
            inputMode="numeric"
            maxLength={6}
            value={disableCode}
            onChange={(e) => setDisableCode(e.target.value)}
            placeholder="000000"
            className="font-mono tracking-widest"
          />
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button type="button" variant="secondary" size="sm" onClick={() => setDisableModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="danger" size="sm" disabled={disableTotpMut.isPending}>
              {disableTotpMut.isPending ? 'Disabling...' : 'Confirm Disable 2FA'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Single Session Revocation Confirm */}
      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => revokeTarget && revokeSessMut.mutate(revokeTarget.id)}
        title={revokeTarget?.isCurrent ? 'Sign Out Current Session?' : 'Revoke Device Session?'}
        description={
          revokeTarget?.isCurrent
            ? `This will sign out your current session (${revokeTarget.label}) and return you to the login screen.`
            : `This will sign out ${revokeTarget?.label ?? 'this device'}. That device will need to sign in again.`
        }
        confirmLabel={revokeTarget?.isCurrent ? 'Sign Out Now' : 'Revoke Session'}
        pendingLabel="Revoking..."
        isPending={revokeSessMut.isPending}
        error={sessErr}
      />

      {/* Revoke All Other Devices Confirm */}
      <ConfirmDialog
        open={revokeAllConfirmOpen}
        onClose={() => setRevokeAllConfirmOpen(false)}
        onConfirm={() => revokeOthersMut.mutate()}
        title="Sign Out All Other Devices?"
        description="All other active sessions on this account will be signed out. Your current browser session will stay signed in."
        confirmLabel="Sign Out Other Devices"
        pendingLabel="Signing Out..."
        isPending={revokeOthersMut.isPending}
        error={sessErr}
      />
    </div>
  )
}
