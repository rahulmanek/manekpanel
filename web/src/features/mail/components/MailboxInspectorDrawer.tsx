import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, Download, KeyRound, Mail, Settings2, ShieldAlert, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  Button,
  ConfirmDialog,
  Drawer,
  Input,
  PasswordInput,
  Select,
  Textarea,
} from '@/components/ui'
import { generateStrongPassword, parseAutoresponder } from './mailboxHelpers'

type MailboxDTO = components['schemas']['MailboxDTO']
type RelayProfileDTO = components['schemas']['RelayProfileDTO']
type PolicyDTO = components['schemas']['PolicyDTO']

type InspectorSection = 'settings' | 'password' | 'autoresponder' | 'client'

export function MailboxInspectorDrawer({
  mailbox,
  panelHost,
  relays,
  policies,
  isAdmin,
  isReadOnly,
  onClose,
  onSaved,
  onDeleted,
}: {
  mailbox: MailboxDTO | null
  panelHost?: string
  relays: RelayProfileDTO[]
  policies: PolicyDTO[]
  isAdmin: boolean
  isReadOnly: boolean
  onClose: () => void
  onSaved: (id: string) => void
  onDeleted: (id: string) => void
}) {
  const qc = useQueryClient()
  const [section, setSection] = useState<InspectorSection>('settings')
  const [outboundMode, setOutboundMode] = useState<'direct' | 'relay'>('direct')
  const [relayID, setRelayID] = useState('')
  const [quotaGB, setQuotaGB] = useState('1')
  const [maxPerHour, setMaxPerHour] = useState('0')
  const [isActive, setIsActive] = useState(true)
  const [arEnabled, setArEnabled] = useState(false)
  const [arSubject, setArSubject] = useState('')
  const [arBody, setArBody] = useState('')
  const [policyIDs, setPolicyIDs] = useState<string[]>([])
  const [newPassword, setNewPassword] = useState('')
  const [err, setErr] = useState('')
  const [pwSaved, setPwSaved] = useState(false)
  const [copiedKey, setCopiedKey] = useState('')
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false)

  const mailboxID = mailbox?.id ?? ''

  const attachedPoliciesQ = useQuery({
    queryKey: ['mail-mailbox-policies', mailboxID],
    enabled: Boolean(mailboxID),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/mailboxes/{id}/policies', {
          params: { path: { id: mailboxID } },
        }),
      ),
  })

  useEffect(() => {
    if (!mailbox) return
    const ar = parseAutoresponder(mailbox.autoresponder_json)
    const hasValidRelay =
      mailbox.outbound_mode === 'relay' &&
      Boolean(mailbox.relay_profile_id) &&
      (!isAdmin || relays.length === 0 || relays.some((r) => r.id === mailbox.relay_profile_id))

    setSection('settings')
    setErr('')
    setPwSaved(false)
    setNewPassword('')
    setConfirmDeleteOpen(false)
    setOutboundMode(hasValidRelay ? 'relay' : 'direct')
    setRelayID(hasValidRelay ? mailbox.relay_profile_id ?? '' : '')
    setQuotaGB(
      mailbox.quota_bytes > 0
        ? String(Math.round((mailbox.quota_bytes / (1024 * 1024 * 1024)) * 10) / 10)
        : '0',
    )
    setMaxPerHour(String(mailbox.max_sends_per_hour ?? 0))
    setIsActive(mailbox.is_active)
    setArEnabled(ar.enabled)
    setArSubject(ar.subject)
    setArBody(ar.body)
    setPolicyIDs([])
  }, [mailbox?.id])

  useEffect(() => {
    if (mailbox && attachedPoliciesQ.data?.items) {
      setPolicyIDs(attachedPoliciesQ.data.items.map((p) => p.id))
    }
  }, [mailbox?.id, attachedPoliciesQ.data?.items])

  const saveMut = useMutation({
    mutationFn: async (includePolicies: boolean) => {
      if (!mailbox) return
      const gb = Number(quotaGB)
      const quotaBytes = Number.isFinite(gb) && gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0
      await unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}', {
          params: { path: { id: mailbox.id } },
          body: {
            outbound_mode: outboundMode,
            relay_profile_id: outboundMode === 'relay' && relayID ? relayID : undefined,
            quota_bytes: quotaBytes,
            is_active: isActive,
            max_sends_per_hour: Math.max(0, Number(maxPerHour) || 0),
            autoresponder_json: {
              enabled: arEnabled,
              subject: arSubject.trim(),
              body: arBody.trim(),
            },
          },
        }),
      )
      if (includePolicies) {
        await unwrap(
          await api.PUT('/api/v1/mail/mailboxes/{id}/policies', {
            params: { path: { id: mailbox.id } },
            body: { policy_ids: policyIDs },
          }),
        )
      }
    },
    onSuccess: () => {
      if (!mailbox) return
      setErr('')
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['mail-mailbox-policies', mailbox.id] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
      onSaved(mailbox.id)
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  const pwMut = useMutation({
    mutationFn: async () => {
      if (!mailbox) return
      return unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}/password', {
          params: { path: { id: mailbox.id } },
          body: { password: newPassword },
        }),
      )
    },
    onSuccess: () => {
      setErr('')
      setNewPassword('')
      setPwSaved(true)
      setTimeout(() => setPwSaved(false), 2500)
    },
    onError: (e) => setErr((e as Error).message),
  })

  const delMut = useMutation({
    mutationFn: async () => {
      if (!mailbox) return
      return unwrap(await api.DELETE('/api/v1/mail/mailboxes/{id}', { params: { path: { id: mailbox.id } } }))
    },
    onSuccess: () => {
      if (!mailbox) return
      const deletedId = mailbox.id
      setConfirmDeleteOpen(false)
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
      onDeleted(deletedId)
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  const togglePolicy = (id: string) => {
    setPolicyIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const copyVal = (key: string, value: string) => {
    void navigator.clipboard.writeText(value)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey((prev) => (prev === key ? '' : prev)), 1500)
  }

  const host = panelHost || (typeof window !== 'undefined' ? window.location.hostname : 'mail.example.com')

  return (
    <>
      <Drawer
        open={Boolean(mailbox)}
        onClose={onClose}
        title={mailbox?.email ?? 'Mailbox'}
        subtitle="Routing, quotas, password, autoresponder, client setup & account lifecycle"
        width="max-w-lg"
      >
        {mailbox && (
          <div className="space-y-4">
            {/* Section Switcher */}
            <div className="grid grid-cols-4 gap-1 rounded-md border border-outline-variant bg-surface-container-low p-1 text-xs">
              {(
                [
                  ['settings', 'Settings', Settings2],
                  ['password', 'Password', KeyRound],
                  ['autoresponder', 'Auto-Reply', Mail],
                  ['client', 'Client & Delete', ShieldAlert],
                ] as const
              ).map(([key, label, Icon]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setErr('')
                    setSection(key)
                  }}
                  className={`flex items-center justify-center gap-1.5 rounded px-2 py-1.5 font-medium transition ${
                    section === key
                      ? 'bg-primary text-on-primary font-semibold'
                      : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{label}</span>
                </button>
              ))}
            </div>

            {section === 'settings' && (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  if (attachedPoliciesQ.isLoading || attachedPoliciesQ.isError) return
                  saveMut.mutate(true)
                }}
                className="space-y-4"
              >
                {(isAdmin || mailbox.outbound_mode === 'relay') && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Select
                      label="Outbound Mail Routing"
                      value={outboundMode}
                      onChange={(e) => {
                        const next = e.target.value as 'direct' | 'relay'
                        setOutboundMode(next)
                        if (next === 'direct') setRelayID('')
                      }}
                    >
                      <option value="direct">Direct (Server IP)</option>
                      <option value="relay">SMTP Relay (External)</option>
                    </Select>
                    {outboundMode === 'relay' && (
                      <Select
                        label="Relay Profile"
                        value={relayID}
                        onChange={(e) => setRelayID(e.target.value)}
                        required
                      >
                        <option value="">Select relay...</option>
                        {relayID && !relays.some((rp) => rp.id === relayID) && (
                          <option value={relayID}>
                            {isAdmin ? 'Unavailable Relay (pick another or Direct)' : 'Assigned SMTP Relay'}
                          </option>
                        )}
                        {relays.map((rp) => (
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
                    value={quotaGB}
                    onChange={(e) => setQuotaGB(e.target.value)}
                  />
                  <Input
                    label="Hourly Outbound Limit (0 = Unlimited)"
                    type="number"
                    min="0"
                    value={maxPerHour}
                    onChange={(e) => setMaxPerHour(e.target.value)}
                  />
                </div>

                <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
                  <input
                    type="checkbox"
                    checked={isActive}
                    onChange={(e) => setIsActive(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Account Active (uncheck to suspend IMAP/SMTP login &amp; mail delivery)</span>
                </label>

                {policies.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-xs font-medium text-on-surface-variant">Assigned Filter Policies</span>
                    {attachedPoliciesQ.isLoading ? (
                      <p className="rounded border border-outline-variant bg-surface-container-low p-2.5 text-xs text-on-surface-variant">
                        Loading attached policies...
                      </p>
                    ) : attachedPoliciesQ.isError ? (
                      <AlertBanner tone="danger">
                        Failed to load attached filter policies. Close and reopen Manage before saving.
                      </AlertBanner>
                    ) : (
                      <div className="max-h-36 space-y-1 overflow-y-auto rounded border border-outline-variant bg-surface-container-low p-2.5">
                        {policies.map((p) => (
                          <label key={p.id} className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
                            <input
                              type="checkbox"
                              checked={policyIDs.includes(p.id)}
                              onChange={() => togglePolicy(p.id)}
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

                {err && <AlertBanner tone="danger">{err}</AlertBanner>}

                <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
                  <Button type="button" variant="secondary" size="sm" onClick={onClose}>
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={isReadOnly || saveMut.isPending || attachedPoliciesQ.isLoading || attachedPoliciesQ.isError}
                  >
                    {saveMut.isPending ? 'Saving...' : 'Save Settings'}
                  </Button>
                </div>
              </form>
            )}

            {section === 'password' && (
              <form
                autoComplete="off"
                onSubmit={(e) => {
                  e.preventDefault()
                  pwMut.mutate()
                }}
                className="space-y-4"
              >
                <p className="text-xs text-on-surface-variant">
                  Updates credentials across the control panel and live mail store immediately.
                </p>
                <PasswordInput
                  label="New Password (min 8 chars)"
                  name="inspector_mailbox_secret"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  onGenerate={() => setNewPassword(generateStrongPassword())}
                  placeholder="Enter or generate strong password"
                />
                {pwSaved && <AlertBanner tone="success">Mailbox password updated.</AlertBanner>}
                {err && <AlertBanner tone="danger">{err}</AlertBanner>}
                <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
                  <Button type="button" variant="secondary" size="sm" onClick={onClose}>
                    Close
                  </Button>
                  <Button type="submit" size="sm" disabled={isReadOnly || pwMut.isPending}>
                    <KeyRound className="h-3.5 w-3.5" /> {pwMut.isPending ? 'Updating...' : 'Update Password'}
                  </Button>
                </div>
              </form>
            )}

            {section === 'autoresponder' && (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  saveMut.mutate(false)
                }}
                className="space-y-4"
              >
                <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs font-medium text-on-surface">
                  <input
                    type="checkbox"
                    checked={arEnabled}
                    onChange={(e) => setArEnabled(e.target.checked)}
                    className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                  />
                  <span>Enable Autoresponder / Out-of-Office (7-day per-sender cooldown)</span>
                </label>

                <Input
                  label="Auto-Reply Subject"
                  required={arEnabled}
                  value={arSubject}
                  onChange={(e) => setArSubject(e.target.value)}
                  placeholder="Out of Office / We received your email"
                />
                <Textarea
                  label="Auto-Reply Message"
                  rows={5}
                  required={arEnabled}
                  value={arBody}
                  onChange={(e) => setArBody(e.target.value)}
                  placeholder="Thank you for reaching out..."
                />

                {err && <AlertBanner tone="danger">{err}</AlertBanner>}

                <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
                  <Button type="button" variant="secondary" size="sm" onClick={onClose}>
                    Cancel
                  </Button>
                  <Button type="submit" size="sm" disabled={isReadOnly || saveMut.isPending}>
                    {saveMut.isPending ? 'Saving...' : 'Save Autoresponder'}
                  </Button>
                </div>
              </form>
            )}

            {section === 'client' && (
              <div className="space-y-5">
                <div className="space-y-3 rounded-lg border border-outline-variant bg-surface-container-low p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h4 className="text-xs font-semibold text-on-surface">Mail Client Configuration</h4>
                      <p className="text-[11px] text-on-surface-variant">
                        Connect Outlook, Apple Mail, or Thunderbird directly.
                      </p>
                    </div>
                    <a
                      href={`/api/v1/mail/mobileconfig?email=${encodeURIComponent(mailbox.email)}`}
                      className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-2.5 py-1.5 text-xs font-medium text-on-surface hover:border-primary/60"
                    >
                      <Download className="h-3.5 w-3.5 text-primary" /> Download .mobileconfig
                    </a>
                  </div>

                  <div className="divide-y divide-outline-variant rounded border border-outline-variant bg-surface-container-lowest text-xs">
                    {[
                      { k: 'Username', v: mailbox.email },
                      { k: 'IMAP Server', v: `${host} · 993 (SSL/TLS)` },
                      { k: 'SMTP Server', v: `${host} · 465 (SSL/TLS) or 587 (STARTTLS)` },
                      { k: 'JMAP Endpoint', v: `https://${host}/jmap/` },
                    ].map((row) => (
                      <div key={row.k} className="flex items-center justify-between gap-3 px-3 py-2">
                        <div>
                          <div className="text-[11px] text-on-surface-variant">{row.k}</div>
                          <div className="font-mono text-xs text-on-surface">{row.v}</div>
                        </div>
                        <button
                          type="button"
                          onClick={() => copyVal(row.k, row.v)}
                          className="rounded p-1 text-on-surface-variant hover:bg-surface-container hover:text-on-surface"
                          title={`Copy ${row.k}`}
                        >
                          {copiedKey === row.k ? (
                            <Check className="h-3.5 w-3.5 text-success" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-3 rounded-lg border border-error/40 bg-error-container/20 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <h4 className="text-xs font-semibold text-on-error-container">Danger Zone</h4>
                        <Badge tone="danger">Permanent</Badge>
                      </div>
                      <p className="mt-1 text-[11px] text-on-surface-variant">
                        Deletes this mailbox permanently, removes stored mail, and detaches mailbox rules.
                      </p>
                    </div>
                  </div>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={isReadOnly}
                    onClick={() => {
                      setErr('')
                      setConfirmDeleteOpen(true)
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" /> Delete {mailbox.email}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={confirmDeleteOpen}
        onClose={() => setConfirmDeleteOpen(false)}
        onConfirm={() => delMut.mutate()}
        title={`Delete Email Account: ${mailbox?.email ?? ''}`}
        description="Permanently deletes this mailbox from the mail engine, wipes stored emails, and removes mailbox-specific rules."
        confirmLabel="Delete Account"
        typedConfirmTarget={mailbox?.email}
        isPending={delMut.isPending}
        error={err}
      />
    </>
  )
}
