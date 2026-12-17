import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Plus, Search, Shield, ShieldAlert, Trash2, Unlock } from 'lucide-react'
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
  Select,
  SkeletonRows,
} from '@/components/ui'

type FirewallRule = components['schemas']['FirewallRule']

export function SecurityFirewallView() {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<'limits' | 'nft' | 'f2b'>('firewall', 'limits')
  const [fwDrawerOpen, setFwDrawerOpen] = useState(false)
  const [editingFW, setEditingFW] = useState<FirewallRule | null>(null)
  const [banSearch, setBanSearch] = useState('')

  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp')
  const [port, setPort] = useState('')
  const [cidr, setCidr] = useState('0.0.0.0/0')
  const [action, setAction] = useState<'accept' | 'drop'>('drop')
  const [comment, setComment] = useState('')
  const [fwActive, setFwActive] = useState(true)
  const [err, setErr] = useState('')
  const [actionErr, setActionErr] = useState('')
  const [delTarget, setDelTarget] = useState<FirewallRule | null>(null)

  const [loginMax, setLoginMax] = useState('10')
  const [loginWin, setLoginWin] = useState('5')
  const [f2bMaxRetry, setF2bMaxRetry] = useState('5')
  const [f2bFindMin, setF2bFindMin] = useState('10')
  const [f2bBanMin, setF2bBanMin] = useState('60')
  const [secMsg, setSecMsg] = useState('')
  const [secErr, setSecErr] = useState('')

  const fwQ = useQuery({
    queryKey: ['admin-firewall'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/firewall')),
  })

  const secQ = useQuery({
    queryKey: ['admin-security-settings'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/security-settings')),
  })

  useEffect(() => {
    if (secQ.data) {
      setLoginMax(String(secQ.data.login_max_attempts))
      setLoginWin(String(secQ.data.login_window_minutes))
      setF2bMaxRetry(String(secQ.data.fail2ban_maxretry))
      setF2bFindMin(String(secQ.data.fail2ban_findtime_minutes))
      setF2bBanMin(String(secQ.data.fail2ban_bantime_minutes))
    }
  }, [secQ.data])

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
        `Saved: HTTP ${res.login_max_attempts}/${res.login_window_minutes}m · Fail2ban ${res.fail2ban_maxretry}/${res.fail2ban_findtime_minutes}m (ban ${res.fail2ban_bantime_minutes}m)` +
          (res.fail2ban_synced ? ' · Synced live' : ''),
      )
      void qc.invalidateQueries({ queryKey: ['admin-security-settings'] })
    },
    onError: (e) => {
      setSecMsg('')
      setSecErr((e as Error).message)
    },
  })

  const openCreateFW = () => {
    setEditingFW(null)
    setProtocol('tcp')
    setPort('')
    setCidr('0.0.0.0/0')
    setAction('drop')
    setComment('')
    setFwActive(true)
    setErr('')
    setFwDrawerOpen(true)
  }

  const openEditFW = (r: FirewallRule) => {
    setEditingFW(r)
    setProtocol((r.protocol as 'tcp' | 'udp') || 'tcp')
    setPort(r.port)
    setCidr(r.source_cidr || '0.0.0.0/0')
    setAction((r.action as 'accept' | 'drop') || 'drop')
    setComment(r.comment || '')
    setFwActive(r.is_active)
    setErr('')
    setFwDrawerOpen(true)
  }

  const saveFwMut = useMutation({
    mutationFn: async () => {
      if (editingFW) {
        return unwrap(
          await api.PUT('/api/v1/admin/firewall/{id}', {
            params: { path: { id: editingFW.id } },
            body: { protocol, port, source_cidr: cidr, action, comment, is_active: fwActive },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/admin/firewall', {
          body: { protocol, port, source_cidr: cidr, action, comment },
        }),
      )
    },
    onSuccess: () => {
      setEditingFW(null)
      setPort('')
      setComment('')
      setErr('')
      setFwDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin-firewall'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/firewall/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setActionErr('')
      void qc.invalidateQueries({ queryKey: ['admin-firewall'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setActionErr((e as Error).message),
  })

  const unbanMut = useMutation({
    mutationFn: async ({ jail, ip }: { jail: string; ip: string }) =>
      unwrap(await api.POST('/api/v1/admin/fail2ban/unban', { body: { jail, ip } })),
    onSuccess: () => {
      setActionErr('')
      void qc.invalidateQueries({ queryKey: ['admin-firewall'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setActionErr((e as Error).message),
  })

  const totalBanned = useMemo(
    () => (fwQ.data?.fail2ban?.jails ?? []).reduce((sum, j) => sum + (j.banned_ips?.length ?? 0), 0),
    [fwQ.data?.fail2ban?.jails],
  )

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Firewall & Fail2ban"
        subtitle="Login rate limits, nftables firewall rules (required server ports are always kept open), and Fail2ban IP bans"
        meta={
          <div className="inline-flex rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSubTab('limits')}
              className={`rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'limits' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Brute-Force &amp; Rate Limits
            </button>
            <button
              type="button"
              onClick={() => setSubTab('nft')}
              className={`rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'nft' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Firewall Rules ({(fwQ.data?.rules ?? []).length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('f2b')}
              className={`rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'f2b' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              Fail2ban Jails ({totalBanned})
            </button>
          </div>
        }
        actions={
          subTab === 'nft' ? (
            <Button size="sm" onClick={openCreateFW}>
              <Plus className="h-3.5 w-3.5" /> Add Firewall Rule
            </Button>
          ) : subTab === 'f2b' ? (
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={banSearch}
                onChange={(e) => setBanSearch(e.target.value)}
                placeholder="Search banned IP..."
                className="w-48 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs font-mono text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
          ) : undefined
        }
      />

      {actionErr && !delTarget && <AlertBanner tone="danger">{actionErr}</AlertBanner>}

      {subTab === 'limits' && (
        <Card
          title="Protection & Rate-Limit Settings"
          subtitle="HTTP login lockout limits and Fail2ban settings"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault()
              saveSecMut.mutate()
            }}
            className="space-y-4"
          >
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-3 rounded border border-outline-variant bg-surface-container-lowest p-4">
                <div className="text-xs font-semibold text-on-surface">Panel &amp; Webmail HTTP Login Lockout</div>
                <div className="grid grid-cols-2 gap-3">
                  <Input
                    label="Max Failed Logins"
                    type="number"
                    min={3}
                    max={100}
                    required
                    value={loginMax}
                    onChange={(e) => setLoginMax(e.target.value)}
                    className="font-mono"
                  />
                  <Input
                    label="Window (Minutes)"
                    type="number"
                    min={1}
                    max={120}
                    required
                    value={loginWin}
                    onChange={(e) => setLoginWin(e.target.value)}
                    className="font-mono"
                  />
                </div>
              </div>

              <div className="space-y-3 rounded border border-outline-variant bg-surface-container-lowest p-4">
                <div className="text-xs font-semibold text-on-surface">
                  Mail Server Fail2ban (:25, :465, :587, :993, :995)
                </div>
                <div className="grid grid-cols-3 gap-2.5">
                  <Input
                    label="Max Retries"
                    type="number"
                    min={2}
                    max={50}
                    required
                    value={f2bMaxRetry}
                    onChange={(e) => setF2bMaxRetry(e.target.value)}
                    className="font-mono"
                  />
                  <Input
                    label="Find (Min)"
                    type="number"
                    min={1}
                    max={1440}
                    required
                    value={f2bFindMin}
                    onChange={(e) => setF2bFindMin(e.target.value)}
                    className="font-mono"
                  />
                  <Input
                    label="Ban (Min)"
                    type="number"
                    min={1}
                    max={10080}
                    required
                    value={f2bBanMin}
                    onChange={(e) => setF2bBanMin(e.target.value)}
                    className="font-mono"
                  />
                </div>
              </div>
            </div>

            {secErr && <AlertBanner tone="danger">{secErr}</AlertBanner>}
            {secMsg && <AlertBanner tone="success">{secMsg}</AlertBanner>}

            <div className="flex justify-end border-t border-outline-variant pt-3">
              <Button type="submit" disabled={saveSecMut.isPending}>
                {saveSecMut.isPending ? 'Saving & Syncing...' : 'Save Protection Limits'}
              </Button>
            </div>
          </form>
        </Card>
      )}

      {subTab === 'nft' && (
        <div className="space-y-4">
          <AlertBanner tone="info" title="Required Ports Protected">
            Core SSH, Panel, Mail, and SFTP ports (<span className="font-mono">22, 2222, 80, 443, 25, 465, 587, 993, 2022</span>)
            are kept open in <span className="font-mono">table inet manekpanel</span> so custom rules never lock out admin access.
          </AlertBanner>

          <Card title={`Active Firewall Rules (${(fwQ.data?.rules ?? []).length})`} noPadding>
            {fwQ.isLoading ? (
              <div className="p-4">
                <SkeletonRows count={3} />
              </div>
            ) : (fwQ.data?.rules ?? []).length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={Shield}
                  title="Only default port protections active"
                  description="Add custom TCP/UDP allow or block rules by port range and IP/CIDR."
                  action={
                    <Button size="sm" onClick={openCreateFW}>
                      <Plus className="h-3.5 w-3.5" /> Add Firewall Rule
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-outline-variant">
                {(fwQ.data?.rules ?? []).map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-surface-container/50">
                    <div>
                      <div className="flex items-center gap-2 font-mono text-xs font-semibold text-on-surface">
                        <span>
                          {r.protocol.toUpperCase()} {r.port}
                        </span>
                        <Badge tone={r.action === 'accept' ? 'success' : 'danger'}>{r.action}</Badge>
                        {!r.is_active && <Badge tone="neutral">Paused</Badge>}
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-on-surface-variant">
                        Source: {r.source_cidr} {r.comment ? `· ${r.comment}` : ''}
                      </p>
                    </div>
                    <div className="inline-flex items-center gap-1.5">
                      <Button
                        variant="secondary"
                        size="sm"
                        aria-label={`Edit rule ${r.protocol} ${r.port}`}
                        onClick={() => openEditFW(r)}
                      >
                        <Pencil className="h-3.5 w-3.5" /> Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={`Delete rule ${r.protocol} ${r.port}`}
                        onClick={() => {
                          setActionErr('')
                          setDelTarget(r)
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
        </div>
      )}

      {subTab === 'f2b' && (
        <Card
          title="Fail2ban Intrusion Prevention"
          subtitle={`Protects SSH and Mail ports; panel & webmail login rate limits trigger at ${loginMax} failed tries in ${loginWin}m.`}
        >
          {!fwQ.data?.fail2ban?.available ? (
            <EmptyState
              icon={ShieldAlert}
              title="Fail2ban unavailable on host"
              description="Install or enable fail2ban on the server host to monitor jails and unban abusive IPs here."
            />
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {(fwQ.data.fail2ban.jails ?? []).map((j) => {
                const ips = (j.banned_ips ?? []).filter((ip) =>
                  !banSearch.trim() ? true : ip.toLowerCase().includes(banSearch.trim().toLowerCase()),
                )
                return (
                  <div key={j.name} className="rounded border border-outline-variant bg-surface-container-lowest p-4">
                    <div className="flex items-center justify-between">
                      <div>
                        <span className="font-mono text-xs font-semibold text-on-surface">Jail: {j.name}</span>
                        <p className="mt-0.5 text-[11px] text-on-surface-variant">
                          {j.name === 'sshd'
                            ? 'Protects SSH (port 22 & 2222)'
                            : j.name === 'stalwart'
                              ? 'Protects SMTP/IMAP auth (ports 25, 465, 587, 993, 995)'
                              : 'Active host protection jail'}
                        </p>
                      </div>
                      <Badge tone={ips.length > 0 ? 'danger' : 'success'}>
                        {(j.banned_ips ?? []).length} banned
                      </Badge>
                    </div>

                    <div className="mt-3 max-h-60 overflow-y-auto">
                      {ips.length === 0 ? (
                        <p className="text-xs text-on-surface-variant">
                          {banSearch ? 'No matching banned IPs.' : 'No IPs currently banned.'}
                        </p>
                      ) : (
                        <div className="divide-y divide-outline-variant rounded border border-outline-variant bg-surface-container-low">
                          {ips.map((ip) => (
                            <div key={ip} className="flex items-center justify-between px-3 py-2 font-mono text-xs">
                              <span className="text-on-surface">{ip}</span>
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={unbanMut.isPending}
                                onClick={() => unbanMut.mutate({ jail: j.name, ip })}
                              >
                                <Unlock className="h-3 w-3" /> Unban
                              </Button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      )}

      <Drawer
        open={fwDrawerOpen}
        onClose={() => {
          setFwDrawerOpen(false)
          setEditingFW(null)
        }}
        title={editingFW ? `Edit Firewall Rule (${editingFW.protocol.toUpperCase()} ${editingFW.port})` : 'Add Firewall Rule'}
        subtitle="Applies immediately to nftables table inet manekpanel"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            saveFwMut.mutate()
          }}
          className="space-y-4"
        >
          <Select label="Protocol" value={protocol} onChange={(e) => setProtocol(e.target.value as 'tcp' | 'udp')}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </Select>

          <Input
            label="Port or Range"
            required
            value={port}
            onChange={(e) => setPort(e.target.value)}
            placeholder="3306 or 8000-8100"
            className="font-mono"
          />

          <Input
            label="Source CIDR"
            required
            value={cidr}
            onChange={(e) => setCidr(e.target.value)}
            placeholder="0.0.0.0/0"
            className="font-mono"
          />

          <Select label="Action" value={action} onChange={(e) => setAction(e.target.value as 'accept' | 'drop')}>
            <option value="drop">Drop</option>
            <option value="accept">Accept</option>
          </Select>

          <Input
            label="Comment"
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            placeholder="Block external MySQL"
          />

          {editingFW && (
            <label className="flex cursor-pointer items-center gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
              <input
                type="checkbox"
                checked={fwActive}
                onChange={(e) => setFwActive(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Rule Active (apply in live nftables ruleset)</span>
            </label>
          )}

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setFwDrawerOpen(false)
                setEditingFW(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveFwMut.isPending}>
              {saveFwMut.isPending ? 'Applying...' : editingFW ? 'Save & Apply' : 'Apply Rule'}
            </Button>
          </div>
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Delete Firewall Rule (${delTarget?.protocol.toUpperCase() ?? ''} ${delTarget?.port ?? ''})?`}
        description="Removes the rule and re-renders nftables immediately."
        confirmLabel="Delete Rule"
        isPending={delMut.isPending}
        error={actionErr}
      />
    </div>
  )
}
