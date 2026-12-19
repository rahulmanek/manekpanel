import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  HardDriveDownload,
  Lock,
  Mail,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Input,
  Modal,
  PageHeader,
  PasswordInput,
  Select,
  SkeletonRows,
  Textarea,
} from '@/components/ui'
import { MigrationMissionControl } from './MigrationMissionControl'

type MigrationRun = components['schemas']['MigrationRunDTO']
type MigrationDomain = components['schemas']['MigrationDomainDTO']
type MigrationMailbox = components['schemas']['MigrationMailboxDTO']
type DNSStatusReport = components['schemas']['DNSStatusReport']
type ServerMailIdentity = components['schemas']['ServerMailIdentity']

function fmtBytes(n: number): string {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = n
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`
}

function statusTone(status: string): 'success' | 'warn' | 'danger' | 'primary' | 'info' | 'neutral' {
  switch (status) {
    case 'completed':
    case 'finalized':
      return 'success'
    case 'discovering':
    case 'running':
    case 'delta_running':
    case 'syncing_mail':
    case 'syncing_profile':
    case 'verifying':
    case 'provisioning':
    case 'queued':
    case 'delta_queued':
      return 'primary'
    case 'partial_failed':
      return 'warn'
    case 'failed':
      return 'danger'
    case 'discovered':
      return 'info'
    default:
      return 'neutral'
  }
}

function CopySnippet({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(text)
        setCopied(true)
        setTimeout(() => setCopied(false), 1400)
      }}
      className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container px-2 py-0.5 font-mono text-[11px] text-primary hover:border-primary/60"
    >
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {copied ? 'Copied' : 'Copy'}
    </button>
  )
}

export function MigrationView() {
  const qc = useQueryClient()
  const [selectedRunId, setSelectedRunId] = useState<string>('')
  const [showNewScan, setShowNewScan] = useState(false)
  const [search, setSearch] = useState('')
  const [listFilter, setListFilter] = useState<'all' | 'scanned' | 'unscanned' | 'completed' | 'selected'>('all')
  const [expandedDomIds, setExpandedDomIds] = useState<Record<string, boolean>>({})
  const [dnsOpenDomIds, setDnsOpenDomIds] = useState<Record<string, boolean>>({})
  const [parityModalMb, setParityModalMb] = useState<MigrationMailbox | null>(null)
  const [finalizeOpen, setFinalizeOpen] = useState(false)
  const [deleteRunOpen, setDeleteRunOpen] = useState(false)
  const [dnsReports, setDnsReports] = useState<Record<string, DNSStatusReport>>({})
  const [liveServerId, setLiveServerId] = useState<ServerMailIdentity | null>(null)
  const [errMsg, setErrMsg] = useState('')
  const [okMsg, setOkMsg] = useState('')
  const [dismissedIdentityWarn, setDismissedIdentityWarn] = useState(false)
  const [singleMbSyncing, setSingleMbSyncing] = useState(false)
  const prevBusyRef = useRef<{ runId: string; mode: 'inspect' | 'migrate' | null }>({ runId: '', mode: null })

  // Connect Source Server form state
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [user, setUser] = useState('root')
  const [authType, setAuthType] = useState<'password' | 'key'>('password')
  const [secret, setSecret] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [roundcubeMode, setRoundcubeMode] = useState<'auto' | 'sqlite' | 'mysql' | 'none'>('auto')
  const [defaultMode, setDefaultMode] = useState<'direct' | 'relay'>('direct')
  const [defaultRelayId, setDefaultRelayId] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isAdmin = ['owner', 'admin'].includes((authQ.data?.role ?? '').toLowerCase())

  const relaysQ = useQuery({
    queryKey: ['admin-relays'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/relays')),
  })

  const runsQ = useQuery({
    queryKey: ['migrations-list'],
    queryFn: async () => unwrap(await api.GET('/api/v1/migrations')),
  })

  const runs = runsQ.data?.items ?? []
  const activeRunId = showNewScan ? '' : selectedRunId || runs[0]?.id || ''

  const detailQ = useQuery({
    queryKey: ['migration-detail', activeRunId],
    enabled: Boolean(activeRunId),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/migrations/{id}', {
          params: { path: { id: activeRunId } },
        }),
      ),
    refetchInterval: (query) => {
      if (singleMbSyncing) return 900
      const st = query.state.data?.run.status
      if (st === 'discovering' || st === 'queued' || st === 'running' || st === 'delta_queued' || st === 'delta_running') {
        return 900
      }
      return false
    },
  })

  const relays = relaysQ.data?.items ?? []
  const relayNameMap = useMemo(() => {
    const m: Record<string, string> = {}
    for (const r of relays) m[r.id] = `${r.name} (${r.provider})`
    return m
  }, [relays])

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ['migrations-list'] })
    void qc.invalidateQueries({ queryKey: ['migration-detail'] })
    void qc.invalidateQueries({ queryKey: ['mail-domains'] })
    void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
  }

  const discoverMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/migrations/discover', {
          body: {
            host: host.trim(),
            port: Number(port) || 22,
            user: user.trim() || 'root',
            auth_type: authType,
            secret,
            passphrase: passphrase || undefined,
            roundcube_mode: roundcubeMode,
            default_outbound_mode: defaultMode,
            default_relay_profile_id: defaultMode === 'relay' ? defaultRelayId : undefined,
          },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: (res) => {
      setErrMsg('')
      setSecret('')
      setPassphrase('')
      setShowNewScan(false)
      setSelectedRunId(res.run.id)
      setExpandedDomIds({})
      setOkMsg(`Connected to ${res.run.source_host} (${(res.domains ?? []).length} domains listed). Pick any client domain below and click Inspect.`)
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const scanDomainsMut = useMutation({
    mutationFn: async (domainIds: string[]) =>
      unwrap(
        await api.POST('/api/v1/migrations/{id}/scan-domains', {
          params: { path: { id: activeRunId } },
          body: { domain_ids: domainIds, auto_select: true },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: (_res, domainIds) => {
      setErrMsg('')
      if (domainIds.length === 1) {
        setExpandedDomIds((prev) => ({ ...prev, [domainIds[0]]: true }))
      }
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const planMut = useMutation({
    mutationFn: async (body: components['schemas']['Migrations-plan-updateRequest']) =>
      unwrap(
        await api.PATCH('/api/v1/migrations/{id}/plan', {
          params: { path: { id: activeRunId } },
          body,
        }),
      ),
    onSuccess: () => {
      setErrMsg('')
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const startMut = useMutation({
    mutationFn: async (domainIds?: string[]) =>
      unwrap(
        await api.POST('/api/v1/migrations/{id}/start', {
          params: { path: { id: activeRunId } },
          body: domainIds && domainIds.length > 0 ? { domain_ids: domainIds } : {},
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: (_res, domainIds) => {
      setErrMsg('')
      if (domainIds && domainIds.length === 1) {
        setExpandedDomIds((prev) => ({ ...prev, [domainIds[0]]: true }))
      }
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const deltaMut = useMutation({
    mutationFn: async (domainIds?: string[]) =>
      unwrap(
        await api.POST('/api/v1/migrations/{id}/delta', {
          params: { path: { id: activeRunId } },
          body: domainIds && domainIds.length > 0 ? { domain_ids: domainIds } : {},
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: (_res, domainIds) => {
      setErrMsg('')
      if (domainIds && domainIds.length === 1) {
        setExpandedDomIds((prev) => ({ ...prev, [domainIds[0]]: true }))
      }
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const retryMbMut = useMutation({
    mutationFn: async (mbId: string) =>
      unwrap(
        await api.POST('/api/v1/migrations/{id}/retry-mailbox/{mb_id}', {
          params: { path: { id: activeRunId, mb_id: mbId } },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
      setSingleMbSyncing(true)
    },
    onSuccess: (mb) => {
      setErrMsg('')
      if (typeof mb.delta_synced === 'number') {
        if (mb.delta_synced > 0) {
          setOkMsg(
            `Delta synced ${mb.email}: +${mb.delta_synced.toLocaleString()} new message(s) fetched (${mb.skipped_msg_count.toLocaleString()} already present · ${mb.target_msg_count.toLocaleString()}/${mb.source_msg_count.toLocaleString()} verified).`,
          )
        } else {
          setOkMsg(
            `Delta checked ${mb.email}: already up to date — 0 new messages (${mb.target_msg_count.toLocaleString()}/${mb.source_msg_count.toLocaleString()} verified).`,
          )
        }
      } else {
        setOkMsg(`Synced ${mb.email}: ${mb.current_step || mb.status}.`)
      }
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
    onSettled: () => {
      setSingleMbSyncing(false)
    },
  })

  const verifyDnsMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/migrations/{id}/verify-dns', {
          params: { path: { id: activeRunId } },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
    },
    onSuccess: (res) => {
      const m: Record<string, DNSStatusReport> = {}
      for (const item of res.items ?? []) {
        m[item.domain] = item
      }
      setDnsReports(m)
      if (res.server_identity) setLiveServerId(res.server_identity)
      setErrMsg('')
      setOkMsg(`Live DNS checked across ${(res.items ?? []).length} domain(s).`)
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const finalizeMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.DELETE('/api/v1/migrations/{id}/credentials', {
          params: { path: { id: activeRunId } },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: () => {
      setFinalizeOpen(false)
      setErrMsg('')
      setOkMsg('Source SSH credentials and temporary sync keys removed. Audit log locked.')
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const skipNextBannerResetRef = useRef(false)
  const deleteRunMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.DELETE('/api/v1/migrations/{id}', {
          params: { path: { id: activeRunId } },
        }),
      ),
    onMutate: () => {
      setErrMsg('')
      setOkMsg('')
    },
    onSuccess: () => {
      setDeleteRunOpen(false)
      skipNextBannerResetRef.current = true
      setSelectedRunId('')
      setOkMsg('Migration workspace removed (live domains & mailboxes stay untouched).')
      invalidateAll()
    },
    onError: (e: Error) => {
      setOkMsg('')
      setErrMsg(e.message)
    },
  })

  const run: MigrationRun | undefined = detailQ.data?.run
  const domains: MigrationDomain[] = detailQ.data?.domains ?? []
  const mailboxes: MigrationMailbox[] = detailQ.data?.mailboxes ?? []
  const serverIdentity: ServerMailIdentity | undefined = liveServerId ?? detailQ.data?.server_identity
  const liveTelemetry = detailQ.data?.live

  // Auto-expand already inspected or active domains when switching runs if <= 5 scanned domains
  useEffect(() => {
    if (domains.length === 0) return
    const scanned = domains.filter((d) => d.scanned && d.selected)
    if (scanned.length > 0 && scanned.length <= 3 && Object.keys(expandedDomIds).length === 0) {
      const next: Record<string, boolean> = {}
      for (const d of scanned) next[d.id] = true
      setExpandedDomIds(next)
    }
  }, [activeRunId]) // eslint-disable-line react-hooks/exhaustive-deps

  const isDiscovering = run?.status === 'discovering'
  const isRunning =
    run?.status === 'running' ||
    run?.status === 'queued' ||
    run?.status === 'delta_running' ||
    run?.status === 'delta_queued'
  const isBusy = isRunning || isDiscovering || singleMbSyncing
  const isFinalized = run?.status === 'finalized'

  // Reset transient banners & cached DNS report view when switching runs
  useEffect(() => {
    if (skipNextBannerResetRef.current) {
      skipNextBannerResetRef.current = false
    } else {
      setErrMsg('')
      setOkMsg('')
    }
    setDnsReports({})
    setDismissedIdentityWarn(false)
  }, [activeRunId])

  // Notify only when an async inspect/migrate finishes
  useEffect(() => {
    if (!run) return
    const curMode: 'inspect' | 'migrate' | null = isDiscovering ? 'inspect' : isRunning ? 'migrate' : null
    const prev = prevBusyRef.current
    if (prev.runId === run.id && prev.mode && !curMode) {
      if (prev.mode === 'inspect') {
        if (run.error_text) {
          setOkMsg('')
        } else {
          setErrMsg('')
          // MigrationMissionControl renders the live/post-inspect summary card when events exist
          setOkMsg(liveTelemetry?.events?.length ? '' : (run.current_step || 'Inspection complete.'))
        }
      } else if (prev.mode === 'migrate') {
        if (run.status === 'failed') {
          setOkMsg('')
          setErrMsg(run.error_text || run.current_step || 'Migration failed — check Activity Log below for details.')
        } else if (run.status === 'partial_failed') {
          setOkMsg('')
          setErrMsg(`Migration completed with ${run.failed_mailboxes} failed mailbox(es). Click Retry on the failed row(s) below.`)
        } else if (run.status === 'completed') {
          setErrMsg('')
          setOkMsg(
            `Migration complete — ${run.completed_mailboxes} mailbox(es) verified (${run.synced_messages.toLocaleString()} total synced messages).`,
          )
        }
      }
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
      void qc.invalidateQueries({ queryKey: ['mail-mailboxes'] })
    }
    prevBusyRef.current = { runId: run.id, mode: curMode }
  }, [run, isDiscovering, isRunning, liveTelemetry?.events?.length, qc])

  const mailboxesByDom = useMemo(() => {
    const map: Record<string, MigrationMailbox[]> = {}
    for (const m of mailboxes) {
      if (!map[m.migration_domain_id]) map[m.migration_domain_id] = []
      map[m.migration_domain_id].push(m)
    }
    return map
  }, [mailboxes])

  const counts = useMemo(() => {
    let scanned = 0
    let unscanned = 0
    let completed = 0
    let selected = 0
    for (const d of domains) {
      if (d.scanned) scanned++
      else unscanned++
      if (d.status === 'completed') completed++
      if (d.selected) selected++
    }
    return { scanned, unscanned, completed, selected }
  }, [domains])

  const selectedDomains = useMemo(() => domains.filter((d) => d.selected), [domains])
  const selectedUnscannedIds = useMemo(
    () => selectedDomains.filter((d) => !d.scanned).map((d) => d.id),
    [selectedDomains],
  )
  const selectedCompletedIds = useMemo(
    () => selectedDomains.filter((d) => d.status === 'completed' || d.status === 'partial_failed').map((d) => d.id),
    [selectedDomains],
  )
  const allSelectedAreScanned = selectedDomains.length > 0 && selectedUnscannedIds.length === 0

  const filteredDomains = useMemo(() => {
    const q = search.trim().toLowerCase()
    return domains.filter((d) => {
      if (q && !d.domain_name.toLowerCase().includes(q) && !d.cpanel_user.toLowerCase().includes(q)) {
        return false
      }
      if (listFilter === 'scanned' && !d.scanned) return false
      if (listFilter === 'unscanned' && d.scanned) return false
      if (listFilter === 'completed' && d.status !== 'completed') return false
      if (listFilter === 'selected' && !d.selected) return false
      return true
    })
  }, [domains, search, listFilter])

  const setDomainSelection = (dom: MigrationDomain, selected: boolean) => {
    planMut.mutate({
      domains: [
        {
          id: dom.id,
          selected,
          outbound_mode: dom.outbound_mode as 'direct' | 'relay',
          relay_profile_id: dom.relay_profile_id || undefined,
          apply_to_mailboxes: true,
        },
      ],
    })
  }

  const setDomainRoute = (dom: MigrationDomain, val: string) => {
    if (val === 'direct') {
      planMut.mutate({
        domains: [
          {
            id: dom.id,
            selected: dom.selected,
            outbound_mode: 'direct',
            apply_to_mailboxes: true,
          },
        ],
      })
    } else {
      planMut.mutate({
        domains: [
          {
            id: dom.id,
            selected: dom.selected,
            outbound_mode: 'relay',
            relay_profile_id: val.replace('relay:', ''),
            apply_to_mailboxes: true,
          },
        ],
      })
    }
  }

  const setSelectedBulkRoute = (val: string) => {
    if (selectedDomains.length === 0) return
    const items = selectedDomains.map((d) => ({
      id: d.id,
      selected: true,
      outbound_mode: (val === 'direct' ? 'direct' : 'relay') as 'direct' | 'relay',
      relay_profile_id: val === 'direct' ? undefined : val.replace('relay:', ''),
      apply_to_mailboxes: true,
    }))
    planMut.mutate({ domains: items })
  }

  const clearSelection = () => {
    if (selectedDomains.length === 0) return
    planMut.mutate({
      domains: selectedDomains.map((d) => ({
        id: d.id,
        selected: false,
        outbound_mode: d.outbound_mode as 'direct' | 'relay',
        relay_profile_id: d.relay_profile_id || undefined,
        apply_to_mailboxes: true,
      })),
    })
  }

  const toggleExpand = (id: string) =>
    setExpandedDomIds((prev) => ({ ...prev, [id]: !prev[id] }))

  return (
    <div className="space-y-4 p-6">
      <PageHeader
        title="cPanel Mail Migration"
        subtitle="Inspect and migrate one domain at a time — keeps existing passwords, folders, contacts, and signatures"
        meta={
          run ? (
            <div className="flex items-center gap-2">
              <Badge tone={statusTone(run.status)}>{run.status.replace('_', ' ').toUpperCase()}</Badge>
              {run.has_ssh_credentials ? (
                <Badge tone="info">SSH Connected</Badge>
              ) : (
                <Badge tone="neutral">SSH Wiped</Badge>
              )}
            </div>
          ) : undefined
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {runs.length > 0 && (
              <select
                value={showNewScan ? '' : activeRunId}
                onChange={(e) => {
                  const v = e.target.value
                  if (!v) {
                    setShowNewScan(true)
                  } else {
                    setShowNewScan(false)
                    setSelectedRunId(v)
                  }
                }}
                className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 font-mono text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.source_host} ({r.total_domains} domains)
                  </option>
                ))}
                <option value="">+ Connect Another Server</option>
              </select>
            )}
            {run && !isBusy && (
              <>
                {run.has_ssh_credentials && (
                  <Button
                    variant="secondary"
                    size="sm"
                    title="Permanently wipe source SSH credentials & temporary hashes after cutover"
                    onClick={() => setFinalizeOpen(true)}
                  >
                    <Lock className="h-3.5 w-3.5" /> Wipe SSH Key
                  </Button>
                )}
                <Button
                  variant="secondary"
                  size="sm"
                  title="Connect a different source cPanel / Maildir server"
                  onClick={() => setShowNewScan(true)}
                >
                  <Server className="h-3.5 w-3.5" /> New Server
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  title="Delete this migration workspace (keeps all migrated domains & mailboxes untouched)"
                  aria-label="Delete migration workspace"
                  onClick={() => setDeleteRunOpen(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </>
            )}
          </div>
        }
      />

      {errMsg && (
        <AlertBanner tone="danger" onDismiss={() => setErrMsg('')}>
          {errMsg}
        </AlertBanner>
      )}
      {okMsg && (
        <AlertBanner tone="success" onDismiss={() => setOkMsg('')}>
          {okMsg}
        </AlertBanner>
      )}

      {runsQ.isLoading && <SkeletonRows count={4} />}

      {/* STAGE 1: Connect Source Server */}
      {(!run || showNewScan) && !runsQ.isLoading && (
        <div className="grid gap-5 lg:grid-cols-3">
          <Card
            title="Connect Source cPanel / Mail Server"
            subtitle="Fast domain-list lookup (~2 seconds) — reads folders only when you inspect a domain"
            className="lg:col-span-2"
          >
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                discoverMut.mutate()
              }}
            >
              <div className="grid gap-3 sm:grid-cols-4">
                <Input
                  label="Source Hostname or IP"
                  placeholder="source.example.com"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  required
                  className="font-mono sm:col-span-2"
                />
                <Input
                  label="SSH Port"
                  type="number"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  required
                  className="font-mono"
                />
                <Input
                  label="SSH User"
                  value={user}
                  onChange={(e) => setUser(e.target.value)}
                  required
                  className="font-mono"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Select
                  label="Authentication"
                  value={authType}
                  onChange={(e) => setAuthType(e.target.value as 'password' | 'key')}
                >
                  <option value="password">Root SSH Password</option>
                  <option value="key">SSH Private Key (PEM / OpenSSH)</option>
                </Select>
                <Select
                  label="Roundcube Backend"
                  value={roundcubeMode}
                  onChange={(e) => setRoundcubeMode(e.target.value as 'auto' | 'sqlite' | 'mysql' | 'none')}
                >
                  <option value="auto">Auto-Detect (SQLite .rcube.db + MySQL)</option>
                  <option value="sqlite">Per-User SQLite (.rcube.db)</option>
                  <option value="mysql">Global MySQL (roundcube DB)</option>
                  <option value="none">Skip Roundcube Data</option>
                </Select>
              </div>

              {authType === 'password' ? (
                <PasswordInput
                  label="Root SSH Password"
                  noAutofill={false}
                  placeholder="Encrypted in RAM & AES-256-GCM; wipeable anytime"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  required
                />
              ) : (
                <div className="space-y-3">
                  <Textarea
                    label="SSH Private Key"
                    rows={4}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    required
                    className="font-mono text-xs"
                  />
                  <PasswordInput
                    label="Key Passphrase (optional)"
                    noAutofill={false}
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </div>
              )}

              <div className="grid gap-3 rounded border border-outline-variant bg-surface-container-lowest p-3 sm:grid-cols-2">
                <Select
                  label="Default Outbound Route"
                  value={defaultMode}
                  onChange={(e) => setDefaultMode(e.target.value as 'direct' | 'relay')}
                >
                  <option value="direct">Direct Server SMTP</option>
                  <option value="relay">Relay Profile (Brevo / SES / Smarthost)</option>
                </Select>
                {defaultMode === 'relay' && (
                  <Select
                    label="Relay Profile"
                    value={defaultRelayId}
                    onChange={(e) => setDefaultRelayId(e.target.value)}
                    required
                  >
                    <option value="">-- Select relay --</option>
                    {relays.map((rp) => (
                      <option key={rp.id} value={rp.id}>
                        {rp.name} ({rp.provider})
                      </option>
                    ))}
                  </Select>
                )}
              </div>

              <div className="flex items-center justify-end gap-2">
                {run && (
                  <Button type="button" variant="secondary" onClick={() => setShowNewScan(false)}>
                    Back to {run.source_host}
                  </Button>
                )}
                <Button type="submit" disabled={discoverMut.isPending || !host.trim() || !secret.trim()}>
                  <HardDriveDownload className="h-4 w-4" />
                  {discoverMut.isPending ? 'Connecting via SSH...' : 'Connect & List Domains'}
                </Button>
              </div>
            </form>
          </Card>

          <Card title="How One-by-One Migration Works">
            <ol className="space-y-3 text-xs text-on-surface-variant">
              <li>
                <strong className="text-on-surface">1. Quick Connect:</strong> Fetches your domain list without reading mailbox files and leaves every domain unselected.
              </li>
              <li>
                <strong className="text-on-surface">2. Pick &amp; Inspect One Domain:</strong> Click <code className="text-primary">Inspect</code> on any domain to load only its mailboxes, folder counts, existing passwords, forwarders, and Roundcube contacts/signatures.
              </li>
              <li>
                <strong className="text-on-surface">3. Migrate &amp; Verify:</strong> Choose Direct or Relay outbound routing, migrate that domain, and sign in to Webmail with the same password.
              </li>
              <li>
                <strong className="text-on-surface">4. Flip DNS & Delta Sync:</strong> Copy MX/SPF/DKIM/DMARC records right inside the domain panel and run <code className="text-primary">Delta Sync</code> after DNS switches.
              </li>
            </ol>
          </Card>
        </div>
      )}

      {/* STAGE 2: Clean One-by-One Client Workspace */}
      {run && !showNewScan && (
        <div className="space-y-4">
          {/* Live Migration / Inspect Progress Panel */}
          <MigrationMissionControl
            run={run}
            live={liveTelemetry}
            domains={domains}
            mailboxes={mailboxes}
            isBusy={isBusy}
            isDiscovering={isDiscovering}
            isRunning={isRunning || singleMbSyncing}
          />

          {run.error_text && !isBusy && <AlertBanner tone="danger">{run.error_text}</AlertBanner>}

          {!dismissedIdentityWarn && serverIdentity && (serverIdentity.warnings?.length ?? 0) > 0 && (
            <AlertBanner tone="warn" onDismiss={() => setDismissedIdentityWarn(true)}>
              <div className="space-y-1 text-xs">
                <p className="font-semibold">
                  Server Mail Identity ({serverIdentity.mail_host} · IPv4 {serverIdentity.ipv4 || '—'} {serverIdentity.ipv4_fcrdns_ok ? 'PTR ✓' : 'PTR ✗'}):
                </p>
                {(serverIdentity.warnings ?? []).map((w, idx) => (
                  <p key={idx}>• {w}</p>
                ))}
              </div>
            </AlertBanner>
          )}

          {/* Filter & Search Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-outline-variant bg-surface-container-low px-3 py-2.5">
            <div className="relative min-w-[220px] flex-1 max-w-sm">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search domain or cPanel user..."
                className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pl-8 pr-3 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {[
                { id: 'all', label: `All (${domains.length})` },
                { id: 'unscanned', label: `Not Scanned (${counts.unscanned})` },
                { id: 'scanned', label: `Inspected (${counts.scanned})` },
                { id: 'completed', label: `Migrated (${counts.completed})` },
                ...(counts.selected > 0 ? [{ id: 'selected', label: `Checked (${counts.selected})` }] : []),
              ].map((pill) => (
                <button
                  key={pill.id}
                  type="button"
                  onClick={() => setListFilter(pill.id as typeof listFilter)}
                  className={`rounded border px-2.5 py-1 font-medium transition-colors ${
                    listFilter === pill.id
                      ? 'border-primary bg-primary text-on-primary'
                      : 'border-outline-variant bg-surface-container text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  {pill.label}
                </button>
              ))}
            </div>
          </div>

          {/* Sticky Selection Bar (appears ONLY when 1+ domains are checked) */}
          {selectedDomains.length > 0 && !isBusy && !isFinalized && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-primary/50 bg-primary-container/20 px-4 py-2.5">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-semibold text-primary">{selectedDomains.length} domain(s) checked</span>
                <span className="text-on-surface-variant">·</span>
                <select
                  defaultValue=""
                  onChange={(e) => {
                    if (e.target.value) setSelectedBulkRoute(e.target.value)
                    e.target.value = ''
                  }}
                  className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-[11px] text-on-surface"
                >
                  <option value="" disabled>Apply route to checked...</option>
                  <option value="direct">Route: Direct SMTP</option>
                  {relays.map((rp) => (
                    <option key={rp.id} value={`relay:${rp.id}`}>
                      Route: {rp.name} ({rp.provider})
                    </option>
                  ))}
                </select>
                <button type="button" onClick={clearSelection} className="text-[11px] text-on-surface-variant hover:text-on-surface underline">
                  Clear selection
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {selectedUnscannedIds.length > 0 && run.has_ssh_credentials && (
                  <Button
                    size="sm"
                    onClick={() => scanDomainsMut.mutate(selectedUnscannedIds)}
                    disabled={scanDomainsMut.isPending}
                  >
                    <HardDriveDownload className="h-3.5 w-3.5" />
                    Inspect Checked ({selectedUnscannedIds.length})
                  </Button>
                )}
                {allSelectedAreScanned && run.has_ssh_credentials && (
                  <Button
                    size="sm"
                    onClick={() => startMut.mutate(selectedDomains.map((d) => d.id))}
                    disabled={startMut.isPending}
                  >
                    <Play className="h-3.5 w-3.5" />
                    Migrate Checked ({selectedDomains.length})
                  </Button>
                )}
                {selectedCompletedIds.length > 0 && run.has_ssh_credentials && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => deltaMut.mutate(selectedCompletedIds)}
                    disabled={deltaMut.isPending}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Delta Sync ({selectedCompletedIds.length})
                  </Button>
                )}
              </div>
            </div>
          )}

          {/* Unified Domain Cards (Inspect / Migrate / Parity / DNS all in one place per client) */}
          {filteredDomains.length === 0 ? (
            <EmptyState
              icon={Globe}
              title="No domains match"
              description="Try clearing your search or switching the filter pill above."
            />
          ) : (
            <div className="space-y-2.5">
              {filteredDomains.map((dom) => {
                const domMbs = mailboxesByDom[dom.id] ?? []
                const expanded = Boolean(expandedDomIds[dom.id])
                const dnsOpen = Boolean(dnsOpenDomIds[dom.id])
                const domBytes = domMbs.reduce((acc, m) => acc + (m.source_size_bytes || 0), 0)
                const domMsgs = domMbs.reduce((acc, m) => acc + (m.source_msg_count || 0), 0)
                const domSynced = domMbs.reduce((acc, m) => acc + (m.target_msg_count > 0 ? m.target_msg_count : m.synced_msg_count), 0)
                const domPending = Math.max(0, domMsgs - domSynced)
                const domHasFailedMb = domMbs.some((m) => m.status === 'failed' || m.failed_msg_count > 0)
                const rep = dnsReports[dom.domain_name]
                const persistedCheck = (dom.dns_check ?? {}) as Partial<DNSStatusReport>
                const dnsCheck: Partial<DNSStatusReport> = rep ?? persistedCheck
                const wasChecked = Boolean(dnsCheck.checked_at)
                const liveMX = Boolean(dnsCheck.mx_matches)
                const spfOK = Boolean(dnsCheck.spf_valid ?? false)
                const dkimOK = Boolean(dnsCheck.dkim_valid ?? false)
                const dmarcOK = Boolean(dnsCheck.dmarc_valid ?? false)
                const allDNSIssues = [
                  ...(dnsCheck.spf_issues ?? []),
                  ...(dnsCheck.dkim_issues ?? []),
                  ...(dnsCheck.dmarc_warnings ?? []),
                ]

                return (
                  <Card key={dom.id} noPadding>
                    {/* Domain Summary Row */}
                    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <input
                          type="checkbox"
                          checked={dom.selected}
                          disabled={isBusy || isFinalized || planMut.isPending}
                          onChange={(e) => setDomainSelection(dom, e.target.checked)}
                          className="h-4 w-4 accent-primary"
                        />
                        {dom.scanned && (
                          <button
                            type="button"
                            onClick={() => toggleExpand(dom.id)}
                            className="rounded p-0.5 text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
                            aria-label={expanded ? 'Collapse domain' : 'Expand domain'}
                          >
                            {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                          </button>
                        )}
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`font-mono text-sm font-semibold text-on-surface ${dom.scanned ? 'cursor-pointer hover:text-primary' : ''}`}
                              onClick={() => dom.scanned && toggleExpand(dom.id)}
                            >
                              {dom.domain_name}
                            </span>
                            <span className="font-mono text-[11px] text-on-surface-variant">
                              {dom.cpanel_user} · {dom.domain_type}
                            </span>
                            {!dom.scanned ? (
                              <Badge tone="neutral">Not Scanned</Badge>
                            ) : dom.status === 'provisioning' ||
                              domMbs.some((m) => m.status === 'syncing_mail' || m.status === 'syncing_profile' || m.status === 'verifying') ? (
                              <Badge tone="primary">
                                Syncing {domSynced.toLocaleString()}/{domMsgs.toLocaleString()} msgs
                              </Badge>
                            ) : dom.status === 'completed' ? (
                              domPending > 0 ? (
                                <Badge tone="warn">
                                  Delta Needed · +{domPending.toLocaleString()} new ({domSynced.toLocaleString()}/{domMsgs.toLocaleString()})
                                </Badge>
                              ) : domHasFailedMb ? (
                                <Badge tone="warn">
                                  Partial ({domSynced.toLocaleString()}/{domMsgs.toLocaleString()})
                                </Badge>
                              ) : (
                                <Badge tone="success">Migrated ✓ ({domSynced.toLocaleString()}/{domMsgs.toLocaleString()})</Badge>
                              )
                            ) : dom.status === 'failed' || dom.status === 'partial_failed' ? (
                              <Badge tone="danger">{dom.status.replace('_', ' ')}</Badge>
                            ) : (
                              <Badge tone="info">
                                Ready · {dom.mailbox_count} {dom.mailbox_count === 1 ? 'mailbox' : 'mailboxes'} · {domMsgs.toLocaleString()} msgs ({fmtBytes(domBytes)})
                              </Badge>
                            )}
                            {dom.mail_routing === 'remote' && <Badge tone="warn">Remote MX</Badge>}
                            {dom.is_suspended && <Badge tone="danger">Suspended</Badge>}
                            {liveMX && <Badge tone="success">DNS Live</Badge>}
                          </div>
                        </div>
                      </div>

                      {/* Right Actions (Clean & Non-Repetitive) */}
                      <div className="flex flex-wrap items-center gap-2">
                        <select
                          aria-label={`Route for ${dom.domain_name}`}
                          value={dom.outbound_mode === 'relay' && dom.relay_profile_id ? `relay:${dom.relay_profile_id}` : 'direct'}
                          disabled={isBusy || isFinalized || planMut.isPending}
                          onChange={(e) => setDomainRoute(dom, e.target.value)}
                          className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-[11px] text-on-surface focus:border-primary focus:outline-none"
                        >
                          <option value="direct">Direct SMTP</option>
                          {relays.map((rp) => (
                            <option key={rp.id} value={`relay:${rp.id}`}>
                              Relay: {rp.name}
                            </option>
                          ))}
                        </select>

                        {!dom.scanned ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            title="Scan only this domain's mailboxes, Maildir counts, aliases & Roundcube data"
                            disabled={isBusy || !run.has_ssh_credentials || scanDomainsMut.isPending}
                            onClick={() => scanDomainsMut.mutate([dom.id])}
                          >
                            <HardDriveDownload className="h-3.5 w-3.5" /> Inspect
                          </Button>
                        ) : dom.status === 'completed' ? (
                          <>
                            <Button
                              size="sm"
                              variant={domPending > 0 ? 'primary' : 'secondary'}
                              title="Scan cPanel Maildir for newly arrived messages across this domain with zero duplicates"
                              disabled={isBusy || !run.has_ssh_credentials || deltaMut.isPending}
                              onClick={() => deltaMut.mutate([dom.id])}
                            >
                              <RefreshCw className="h-3.5 w-3.5" /> Delta Sync
                            </Button>
                            <Button size="sm" variant="secondary" onClick={() => toggleExpand(dom.id)}>
                              {expanded ? 'Hide' : 'Details'}
                            </Button>
                          </>
                        ) : (
                          <>
                            <Button
                              size="sm"
                              title="Provision domain, DKIM, passwords & migrate all messages to local mailboxes"
                              disabled={isBusy || !run.has_ssh_credentials || startMut.isPending}
                              onClick={() => startMut.mutate([dom.id])}
                            >
                              <Play className="h-3.5 w-3.5" /> Migrate Domain
                            </Button>
                            <Button size="sm" variant="secondary" onClick={() => toggleExpand(dom.id)}>
                              {expanded ? 'Hide' : `View (${dom.mailbox_count})`}
                            </Button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* Expanded Single-Client Workspace */}
                    {dom.scanned && expanded && (
                      <div className="border-t border-outline-variant bg-surface-container-lowest/50 p-4 space-y-4">
                        {/* Warnings / Forwarders / Re-Scan / DNS Toggle Strip */}
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2 text-on-surface-variant">
                            <span>Forwarders: <strong className="text-on-surface">{dom.alias_count}</strong></span>
                            {dom.catch_all_email && (
                              <span>· Catch-all: <code className="text-primary">{dom.catch_all_email}</code></span>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            {run.has_ssh_credentials && !isBusy && (
                              <Button
                                size="sm"
                                variant="ghost"
                                title="Re-scan cPanel Maildir, passwords, aliases & Roundcube data for this domain"
                                onClick={() => scanDomainsMut.mutate([dom.id])}
                                disabled={scanDomainsMut.isPending}
                              >
                                <RotateCcw className="h-3 w-3" /> Re-Inspect
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="secondary"
                              title="View MX, SPF, DKIM, DMARC & MTA-STS DNS records for cutover"
                              onClick={() => setDnsOpenDomIds((prev) => ({ ...prev, [dom.id]: !prev[dom.id] }))}
                            >
                              <Globe className="h-3.5 w-3.5" /> {dnsOpen ? 'Hide DNS Records' : 'DNS Records'}
                            </Button>
                          </div>
                        </div>

                        {((dom.warnings?.length ?? 0) > 0 || dom.last_error) && (
                          <div className="rounded border border-warning/40 bg-warning-container/30 px-3 py-2 text-xs text-on-warning-container">
                            {dom.last_error && <p className="font-semibold text-error">Error: {dom.last_error}</p>}
                            {(dom.warnings ?? []).map((w, i) => (
                              <p key={i}>• {w}</p>
                            ))}
                          </div>
                        )}

                        {/* Mailboxes Table for THIS Domain */}
                        {domMbs.length === 0 ? (
                          <p className="text-xs text-on-surface-variant">
                            No email accounts exist on this domain ({dom.alias_count} forwarder-only alias(es)).
                          </p>
                        ) : (
                          <div className="overflow-x-auto rounded border border-outline-variant">
                            <table className="w-full border-collapse text-left text-xs">
                              <thead>
                                <tr className="border-b border-outline-variant bg-surface-container text-[11px] uppercase text-on-surface-variant">
                                  <th className="px-3 py-2">Mailbox</th>
                                  <th className="px-3 py-2">Route</th>
                                  <th className="px-3 py-2">Roundcube</th>
                                  <th className="px-3 py-2">Messages</th>
                                  <th className="px-3 py-2">Status</th>
                                  <th className="px-3 py-2 text-right">Actions</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-outline-variant">
                                {domMbs.map((mb) => {
                                  const parityList = mb.folder_parity ?? []
                                  const targetShown = mb.target_msg_count > 0 ? mb.target_msg_count : mb.synced_msg_count
                                  const mbPending = Math.max(0, mb.source_msg_count - targetShown)
                                  const needsDelta = mb.status === 'completed' && mbPending > 0
                                  const parityOk =
                                    parityList.length > 0 &&
                                    parityList.every((fp) => fp.matched) &&
                                    mbPending === 0 &&
                                    mb.failed_msg_count === 0
                                  return (
                                    <tr key={mb.id} className="hover:bg-surface-container-high/30">
                                      <td className="px-3 py-2">
                                        <div className="flex items-center gap-1.5 font-mono font-medium text-on-surface">
                                          <Mail className="h-3 w-3 text-primary" />
                                          {mb.email}
                                          {mb.is_locked_in_cpanel && <Badge tone="danger">Locked</Badge>}
                                        </div>
                                        <div className="mt-0.5 text-[11px] text-on-surface-variant">
                                          Quota: {mb.quota_bytes > 0 ? fmtBytes(mb.quota_bytes) : 'Unlimited'} · {fmtBytes(mb.source_size_bytes)}
                                        </div>
                                      </td>
                                      <td className="px-3 py-2">
                                        <select
                                          value={mb.outbound_mode === 'relay' && mb.relay_profile_id ? `relay:${mb.relay_profile_id}` : 'direct'}
                                          disabled={isBusy || isFinalized || planMut.isPending}
                                          onChange={(e) => {
                                            const val = e.target.value
                                            planMut.mutate({
                                              mailboxes: [
                                                {
                                                  id: mb.id,
                                                  selected: mb.selected,
                                                  outbound_mode: val === 'direct' ? 'direct' : 'relay',
                                                  relay_profile_id: val === 'direct' ? undefined : val.replace('relay:', ''),
                                                },
                                              ],
                                            })
                                          }}
                                          className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-[11px] text-on-surface"
                                        >
                                          <option value="direct">Direct</option>
                                          {relays.map((rp) => (
                                            <option key={rp.id} value={`relay:${rp.id}`}>
                                              {relayNameMap[rp.id] || rp.name}
                                            </option>
                                          ))}
                                        </select>
                                      </td>
                                      <td className="px-3 py-2 text-[11px] text-on-surface-variant">
                                        <div>{mb.contacts_imported || mb.contacts_count} contacts</div>
                                        <div>{mb.signatures_count} sig · {mb.filters_imported || mb.filters_count} rules</div>
                                      </td>
                                      <td className="px-3 py-2 font-mono">
                                        <div>
                                          {targetShown.toLocaleString()} / {mb.source_msg_count.toLocaleString()}
                                        </div>
                                        {parityOk ? (
                                          <span className="inline-flex items-center gap-1 text-[11px] text-success">
                                            <CheckCircle2 className="h-3 w-3" /> 100% Match
                                          </span>
                                        ) : needsDelta ? (
                                          <span className="inline-flex items-center gap-1 text-[11px] text-warning">
                                            +{mbPending.toLocaleString()} new to sync
                                          </span>
                                        ) : mb.failed_msg_count > 0 ? (
                                          <span className="inline-flex items-center gap-1 text-[11px] text-error">
                                            <ShieldAlert className="h-3 w-3" /> {mb.failed_msg_count} err
                                          </span>
                                        ) : null}
                                      </td>
                                      <td className="px-3 py-2">
                                        <Badge tone={needsDelta ? 'warn' : statusTone(mb.status)}>
                                          {needsDelta ? `delta needed (+${mbPending.toLocaleString()})` : mb.status.replace('_', ' ')}
                                        </Badge>
                                        {(needsDelta || mb.current_step) && (
                                          <div
                                            className={`mt-1 max-w-[230px] truncate font-mono text-[10px] ${
                                              mb.status === 'syncing_mail' ||
                                              mb.status === 'syncing_profile' ||
                                              mb.status === 'verifying' ||
                                              mb.status === 'provisioning'
                                                ? 'text-primary'
                                                : needsDelta
                                                  ? 'text-warning'
                                                  : 'text-on-surface-variant'
                                            }`}
                                            title={needsDelta ? `+${mbPending} new message(s) on cPanel (${targetShown}/${mb.source_msg_count} synced) — click Delta` : mb.current_step}
                                          >
                                            {needsDelta
                                              ? `+${mbPending.toLocaleString()} new on cPanel — click Delta`
                                              : mb.current_step}
                                          </div>
                                        )}
                                        {mb.last_error && (
                                          <div className="mt-0.5 max-w-[210px] truncate text-[11px] text-error" title={mb.last_error}>
                                            {mb.last_error}
                                          </div>
                                        )}
                                      </td>
                                      <td className="px-3 py-2 text-right">
                                        <div className="inline-flex items-center gap-1.5">
                                          <Button
                                            size="sm"
                                            variant="secondary"
                                            title="Compare folder-by-folder message counts between cPanel & this server"
                                            onClick={() => setParityModalMb(mb)}
                                          >
                                            Folders
                                          </Button>
                                          {run.has_ssh_credentials && !isBusy && (mb.status === 'failed' || mb.status === 'completed') && (
                                            <Button
                                              size="sm"
                                              variant="secondary"
                                              title={
                                                mb.status === 'failed'
                                                  ? 'Retry failed mailbox sync without duplicates'
                                                  : 'Delta Sync this mailbox — fetch only new emails arrived since last sync'
                                              }
                                              aria-label={
                                                mb.status === 'failed'
                                                  ? `Retry ${mb.email}`
                                                  : `Delta sync ${mb.email}`
                                              }
                                              disabled={retryMbMut.isPending}
                                              onClick={() => retryMbMut.mutate(mb.id)}
                                            >
                                              <RotateCcw
                                                className={`h-3 w-3 ${
                                                  retryMbMut.isPending && retryMbMut.variables === mb.id ? 'animate-spin text-primary' : ''
                                                }`}
                                              />
                                              <span>
                                                {retryMbMut.isPending && retryMbMut.variables === mb.id
                                                  ? 'Syncing...'
                                                  : mb.status === 'failed'
                                                    ? 'Retry'
                                                    : 'Delta'}
                                              </span>
                                            </Button>
                                          )}
                                        </div>
                                      </td>
                                    </tr>
                                  )
                                })}
                              </tbody>
                            </table>
                          </div>
                        )}

                        {/* Inline External DNS Cutover Kit for THIS Domain */}
                        {dnsOpen && (
                          <div className="rounded border border-outline-variant bg-surface-container p-3 space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <span className="font-semibold text-on-surface">External DNS Records ({dom.domain_name})</span>
                                <Badge tone={liveMX ? 'success' : 'warn'}>{liveMX ? 'MX Live Here' : 'MX Pending Cutover'}</Badge>
                                {spfOK ? (
                                  <Badge tone="success">SPF OK</Badge>
                                ) : wasChecked ? (
                                  <Badge tone="danger">SPF Issue</Badge>
                                ) : null}
                                {dkimOK ? (
                                  <Badge tone="success">DKIM OK</Badge>
                                ) : wasChecked ? (
                                  <Badge tone="danger">DKIM Missing</Badge>
                                ) : null}
                                {dmarcOK ? (
                                  <Badge tone="success">DMARC OK ({dnsCheck.dmarc_policy || 'ok'})</Badge>
                                ) : wasChecked ? (
                                  <Badge tone="warn">DMARC Missing</Badge>
                                ) : null}
                                {dnsCheck.has_tlsrpt && <Badge tone="success">TLS-RPT OK</Badge>}
                              </div>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={verifyDnsMut.isPending}
                                onClick={() => verifyDnsMut.mutate()}
                              >
                                <Globe className="h-3 w-3" /> {verifyDnsMut.isPending ? 'Checking...' : 'Check Live DNS'}
                              </Button>
                            </div>
                            {allDNSIssues.length > 0 && (
                              <div className="rounded border border-warning/40 bg-warning-container/25 px-3 py-2 text-[11px] text-on-warning-container space-y-0.5">
                                {allDNSIssues.map((iss, idx) => (
                                  <p key={idx}>• {iss}</p>
                                ))}
                              </div>
                            )}
                            <p className="text-[11px] text-on-surface-variant">
                              Note: Add these inside Cloudflare/registrar DNS for <span className="font-mono text-on-surface">{dom.domain_name}</span>. Reverse DNS (PTR) is configured once in your VPS panel ({serverIdentity?.ipv4 || 'server IP'} → {serverIdentity?.mail_host || 'mail host'}).
                            </p>
                            <div className="overflow-x-auto rounded border border-outline-variant bg-surface-container-lowest">
                              <table className="w-full border-collapse text-left font-mono text-[11px]">
                                <thead>
                                  <tr className="border-b border-outline-variant bg-surface-container text-on-surface-variant">
                                    <th className="px-2.5 py-1.5">Type</th>
                                    <th className="px-2.5 py-1.5">Host</th>
                                    <th className="px-2.5 py-1.5">Prio</th>
                                    <th className="px-2.5 py-1.5">Value</th>
                                    <th className="px-2.5 py-1.5 text-right">Copy</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-outline-variant">
                                  {(dom.recommended_dns ?? []).map((rec, i) => (
                                    <tr key={i}>
                                      <td className="px-2.5 py-1.5 font-semibold text-primary align-top">{rec.type}</td>
                                      <td className="px-2.5 py-1.5 text-on-surface align-top">{rec.name}</td>
                                      <td className="px-2.5 py-1.5 text-on-surface-variant align-top">{rec.priority !== undefined ? rec.priority : '—'}</td>
                                      <td className="px-2.5 py-1.5 max-w-lg break-all text-on-surface-variant align-top">
                                        <div>{rec.content}</div>
                                        {rec.note && <div className="mt-0.5 font-sans text-[10px] text-outline">{rec.note}</div>}
                                      </td>
                                      <td className="px-2.5 py-1.5 text-right align-top">
                                        <CopySnippet text={rec.content} />
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </Card>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* Folder Parity Detail Modal */}
      <Modal
        open={Boolean(parityModalMb)}
        onClose={() => setParityModalMb(null)}
        title={parityModalMb ? `Folder Audit · ${parityModalMb.email}` : ''}
        subtitle="Source cPanel Maildir vs Local Mailbox Folder Counts"
        maxWidth="max-w-xl"
      >
        {parityModalMb && (
          <div className="space-y-3">
            <div className="overflow-x-auto rounded border border-outline-variant">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-outline-variant bg-surface-container text-[11px] uppercase text-on-surface-variant">
                    <th className="px-3 py-2">cPanel Folder</th>
                    <th className="px-3 py-2">Target Folder</th>
                    <th className="px-3 py-2 text-right">cPanel</th>
                    <th className="px-3 py-2 text-right">Local</th>
                    <th className="px-3 py-2 text-right">Parity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant font-mono">
                  {((parityModalMb.folder_parity ?? []).length > 0
                    ? (parityModalMb.folder_parity ?? [])
                    : (parityModalMb.source_folders ?? []).map((sf) => ({
                        source_folder: sf.maildir_rel || 'INBOX',
                        target_folder: sf.imap_name,
                        role: sf.role,
                        source_count: sf.msg_count,
                        target_count: 0,
                        matched: false,
                      }))
                  ).map((row, idx) => (
                    <tr key={idx}>
                      <td className="px-3 py-2 text-on-surface">{row.source_folder}</td>
                      <td className="px-3 py-2 text-on-surface-variant">{row.target_folder}</td>
                      <td className="px-3 py-2 text-right text-on-surface">{row.source_count}</td>
                      <td className="px-3 py-2 text-right text-on-surface">{row.target_count}</td>
                      <td className="px-3 py-2 text-right">
                        <Badge tone={row.matched ? 'success' : 'neutral'}>{row.matched ? 'Match' : 'Pending'}</Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {(parityModalMb.warnings ?? []).length > 0 && (
              <AlertBanner tone="warn" title="Account Notes">
                {(parityModalMb.warnings ?? []).map((w, i) => (
                  <div key={i}>• {w}</div>
                ))}
              </AlertBanner>
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={finalizeOpen}
        onClose={() => setFinalizeOpen(false)}
        onConfirm={() => finalizeMut.mutate()}
        title="Wipe Source SSH Credentials?"
        description="Permanently erases encrypted SSH credentials, shadow password copies, and temporary sync keys for this server connection while keeping all migrated data and reports intact."
        confirmLabel="Erase SSH Credentials"
        pendingLabel="Wiping..."
        isPending={finalizeMut.isPending}
        tone="primary"
      />

      <ConfirmDialog
        open={deleteRunOpen}
        onClose={() => setDeleteRunOpen(false)}
        onConfirm={() => deleteRunMut.mutate()}
        title="Remove Migration Workspace?"
        description="Deletes only this migration session log. Live migrated domains, mailboxes, emails, and contacts on this server stay untouched."
        confirmLabel="Delete Session"
        pendingLabel="Deleting..."
        isPending={deleteRunMut.isPending}
        tone="danger"
      />
    </div>
  )
}
