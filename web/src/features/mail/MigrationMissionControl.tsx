import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Gauge,
  HardDrive,
  Mail,
  Terminal,
  Zap,
} from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui'

type MigrationRun = components['schemas']['MigrationRunDTO']
type MigrationDomain = components['schemas']['MigrationDomainDTO']
type MigrationMailbox = components['schemas']['MigrationMailboxDTO']
type LiveTelemetry = components['schemas']['LiveTelemetry']

function fmtBytes(n: number): string {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = n
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`
}

function fmtDuration(totalSec: number): string {
  if (!Number.isFinite(totalSec) || totalSec < 0) return '--:--'
  const s = Math.floor(totalSec)
  const hrs = Math.floor(s / 3600)
  const mins = Math.floor((s % 3600) / 60)
  const secs = s % 60
  const pad = (v: number) => String(v).padStart(2, '0')
  return hrs > 0 ? `${hrs}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`
}

function stageLabel(stage: string): string {
  switch (stage) {
    case 'scanning_maildir':
      return 'Scanning Maildir'
    case 'connecting_imap':
      return 'Connecting IMAPS'
    case 'streaming_mail':
      return 'Streaming IMAP'
    case 'syncing_profile':
      return 'Roundcube JMAP'
    case 'verifying_parity':
      return 'Parity Verify'
    default:
      return stage.replace(/_/g, ' ')
  }
}

function stageTone(stage: string): 'primary' | 'info' | 'success' | 'warn' | 'neutral' {
  switch (stage) {
    case 'streaming_mail':
      return 'primary'
    case 'syncing_profile':
      return 'info'
    case 'verifying_parity':
      return 'success'
    case 'connecting_imap':
    case 'scanning_maildir':
      return 'warn'
    default:
      return 'neutral'
  }
}

export function MigrationMissionControl({
  run,
  live,
  domains,
  mailboxes,
  isBusy,
  isDiscovering,
  isRunning,
}: {
  run: MigrationRun
  live?: LiveTelemetry
  domains: MigrationDomain[]
  mailboxes: MigrationMailbox[]
  isBusy: boolean
  isDiscovering: boolean
  isRunning: boolean
}) {
  const events = live?.events ?? []
  const workers = live?.active_workers ?? []

  // Keep progress panel focused by default; only expand raw event console on failure or click
  const [logOpen, setLogOpen] = useState(false)
  const [collapsedPostRun, setCollapsedPostRun] = useState(false)
  const [followTail, setFollowTail] = useState(true)
  const logBoxRef = useRef<HTMLDivElement | null>(null)

  // Client-side smooth 1s elapsed ticker synced with server started_at_unix
  const [nowMs, setNowMs] = useState(() => Date.now())
  useEffect(() => {
    if (!isBusy) return
    setCollapsedPostRun(false)
    setLogOpen(false)
    const id = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [isBusy])

  useEffect(() => {
    if (followTail && logOpen && logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight
    }
  }, [events.length, followTail, logOpen])

  const elapsedSec = useMemo(() => {
    if (!isBusy && live?.elapsed_seconds != null) return live.elapsed_seconds
    if (live?.started_at_unix && live.started_at_unix > 0) {
      return Math.max(0, Math.floor((nowMs - live.started_at_unix) / 1000))
    }
    if (run.started_at) {
      const parsed = Date.parse(run.started_at)
      if (!Number.isNaN(parsed)) return Math.max(0, Math.floor((nowMs - parsed) / 1000))
    }
    return live?.elapsed_seconds ?? 0
  }, [isBusy, live?.elapsed_seconds, live?.started_at_unix, nowMs, run.started_at])

  // Aggregate live mailbox metrics from telemetry or saved rows
  const isInspectMode = isDiscovering || live?.mode === 'inspect'
  const inspectDeltaPending = useMemo(() => {
    const completedMbs = mailboxes.filter((m) => m.status === 'completed')
    const fromMbs = completedMbs.reduce((acc, m) => {
      const target = m.target_msg_count > 0 ? m.target_msg_count : m.synced_msg_count
      return acc + Math.max(0, m.source_msg_count - target)
    }, 0)
    if (fromMbs > 0) return fromMbs
    if (isInspectMode && (live?.synced_messages ?? 0) > 0 && (live?.total_messages ?? 0) > (live?.synced_messages ?? 0)) {
      return (live?.total_messages ?? 0) - (live?.synced_messages ?? 0)
    }
    return 0
  }, [isInspectMode, live?.synced_messages, live?.total_messages, mailboxes])

  const metrics = useMemo(() => {
    const selectedMbs = mailboxes.filter((m) => m.selected)
    const totalMsgs = live && live.total_messages > 0 ? live.total_messages : run.total_source_messages
    const syncedMsgs = live ? live.synced_messages : run.synced_messages
    const skippedMsgs = live?.skipped_messages ?? 0
    const failedMsgs = live?.failed_messages ?? 0
    const totalBytes = live && live.total_bytes > 0 ? live.total_bytes : run.total_source_bytes
    const bytesSynced = live?.bytes_synced ?? 0
    const mbsTotal = live && live.mailboxes_total > 0 ? live.mailboxes_total : Math.max(run.selected_mailboxes, selectedMbs.length)
    const mbsDone = live ? live.mailboxes_done : run.completed_mailboxes + run.failed_mailboxes

    let pct = 0
    if (isInspectMode) {
      const dtot = live?.domains_total || domains.filter((d) => d.selected).length || 1
      const ddone = !isBusy && live?.phase === 'completed' ? dtot : live?.domains_done || 0
      pct = Math.min(100, Math.round((ddone / Math.max(1, dtot)) * 100))
    } else if (totalMsgs > 0) {
      pct = Math.min(100, Math.round((syncedMsgs / totalMsgs) * 100))
    } else if (mbsTotal > 0) {
      pct = Math.min(100, Math.round((mbsDone / mbsTotal) * 100))
    }

    return {
      totalMsgs,
      syncedMsgs,
      skippedMsgs,
      failedMsgs,
      totalBytes,
      bytesSynced,
      mbsTotal,
      mbsDone,
      pct,
    }
  }, [domains, isBusy, isInspectMode, live, mailboxes, run])

  // Pipeline steps
  const phase = live?.phase || (isDiscovering ? 'inspecting' : isRunning ? 'provisioning' : 'completed')
  useEffect(() => {
    if (phase === 'failed' || phase === 'partial_failed' || (!isBusy && Boolean(run.error_text))) {
      setLogOpen(true)
    }
  }, [phase, isBusy, run.error_text])
  const pipelineSteps = useMemo(() => {
    if (isInspectMode) {
      const doneAll = !isBusy && phase === 'completed'
      const step3State: 'done' | 'warn' | 'pending' = !doneAll
        ? 'pending'
        : inspectDeltaPending > 0
          ? 'warn'
          : 'done'
      const step3Label = !doneAll
        ? 'Update Inventory'
        : inspectDeltaPending > 0
          ? `+${inspectDeltaPending.toLocaleString()} New Mail Found`
          : 'Inventory Up to Date'
      return [
        { id: 'ssh', label: 'SSH Tunnel', state: phase === 'connecting' ? ('active' as const) : ('done' as const) },
        {
          id: 'scan',
          label: `Scan Domains (${live?.domains_done ?? 0}/${live?.domains_total || 1})`,
          state: doneAll ? ('done' as const) : phase === 'inspecting' ? ('active' as const) : ('pending' as const),
        },
        { id: 'ready', label: step3Label, state: step3State },
      ]
    }

    const stepRank: Record<string, number> = {
      connecting: 1,
      provisioning: 2,
      streaming: 3,
      profiles: 4,
      verifying: 4,
      completed: 5,
      partial_failed: 5,
      failed: 5,
    }
    const r = stepRank[phase] ?? (isRunning ? 2 : 5)
    const hasProfileOrVerifyWorker = workers.some(
      (w) => w.stage === 'syncing_profile' || w.stage === 'verifying_parity',
    )
    const activeRank = r === 3 && hasProfileOrVerifyWorker && metrics.pct >= 98 ? 4 : r

    const stateFor = (idx: number): 'done' | 'active' | 'pending' => {
      if (!isBusy && (phase === 'completed' || phase === 'partial_failed')) return 'done'
      if (activeRank > idx) return 'done'
      if (activeRank === idx) return 'active'
      return 'pending'
    }

    return [
      { id: 'connect', label: 'SSH Connect', state: stateFor(1) },
      { id: 'provision', label: 'Domains, DKIM & Accounts', state: stateFor(2) },
      { id: 'stream', label: 'IMAP Mail Stream', state: stateFor(3) },
      { id: 'parity', label: 'Roundcube & Parity Audit', state: stateFor(4) },
    ] as const
  }, [inspectDeltaPending, isBusy, isInspectMode, isRunning, live?.domains_done, live?.domains_total, metrics.pct, phase, workers])

  // Do not render when idle & no recent live telemetry events exist
  if (!isBusy && events.length === 0) {
    return null
  }

  // Collapsed bar after operation completion so user has clean summary + 1-click log inspect
  if (!isBusy && collapsedPostRun) {
    const postCount = isInspectMode ? metrics.totalMsgs : metrics.syncedMsgs
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-outline-variant bg-surface-container-low px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2.5">
          {inspectDeltaPending > 0 && isInspectMode ? (
            <AlertTriangle className="h-4 w-4 text-warning" />
          ) : (
            <CheckCircle2 className="h-4 w-4 text-success" />
          )}
          <span className="font-medium text-on-surface">{live?.phase_label || run.current_step}</span>
          <span className="font-mono text-on-surface-variant">
            · {fmtDuration(elapsedSec)} · {postCount.toLocaleString()} {isInspectMode ? 'source msgs' : 'msgs'} · {events.length} log entries
          </span>
        </div>
        <button
          type="button"
          onClick={() => setCollapsedPostRun(false)}
          className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container px-2.5 py-1 font-medium text-on-surface hover:border-primary/60"
        >
          <Terminal className="h-3.5 w-3.5 text-primary" /> Show Activity Log
        </button>
      </div>
    )
  }

  return (
    <div className="overflow-hidden rounded-md border border-primary/45 bg-surface-container-low shadow-lg shadow-black/25">
      {/* Top Status & Pipeline Header */}
      <div className="border-b border-outline-variant bg-surface-container px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-2.5">
            {isBusy ? (
              <span className="relative flex h-2.5 w-2.5 shrink-0">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-primary opacity-75" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-primary" />
              </span>
            ) : phase === 'failed' ? (
              <span className="inline-flex h-2.5 w-2.5 rounded-full bg-error" />
            ) : isInspectMode && inspectDeltaPending > 0 ? (
              <AlertTriangle className="h-4 w-4 shrink-0 text-warning" />
            ) : (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-success" />
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-primary">
                  {isInspectMode ? 'Domain Inspection' : 'Live Migration Progress'}
                </span>
                <Badge
                  tone={
                    isBusy
                      ? 'primary'
                      : phase === 'failed'
                        ? 'danger'
                        : isInspectMode && inspectDeltaPending > 0
                          ? 'warn'
                          : 'success'
                  }
                >
                  {isInspectMode && !isBusy && inspectDeltaPending > 0
                    ? `Delta Needed (+${inspectDeltaPending.toLocaleString()} new)`
                    : live?.phase_label || run.status.replace('_', ' ')}
                </Badge>
              </div>
              <p className="mt-0.5 truncate font-mono text-xs text-on-surface">
                {live?.step_detail || run.current_step || 'Working...'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 font-mono text-xs text-on-surface">
              <Clock className="h-3.5 w-3.5 text-primary" />
              <span className="tabular-nums">{fmtDuration(elapsedSec)}</span>
            </div>
            {isRunning && live && live.eta_seconds > 0 && (
              <div className="flex items-center gap-1.5 rounded border border-primary/35 bg-primary-container/25 px-2.5 py-1 font-mono text-xs text-primary">
                <Zap className="h-3.5 w-3.5" />
                <span className="tabular-nums">ETA ~{fmtDuration(live.eta_seconds)}</span>
              </div>
            )}
            {events.length > 0 && (
              <button
                type="button"
                onClick={() => setLogOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                  logOpen
                    ? 'border-primary/60 bg-primary/15 text-primary'
                    : 'border-outline-variant bg-surface-container-lowest text-on-surface-variant hover:border-primary/50 hover:text-on-surface'
                }`}
              >
                <Terminal className="h-3 w-3" />
                <span>Logs ({events.length})</span>
              </button>
            )}
            {!isBusy && (
              <button
                type="button"
                onClick={() => setCollapsedPostRun(true)}
                className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 text-[11px] text-on-surface-variant hover:text-on-surface"
              >
                Dismiss
              </button>
            )}
          </div>
        </div>

        {/* 3 or 4-Stage Pipeline Stepper */}
        <div className={`mt-3 grid gap-2 ${pipelineSteps.length === 3 ? 'sm:grid-cols-3' : 'sm:grid-cols-4'}`}>
          {pipelineSteps.map((st, idx) => (
            <div
              key={st.id}
              className={`flex items-center gap-2 rounded border px-2.5 py-1.5 text-[11px] transition-colors ${
                st.state === 'active'
                  ? 'border-primary/60 bg-primary-container/30 text-on-surface font-semibold'
                  : st.state === 'warn'
                    ? 'border-warning/45 bg-warning-container/25 text-warning font-semibold'
                    : st.state === 'done'
                      ? 'border-success/35 bg-success/10 text-success'
                      : 'border-outline-variant/60 bg-surface-container-lowest/60 text-on-surface-variant'
              }`}
            >
              <span
                className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full font-mono text-[10px] ${
                  st.state === 'active'
                    ? 'bg-primary text-on-primary'
                    : st.state === 'warn'
                      ? 'bg-warning text-black font-bold'
                      : st.state === 'done'
                        ? 'bg-success text-black font-bold'
                        : 'bg-surface-container-highest text-on-surface-variant'
                }`}
              >
                {st.state === 'done' ? '✓' : st.state === 'warn' ? '!' : idx + 1}
              </span>
              <span className="truncate">{st.label}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Main Progress & Live Metrics */}
      <div className="space-y-4 p-4">
        {/* Progress Bar */}
        <div>
          <div className="mb-1.5 flex items-center justify-between text-xs">
            <span className="font-medium text-on-surface-variant">
              {isInspectMode
                ? isBusy
                  ? `Inspecting ${live?.domains_done ?? 0} of ${live?.domains_total || 1} selected domain(s)`
                  : `Inspected ${live?.domains_done ?? 1} domain(s) · ${metrics.totalMsgs.toLocaleString()} source msgs (${metrics.syncedMsgs.toLocaleString()} already synced)`
                : phase === 'connecting' || phase === 'provisioning'
                  ? 'Preparing domains, DKIM keys & mailbox credentials before streaming...'
                  : `Overall Mail Transfer Progress (${metrics.syncedMsgs.toLocaleString()} / ${metrics.totalMsgs.toLocaleString()} msgs)`}
            </span>
            <span className="font-mono font-semibold tabular-nums text-primary">{metrics.pct}%</span>
          </div>
          <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-surface-container-highest">
            {isBusy && (phase === 'connecting' || phase === 'provisioning') && metrics.pct === 0 ? (
              <div className="h-full w-1/3 animate-pulse rounded-full bg-gradient-to-r from-primary/60 via-primary to-primary/60" />
            ) : (
              <div
                className="h-full rounded-full bg-gradient-to-r from-primary/80 to-primary transition-all duration-500"
                style={{ width: `${metrics.pct}%` }}
              />
            )}
          </div>
        </div>

        {/* Inspect Summary Strip OR Live Transfer Telemetry Strip */}
        {isInspectMode ? (
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Domains Inspected</span>
                <Cpu className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {live?.domains_done ?? 0}{' '}
                <span className="text-xs font-normal text-on-surface-variant">/ {live?.domains_total || 1}</span>
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                {isBusy ? 'Scanning source server' : 'Source Maildir & Roundcube'}
              </div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Mailboxes Inspected</span>
                <Mail className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {metrics.mbsTotal.toLocaleString()}
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">Accounts discovered in scan</div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Source Mail Volume</span>
                <HardDrive className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {metrics.totalMsgs.toLocaleString()} msgs
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">{fmtBytes(metrics.totalBytes)} on cPanel</div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Sync Status</span>
                <Activity className="h-3.5 w-3.5 text-primary" />
              </div>
              <div
                className={`mt-1 font-mono text-sm font-semibold tabular-nums ${
                  isBusy
                    ? 'text-on-surface'
                    : inspectDeltaPending > 0
                      ? 'text-warning'
                      : metrics.syncedMsgs >= metrics.totalMsgs && metrics.totalMsgs > 0
                        ? 'text-success'
                        : 'text-primary'
                }`}
              >
                {isBusy
                  ? 'Checking...'
                  : inspectDeltaPending > 0
                    ? `+${inspectDeltaPending.toLocaleString()} new mail`
                    : metrics.syncedMsgs >= metrics.totalMsgs && metrics.totalMsgs > 0
                      ? '100% In Sync'
                      : 'Ready to Migrate'}
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                {isBusy
                  ? 'Comparing Maildir counts'
                  : inspectDeltaPending > 0
                    ? `${metrics.syncedMsgs.toLocaleString()} / ${metrics.totalMsgs.toLocaleString()} synced — run Delta Sync`
                    : metrics.syncedMsgs > 0
                      ? `${metrics.syncedMsgs.toLocaleString()} / ${metrics.totalMsgs.toLocaleString()} verified`
                      : 'Select domains below to migrate'}
              </div>
            </div>
          </div>
        ) : (
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Messages</span>
                <Mail className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {metrics.syncedMsgs.toLocaleString()}{' '}
                <span className="text-xs font-normal text-on-surface-variant">
                  / {metrics.totalMsgs.toLocaleString()}
                </span>
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                {metrics.skippedMsgs > 0 && <span>{metrics.skippedMsgs.toLocaleString()} already synced · </span>}
                {metrics.failedMsgs > 0 ? (
                  <span className="text-error">{metrics.failedMsgs} errors</span>
                ) : (
                  <span>0 errors</span>
                )}
              </div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Throughput</span>
                <Gauge className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {live && live.msgs_per_sec > 0 ? `${live.msgs_per_sec.toFixed(1)} msg/s` : '—'}
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                {live && live.bytes_per_sec > 0 ? `${fmtBytes(live.bytes_per_sec)}/s` : 'Connecting stream'}
              </div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Mailboxes & Workers</span>
                <Cpu className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {metrics.mbsDone} / {metrics.mbsTotal} done
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-primary">
                {workers.length > 0 ? `${workers.length} active` : isBusy ? 'Starting sync' : 'Idle'}
              </div>
            </div>

            <div className="rounded border border-outline-variant bg-surface-container-lowest p-2.5">
              <div className="flex items-center justify-between text-[11px] text-on-surface-variant">
                <span>Volume</span>
                <Activity className="h-3.5 w-3.5 text-primary" />
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-on-surface">
                {fmtBytes(metrics.bytesSynced)}
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                Target total: {fmtBytes(metrics.totalBytes)}
              </div>
            </div>
          </div>
        )}

        {/* Active Parallel Mailboxes */}
        {workers.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
              <span>Active Mailboxes ({workers.length})</span>
              <span className="font-mono font-normal">Up to 4 concurrent SFTP + IMAPS syncs</span>
            </div>
            <div className="grid gap-2.5 md:grid-cols-2">
              {workers.map((w) => (
                <div
                  key={w.email}
                  className="rounded border border-primary/30 bg-surface-container-lowest p-3 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-on-surface">{w.email}</span>
                    <Badge tone={stageTone(w.stage)}>{stageLabel(w.stage)}</Badge>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                    <span className="truncate font-mono">
                      {w.folder ? (
                        <>
                          Folder: <strong className="text-on-surface">{w.folder}</strong>
                          {w.folder_total > 0 ? ` (${w.folder_current}/${w.folder_total})` : ''}
                        </>
                      ) : (
                        w.step
                      )}
                    </span>
                    <span className="shrink-0 font-mono tabular-nums text-primary">
                      {w.mailbox_synced.toLocaleString()}/{w.mailbox_total.toLocaleString()} ({w.pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-container-highest">
                    <div
                      className="h-full rounded-full bg-primary transition-all duration-300"
                      style={{ width: `${Math.max(4, w.pct)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* On-demand Real-Time Event Console (hidden by default; auto-expands on failure) */}
        {events.length > 0 && logOpen && (
          <div className="rounded border border-outline-variant bg-[#070708]">
            <div className="flex items-center justify-between border-b border-outline-variant/60 px-3 py-1.5">
              <span className="flex items-center gap-1.5 font-mono text-[11px] font-medium text-on-surface">
                <Terminal className="h-3.5 w-3.5 text-primary" />
                Live Activity Stream ({events.length})
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setFollowTail((v) => !v)}
                  className={`rounded px-2 py-0.5 font-mono text-[10px] ${
                    followTail ? 'bg-primary/20 text-primary' : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  {followTail ? 'Auto-scroll ON' : 'Auto-scroll OFF'}
                </button>
                <button
                  type="button"
                  onClick={() => setLogOpen(false)}
                  className="rounded px-2 py-0.5 font-mono text-[10px] text-on-surface-variant hover:text-on-surface"
                >
                  Hide
                </button>
              </div>
            </div>
            <div
              ref={logBoxRef}
              className="max-h-48 overflow-y-auto px-3 py-2 font-mono text-[11px] leading-relaxed"
            >
              {events.map((ev, idx) => {
                const color =
                  ev.level === 'ok'
                    ? 'text-emerald-400'
                    : ev.level === 'warn'
                      ? 'text-amber-400'
                      : ev.level === 'error'
                        ? 'text-rose-400'
                        : 'text-primary'
                return (
                  <div key={`${ev.timestamp_unix}-${idx}`} className="flex items-start gap-2 py-0.5">
                    <span className="shrink-0 text-stone-500">[{ev.timestamp}]</span>
                    <span className={`shrink-0 uppercase ${color}`}>[{ev.scope}]</span>
                    <span className="break-all text-stone-200">{ev.message}</span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
