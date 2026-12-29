import { useMemo, useState } from 'react'

export interface TSPoint {
  bucket_ts: string
  messages_total: number
  inbound_messages: number
  outbound_messages: number
  internal_messages: number
  unique_recipients: number
  confirmed_delivered: number
  first_attempt_delivered: number
  retried_delivered: number
  relayed_handoff: number
  deferred_active: number
  bounced_hard: number
  blocked_policy: number
  blocked_spam: number
  spam_complaints: number
  total_size_bytes: number
  avg_latency_ms: number
}

function fmtShortTime(iso: string, gran: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  if (gran === 'hour') {
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false })
  }
  if (gran === 'month') {
    return d.toLocaleDateString(undefined, { month: 'short', year: '2-digit' })
  }
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}

export function fmtCompact(n: number): string {
  if (!Number.isFinite(n)) return '0'
  if (Math.abs(n) >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (Math.abs(n) >= 10_000) return `${(n / 1_000).toFixed(1)}k`
  return Math.round(n).toLocaleString()
}

export function fmtBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

export function fmtDurationMs(ms: number, zeroAsValue = false): string {
  if (!Number.isFinite(ms) || ms < 0) return '—'
  if (ms === 0) return zeroAsValue ? '< 1 ms' : '—'
  if (ms < 1) return '< 1 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  return `${(ms / 60_000).toFixed(1)} min`
}

interface TimeSeriesChartProps {
  points: TSPoint[]
  previousPoints?: TSPoint[]
  granularity: string
  mode: 'outcomes' | 'direction'
  showCompare?: boolean
  onSelectBucket?: (bucketIso: string) => void
}

export function TimeSeriesStackedChart({
  points,
  previousPoints = [],
  granularity,
  mode,
  showCompare = false,
  onSelectBucket,
}: TimeSeriesChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const maxY = useMemo(() => {
    let m = 1
    points.forEach((p, idx) => {
      const stackSum =
        mode === 'outcomes'
          ? p.confirmed_delivered +
            p.relayed_handoff +
            p.deferred_active +
            p.bounced_hard +
            p.blocked_policy +
            p.blocked_spam
          : Math.max(p.messages_total, p.inbound_messages + p.outbound_messages + p.internal_messages)
      if (stackSum > m) m = stackSum
      if (showCompare && previousPoints[idx]) {
        const prevVal =
          mode === 'outcomes'
            ? previousPoints[idx].unique_recipients
            : previousPoints[idx].messages_total
        if (prevVal > m) m = prevVal
      }
    })
    return m
  }, [points, previousPoints, mode, showCompare])

  const width = 880
  const height = 220
  const padL = 44
  const padR = 14
  const padT = 12
  const padB = 28
  const innerW = width - padL - padR
  const innerH = height - padT - padB
  const colW = innerW / Math.max(1, points.length)
  const barW = Math.max(3, Math.min(28, colW * 0.7))

  const comparePath = useMemo(() => {
    if (!showCompare || points.length === 0 || previousPoints.length === 0) return ''
    const len = Math.min(points.length, previousPoints.length)
    const coords: string[] = []
    for (let i = 0; i < len; i++) {
      const x = padL + i * colW + colW / 2
      const val =
        mode === 'outcomes' ? previousPoints[i].unique_recipients : previousPoints[i].messages_total
      const y = padT + innerH - (val / maxY) * innerH
      coords.push(`${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`)
    }
    return coords.join(' ')
  }, [showCompare, previousPoints, points.length, colW, innerH, maxY, mode])

  if (points.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center rounded border border-dashed border-outline-variant bg-surface-container-lowest/40 text-xs text-on-surface-variant">
        No time-series data recorded in the selected range.
      </div>
    )
  }

  const active = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : null
  const activePrev = hoverIdx !== null && previousPoints[hoverIdx] ? previousPoints[hoverIdx] : null

  return (
    <div className="space-y-3">
      <div className="relative w-full overflow-x-auto">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-56 w-full min-w-[540px] select-none"
          role="img"
          aria-label="Mail volume and delivery outcome chart"
          onMouseLeave={() => setHoverIdx(null)}
        >
          {/* Horizontal grid lines */}
          {[0, 0.25, 0.5, 0.75, 1].map((t, idx) => {
            const y = padT + innerH * (1 - t)
            const tickVal = Math.round(maxY * t)
            const prevTickVal = idx > 0 ? Math.round(maxY * [0, 0.25, 0.5, 0.75, 1][idx - 1]) : -1
            return (
              <g key={t}>
                <line
                  x1={padL}
                  x2={width - padR}
                  y1={y}
                  y2={y}
                  stroke="currentColor"
                  strokeOpacity={0.09}
                  strokeDasharray={t > 0 ? '3 3' : undefined}
                />
                {(idx === 0 || tickVal !== prevTickVal) && (
                  <text
                    x={padL - 6}
                    y={y + 3}
                    textAnchor="end"
                    className="fill-on-surface-variant font-mono text-[9px]"
                  >
                    {fmtCompact(tickVal)}
                  </text>
                )}
              </g>
            )
          })}

          {/* Stacked columns */}
          {points.map((p, i) => {
            const x = padL + i * colW + (colW - barW) / 2
            const segments =
              mode === 'outcomes'
                ? [
                    { val: p.confirmed_delivered, color: '#10B981', label: 'Confirmed' },
                    { val: p.relayed_handoff, color: '#FAC921', label: 'Relayed' },
                    { val: p.deferred_active, color: '#D97706', label: 'Deferred' },
                    { val: p.bounced_hard, color: '#E11D48', label: 'Bounced' },
                    { val: p.blocked_policy + p.blocked_spam, color: '#0EA5E9', label: 'Blocked' },
                  ]
                : [
                    { val: p.inbound_messages, color: '#10B981', label: 'Inbound' },
                    { val: p.outbound_messages, color: '#FAC921', label: 'Outbound' },
                    { val: p.internal_messages, color: '#0EA5E9', label: 'Internal' },
                  ]

            let curTop = padT + innerH
            const isHover = hoverIdx === i
            const showTick =
              points.length <= 14 || i === 0 || i === points.length - 1 || i % Math.ceil(points.length / 7) === 0

            return (
              <g
                key={p.bucket_ts}
                tabIndex={0}
                role="button"
                aria-label={`${fmtShortTime(p.bucket_ts, granularity)}: ${p.messages_total} messages, ${p.confirmed_delivered} confirmed, ${p.bounced_hard} bounced`}
                className="cursor-pointer outline-none"
                onMouseEnter={() => setHoverIdx(i)}
                onFocus={() => setHoverIdx(i)}
                onClick={() => onSelectBucket?.(p.bucket_ts)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onSelectBucket?.(p.bucket_ts)
                  }
                }}
              >
                <rect
                  x={padL + i * colW}
                  y={padT}
                  width={colW}
                  height={innerH}
                  fill={isHover ? '#FAC921' : 'transparent'}
                  fillOpacity={isHover ? 0.08 : 0}
                />
                {segments.map((seg) => {
                  if (seg.val <= 0) return null
                  const h = Math.max(1.5, (seg.val / maxY) * innerH)
                  curTop -= h
                  return (
                    <rect
                      key={seg.label}
                      x={x}
                      y={curTop}
                      width={barW}
                      height={h}
                      rx={1}
                      fill={seg.color}
                      fillOpacity={hoverIdx === null || isHover ? 0.92 : 0.45}
                    />
                  )
                })}
                {showTick && (
                  <text
                    x={padL + i * colW + colW / 2}
                    y={height - 8}
                    textAnchor="middle"
                    className="fill-on-surface-variant font-mono text-[9px]"
                  >
                    {fmtShortTime(p.bucket_ts, granularity)}
                  </text>
                )}
              </g>
            )
          })}

          {/* Comparison overlay line */}
          {comparePath && (
            <path
              d={comparePath}
              fill="none"
              stroke="#9CA3AF"
              strokeWidth={1.6}
              strokeDasharray="4 3"
              pointerEvents="none"
            />
          )}
        </svg>
      </div>

      {/* Hover details strip + legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-outline-variant/60 pt-2.5 text-xs">
        {active ? (
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-on-surface">
            <span className="font-semibold text-primary">
              {new Date(active.bucket_ts).toLocaleString(undefined, {
                month: 'short',
                day: 'numeric',
                hour: granularity === 'hour' ? '2-digit' : undefined,
                minute: granularity === 'hour' ? '2-digit' : undefined,
              })}
            </span>
            <span>Msg: {active.messages_total}</span>
            <span className="text-success">Confirmed: {active.confirmed_delivered}</span>
            <span className="text-primary">Relayed: {active.relayed_handoff}</span>
            <span className="text-warning">Deferred: {active.deferred_active}</span>
            <span className="text-error">Bounced: {active.bounced_hard}</span>
            <span className="text-info">Blocked: {active.blocked_policy + active.blocked_spam}</span>
            {showCompare && activePrev && (
              <span className="text-on-surface-variant">
                (Prev: {mode === 'outcomes' ? activePrev.unique_recipients : activePrev.messages_total})
              </span>
            )}
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-on-surface-variant">
            {mode === 'outcomes' ? (
              <>
                <LegendDot color="#10B981" label="Confirmed Delivered" />
                <LegendDot color="#FAC921" label="Relayed (Unconfirmed)" />
                <LegendDot color="#D97706" label="Deferred" />
                <LegendDot color="#E11D48" label="Hard Bounced" />
                <LegendDot color="#0EA5E9" label="Blocked / Spam" />
              </>
            ) : (
              <>
                <LegendDot color="#10B981" label="Inbound" />
                <LegendDot color="#FAC921" label="Outbound" />
                <LegendDot color="#0EA5E9" label="Internal" />
              </>
            )}
            {showCompare && <span className="font-mono text-[10px] text-on-surface-variant">— Dashed: Previous Period</span>}
          </div>
        )}
        {onSelectBucket && (
          <span className="font-mono text-[10px] text-on-surface-variant">
            Click any bar to inspect Activity
          </span>
        )}
      </div>
    </div>
  )
}

function LegendDot({ color, label }: { color: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
      <span>{label}</span>
    </span>
  )
}

export function OutcomeFunnelBar({
  confirmedDelivered,
  relayedHandoff,
  deferredActive,
  bouncedHard,
  blockedPolicy,
  blockedSpam,
  pendingUnknown,
}: {
  confirmedDelivered: number
  relayedHandoff: number
  deferredActive: number
  bouncedHard: number
  blockedPolicy: number
  blockedSpam: number
  pendingUnknown: number
}) {
  const rows = [
    { label: 'Confirmed Delivered', count: confirmedDelivered, color: '#10B981', hint: 'Verified final mailbox or MX 250 acceptance' },
    { label: 'Relayed Handoff (Pending Webhook)', count: relayedHandoff, color: '#FAC921', hint: 'Accepted by configured SMTP relay; final destination webhook pending or SMTP-only relay' },
    { label: 'Deferred / Retrying', count: deferredActive, color: '#D97706', hint: 'Temporary 4xx / connection throttling; retrying in queue' },
    { label: 'Hard Bounced / Failed', count: bouncedHard, color: '#E11D48', hint: 'Permanent 5xx bounce or expired in queue' },
    { label: 'Blocked by Rule / Policy', count: blockedPolicy, color: '#0EA5E9', hint: 'Blocked intentionally by ManekPanel rule, rate limit, or suspended mailbox' },
    { label: 'Spam Blocked / Quarantined', count: blockedSpam, color: '#8B5CF6', hint: 'Stopped by anti-spam scoring or quarantined' },
    { label: 'Queued / In-Flight', count: pendingUnknown, color: '#6B7280', hint: 'Awaiting delivery telemetry' },
  ]
  const total = Math.max(
    1,
    rows.reduce((acc, r) => acc + r.count, 0),
  )

  return (
    <div className="space-y-3">
      {/* Proportional stacked bar */}
      <div className="flex h-3 w-full overflow-hidden rounded-full bg-surface-container-highest">
        {rows.map((r) => {
          if (r.count <= 0) return null
          const w = (r.count * 100) / total
          return (
            <div
              key={r.label}
              style={{ width: `${Math.max(1, w)}%`, backgroundColor: r.color }}
              title={`${r.label}: ${r.count} (${w.toFixed(1)}%)`}
            />
          )
        })}
      </div>
      <div className="space-y-2">
        {rows.map((r) => {
          const pct = (r.count * 100) / total
          return (
            <div key={r.label} className="flex items-center justify-between gap-2 text-xs">
              <div className="min-w-0">
                <div className="flex items-center gap-2 font-medium text-on-surface">
                  <span className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: r.color }} />
                  <span className="truncate">{r.label}</span>
                </div>
                <p className="pl-4 text-[11px] text-on-surface-variant">{r.hint}</p>
              </div>
              <div className="shrink-0 text-right font-mono tabular-nums">
                <span className="font-semibold text-on-surface">{r.count.toLocaleString()}</span>
                <span className="ml-2 text-[11px] text-on-surface-variant">{pct.toFixed(1)}%</span>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function LatencyHistogramBar({
  histLt500,
  hist500To2s,
  hist2sTo10s,
  hist10sTo60s,
  hist60sTo5m,
  histGt5m,
}: {
  histLt500: number
  hist500To2s: number
  hist2sTo10s: number
  hist10sTo60s: number
  hist60sTo5m: number
  histGt5m: number
}) {
  const buckets = [
    { label: '< 0.5s', count: histLt500, color: '#10B981' },
    { label: '0.5–2s', count: hist500To2s, color: '#34D399' },
    { label: '2–10s', count: hist2sTo10s, color: '#FAC921' },
    { label: '10–60s', count: hist10sTo60s, color: '#D97706' },
    { label: '1–5m', count: hist60sTo5m, color: '#F97316' },
    { label: '> 5m', count: histGt5m, color: '#E11D48' },
  ]
  const maxC = Math.max(1, ...buckets.map((b) => b.count))

  return (
    <div className="grid grid-cols-6 gap-2 pt-2">
      {buckets.map((b) => {
        const hPct = b.count > 0 ? Math.max(8, (b.count * 100) / maxC) : 2
        return (
          <div key={b.label} className="flex flex-col items-center gap-1">
            <div className="font-mono text-[10px] tabular-nums text-on-surface-variant">
              {b.count > 0 ? fmtCompact(b.count) : '0'}
            </div>
            <div className="flex h-16 w-full items-end rounded bg-surface-container-lowest/70 p-0.5">
              <div
                className="w-full rounded-sm transition-all"
                style={{
                  height: `${hPct}%`,
                  backgroundColor: b.color,
                  opacity: b.count > 0 ? 0.9 : 0.2,
                }}
              />
            </div>
            <div className="font-mono text-[10px] text-on-surface-variant">{b.label}</div>
          </div>
        )
      })}
    </div>
  )
}

export function MiniLineSparkChart({
  values,
  labels,
  color,
  unit = '',
}: {
  values: number[]
  labels: string[]
  color: string
  unit?: string
}) {
  if (values.length < 2) {
    return (
      <div className="flex h-24 items-center justify-center rounded border border-dashed border-outline-variant/60 font-mono text-[11px] text-on-surface-variant">
        Awaiting 2+ samples
      </div>
    )
  }
  const safeVals = values.map((v) => (Number.isFinite(v) && v >= 0 ? v : 0))
  const w = 360
  const h = 88
  const pad = 6
  const maxV = safeVals.reduce((acc, v) => (v > acc ? v : acc), 1e-6)
  const pts = safeVals.map((v, i) => {
    const x = pad + (i * (w - pad * 2)) / (safeVals.length - 1)
    const y = h - pad - (v / maxV) * (h - pad * 2)
    return { x, y, v, lbl: labels[i] ?? '' }
  })
  const lineD = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ')
  const areaD = `${lineD} L${pts[pts.length - 1].x.toFixed(1)},${h - pad} L${pts[0].x.toFixed(1)},${h - pad} Z`
  const last = safeVals[safeVals.length - 1]
  const peak = safeVals.reduce((acc, v) => (v > acc ? v : acc), 0)

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between font-mono text-[11px] text-on-surface-variant">
        <span>
          Latest: <strong className="text-on-surface">{last.toFixed(1)}{unit}</strong>
        </span>
        <span>
          Peak: <strong className="text-on-surface">{peak.toFixed(1)}{unit}</strong>
        </span>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="h-24 w-full">
        <path d={areaD} fill={color} fillOpacity={0.14} />
        <path d={lineD} fill="none" stroke={color} strokeWidth={1.8} />
      </svg>
    </div>
  )
}
