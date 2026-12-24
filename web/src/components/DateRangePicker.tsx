import { useEffect, useMemo, useRef, useState } from 'react'
import { Calendar, ChevronLeft, ChevronRight, X } from 'lucide-react'
import {
  addMonthsYM,
  formatYMDDisplay,
  formatYMDShort,
  getZonedTodayYMD,
  shiftYMD,
  zonedDayRangeToISO,
} from '@/lib/time'

export type TimePresetId =
  | ''
  | '1h'
  | '24h'
  | 'today'
  | 'yesterday'
  | '7d'
  | '30d'
  | 'this_month'
  | 'last_month'
  | 'custom'

export interface DateRangeSelection {
  preset: TimePresetId
  fromYMD: string
  toYMD: string
}

export const VALID_TIME_PRESETS = new Set<TimePresetId>([
  '',
  '1h',
  '24h',
  'today',
  'yesterday',
  '7d',
  '30d',
  'this_month',
  'last_month',
  'custom',
])

const PRESETS: Array<{ id: TimePresetId; label: string }> = [
  { id: '', label: 'All Time' },
  { id: '1h', label: 'Last 1 Hour' },
  { id: '24h', label: 'Last 24 Hours' },
  { id: 'today', label: 'Today' },
  { id: 'yesterday', label: 'Yesterday' },
  { id: '7d', label: 'Last 7 Days' },
  { id: '30d', label: 'Last 30 Days' },
  { id: 'this_month', label: 'This Month' },
  { id: 'last_month', label: 'Last Month' },
]

const MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
]

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']

export function computePresetRange(preset: TimePresetId, tz: string): DateRangeSelection {
  const today = getZonedTodayYMD(tz)
  const [y, m] = today.split('-').map(Number)
  switch (preset) {
    case 'today':
      return { preset, fromYMD: today, toYMD: today }
    case 'yesterday': {
      const yest = shiftYMD(today, -1)
      return { preset, fromYMD: yest, toYMD: yest }
    }
    case '7d':
      return { preset, fromYMD: shiftYMD(today, -6), toYMD: today }
    case '30d':
      return { preset, fromYMD: shiftYMD(today, -29), toYMD: today }
    case 'this_month': {
      const first = `${y}-${String(m).padStart(2, '0')}-01`
      return { preset, fromYMD: first, toYMD: today }
    }
    case 'last_month': {
      const prev = addMonthsYM({ year: y, month: m }, -1)
      const daysInPrev = new Date(Date.UTC(prev.year, prev.month, 0)).getUTCDate()
      const mm = String(prev.month).padStart(2, '0')
      return {
        preset,
        fromYMD: `${prev.year}-${mm}-01`,
        toYMD: `${prev.year}-${mm}-${String(daysInPrev).padStart(2, '0')}`,
      }
    }
    default:
      return { preset, fromYMD: '', toYMD: '' }
  }
}

export function resolveDateRangeQuery(
  sel: DateRangeSelection,
  tz: string,
): { sinceHours?: number; fromISO?: string; toISO?: string } {
  if (sel.preset === '1h') return { sinceHours: 1 }
  if (sel.preset === '24h') return { sinceHours: 24 }
  if (!sel.preset) return {}

  const effective =
    sel.preset === 'custom'
      ? sel
      : sel.fromYMD && sel.toYMD
        ? sel
        : computePresetRange(sel.preset, tz)

  if (!effective.fromYMD || !effective.toYMD) return {}
  const { fromISO, toISO } = zonedDayRangeToISO(effective.fromYMD, effective.toYMD, tz)
  return { fromISO, toISO }
}

export function formatDateRangeLabel(sel: DateRangeSelection, tz: string): string {
  if (!sel.preset) return 'All Time'
  const found = PRESETS.find((p) => p.id === sel.preset)
  if (found && sel.preset !== 'custom') return found.label
  const todayYear = Number(getZonedTodayYMD(tz).slice(0, 4))
  if (sel.fromYMD && sel.toYMD) {
    if (sel.fromYMD === sel.toYMD) return formatYMDDisplay(sel.fromYMD)
    return `${formatYMDShort(sel.fromYMD, todayYear)} – ${formatYMDShort(sel.toYMD, todayYear)}`
  }
  return 'Custom Range'
}

function buildMonthCells(year: number, month: number): Array<string | null> {
  const firstDay = new Date(Date.UTC(year, month - 1, 1))
  // Convert Sunday(0)..Saturday(6) to Monday(0)..Sunday(6)
  const leading = (firstDay.getUTCDay() + 6) % 7
  const totalDays = new Date(Date.UTC(year, month, 0)).getUTCDate()
  const cells: Array<string | null> = []
  for (let i = 0; i < leading; i++) cells.push(null)
  const mm = String(month).padStart(2, '0')
  for (let d = 1; d <= totalDays; d++) {
    cells.push(`${year}-${mm}-${String(d).padStart(2, '0')}`)
  }
  return cells
}

export function DateRangePicker({
  value,
  onChange,
  timeZone,
  tzLabel,
}: {
  value: DateRangeSelection
  onChange: (next: DateRangeSelection) => void
  timeZone: string
  tzLabel?: string
}) {
  const [open, setOpen] = useState(false)
  const [alignRight, setAlignRight] = useState(false)
  const todayYMD = useMemo(() => getZonedTodayYMD(timeZone), [timeZone])
  const [draftStart, setDraftStart] = useState<string>('')
  const [draftEnd, setDraftEnd] = useState<string>('')
  const [hoverYMD, setHoverYMD] = useState<string>('')
  const [leftMonth, setLeftMonth] = useState<{ year: number; month: number }>(() => {
    const [y, m] = todayYMD.split('-').map(Number)
    return addMonthsYM({ year: y, month: m }, -1)
  })

  const rootRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    const onDocDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onDocDown)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [open])

  const openPopover = () => {
    const eff =
      value.preset && value.preset !== 'custom' && value.preset !== '1h' && value.preset !== '24h'
        ? computePresetRange(value.preset, timeZone)
        : value
    setDraftStart(eff.fromYMD)
    setDraftEnd(eff.toYMD)
    setHoverYMD('')
    const anchor = eff.toYMD || todayYMD
    const [ay, am] = anchor.split('-').map(Number)
    if (ay && am) {
      setLeftMonth(addMonthsYM({ year: ay, month: am }, -1))
    }
    if (rootRef.current && typeof window !== 'undefined') {
      const rect = rootRef.current.getBoundingClientRect()
      const popW = Math.min(window.innerWidth * 0.94, 650)
      setAlignRight(rect.left + popW > window.innerWidth - 16 && rect.right - popW >= 8)
    }
    setOpen((prev) => !prev)
  }

  const rightMonth = useMemo(() => addMonthsYM(leftMonth, 1), [leftMonth])
  const leftCells = useMemo(() => buildMonthCells(leftMonth.year, leftMonth.month), [leftMonth])
  const rightCells = useMemo(() => buildMonthCells(rightMonth.year, rightMonth.month), [rightMonth])

  const previewRange = useMemo(() => {
    if (!draftStart) return { start: '', end: '' }
    const candidateEnd = draftEnd || hoverYMD || draftStart
    return draftStart <= candidateEnd
      ? { start: draftStart, end: candidateEnd }
      : { start: candidateEnd, end: draftStart }
  }, [draftStart, draftEnd, hoverYMD])

  const handleDayClick = (ymd: string) => {
    // Starting a new range if none active or if both start & end were already chosen
    if (!draftStart || (draftStart && draftEnd)) {
      setDraftStart(ymd)
      setDraftEnd('')
      setHoverYMD('')
      return
    }
    const [fromYMD, toYMD] = draftStart <= ymd ? [draftStart, ymd] : [ymd, draftStart]
    setDraftStart(fromYMD)
    setDraftEnd(toYMD)
    onChange({ preset: 'custom', fromYMD, toYMD })
    setOpen(false)
  }

  const handlePresetClick = (presetId: TimePresetId) => {
    if (presetId === '') {
      onChange({ preset: '', fromYMD: '', toYMD: '' })
      setOpen(false)
      return
    }
    if (presetId === '1h' || presetId === '24h') {
      onChange({ preset: presetId, fromYMD: '', toYMD: '' })
      setOpen(false)
      return
    }
    const next = computePresetRange(presetId, timeZone)
    onChange(next)
    setOpen(false)
  }

  const isFiltered = Boolean(value.preset)
  const triggerText = formatDateRangeLabel(value, timeZone)

  const renderMonth = (ym: { year: number; month: number }, cells: Array<string | null>, side: 'left' | 'right') => (
    <div className="min-w-[216px] flex-1">
      <div className="mb-2.5 flex items-center justify-between px-1">
        {side === 'left' ? (
          <button
            type="button"
            aria-label="Previous month"
            onClick={() => setLeftMonth((m) => addMonthsYM(m, -1))}
            className="rounded p-1 text-on-surface-variant transition hover:bg-surface-container-high hover:text-on-surface"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
        ) : (
          <span className="w-6" />
        )}
        <span className="text-xs font-semibold text-on-surface">
          {MONTH_NAMES[ym.month - 1]} {ym.year}
        </span>
        {side === 'right' ? (
          <button
            type="button"
            aria-label="Next month"
            onClick={() => setLeftMonth((m) => addMonthsYM(m, 1))}
            className="rounded p-1 text-on-surface-variant transition hover:bg-surface-container-high hover:text-on-surface"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        ) : (
          <span className="w-6" />
        )}
      </div>

      <div className="mb-1 grid grid-cols-7 text-center font-mono text-[10px] text-on-surface-variant">
        {WEEKDAYS.map((w) => (
          <div key={w} className="py-1">
            {w}
          </div>
        ))}
      </div>

      <div className="grid grid-cols-7 gap-y-0.5 text-center font-mono text-xs">
        {cells.map((ymd, idx) => {
          if (!ymd) return <div key={`blank-${idx}`} className="h-8" />
          const dayNum = Number(ymd.slice(8, 10))
          const isStart = previewRange.start === ymd
          const isEnd = previewRange.end === ymd
          const isInRange =
            Boolean(previewRange.start && previewRange.end) &&
            ymd > previewRange.start &&
            ymd < previewRange.end
          const isToday = ymd === todayYMD
          const isFuture = ymd > todayYMD

          let btnClass =
            'relative z-10 flex h-8 w-full items-center justify-center rounded-md text-xs transition '
          if (isStart || isEnd) {
            btnClass += 'bg-primary font-semibold text-on-primary shadow-sm'
          } else if (isInRange) {
            btnClass += 'rounded-none bg-primary/15 text-on-surface hover:bg-primary/25'
          } else if (isFuture) {
            btnClass += 'text-outline hover:bg-surface-container-high hover:text-on-surface-variant'
          } else {
            btnClass += 'text-on-surface hover:bg-surface-container-high'
          }

          if (isToday && !isStart && !isEnd) {
            btnClass += ' ring-1 ring-inset ring-primary/60 text-primary font-semibold'
          }

          return (
            <div
              key={ymd}
              className={`relative flex items-center justify-center ${
                isInRange
                  ? 'bg-primary/15'
                  : isStart && previewRange.end && previewRange.start !== previewRange.end
                    ? 'bg-gradient-to-r from-transparent via-primary/15 to-primary/15'
                    : isEnd && previewRange.start && previewRange.start !== previewRange.end
                      ? 'bg-gradient-to-l from-transparent via-primary/15 to-primary/15'
                      : ''
              }`}
            >
              <button
                type="button"
                onClick={() => handleDayClick(ymd)}
                onMouseEnter={() => {
                  if (draftStart && !draftEnd) setHoverYMD(ymd)
                }}
                className={btnClass}
              >
                {dayNum}
              </button>
            </div>
          )
        })}
      </div>
    </div>
  )

  return (
    <div ref={rootRef} className="relative inline-block">
      {/* Trigger Pill */}
      <div
        className={`inline-flex h-[30px] items-center rounded border text-xs transition ${
          isFiltered
            ? 'border-primary/60 bg-primary/10 text-on-surface'
            : open
              ? 'border-primary bg-surface-container-lowest text-on-surface'
              : 'border-outline-variant bg-surface-container-lowest text-on-surface hover:border-outline'
        }`}
      >
        <button
          type="button"
          onClick={openPopover}
          aria-expanded={open}
          aria-label="Filter by date range"
          className="inline-flex h-full items-center gap-1.5 px-2.5"
        >
          <Calendar className={`h-3.5 w-3.5 shrink-0 ${isFiltered ? 'text-primary' : 'text-on-surface-variant'}`} />
          <span className="whitespace-nowrap font-medium">{triggerText}</span>
        </button>
        {isFiltered && (
          <button
            type="button"
            aria-label="Clear date range"
            onClick={(e) => {
              e.stopPropagation()
              onChange({ preset: '', fromYMD: '', toYMD: '' })
              setOpen(false)
            }}
            className="inline-flex h-full items-center pr-2 pl-0.5 text-on-surface-variant hover:text-on-surface"
          >
            <X className="h-3 w-3" />
          </button>
        )}
      </div>

      {/* Dual-Month Range Popover */}
      {open && (
        <div
          className={`absolute ${alignRight ? 'right-0' : 'left-0'} z-40 mt-1.5 w-[min(94vw,650px)] overflow-hidden rounded-xl border border-outline-variant bg-surface-container shadow-2xl`}
        >
          {/* Focused Range Readout Strip */}
          <div className="border-b border-outline-variant bg-surface-container-low px-3.5 py-2.5">
            <div className="flex items-center justify-between gap-2 rounded-md border border-primary/70 bg-surface-container-lowest px-3 py-1.5">
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                {draftStart ? (
                  <>
                    <span className="rounded bg-primary/15 px-1.5 py-0.5 font-semibold text-primary">
                      {formatYMDDisplay(draftStart)}
                    </span>
                    <span className="text-on-surface-variant">–</span>
                    {draftEnd ? (
                      <span className="rounded bg-primary/15 px-1.5 py-0.5 font-semibold text-primary">
                        {formatYMDDisplay(draftEnd)}
                      </span>
                    ) : (
                      <span className="text-on-surface-variant">Select end date…</span>
                    )}
                  </>
                ) : value.preset === '1h' || value.preset === '24h' ? (
                  <span className="font-medium text-on-surface">{triggerText}</span>
                ) : (
                  <span className="text-on-surface-variant">All Time · Pick a preset or click start &amp; end dates</span>
                )}
              </div>
              <div className="flex items-center gap-2">
                {tzLabel && (
                  <span className="rounded bg-surface-container px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                    {tzLabel}
                  </span>
                )}
                {(draftStart || isFiltered) && (
                  <button
                    type="button"
                    aria-label="Reset date selection"
                    onClick={() => {
                      setDraftStart('')
                      setDraftEnd('')
                      setHoverYMD('')
                      onChange({ preset: '', fromYMD: '', toYMD: '' })
                    }}
                    className="rounded p-0.5 text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row">
            {/* Left Presets Column */}
            <div className="flex shrink-0 flex-row flex-wrap gap-1.5 border-b border-outline-variant bg-surface-container-low/60 p-2.5 sm:w-38 sm:flex-col sm:flex-nowrap sm:border-r sm:border-b-0">
              {PRESETS.map((p) => {
                const active = value.preset === p.id
                return (
                  <button
                    key={p.id || 'all'}
                    type="button"
                    onClick={() => handlePresetClick(p.id)}
                    className={`rounded-full border px-3 py-1.5 text-left text-xs transition ${
                      active
                        ? 'border-primary/70 bg-primary/15 font-semibold text-primary'
                        : 'border-outline-variant/70 bg-surface-container-lowest/70 text-on-surface-variant hover:border-outline hover:text-on-surface'
                    }`}
                  >
                    {p.label}
                  </button>
                )
              })}
            </div>

            {/* Right Dual-Month Calendar Grid */}
            <div className="flex flex-1 flex-col gap-4 p-3.5 sm:flex-row">
              {renderMonth(leftMonth, leftCells, 'left')}
              <div className="hidden w-px bg-outline-variant/60 sm:block" />
              {renderMonth(rightMonth, rightCells, 'right')}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
