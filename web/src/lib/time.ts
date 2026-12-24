export const COMMON_TIMEZONES = [
  'UTC',
  'Asia/Kolkata',
  'America/New_York',
  'America/Chicago',
  'America/Denver',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Europe/Paris',
  'Asia/Dubai',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Australia/Sydney',
] as const

export function buildTimezoneOptions(extra?: string | null): string[] {
  const list = new Set<string>(COMMON_TIMEZONES)
  const clean = (extra || '').trim()
  if (clean) list.add(clean)
  return Array.from(list)
}

export function isValidTimeZone(tz?: string | null): tz is string {
  const clean = (tz || '').trim()
  if (!clean) return false
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: clean })
    return true
  } catch {
    return false
  }
}

/**
 * Picks the display timezone for panel timestamps:
 * - An explicit non-UTC Server Timezone takes precedence so logs/queues match server crons & reports.
 * - Else an explicit non-UTC user profile timezone.
 * - Else the operator's browser timezone so raw UTC ISO timestamps stay human-readable out of the box.
 */
export function resolvePanelTimeZone(serverTz?: string | null, userTz?: string | null): string {
  const srv = (serverTz || '').trim()
  if (srv && srv !== 'UTC' && srv !== 'Etc/UTC' && isValidTimeZone(srv)) {
    return srv
  }
  const usr = (userTz || '').trim()
  if (usr && usr !== 'UTC' && usr !== 'Etc/UTC' && isValidTimeZone(usr)) {
    return usr
  }
  try {
    const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone
    if (isValidTimeZone(browserTz)) return browserTz
  } catch {
    // Ignore Intl errors in restricted environments
  }
  if (isValidTimeZone(srv)) return srv
  if (isValidTimeZone(usr)) return usr
  return 'UTC'
}

export function formatDurationShort(ms: number): string {
  const mins = Math.max(0, Math.round(ms / 60000))
  if (mins < 1) return '< 1m'
  if (mins < 60) return `${mins}m`
  const hrs = Math.floor(mins / 60)
  const remMins = mins % 60
  if (hrs < 24) return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`
  const days = Math.floor(hrs / 24)
  const remHrs = hrs % 24
  return remHrs > 0 ? `${days}d ${remHrs}h` : `${days}d`
}

export function formatPanelDateTime(
  iso: string | undefined | null,
  tz: string,
  opts?: { empty?: string; includeSeconds?: boolean },
): string {
  if (!iso) return opts?.empty ?? '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      second: opts?.includeSeconds ? '2-digit' : undefined,
      timeZone: safeTz,
      timeZoneName: 'short',
    }).format(d)
  } catch {
    return d.toLocaleString()
  }
}

export function getShortTimeZoneLabel(tz: string): string {
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  try {
    const parts = new Intl.DateTimeFormat(undefined, {
      timeZone: safeTz,
      timeZoneName: 'short',
    }).formatToParts(new Date())
    return parts.find((p) => p.type === 'timeZoneName')?.value ?? safeTz
  } catch {
    return safeTz
  }
}

export function formatPanelShortDateTime(
  iso: string | undefined | null,
  tz: string,
  empty = '—',
): string {
  if (!iso) return empty
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      timeZone: safeTz,
    }).format(d)
  } catch {
    return d.toLocaleString()
  }
}

export function formatPanelTimeOnly(iso: string | undefined | null, tz: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  try {
    return new Intl.DateTimeFormat(undefined, {
      hour: 'numeric',
      minute: '2-digit',
      timeZone: safeTz,
      timeZoneName: 'short',
    }).format(d)
  } catch {
    return d.toLocaleTimeString()
  }
}

export function formatRetrySchedule(iso: string | undefined | null, tz: string): string {
  if (!iso) return 'Scheduled'
  const d = new Date(iso)
  const ts = d.getTime()
  if (Number.isNaN(ts)) return iso
  const diff = ts - Date.now()
  const clock =
    Math.abs(diff) >= 20 * 3600 * 1000
      ? formatPanelDateTime(iso, tz)
      : formatPanelTimeOnly(iso, tz)
  if (diff <= 0) return `Due now · ${clock}`
  return `In ${formatDurationShort(diff)} · ${clock}`
}

export function getZonedTodayYMD(tz: string): string {
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  try {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: safeTz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(new Date())
  } catch {
    return new Date().toISOString().slice(0, 10)
  }
}

export function shiftYMD(ymd: string, deltaDays: number): string {
  const [y, m, d] = ymd.split('-').map(Number)
  if (!y || !m || !d) return ymd
  const dt = new Date(Date.UTC(y, m - 1, d + deltaDays))
  return dt.toISOString().slice(0, 10)
}

export function addMonthsYM(ym: { year: number; month: number }, delta: number): { year: number; month: number } {
  const idx = ym.year * 12 + (ym.month - 1) + delta
  return {
    year: Math.floor(idx / 12),
    month: (idx % 12 + 12) % 12 + 1,
  }
}

export function formatYMDDisplay(ymd: string): string {
  const [y, m, d] = ymd.split('-')
  if (!y || !m || !d) return ymd
  return `${d}/${m}/${y}`
}

export function formatYMDShort(ymd: string, referenceYear?: number): string {
  const [y, m, d] = ymd.split('-').map(Number)
  if (!y || !m || !d) return ymd
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
  const label = `${d} ${months[m - 1] ?? ''}`
  return referenceYear && y !== referenceYear ? `${label} ${y}` : label
}

function zonedDateTimeToUtcMs(
  year: number,
  month: number,
  day: number,
  hour: number,
  min: number,
  sec: number,
  ms: number,
  tz: string,
): number {
  const safeTz = isValidTimeZone(tz) ? tz : 'UTC'
  const desiredUtc = Date.UTC(year, month - 1, day, hour, min, sec, ms)
  if (safeTz === 'UTC' || safeTz === 'Etc/UTC') return desiredUtc
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: safeTz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  })
  let guess = desiredUtc
  for (let i = 0; i < 2; i++) {
    const parts = Object.fromEntries(fmt.formatToParts(new Date(guess)).map((p) => [p.type, Number(p.value)]))
    const renderedUtc = Date.UTC(
      parts.year,
      (parts.month || 1) - 1,
      parts.day || 1,
      (parts.hour ?? 0) % 24,
      parts.minute || 0,
      parts.second || 0,
      ms,
    )
    const diff = desiredUtc - renderedUtc
    if (diff === 0) break
    guess += diff
  }
  return guess
}

export function zonedDayRangeToISO(
  startYMD: string,
  endYMD: string,
  tz: string,
): { fromISO: string; toISO: string } {
  const [sy, sm, sd] = startYMD.split('-').map(Number)
  const [ey, em, ed] = endYMD.split('-').map(Number)
  const fromMs = zonedDateTimeToUtcMs(sy, sm, sd, 0, 0, 0, 0, tz)
  const toMs = zonedDateTimeToUtcMs(ey, em, ed, 23, 59, 59, 999, tz)
  return {
    fromISO: new Date(fromMs).toISOString(),
    toISO: new Date(toMs).toISOString(),
  }
}
