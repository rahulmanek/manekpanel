export function pgStr(val: unknown): string {
  if (typeof val === 'string') return val
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>
    if (obj.Valid === false) return ''
    if (typeof obj.Time === 'string') return obj.Time
  }
  return ''
}
