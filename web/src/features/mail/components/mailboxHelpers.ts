export interface AutoresponderConfig {
  enabled: boolean
  subject: string
  body: string
}

export function parseAutoresponder(raw: unknown): AutoresponderConfig {
  if (!raw || typeof raw !== 'object') return { enabled: false, subject: '', body: '' }
  const obj = raw as Record<string, unknown>
  return {
    enabled: Boolean(obj.enabled),
    subject: typeof obj.subject === 'string' ? obj.subject : '',
    body: typeof obj.body === 'string' ? obj.body : '',
  }
}

export function generateStrongPassword(len = 16): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*'
  const buf = new Uint32Array(len)
  crypto.getRandomValues(buf)
  return Array.from(buf, (n) => chars[n % chars.length]).join('')
}

export function formatUsage(usedBytes: number, quotaBytes: number): { text: string; pct: number; nearLimit: boolean } {
  const usedGB = usedBytes / (1024 * 1024 * 1024)
  const usedStr = usedGB > 0 && usedGB < 0.01 ? usedGB.toFixed(3) : usedGB.toFixed(2)
  if (quotaBytes <= 0) {
    return { text: `${usedStr} / Unlimited`, pct: 12, nearLimit: false }
  }
  const quotaGB = quotaBytes / (1024 * 1024 * 1024)
  const quotaStr = Number.isInteger(quotaGB) ? String(quotaGB) : quotaGB.toFixed(1)
  const pct = Math.min(100, Math.round((usedBytes * 100) / quotaBytes))
  return { text: `${usedStr} / ${quotaStr} GB`, pct, nearLimit: usedBytes / quotaBytes >= 0.85 }
}
