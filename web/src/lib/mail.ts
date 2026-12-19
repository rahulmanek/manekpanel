export interface QueueItemClassification {
  kind: 'dmarc_report' | 'tls_report' | 'bounce_dsn' | 'mail'
  badgeLabel: string
  badgeTone: 'info' | 'warn' | 'danger'
  headline: string
  timeLabel: string
}

export function classifyQueuedItem(returnPath?: string | null): QueueItemClassification {
  const local = (returnPath || '').trim().toLowerCase().split('@')[0] || ''
  if (local.includes('dmarc')) {
    return {
      kind: 'dmarc_report',
      badgeLabel: 'Report',
      badgeTone: 'info',
      headline: 'Scheduled DMARC report',
      timeLabel: 'Scheduled send',
    }
  }
  if (local.includes('tls')) {
    return {
      kind: 'tls_report',
      badgeLabel: 'Report',
      badgeTone: 'info',
      headline: 'Scheduled TLS report',
      timeLabel: 'Scheduled send',
    }
  }
  if (!returnPath || local === 'mailer-daemon' || local === 'postmaster') {
    return {
      kind: 'bounce_dsn',
      badgeLabel: 'Bounce',
      badgeTone: 'warn',
      headline: 'Delivery status notice',
      timeLabel: 'Next retry',
    }
  }
  return {
    kind: 'mail',
    badgeLabel: 'Queue',
    badgeTone: 'danger',
    headline: 'Waiting delivery',
    timeLabel: 'Next retry',
  }
}
