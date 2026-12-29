import type React from 'react'
import type { NavTab } from '@/navigation'
import { NAV_ITEMS } from '@/navigation'

export const ROUTE_CHANGE_EVENT = 'panel:routechange'
export const TITLE_CHANGE_EVENT = 'panel:titlechange'

export interface ParsedRoute {
  tab: NavTab
  subTab?: string
  explicit: boolean
}

const VALID_TABS = new Set<string>(NAV_ITEMS.map((item) => item.id))

/**
 * Clean URL slug mapping (internal React sub-tab key <-> URL segment).
 * Pages not listed here use their sub-tab key directly as the slug.
 */
const SUB_TAB_TO_SLUG: Partial<Record<NavTab, Record<string, string>>> = {
  settings: {
    identity: 'general',
    dns: 'dns',
    mta: 'delivery',
    security: 'security',
    retention: 'updates',
  },
  firewall: {
    limits: 'limits',
    nft: 'rules',
    f2b: 'bans',
  },
  files: {
    files: 'browser',
    sftp: 'sftp',
  },
}

const SLUG_TO_SUB_TAB: Partial<Record<NavTab, Record<string, string>>> = Object.fromEntries(
  Object.entries(SUB_TAB_TO_SLUG).map(([tab, mapping]) => [
    tab,
    Object.fromEntries(Object.entries(mapping!).map(([k, v]) => [v, k])),
  ]),
)

export const DEFAULT_SUB_TAB: Partial<Record<NavTab, string>> = {
  analytics: 'traffic',
  settings: 'identity',
  relays: 'profiles',
  rules: 'policies',
  domains: 'active',
  files: 'files',
  firewall: 'limits',
  system: 'services',
  profile: 'identity',
}

export function subTabToSlug(tab: NavTab, subTab: string): string {
  return SUB_TAB_TO_SLUG[tab]?.[subTab] ?? subTab
}

export function slugToSubTab(tab: NavTab, slug: string): string {
  const clean = slug.trim().toLowerCase()
  return SLUG_TO_SUB_TAB[tab]?.[clean] ?? clean
}

let cachedBase: string | null = null

/**
 * Detects the active dynamic admin mount path (e.g. "/manekpanel" or "/console-99")
 * from the server-injected <base href="..."> tag, or "" when running on Vite dev root "/".
 */
export function getPanelBasePath(): string {
  if (cachedBase !== null) return cachedBase
  if (typeof document !== 'undefined') {
    const baseEl = document.querySelector('base[href]')
    if (baseEl) {
      try {
        const u = new URL(baseEl.getAttribute('href') || '/', window.location.origin)
        const trimmed = u.pathname.replace(/\/+$/, '')
        cachedBase = trimmed === '/' ? '' : trimmed
        return cachedBase
      } catch {
        // fall through to pathname inspection
      }
    }
  }
  if (typeof window !== 'undefined') {
    const segs = window.location.pathname.split('/').filter(Boolean)
    if (segs.length > 0 && !VALID_TABS.has(segs[0].toLowerCase())) {
      cachedBase = '/' + segs[0]
      return cachedBase
    }
  }
  cachedBase = ''
  return cachedBase
}

export function buildRoutePath(tab: NavTab, subTab?: string): string {
  const base = getPanelBasePath()
  const resolvedSub = subTab ?? DEFAULT_SUB_TAB[tab]
  if (resolvedSub) {
    return `${base}/${tab}/${subTabToSlug(tab, resolvedSub)}`
  }
  return `${base}/${tab}`
}

export function parseRoute(): ParsedRoute {
  if (typeof window === 'undefined') {
    return { tab: 'overview', explicit: false }
  }

  // One-time upgrade for legacy #/tab bookmarks
  const rawHash = window.location.hash.replace(/^#\/?/, '').trim()
  if (rawHash) {
    const hashParts = rawHash.split('/').filter(Boolean)
    const hashTab = hashParts[0]?.toLowerCase() ?? ''
    if (VALID_TABS.has(hashTab)) {
      const tab = hashTab as NavTab
      const subTab = hashParts[1] ? slugToSubTab(tab, hashParts[1]) : DEFAULT_SUB_TAB[tab]
      const cleanPath = buildRoutePath(tab, subTab) + window.location.search
      if (window.location.pathname + window.location.search !== cleanPath || window.location.hash) {
        window.history.replaceState(null, '', cleanPath)
      }
      return { tab, subTab, explicit: true }
    }
  }

  const base = getPanelBasePath()
  let rel = window.location.pathname
  if (base && rel.startsWith(base)) {
    rel = rel.slice(base.length)
  }
  const segs = rel.split('/').filter(Boolean)
  const first = segs[0]?.toLowerCase() ?? ''
  if (VALID_TABS.has(first)) {
    const tab = first as NavTab
    const subTab = segs[1] ? slugToSubTab(tab, segs[1]) : DEFAULT_SUB_TAB[tab]
    return { tab, subTab, explicit: true }
  }
  return { tab: 'overview', explicit: false }
}

export function navigateTo(tab: NavTab, subTab?: string, replace = false): void {
  if (typeof window === 'undefined') return
  const nextPath = buildRoutePath(tab, subTab)
  const current = window.location.pathname
  if (current !== nextPath || window.location.hash) {
    if (replace) {
      window.history.replaceState(null, '', nextPath)
    } else {
      window.history.pushState(null, '', nextPath)
    }
  }
  window.dispatchEvent(new Event(ROUTE_CHANGE_EVENT))
}

export function handleSpaLinkClick(
  e: React.MouseEvent<HTMLAnchorElement>,
  navigate: () => void,
): void {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) {
    return
  }
  e.preventDefault()
  navigate()
}

const PAGE_TITLES: Record<NavTab, string> = {
  overview: 'Overview',
  analytics: 'Mail Analytics',
  ledger: 'Track Delivery',
  queue: 'Mail Queue',
  quarantine: 'Quarantine',
  domains: 'Domains Hub',
  mailboxes: 'Mailboxes',
  websites: 'Websites & SSL',
  databases: 'Databases',
  files: 'Files & SFTP',
  rules: 'Filters & Rules',
  relays: 'Outbound Relays',
  spam: 'Spam Filtering',
  migration: 'cPanel Mail Migration',
  webmail: 'Webmail',
  backups: 'Backups & Recovery',
  firewall: 'Firewall & Bans',
  system: 'Server Health',
  settings: 'Server Settings',
  ops: 'Server Console',
  profile: 'Profile',
}

const SUB_TAB_TITLES: Partial<Record<NavTab, Record<string, string>>> = {
  analytics: {
    traffic: 'Traffic & Deliverability',
    domains: 'Domains & Mailboxes',
    providers: 'Providers, MX & SMTP',
    security: 'Security & Auth',
    infrastructure: 'Infrastructure',
    intelligence: 'Intelligence & Reports',
  },
  domains: {
    trash: 'Trash',
  },
  mailboxes: {
    accounts: 'Email Accounts',
    aliases: 'Forwarders & Aliases',
  },
  files: {
    files: 'File Browser',
    sftp: 'SFTP Accounts',
  },
  rules: {
    policies: 'Policies',
    accounts: 'Account Rules & Simulator',
  },
  relays: {
    profiles: 'Relay Profiles',
    webhooks: 'Provider Webhooks',
  },
  firewall: {
    limits: 'Rate Limits',
    nft: 'Firewall Rules',
    f2b: 'Fail2ban Jails',
  },
  system: {
    services: 'Overview & Services',
    logs: 'Logs & Audit',
    jobs: 'Background Jobs',
  },
  settings: {
    identity: 'General',
    dns: 'Mail Identity & DNS',
    mta: 'Delivery & Limits',
    security: 'Security & SSH',
    retention: 'Updates & Retention',
  },
  profile: {
    identity: 'Identity & Preferences',
    security: 'Security & 2FA',
    sessions: 'Sessions',
    activity: 'Activity & Mail Access',
  },
}

export function buildDocumentTitle({
  brandName,
  authenticated,
  isLoading,
  tab,
  subTab,
}: {
  brandName: string
  authenticated: boolean
  isLoading?: boolean
  tab: NavTab
  subTab?: string
}): string {
  const brand = brandName.trim() || 'ManekPanel'
  if (isLoading) return brand
  if (!authenticated) return `Sign In | ${brand}`
  if (tab === 'webmail') return `Opening Webmail… | ${brand}`

  const resolvedSub = subTab ?? DEFAULT_SUB_TAB[tab]
  if (tab === 'domains' && resolvedSub !== 'trash' && typeof window !== 'undefined') {
    const selectedDomain = new URLSearchParams(window.location.search).get('domain')?.trim()
    if (selectedDomain) {
      return `${selectedDomain} · ${PAGE_TITLES.domains} | ${brand}`
    }
  }

  const pageTitle = PAGE_TITLES[tab]
  const subTitle = resolvedSub ? SUB_TAB_TITLES[tab]?.[resolvedSub] : undefined
  if (subTitle) {
    return `${subTitle} · ${pageTitle} | ${brand}`
  }
  return `${pageTitle} | ${brand}`
}

export function clearRouteToBase(): void {
  if (typeof window === 'undefined') return
  const base = getPanelBasePath()
  window.history.replaceState(null, '', base ? `${base}/` : '/')
}
