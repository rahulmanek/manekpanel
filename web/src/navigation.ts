export type NavTab =
  | 'overview'
  | 'ledger'
  | 'queue'
  | 'quarantine'
  | 'mailboxes'
  | 'rules'
  | 'relays'
  | 'spam'
  | 'migration'
  | 'webmail'
  | 'domains'
  | 'websites'
  | 'databases'
  | 'files'
  | 'firewall'
  | 'backups'
  | 'system'
  | 'settings'
  | 'ops'
  | 'profile'

export type UserRole = 'owner' | 'admin' | 'tenant' | 'readonly'

export interface NavItem {
  id: NavTab
  label: string
  group: 'Mail Control' | 'Mail Engine' | 'Infrastructure' | 'System & Security'
  keywords: string[]
  roles: UserRole[]
  railHidden?: boolean
}

const ADMIN_ROLES: UserRole[] = ['owner', 'admin']
const OWNER_ONLY: UserRole[] = ['owner']
const WRITE_TENANT_ROLES: UserRole[] = ['owner', 'admin', 'tenant']
const ALL_ROLES: UserRole[] = ['owner', 'admin', 'tenant', 'readonly']

export const NAV_ITEMS: NavItem[] = [
  // Mail Control
  { id: 'overview', label: 'Mail Overview', group: 'Mail Control', keywords: ['overview', 'dashboard', 'home', 'triage'], roles: ADMIN_ROLES },
  { id: 'ledger', label: 'Track Delivery', group: 'Mail Control', keywords: ['sse', 'logs', 'delivery', 'history'], roles: ALL_ROLES },
  { id: 'queue', label: 'Mail Queue', group: 'Mail Control', keywords: ['smtp', 'deferred', 'retry', 'stalwart'], roles: ADMIN_ROLES },
  { id: 'quarantine', label: 'Quarantine', group: 'Mail Control', keywords: ['held', 'release', 'spam', 'inspect'], roles: ALL_ROLES },

  // Mail Engine
  { id: 'mailboxes', label: 'Mailboxes & Aliases', group: 'Mail Engine', keywords: ['email', 'accounts', 'forwarders', 'routing', 'quota'], roles: ALL_ROLES },
  { id: 'rules', label: 'Filters & Rules', group: 'Mail Engine', keywords: ['policies', 'simulator', 'filters', 'cidr'], roles: ALL_ROLES },
  { id: 'relays', label: 'Outbound Relays', group: 'Mail Engine', keywords: ['brevo', 'ses', 'postmark', 'smarthost'], roles: ADMIN_ROLES },
  { id: 'spam', label: 'Spam Filtering', group: 'Mail Engine', keywords: ['scoring', 'threshold', 'trust', 'stalwart'], roles: ADMIN_ROLES },
  { id: 'migration', label: 'cPanel Migration', group: 'Mail Engine', keywords: ['cpanel', 'maildir', 'imap', 'import', 'migration'], roles: WRITE_TENANT_ROLES },
  { id: 'webmail', label: 'JMAP Webmail', group: 'Mail Engine', keywords: ['mail', 'inbox', 'compose', 'reply', 'mobileconfig'], roles: ALL_ROLES },

  // Infrastructure
  { id: 'domains', label: 'Domains & DNS', group: 'Infrastructure', keywords: ['dkim', 'spf', 'dmarc', 'cloudflare', 'trash', 'mta-sts'], roles: ALL_ROLES },
  { id: 'websites', label: 'Websites & SSL', group: 'Infrastructure', keywords: ['nginx', 'php', 'proxy', 'autossl', 'letsencrypt'], roles: ALL_ROLES },
  { id: 'databases', label: 'Databases', group: 'Infrastructure', keywords: ['postgresql', 'mariadb', 'mysql', 'sql'], roles: ALL_ROLES },
  { id: 'files', label: 'Files & SFTP', group: 'Infrastructure', keywords: ['editor', 'zip', 'unzip', '2022', 'www'], roles: WRITE_TENANT_ROLES },

  // System & Security
  { id: 'firewall', label: 'Firewall & Bans', group: 'System & Security', keywords: ['nftables', 'fail2ban', 'ports', 'ratelimit'], roles: ADMIN_ROLES },
  { id: 'backups', label: 'Backups', group: 'System & Security', keywords: ['s3', 'snapshot', 'restore', 'verify', 'export', 'import', 'mpbak', 'r2', 'restic'], roles: OWNER_ONLY },
  { id: 'system', label: 'Server Health', group: 'System & Security', keywords: ['cpu', 'memory', 'services', 'logs', 'audit', 'jobs'], roles: ADMIN_ROLES },
  { id: 'settings', label: 'Server Settings', group: 'System & Security', keywords: ['hostname', 'brand', 'branding', 'logo', 'favicon', 'svg', 'whitelabel', 'dkim', 'spf', 'dmarc', 'bounce', 'dsn', 'mta', 'limits', 'retention', '2fa', 'totp', 'update', 'upgrade', 'version'], roles: ADMIN_ROLES },
  { id: 'ops', label: 'Server Console', group: 'System & Security', keywords: ['terminal', 'pty', 'cron', 'nodes'], roles: OWNER_ONLY },

  // User profile page (accessible from the sidebar footer, Search, and #/profile)
  { id: 'profile', label: 'Profile & Security', group: 'System & Security', keywords: ['profile', 'account', 'password', '2fa', 'totp', 'sessions', 'devices', 'preferences', 'timezone', 'notifications'], roles: ALL_ROLES, railHidden: true },
]

export function getAllowedNavItems(role?: string): NavItem[] {
  const r = (role ?? '').toLowerCase() as UserRole
  if (!r) return []
  return NAV_ITEMS.filter((item) => item.roles.includes(r))
}

export function canAccessTab(tab: NavTab, role?: string): boolean {
  const r = (role ?? '').toLowerCase() as UserRole
  if (!r) return false
  const item = NAV_ITEMS.find((n) => n.id === tab)
  return item ? item.roles.includes(r) : false
}

export function defaultTabForRole(role?: string, preferred?: string): NavTab {
  const pref = (preferred ?? '').trim().toLowerCase() as NavTab
  if (pref && pref !== 'webmail' && canAccessTab(pref, role)) {
    return pref
  }
  const r = (role ?? '').toLowerCase()
  if (r === 'owner' || r === 'admin') return 'overview'
  return 'domains'
}

export function hasExplicitHashTab(): boolean {
  if (typeof window === 'undefined') return false
  const raw = window.location.hash.replace(/^#\/?/, '').trim()
  return NAV_ITEMS.some((item) => item.id === raw)
}

export const NAV_GROUPS: NavItem['group'][] = [
  'Mail Control',
  'Mail Engine',
  'Infrastructure',
  'System & Security',
]

export function parseTabFromHash(): NavTab {
  const raw = window.location.hash.replace(/^#\/?/, '').trim()
  const found = NAV_ITEMS.find((item) => item.id === raw)
  return found ? found.id : 'overview'
}
