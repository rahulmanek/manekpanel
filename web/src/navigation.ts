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

export type NavGroup = 'Overview & Mail' | 'Domains & Hosting' | 'Mail Controls' | 'Server & Security'

export interface NavItem {
  id: NavTab
  label: string
  /** Optional label used in the horizontal switcher when grouped under a parent rail tab */
  subLabel?: string
  group: NavGroup
  keywords: string[]
  roles: UserRole[]
  railHidden?: boolean
  railParent?: NavTab
}

const ADMIN_ROLES: UserRole[] = ['owner', 'admin']
const OWNER_ONLY: UserRole[] = ['owner']
const WRITE_TENANT_ROLES: UserRole[] = ['owner', 'admin', 'tenant']
const ALL_ROLES: UserRole[] = ['owner', 'admin', 'tenant', 'readonly']

export const NAV_ITEMS: NavItem[] = [
  // Overview & Mail
  { id: 'overview', label: 'Overview', group: 'Overview & Mail', keywords: ['overview', 'dashboard', 'home', 'triage'], roles: ADMIN_ROLES },
  { id: 'ledger', label: 'Mail Activity', subLabel: 'Track Delivery', group: 'Overview & Mail', keywords: ['sse', 'logs', 'delivery', 'history', 'track'], roles: ALL_ROLES },
  { id: 'queue', label: 'Mail Queue', subLabel: 'Mail Queue', group: 'Overview & Mail', keywords: ['smtp', 'deferred', 'retry'], roles: ADMIN_ROLES, railHidden: true, railParent: 'ledger' },
  { id: 'quarantine', label: 'Quarantine', subLabel: 'Quarantine', group: 'Overview & Mail', keywords: ['held', 'release', 'spam', 'inspect'], roles: ALL_ROLES, railHidden: true, railParent: 'ledger' },

  // Domains & Hosting
  { id: 'domains', label: 'Domains Hub', group: 'Domains & Hosting', keywords: ['dkim', 'spf', 'dmarc', 'dns', 'trash', 'mta-sts', 'catchall'], roles: ALL_ROLES },
  { id: 'mailboxes', label: 'Mailboxes', group: 'Domains & Hosting', keywords: ['email', 'accounts', 'forwarders', 'aliases', 'routing', 'quota'], roles: ALL_ROLES },
  { id: 'websites', label: 'Websites & SSL', group: 'Domains & Hosting', keywords: ['nginx', 'php', 'proxy', 'autossl', 'letsencrypt'], roles: ALL_ROLES },
  { id: 'databases', label: 'Databases', group: 'Domains & Hosting', keywords: ['postgresql', 'mariadb', 'mysql', 'sql'], roles: ALL_ROLES },
  { id: 'files', label: 'Files & SFTP', group: 'Domains & Hosting', keywords: ['editor', 'zip', 'unzip', '2022', 'www'], roles: WRITE_TENANT_ROLES },

  // Mail Controls
  { id: 'rules', label: 'Policies & Relays', subLabel: 'Filters & Rules', group: 'Mail Controls', keywords: ['policies', 'simulator', 'filters', 'cidr', 'rules'], roles: ALL_ROLES },
  { id: 'relays', label: 'Outbound Relays', subLabel: 'Outbound Relays', group: 'Mail Controls', keywords: ['brevo', 'ses', 'postmark', 'smarthost', 'smtp'], roles: ADMIN_ROLES, railHidden: true, railParent: 'rules' },
  { id: 'spam', label: 'Spam Filtering', subLabel: 'Spam Filtering', group: 'Mail Controls', keywords: ['scoring', 'threshold', 'trust'], roles: ADMIN_ROLES, railHidden: true, railParent: 'rules' },
  { id: 'migration', label: 'cPanel Migration', subLabel: 'Migration', group: 'Mail Controls', keywords: ['cpanel', 'maildir', 'imap', 'import', 'migration'], roles: WRITE_TENANT_ROLES, railHidden: true, railParent: 'rules' },
  { id: 'webmail', label: 'Webmail', group: 'Mail Controls', keywords: ['mail', 'inbox', 'compose', 'reply', 'mobileconfig'], roles: ALL_ROLES },

  // Server & Security
  { id: 'backups', label: 'Backups', group: 'Server & Security', keywords: ['s3', 'snapshot', 'restore', 'verify', 'export', 'import', 'mpbak', 'r2'], roles: OWNER_ONLY },
  { id: 'system', label: 'Server & Security', subLabel: 'Server Health', group: 'Server & Security', keywords: ['cpu', 'memory', 'services', 'logs', 'audit', 'jobs', 'health'], roles: ADMIN_ROLES },
  { id: 'firewall', label: 'Firewall & Bans', subLabel: 'Firewall & Bans', group: 'Server & Security', keywords: ['nftables', 'fail2ban', 'ports', 'ratelimit'], roles: ADMIN_ROLES, railHidden: true, railParent: 'system' },
  { id: 'settings', label: 'Server Settings', subLabel: 'Settings & Updates', group: 'Server & Security', keywords: ['hostname', 'brand', 'branding', 'logo', 'favicon', 'svg', 'whitelabel', 'dkim', 'spf', 'dmarc', 'bounce', 'dsn', 'mta', 'limits', 'retention', '2fa', 'totp', 'update', 'upgrade', 'version'], roles: ADMIN_ROLES, railHidden: true, railParent: 'system' },
  { id: 'ops', label: 'Server Console', subLabel: 'Console', group: 'Server & Security', keywords: ['terminal', 'pty', 'cron', 'nodes'], roles: OWNER_ONLY, railHidden: true, railParent: 'system' },

  // User profile page (accessible from the sidebar footer, Search, and #/profile)
  { id: 'profile', label: 'Profile & Security', group: 'Server & Security', keywords: ['profile', 'account', 'password', '2fa', 'totp', 'sessions', 'devices', 'preferences', 'timezone', 'notifications'], roles: ALL_ROLES, railHidden: true },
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

export const NAV_GROUPS: NavGroup[] = [
  'Overview & Mail',
  'Domains & Hosting',
  'Mail Controls',
  'Server & Security',
]

export function parseTabFromHash(): NavTab {
  const raw = window.location.hash.replace(/^#\/?/, '').trim()
  const found = NAV_ITEMS.find((item) => item.id === raw)
  return found ? found.id : 'overview'
}
