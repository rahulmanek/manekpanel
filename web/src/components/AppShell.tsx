import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  Archive,
  ArrowRightLeft,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  ExternalLink,
  FolderCode,
  Globe,
  Inbox,
  LayoutGrid,
  LogOut,
  Mail,
  Menu,
  Search,
  Send,
  Settings2,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  User,
  X,
  type LucideIcon,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { BrandMark } from '@/components/BrandMark'
import { NAV_GROUPS, NavTab, canAccessTab, defaultTabForRole, getAllowedNavItems } from '@/navigation'
import { dispatchDeepNavigate } from '@/search'
import { DEEP_SEARCH_ITEMS } from 'virtual:panel-search-index'

const NAV_ICONS: Record<NavTab, LucideIcon> = {
  overview: LayoutGrid,
  ledger: Activity,
  queue: Clock,
  quarantine: ShieldAlert,
  mailboxes: Mail,
  rules: SlidersHorizontal,
  relays: Send,
  spam: Sparkles,
  migration: ArrowRightLeft,
  webmail: Inbox,
  domains: Globe,
  websites: AppWindow,
  databases: Database,
  files: FolderCode,
  firewall: Shield,
  backups: Archive,
  system: Cpu,
  settings: Settings2,
  ops: Terminal,
  profile: User,
}

interface UnifiedSearchHit {
  id: string
  kind: 'page' | 'subtab' | 'section' | 'setting' | 'resource'
  title: string
  breadcrumb: string
  subtitle?: string
  tab: NavTab
  subTab?: string
  targetSlug?: string
  score: number
}

const KIND_BADGE: Record<UnifiedSearchHit['kind'], string> = {
  page: 'Page',
  subtab: 'Tab',
  section: 'Section',
  setting: 'Setting',
  resource: 'Record',
}

function operatorInitials(displayName?: string, email?: string): string {
  const src = (displayName || email || 'OP').trim()
  const parts = src.split(/[\s@._-]+/).filter(Boolean)
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase()
  return src.slice(0, 2).toUpperCase()
}

export function AppShell({
  activeTab,
  onNavigate,
  brandName = 'ManekPanel',
  logoUrl,
  userEmail,
  userDisplayName = '',
  userRole,
  onLogout,
  logoutPending = false,
  children,
}: {
  activeTab: NavTab
  onNavigate: (tab: NavTab) => void
  brandName?: string
  logoUrl?: string
  userEmail: string
  userDisplayName?: string
  userRole: string
  totpEnabled?: boolean
  onLogout: () => void
  logoutPending?: boolean
  children: React.ReactNode
}) {
  const qc = useQueryClient()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [cmdQuery, setCmdQuery] = useState('')
  const [selectedIdx, setSelectedIdx] = useState(0)
  const listRef = useRef<HTMLDivElement | null>(null)
  const isAdmin = userRole === 'owner' || userRole === 'admin'
  const allowedItems = useMemo(() => getAllowedNavItems(userRole), [userRole])
  const pageTitleByTab = useMemo(() => new Map(allowedItems.map((i) => [i.id, i.label])), [allowedItems])

  const overviewQ = useQuery({
    queryKey: ['admin-overview'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/overview')),
    enabled: isAdmin,
    refetchInterval: 15_000,
  })

  // Universal search trigger: Cmd/Ctrl+K or '/'
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((v) => !v)
        setCmdQuery('')
        setSelectedIdx(0)
        return
      }
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target as HTMLElement | null)?.isContentEditable) {
        return
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault()
        setCmdOpen(true)
        setCmdQuery('')
        setSelectedIdx(0)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const counts = overviewQ.data?.counts
  const queueCount = overviewQ.data?.queue_count ?? 0
  const bannedCount = overviewQ.data?.fail2ban_banned ?? 0

  const badgeFor = (id: NavTab): { text: string; tone: 'warn' | 'danger' | 'muted' } | null => {
    if (id === 'queue' && queueCount > 0) return { text: String(queueCount), tone: 'warn' }
    if (id === 'quarantine' && (counts?.quarantine_pending ?? 0) > 0)
      return { text: String(counts?.quarantine_pending), tone: 'warn' }
    if (id === 'firewall' && bannedCount > 0) return { text: String(bannedCount), tone: 'danger' }
    if (id === 'mailboxes' && (counts?.total_mailboxes ?? 0) > 0)
      return { text: String(counts?.total_mailboxes), tone: 'muted' }
    if (id === 'domains' && (counts?.active_domains ?? 0) > 0)
      return { text: String(counts?.active_domains), tone: 'muted' }
    if (id === 'websites' && (counts?.total_websites ?? 0) > 0)
      return { text: String(counts?.total_websites), tone: 'muted' }
    if (id === 'databases' && (counts?.total_databases ?? 0) > 0)
      return { text: String(counts?.total_databases), tone: 'muted' }
    return null
  }

  const searchResults = useMemo<UnifiedSearchHit[]>(() => {
    const rawQ = cmdQuery.trim().toLowerCase()
    const tokens = rawQ ? rawQ.split(/\s+/).filter(Boolean) : []

    if (tokens.length === 0) {
      return allowedItems.map((item) => ({
        id: `page:${item.id}`,
        kind: 'page',
        title: item.label,
        breadcrumb: item.group,
        tab: item.id,
        score: 100,
      }))
    }

    const hits: UnifiedSearchHit[] = []
    const scoreText = (title: string, hay: string, baseBonus: number): number | null => {
      const lowerHay = hay.toLowerCase()
      for (const tok of tokens) {
        if (!lowerHay.includes(tok)) return null
      }
      const lowerTitle = title.toLowerCase()
      let score = baseBonus
      if (lowerTitle === rawQ) score += 200
      else if (lowerTitle.startsWith(rawQ)) score += 120
      else if (lowerTitle.includes(rawQ)) score += 80
      return score
    }

    for (const item of allowedItems) {
      const hay = `${item.label} ${item.group} ${item.keywords.join(' ')}`
      const sc = scoreText(item.label, hay, 40)
      if (sc !== null) {
        hits.push({
          id: `page:${item.id}`,
          kind: 'page',
          title: item.label,
          breadcrumb: item.group,
          tab: item.id,
          score: sc,
        })
      }
    }

    for (const entry of DEEP_SEARCH_ITEMS) {
      const tab = entry.tab as NavTab
      if (!canAccessTab(tab, userRole)) continue
      const pageTitle = pageTitleByTab.get(tab) ?? tab
      const breadcrumb = entry.subTabLabel ? `${pageTitle} › ${entry.subTabLabel}` : pageTitle
      const hay = `${entry.title} ${entry.subtitle ?? ''} ${breadcrumb} ${tab}`
      const bonus = entry.kind === 'subtab' ? 30 : entry.kind === 'section' ? 24 : 18
      const sc = scoreText(entry.title, hay, bonus)
      if (sc !== null) {
        hits.push({
          id: entry.id,
          kind: entry.kind,
          title: entry.title,
          breadcrumb,
          subtitle: entry.subtitle,
          tab,
          subTab: entry.subTab,
          targetSlug: entry.targetSlug,
          score: sc,
        })
      }
    }

    // Also include live cached items already in React Query memory (zero extra network requests).
    if (cmdOpen) {
      const addCachedRows = (keyPrefix: string, targetTab: NavTab, targetSub: string | undefined, kindLabel: string, extract: (row: Record<string, unknown>) => { title?: string; sub?: string }) => {
        if (!canAccessTab(targetTab, userRole)) return
        const queries = qc.getQueriesData<{ items?: Array<Record<string, unknown>> }>({ queryKey: [keyPrefix] })
        for (const [, data] of queries) {
          for (const row of data?.items ?? []) {
            const { title, sub } = extract(row)
            if (!title) continue
            const pageTitle = pageTitleByTab.get(targetTab) ?? targetTab
            const sc = scoreText(title, `${title} ${sub ?? ''} ${kindLabel}`, 28)
            if (sc !== null) {
              hits.push({
                id: `res:${keyPrefix}:${title}`,
                kind: 'resource',
                title,
                breadcrumb: `${pageTitle} · ${kindLabel}`,
                subtitle: sub,
                tab: targetTab,
                subTab: targetSub,
                score: sc,
              })
            }
          }
        }
      }

      addCachedRows('mail-domains', 'domains', 'active', 'Domain', (r) => ({ title: String(r.name ?? ''), sub: String(r.mail_routing ?? '') }))
      addCachedRows('mail-mailboxes', 'mailboxes', 'accounts', 'Mailbox', (r) => ({ title: String(r.email ?? ''), sub: String(r.outbound_mode ?? '') }))
      addCachedRows('hosting-websites', 'websites', undefined, 'Website', (r) => ({ title: String(r.domain ?? ''), sub: String(r.runtime_type ?? '') }))
      addCachedRows('hosting-databases', 'databases', undefined, 'Database', (r) => ({ title: String(r.db_name ?? ''), sub: String(r.engine ?? '') }))
      addCachedRows('admin-relays', 'relays', 'profiles', 'SMTP Relay', (r) => ({ title: String(r.name ?? ''), sub: String(r.host ?? '') }))
    }

    hits.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title))
    return hits.slice(0, 35)
  }, [cmdQuery, cmdOpen, allowedItems, userRole, pageTitleByTab, qc])

  const selectSearchHit = (hit: UnifiedSearchHit) => {
    setCmdOpen(false)
    setMobileOpen(false)
    dispatchDeepNavigate(
      { tab: hit.tab, subTab: hit.subTab, targetSlug: hit.targetSlug },
      onNavigate,
    )
  }

  useEffect(() => {
    setSelectedIdx(0)
  }, [cmdQuery, cmdOpen])

  useEffect(() => {
    if (!cmdOpen || !listRef.current) return
    const active = listRef.current.querySelector(`[data-search-idx="${selectedIdx}"]`) as HTMLElement | null
    active?.scrollIntoView({ block: 'nearest' })
  }, [selectedIdx, cmdOpen])

  const openSearchPalette = () => {
    setCmdOpen(true)
    setCmdQuery('')
    setSelectedIdx(0)
  }

  const renderRailContent = () => {
    const operatorLabel = userDisplayName || userEmail.split('@')[0] || 'Operator'
    return (
      <div className="flex h-full flex-col justify-between bg-surface-container-low">
        <div className="flex min-h-0 flex-1 flex-col">
          {/* Brand logo header */}
          <div className="flex h-12 shrink-0 items-center px-4">
            <button
              type="button"
              onClick={() => {
                onNavigate(defaultTabForRole(userRole))
                setMobileOpen(false)
              }}
              className="group flex items-center gap-2.5 text-left"
            >
              <BrandMark
                className="h-5 w-5 shrink-0 text-on-surface transition-transform duration-150 group-hover:scale-105"
                customLogoUrl={logoUrl}
                alt={brandName}
              />
              <span className="whitespace-nowrap text-[13.5px] font-semibold tracking-tight text-on-surface">
                {brandName}
              </span>
            </button>
          </div>

          {/* Global search button */}
          <div className="shrink-0 px-3 pb-2">
            <button
              type="button"
              onClick={openSearchPalette}
              className="flex h-8 w-full items-center justify-between gap-2 rounded-md border border-outline-variant bg-surface/70 px-2.5 text-[12px] text-on-surface/85 transition hover:border-outline hover:bg-surface-container hover:text-on-surface"
            >
              <span className="inline-flex min-w-0 items-center gap-2 truncate">
                <Search className="h-3.5 w-3.5 shrink-0 text-on-surface-variant" />
                <span className="truncate">Search settings...</span>
              </span>
              <kbd className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] text-on-surface/80">
                ⌘K
              </kbd>
            </button>
          </div>

          {/* Navigation links */}
          <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-2.5" aria-label="Control Panel Navigation">
            {NAV_GROUPS.map((group) => {
              const items = allowedItems.filter((n) => !n.railHidden && n.group === group)
              if (items.length === 0) return null
              return (
                <div key={group} className="space-y-0.5">
                  <div className="px-2.5 pb-1 text-[11px] font-semibold tracking-wide text-on-surface-variant">
                    {group}
                  </div>
                  {items.map((item) => {
                    const isActive = activeTab === item.id
                    const badge = badgeFor(item.id)
                    const Icon = NAV_ICONS[item.id]
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          onNavigate(item.id)
                          setMobileOpen(false)
                        }}
                        className={`group relative flex h-8 w-full items-center justify-between gap-2 rounded-md px-2.5 text-left text-[13px] transition-colors duration-100 ${
                          isActive
                            ? 'bg-surface-container-high font-semibold text-on-surface'
                            : 'font-medium text-on-surface/90 hover:bg-surface-container hover:text-on-surface'
                        }`}
                      >
                        {isActive && (
                          <span
                            aria-hidden="true"
                            className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-r bg-primary"
                          />
                        )}
                        <span className="flex min-w-0 items-center gap-2.5">
                          <Icon
                            className={`h-4 w-4 shrink-0 transition-colors ${
                              isActive
                                ? 'text-primary'
                                : 'text-on-surface-variant group-hover:text-on-surface'
                            }`}
                          />
                          <span className="truncate">{item.label}</span>
                        </span>
                        {item.id === 'webmail' ? (
                          <ExternalLink className="h-3 w-3 shrink-0 text-on-surface-variant transition-colors group-hover:text-on-surface" />
                        ) : badge ? (
                          <span
                            className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10.5px] tabular-nums leading-none ${
                              badge.tone === 'danger'
                                ? 'bg-error-container/85 text-on-error-container'
                                : badge.tone === 'warn'
                                  ? 'bg-warning-container/85 text-on-warning-container'
                                  : 'text-on-surface-variant'
                            }`}
                          >
                            {badge.text}
                          </span>
                        ) : null}
                      </button>
                    )
                  })}
                </div>
              )
            })}
          </nav>
        </div>

        {/* Sidebar footer: user profile and sign out */}
        <div className="flex shrink-0 items-center justify-between gap-1 border-t border-outline-variant/80 px-2.5 py-2">
          <button
            type="button"
            onClick={() => {
              onNavigate('profile')
              setMobileOpen(false)
            }}
            title={`${userEmail} · ${userRole || 'user'} — Profile & Security`}
            className={`flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md px-1.5 text-left transition ${
              activeTab === 'profile'
                ? 'bg-surface-container-high text-on-surface'
                : 'text-on-surface/90 hover:bg-surface-container hover:text-on-surface'
            }`}
          >
            <span
              className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold ${
                activeTab === 'profile'
                  ? 'bg-primary text-on-primary'
                  : 'bg-surface-container-high text-on-surface'
              }`}
            >
              {operatorInitials(userDisplayName, userEmail)}
            </span>
            <span className="truncate text-[12.5px] font-medium">{operatorLabel}</span>
          </button>

          <button
            type="button"
            onClick={onLogout}
            disabled={logoutPending}
            title="Sign out"
            aria-label="Sign Out"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-on-surface-variant transition hover:bg-error-container/70 hover:text-on-error-container disabled:opacity-50"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen bg-surface text-on-surface">
      {/* Desktop sidebar */}
      <aside className="hidden w-56 shrink-0 border-r border-outline-variant/80 lg:block">
        <div className="sticky top-0 h-screen">{renderRailContent()}</div>
      </aside>

      {/* Mobile header and drawer */}
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center justify-between border-b border-outline-variant bg-surface-container-low px-4 py-2.5 lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="inline-flex items-center gap-2 rounded border border-outline-variant bg-surface-container px-2.5 py-1.5 text-xs text-on-surface"
          >
            <Menu className="h-4 w-4 text-primary" />
            <span className="font-semibold">{brandName}</span>
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={openSearchPalette}
              className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container px-2.5 py-1 font-mono text-xs text-on-surface-variant hover:border-primary/60 hover:text-on-surface"
            >
              <Search className="h-3.5 w-3.5 text-primary" />
              <span>Search</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('profile')}
              title="Profile"
              aria-label="Profile"
              className={`rounded border p-1.5 ${
                activeTab === 'profile'
                  ? 'border-primary bg-primary-container text-primary'
                  : 'border-outline-variant bg-surface-container text-on-surface-variant hover:border-primary/60 hover:text-on-surface'
              }`}
            >
              <User className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={onLogout}
              disabled={logoutPending}
              title="Sign Out"
              aria-label="Sign Out"
              className="rounded border border-outline-variant bg-surface-container p-1.5 text-on-surface-variant hover:border-error hover:text-on-error-container disabled:opacity-50"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="fixed inset-0 z-50 flex bg-black/75 lg:hidden" onClick={() => setMobileOpen(false)}>
            <div className="h-full w-64 border-r border-outline-variant" onClick={(e) => e.stopPropagation()}>
              {renderRailContent()}
            </div>
          </div>
        )}

        <main className="min-w-0 flex-1">{children}</main>
      </div>

      {/* Global search modal */}
      {cmdOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/75 p-4 pt-16" onClick={() => setCmdOpen(false)}>
          <div
            className="w-full max-w-2xl overflow-hidden rounded-md border border-outline-variant bg-surface-container shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2.5 border-b border-outline-variant bg-surface-container-low px-4 py-3">
              <Search className="h-4 w-4 shrink-0 text-primary" />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault()
                    setSelectedIdx((idx) => (searchResults.length === 0 ? 0 : (idx + 1) % searchResults.length))
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault()
                    setSelectedIdx((idx) =>
                      searchResults.length === 0 ? 0 : (idx - 1 + searchResults.length) % searchResults.length,
                    )
                  } else if (e.key === 'Enter' && searchResults[selectedIdx]) {
                    e.preventDefault()
                    selectSearchHit(searchResults[selectedIdx])
                  } else if (e.key === 'Escape') {
                    setCmdOpen(false)
                  }
                }}
                placeholder="Search pages, tabs, or settings (e.g. fail2ban, timezone, dmarc, restic, 2fa)..."
                className="w-full bg-transparent text-sm text-on-surface placeholder:text-outline focus:outline-none"
              />
              {cmdQuery && (
                <button
                  type="button"
                  onClick={() => setCmdQuery('')}
                  className="text-[11px] font-mono text-on-surface-variant hover:text-on-surface"
                >
                  Clear
                </button>
              )}
              <button type="button" onClick={() => setCmdOpen(false)} aria-label="Close search" className="text-on-surface-variant hover:text-on-surface">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div ref={listRef} className="max-h-96 overflow-y-auto divide-y divide-outline-variant">
              {searchResults.length === 0 ? (
                <div className="p-8 text-center text-xs text-on-surface-variant">
                  No matching pages, sections, or settings found for <span className="font-mono text-on-surface">"{cmdQuery}"</span>.
                </div>
              ) : (
                searchResults.map((hit, idx) => {
                  const isSel = idx === selectedIdx
                  return (
                    <button
                      key={hit.id}
                      data-search-idx={idx}
                      type="button"
                      onMouseEnter={() => setSelectedIdx(idx)}
                      onClick={() => selectSearchHit(hit)}
                      className={`flex w-full items-center justify-between gap-4 px-4 py-2.5 text-left transition ${
                        isSel ? 'bg-surface-container-high' : 'hover:bg-surface-container-high/60'
                      }`}
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-xs font-semibold text-on-surface">{hit.title}</span>
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                              hit.kind === 'page'
                                ? 'border-primary/40 bg-primary-container text-primary'
                                : hit.kind === 'subtab'
                                  ? 'border-info/40 bg-info-container text-on-info-container'
                                  : hit.kind === 'section'
                                    ? 'border-outline-variant bg-surface-container-lowest text-on-surface-variant'
                                    : hit.kind === 'resource'
                                      ? 'border-success/40 bg-success-container text-on-success-container'
                                      : 'border-outline-variant bg-surface-container-low text-on-surface-variant'
                            }`}
                          >
                            {KIND_BADGE[hit.kind]}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-on-surface-variant">
                          <span className="font-mono">{hit.breadcrumb}</span>
                          {hit.subtitle && (
                            <>
                              <span className="text-outline">·</span>
                              <span className="truncate">{hit.subtitle}</span>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <ChevronRight className={`h-3.5 w-3.5 ${isSel ? 'text-primary' : 'text-outline'}`} />
                      </div>
                    </button>
                  )
                })
              )}
            </div>
            <div className="flex items-center justify-between border-t border-outline-variant bg-surface-container-low px-4 py-2 font-mono text-[10px] text-on-surface-variant">
              <span>↑↓ Move · Enter Open · Esc Close</span>
              <span>{searchResults.length} results</span>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
