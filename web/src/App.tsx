import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, unwrap } from '@/api/client'
import { AppShell } from '@/components/AppShell'
import { GroupTabStrip } from '@/components/GroupTabStrip'
import {
  type ParsedRoute,
  ROUTE_CHANGE_EVENT,
  TITLE_CHANGE_EVENT,
  buildDocumentTitle,
  clearRouteToBase,
  navigateTo,
  parseRoute,
} from '@/lib/router'
import { NavTab, canAccessTab, defaultTabForRole } from '@/navigation'
import { AuthGate } from '@/features/auth/AuthGate'
import { ProfileView } from '@/features/profile/ProfileView'
import { FlightDeckView } from '@/features/admin/FlightDeckView'
import { MailAnalyticsView } from '@/features/analytics/MailAnalyticsView'
import { SystemHealthView } from '@/features/admin/SystemHealthView'
import { ServerSettingsView } from '@/features/admin/ServerSettingsView'
import { RelayProfilesView } from '@/features/admin/RelayProfilesView'
import { SpamFilterView } from '@/features/admin/SpamFilterView'
import { MailQueueView } from '@/features/admin/MailQueueView'
import { SecurityFirewallView } from '@/features/admin/SecurityFirewallView'
import { BackupsView } from '@/features/admin/BackupsView'
import { OpsTerminalView } from '@/features/admin/OpsTerminalView'
import { DomainsDnsView, type DomainHubSection } from '@/features/mail/DomainsDnsView'
import { MailboxesView } from '@/features/mail/MailboxesView'
import { RulesStudioView } from '@/features/mail/RulesStudioView'
import { QuarantineView } from '@/features/mail/QuarantineView'
import { LedgerView } from '@/features/mail/LedgerView'
import { MigrationView } from '@/features/mail/MigrationView'
import { WebsitesView } from '@/features/hosting/WebsitesView'
import { DatabasesView } from '@/features/hosting/DatabasesView'
import { FileManagerView } from '@/features/hosting/FileManagerView'

export function App() {
  const qc = useQueryClient()
  const [route, setRoute] = useState<ParsedRoute>(() => parseRoute())
  const [titleTick, setTitleTick] = useState(0)
  const tab = route.tab
  const [focusedLedgerID, setFocusedLedgerID] = useState<string | null>(null)
  const [focusedLedgerQuery, setFocusedLedgerQuery] = useState<string | null>(null)
  const [focusedDomainID, setFocusedDomainID] = useState<string | null>(null)
  const [focusedDomainSection, setFocusedDomainSection] = useState<DomainHubSection | undefined>(undefined)
  const [focusedMailboxDomainID, setFocusedMailboxDomainID] = useState<string | null | undefined>(undefined)
  const [focusedMailboxSearch, setFocusedMailboxSearch] = useState('')
  const [focusedFilePath, setFocusedFilePath] = useState<string | null>(null)
  const [focusedDbDomainID, setFocusedDbDomainID] = useState<string | null>(null)
  const appliedDefaultLandingRef = useRef(false)

  useEffect(() => {
    const syncRoute = () => setRoute(parseRoute())
    const syncTitle = () => setTitleTick((n) => n + 1)
    window.addEventListener('popstate', syncRoute)
    window.addEventListener(ROUTE_CHANGE_EVENT, syncRoute)
    window.addEventListener('hashchange', syncRoute)
    window.addEventListener(TITLE_CHANGE_EVENT, syncTitle)
    return () => {
      window.removeEventListener('popstate', syncRoute)
      window.removeEventListener(ROUTE_CHANGE_EVENT, syncRoute)
      window.removeEventListener('hashchange', syncRoute)
      window.removeEventListener(TITLE_CHANGE_EVENT, syncTitle)
    }
  }, [])

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const webmailUrl = `${(authQ.data?.webmail_base_path?.trim() || '/mail').replace(/\/+$/, '')}/`

  const navigate = (next: NavTab) => {
    if (next === 'webmail') {
      window.open(webmailUrl, '_blank', 'noopener,noreferrer')
      return
    }
    navigateTo(next)
  }
  const brandName = authQ.data?.panel_brand_name?.trim() || 'ManekPanel'
  const brandingVersion = authQ.data?.branding_version?.trim() || 'default'
  const customLogoUrl = authQ.data?.has_custom_logo_dark
    ? `/api/v1/branding/logo-dark.svg?v=${encodeURIComponent(brandingVersion)}`
    : undefined

  useEffect(() => {
    document.title = buildDocumentTitle({
      brandName,
      authenticated: Boolean(authQ.data?.authenticated),
      isLoading: authQ.isLoading,
      tab: route.tab,
      subTab: route.subTab,
    })
    const iconLink = document.querySelector("link[rel='icon']") as HTMLLinkElement | null
    if (iconLink) {
      iconLink.href = `/api/v1/branding/favicon.svg?v=${encodeURIComponent(brandingVersion)}`
    }
  }, [brandName, authQ.isLoading, authQ.data?.authenticated, route.tab, route.subTab, titleTick, authQ.data?.has_custom_favicon, brandingVersion])

  const logoutMut = useMutation({
    mutationFn: async () => unwrap(await api.POST('/api/v1/auth/logout')),
    onSettled: () => {
      const prevBrand = authQ.data?.panel_brand_name || 'ManekPanel'
      const prevHost = authQ.data?.panel_hostname || ''
      const prevWebmail = authQ.data?.webmail_base_path || '/mail'
      const prevVer = authQ.data?.branding_version || 'default'
      const prevFav = Boolean(authQ.data?.has_custom_favicon)
      const prevLight = Boolean(authQ.data?.has_custom_logo_light)
      const prevDark = Boolean(authQ.data?.has_custom_logo_dark)
      qc.clear()
      qc.setQueryData(['auth-status'], {
        authenticated: false,
        totp_enabled: false,
        panel_brand_name: prevBrand,
        panel_hostname: prevHost,
        webmail_base_path: prevWebmail,
        branding_version: prevVer,
        has_custom_favicon: prevFav,
        has_custom_logo_light: prevLight,
        has_custom_logo_dark: prevDark,
      })
      clearRouteToBase()
      appliedDefaultLandingRef.current = false
      setRoute({ tab: 'overview', explicit: false })
      setFocusedLedgerID(null)
    },
  })

  useEffect(() => {
    const density = authQ.data?.ui_density === 'compact' ? 'compact' : 'comfortable'
    document.documentElement.dataset.density = density
  }, [authQ.data?.ui_density])

  useEffect(() => {
    if (!authQ.data?.authenticated) return
    if (tab === 'webmail') {
      window.location.replace(webmailUrl)
      return
    }
    if (!appliedDefaultLandingRef.current) {
      appliedDefaultLandingRef.current = true
      const current = parseRoute()
      if (!current.explicit) {
        const preferred = defaultTabForRole(authQ.data.role, authQ.data.default_landing_tab)
        navigateTo(preferred, undefined, true)
        return
      }
    }
    if (!canAccessTab(tab, authQ.data.role)) {
      const fallback = defaultTabForRole(authQ.data.role, authQ.data.default_landing_tab)
      navigateTo(fallback, undefined, true)
    }
  }, [authQ.data?.authenticated, authQ.data?.role, authQ.data?.default_landing_tab, tab])

  if (authQ.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-surface font-mono text-xs text-on-surface-variant">
        Loading control panel...
      </div>
    )
  }

  if (!authQ.data?.authenticated) {
    return <AuthGate brandName={brandName} hostHint={authQ.data?.panel_hostname} logoUrl={customLogoUrl} />
  }

  const userRole = authQ.data.role ?? ''

  if (tab === 'webmail') {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-surface font-mono text-xs text-on-surface-variant">
        <span>Opening JMAP Webmail...</span>
        <div className="flex items-center gap-3">
          <a href={webmailUrl} className="rounded bg-primary px-3 py-1.5 font-sans text-xs font-semibold text-on-primary">
            Open Webmail
          </a>
          <button
            type="button"
            onClick={() => navigate(defaultTabForRole(userRole))}
            className="rounded border border-outline-variant bg-surface-container px-3 py-1.5 font-sans text-xs text-on-surface"
          >
            Back to {brandName}
          </button>
        </div>
      </div>
    )
  }

  const openDomainHub = (domainID: string, sec: DomainHubSection = 'dns') => {
    setFocusedDomainID(domainID)
    setFocusedDomainSection(sec)
    navigate('domains')
  }

  const openFilesAt = (dirPath?: string) => {
    if (dirPath) setFocusedFilePath(dirPath)
    navigate('files')
  }

  const openDatabasesForDomain = (domID?: string) => {
    setFocusedDbDomainID(domID ?? null)
    navigate('databases')
  }

  const openLedgerSearch = (query?: string) => {
    setFocusedLedgerQuery(query ?? null)
    navigate('ledger')
  }

  return (
    <AppShell
      activeTab={tab}
      onNavigate={navigate}
      brandName={brandName}
      logoUrl={customLogoUrl}
      webmailUrl={webmailUrl}
      userEmail={authQ.data.email ?? ''}
      userDisplayName={authQ.data.display_name ?? ''}
      userRole={userRole}
      totpEnabled={Boolean(authQ.data.totp_enabled)}
      onLogout={() => logoutMut.mutate()}
      logoutPending={logoutMut.isPending}
      onSelectResource={(res) => {
        if (res.type === 'domain') {
          setFocusedDomainID(res.id)
          setFocusedDomainSection('dns')
        } else if (res.type === 'mailbox') {
          setFocusedMailboxDomainID(res.id)
          setFocusedMailboxSearch(res.title)
        }
      }}
    >
      <GroupTabStrip activeTab={tab} userRole={userRole} onNavigate={navigate} />
      {tab === 'overview' && canAccessTab('overview', userRole) && (
        <FlightDeckView
          onNavigate={navigate}
          onInspectDomainDNS={(domID) => openDomainHub(domID, 'dns')}
        />
      )}
      {tab === 'analytics' && canAccessTab('analytics', userRole) && (
        <MailAnalyticsView
          userRole={userRole}
          panelTimezone={authQ.data?.server_timezone}
          userTimezone={authQ.data?.user_timezone}
          onNavigate={navigate}
          onDrillToLedger={(opts) => openLedgerSearch(opts.search || opts.domain || '')}
        />
      )}
      {tab === 'profile' && canAccessTab('profile', userRole) && <ProfileView onNavigate={navigate} />}
      {tab === 'domains' && canAccessTab('domains', userRole) && (
        <DomainsDnsView
          initialDomainID={focusedDomainID}
          initialSection={focusedDomainSection}
          onOpenFiles={openFilesAt}
          onOpenDatabases={openDatabasesForDomain}
          onOpenLedger={openLedgerSearch}
          onOpenWebsites={() => navigate('websites')}
        />
      )}
      {tab === 'mailboxes' && canAccessTab('mailboxes', userRole) && (
        <MailboxesView
          initialDomainID={focusedMailboxDomainID}
          initialSearch={focusedMailboxSearch}
          onOpenDomainDNS={(domID) => openDomainHub(domID, 'dns')}
        />
      )}
      {tab === 'rules' && canAccessTab('rules', userRole) && <RulesStudioView />}
      {tab === 'quarantine' && canAccessTab('quarantine', userRole) && (
        <QuarantineView
          onInspectLedger={(id) => {
            setFocusedLedgerID(id)
            navigate('ledger')
          }}
        />
      )}
      {tab === 'ledger' && canAccessTab('ledger', userRole) && (
        <LedgerView
          initialSelectedID={focusedLedgerID}
          onClearInitial={() => setFocusedLedgerID(null)}
          initialQuery={focusedLedgerQuery}
          onClearInitialQuery={() => setFocusedLedgerQuery(null)}
          onNavigate={navigate}
        />
      )}
      {tab === 'websites' && canAccessTab('websites', userRole) && (
        <WebsitesView
          onOpenFiles={openFilesAt}
          onOpenDomain={(domID) => openDomainHub(domID, 'website')}
        />
      )}
      {tab === 'databases' && canAccessTab('databases', userRole) && (
        <DatabasesView initialDomainID={focusedDbDomainID} />
      )}
      {tab === 'files' && canAccessTab('files', userRole) && (
        <FileManagerView
          initialPath={focusedFilePath}
          onClearInitialPath={() => setFocusedFilePath(null)}
        />
      )}
      {tab === 'system' && canAccessTab('system', userRole) && <SystemHealthView onNavigate={navigate} />}
      {tab === 'settings' && canAccessTab('settings', userRole) && (
        <ServerSettingsView onOpenProfile={() => navigate('profile')} onNavigate={navigate} />
      )}
      {tab === 'relays' && canAccessTab('relays', userRole) && <RelayProfilesView />}
      {tab === 'spam' && canAccessTab('spam', userRole) && <SpamFilterView />}
      {tab === 'queue' && canAccessTab('queue', userRole) && (
        <MailQueueView
          onInspectLedger={(id) => {
            setFocusedLedgerID(id)
            navigate('ledger')
          }}
        />
      )}
      {tab === 'migration' && canAccessTab('migration', userRole) && <MigrationView />}
      {tab === 'firewall' && canAccessTab('firewall', userRole) && <SecurityFirewallView />}
      {tab === 'backups' && canAccessTab('backups', userRole) && <BackupsView />}
      {tab === 'ops' && canAccessTab('ops', userRole) && <OpsTerminalView />}
    </AppShell>
  )
}
