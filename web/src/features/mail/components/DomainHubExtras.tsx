import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  ArrowRight,
  Database,
  FolderCode,
  Lock,
  Plus,
  RefreshCw,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { pgStr } from '@/lib/pg'
import { formatPanelDateTime } from '@/lib/time'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  Select,
  SkeletonRows,
} from '@/components/ui'

type DomainDTO = components['schemas']['DomainDTO']
type Website = components['schemas']['Website']

export function DomainWebsiteTab({
  domain,
  isReadOnly,
  onOpenFiles,
  onOpenDatabases,
  onOpenWebsites,
}: {
  domain: DomainDTO
  isReadOnly: boolean
  onOpenFiles?: (path?: string) => void
  onOpenDatabases?: (domainID?: string) => void
  onOpenWebsites?: () => void
}) {
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [runtime, setRuntime] = useState<'static' | 'php' | 'proxy'>('static')
  const [phpVersion, setPhpVersion] = useState('')
  const [upstreamPort, setUpstreamPort] = useState('3000')
  const [issueSSL, setIssueSSL] = useState(true)
  const [err, setErr] = useState('')
  const [pendingSslID, setPendingSslID] = useState<string | null>(null)

  const sitesQ = useQuery({
    queryKey: ['hosting-websites'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/websites')),
  })
  const runtimesQ = useQuery({
    queryKey: ['hosting-runtimes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/runtimes')),
  })
  const phpRuntimes = runtimesQ.data?.php ?? []
  const defaultPHP = phpRuntimes.find((r) => r.active)?.version ?? phpRuntimes[0]?.version ?? ''

  const matchedSites: Website[] = (sitesQ.data?.items ?? []).filter(
    (s) => pgStr(s.domain_id) === domain.id || s.domain.toLowerCase() === domain.name.toLowerCase(),
  )

  const createSiteMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/hosting/websites', {
          body: {
            domain: domain.name,
            runtime_type: runtime,
            php_version: runtime === 'php' ? phpVersion || defaultPHP || undefined : undefined,
            upstream_port: runtime === 'proxy' ? Number(upstreamPort) || 3000 : undefined,
            issue_ssl: issueSSL,
          },
        }),
      ),
    onSuccess: () => {
      setErr('')
      setCreating(false)
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const sslMut = useMutation({
    mutationFn: async (id: string) => {
      setPendingSslID(id)
      return unwrap(await api.POST('/api/v1/hosting/websites/{id}/ssl', { params: { path: { id } } }))
    },
    onSuccess: () => {
      setPendingSslID(null)
      setErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
    },
    onError: (e) => {
      setPendingSslID(null)
      setErr((e as Error).message)
    },
  })

  return (
    <div className="space-y-4">
      {err && <AlertBanner tone="danger">{err}</AlertBanner>}

      <Card
        title={`Website & SSL for ${domain.name}`}
        subtitle="Manage virtual host runtime, HTTPS certificate, files, and connected tools"
        action={
          <div className="flex flex-wrap items-center gap-2">
            {onOpenWebsites && (
              <Button variant="secondary" size="sm" onClick={onOpenWebsites}>
                <AppWindow className="h-3.5 w-3.5" /> All Websites
              </Button>
            )}
            {matchedSites.length === 0 && !creating && !isReadOnly && (
              <Button size="sm" onClick={() => setCreating(true)}>
                <Plus className="h-3.5 w-3.5" /> Create Website
              </Button>
            )}
          </div>
        }
      >
        {sitesQ.isLoading ? (
          <SkeletonRows count={3} />
        ) : creating ? (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              createSiteMut.mutate()
            }}
            className="space-y-4"
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <Select
                label="Site Runtime"
                value={runtime}
                onChange={(e) => setRuntime(e.target.value as 'static' | 'php' | 'proxy')}
              >
                <option value="static">Static HTML / Assets</option>
                <option value="php">PHP Application</option>
                <option value="proxy">Reverse Proxy (Node / Go / Docker)</option>
              </Select>
              {runtime === 'php' && (
                <Select
                  label="PHP Version"
                  value={phpVersion || defaultPHP}
                  onChange={(e) => setPhpVersion(e.target.value)}
                >
                  {phpRuntimes.map((r) => (
                    <option key={r.version} value={r.version}>
                      PHP {r.version}
                    </option>
                  ))}
                </Select>
              )}
              {runtime === 'proxy' && (
                <Input
                  label="Upstream Port"
                  type="number"
                  min="1"
                  max="65535"
                  value={upstreamPort}
                  onChange={(e) => setUpstreamPort(e.target.value)}
                />
              )}
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-on-surface">
              <input
                type="checkbox"
                checked={issueSSL}
                onChange={(e) => setIssueSSL(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Issue Let&apos;s Encrypt HTTPS certificate automatically</span>
            </label>
            <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
              <Button type="button" variant="secondary" size="sm" onClick={() => setCreating(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={createSiteMut.isPending}>
                <Plus className="h-3.5 w-3.5" /> {createSiteMut.isPending ? 'Creating...' : `Create ${domain.name}`}
              </Button>
            </div>
          </form>
        ) : matchedSites.length === 0 ? (
          <EmptyState
            icon={AppWindow}
            title={`No website configured for ${domain.name}`}
            description="Launch a static site, PHP application, or reverse proxy under this domain with auto-renewing SSL."
            action={
              !isReadOnly && (
                <Button size="sm" onClick={() => setCreating(true)}>
                  <Plus className="h-3.5 w-3.5" /> Create Website for {domain.name}
                </Button>
              )
            }
          />
        ) : (
          <div className="divide-y divide-outline-variant">
            {matchedSites.map((site) => (
              <div key={site.id} className="flex flex-wrap items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-on-surface">{site.domain}</span>
                    <Badge tone={site.status === 'active' ? 'success' : 'danger'}>{site.status}</Badge>
                    <Badge tone="info">
                      {site.runtime_type === 'php'
                        ? `PHP ${site.php_version || '?'}`
                        : site.runtime_type === 'proxy'
                          ? `Proxy :${site.upstream_port}`
                          : 'Static'}
                    </Badge>
                    <Badge tone={site.ssl_enabled ? 'success' : 'warn'}>
                      <Lock className="h-3 w-3" /> {site.ssl_enabled ? 'HTTPS Active' : 'HTTP Only'}
                    </Badge>
                  </div>
                  <p className="font-mono text-xs text-on-surface-variant">Root: {site.doc_root}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isReadOnly || pendingSslID === site.id}
                    onClick={() => sslMut.mutate(site.id)}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${pendingSslID === site.id ? 'animate-spin' : ''}`} />
                    {site.ssl_enabled ? 'Renew SSL' : 'Issue SSL'}
                  </Button>
                  {onOpenFiles && (
                    <Button variant="secondary" size="sm" onClick={() => onOpenFiles(site.doc_root)}>
                      <FolderCode className="h-3.5 w-3.5" /> Files
                    </Button>
                  )}
                  {onOpenDatabases && (
                    <Button variant="secondary" size="sm" onClick={() => onOpenDatabases(domain.id)}>
                      <Database className="h-3.5 w-3.5" /> Databases
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  )
}

export function DomainActivityTab({
  domain,
  timeZone = 'UTC',
  onOpenFiles,
  onOpenDatabases,
  onOpenLedger,
}: {
  domain: DomainDTO
  timeZone?: string
  onOpenFiles?: (path?: string) => void
  onOpenDatabases?: (domainID?: string) => void
  onOpenLedger?: (query?: string) => void
}) {
  const sitesQ = useQuery({
    queryKey: ['hosting-websites'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/websites')),
  })
  const dbsQ = useQuery({
    queryKey: ['hosting-databases'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/databases')),
  })
  const ledgerQ = useQuery({
    queryKey: ['mail-ledger', 'domain-hub', domain.name],
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/ledger', {
          params: { query: { q: `@${domain.name}`, limit: 12 } },
        }),
      ),
  })

  const sites = (sitesQ.data?.items ?? []).filter(
    (s) => pgStr(s.domain_id) === domain.id || s.domain.toLowerCase() === domain.name.toLowerCase(),
  )
  const domainDBs = (dbsQ.data?.items ?? []).filter((db) => pgStr(db.domain_id) === domain.id)
  const logs = ledgerQ.data?.items ?? []

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <Card title="Web Files & Root Directories" subtitle="Jump straight into this domain's hosted directories">
          {sites.length === 0 ? (
            <p className="text-xs text-on-surface-variant">No website document root yet for {domain.name}.</p>
          ) : (
            <div className="space-y-2">
              {sites.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between gap-3 rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-on-surface">{s.domain}</div>
                    <div className="truncate font-mono text-[11px] text-on-surface-variant">{s.doc_root}</div>
                  </div>
                  {onOpenFiles && (
                    <Button variant="secondary" size="sm" onClick={() => onOpenFiles(s.doc_root)}>
                      <FolderCode className="h-3.5 w-3.5" /> Open Files
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title="Linked Databases" subtitle={`Databases scoped to ${domain.name}`}>
          <div className="flex items-center justify-between gap-3">
            <div className="text-xs text-on-surface-variant">
              <strong className="font-mono text-sm text-on-surface">{domainDBs.length}</strong> database
              {domainDBs.length === 1 ? '' : 's'} linked to this domain
            </div>
            {onOpenDatabases && (
              <Button variant="secondary" size="sm" onClick={() => onOpenDatabases(domain.id)}>
                <Database className="h-3.5 w-3.5" /> Manage Databases <ArrowRight className="h-3 w-3" />
              </Button>
            )}
          </div>
        </Card>
      </div>

      <Card
        title={`Recent Mail Activity · @${domain.name}`}
        subtitle="Latest transactions mentioning this domain"
        action={
          onOpenLedger && (
            <Button variant="secondary" size="sm" onClick={() => onOpenLedger(`@${domain.name}`)}>
              <Activity className="h-3.5 w-3.5" /> Full Delivery Trace <ArrowRight className="h-3 w-3" />
            </Button>
          )
        }
        noPadding
      >
        {ledgerQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={3} />
          </div>
        ) : logs.length === 0 ? (
          <div className="p-6 text-center text-xs text-on-surface-variant">
            No recent mail transactions recorded for @{domain.name}.
          </div>
        ) : (
          <div className="divide-y divide-outline-variant text-xs">
            {logs.map((entry) => (
              <div
                key={entry.id}
                onClick={() => onOpenLedger?.(`@${domain.name}`)}
                role={onOpenLedger ? 'button' : undefined}
                tabIndex={onOpenLedger ? 0 : undefined}
                onKeyDown={
                  onOpenLedger
                    ? (e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          onOpenLedger(`@${domain.name}`)
                        }
                      }
                    : undefined
                }
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 ${
                  onOpenLedger ? 'cursor-pointer transition hover:bg-surface-container/40' : ''
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 font-mono text-on-surface">
                    <span className="shrink-0 rounded bg-surface-container px-1 py-0.5 text-[10px] uppercase text-on-surface-variant">
                      {entry.direction === 'system' ? 'sys' : entry.direction === 'outbound' ? 'out' : 'in'}
                    </span>
                    <span className="truncate">
                      {entry.from_addr || '(bounce)'} → {(entry.to_addrs ?? []).join(', ')}
                    </span>
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-on-surface-variant">
                    {entry.subject || '(no subject)'} · {formatPanelDateTime(entry.created_at, timeZone)}
                  </div>
                </div>
                <Badge
                  tone={
                    entry.final_status === 'delivered' || entry.final_status === 'released'
                      ? 'success'
                      : entry.final_status === 'blocked' || entry.final_status === 'bounced'
                        ? 'danger'
                        : 'info'
                  }
                >
                  {entry.final_status}
                </Badge>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  )
}
