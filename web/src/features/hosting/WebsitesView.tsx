import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FolderCode, Globe, LayoutGrid, Lock, Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { pgStr } from '@/lib/pg'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Drawer,
  EmptyState,
  Input,
  Modal,
  PageHeader,
  Select,
  SkeletonRows,
} from '@/components/ui'

export function WebsitesView({
  onOpenFiles,
  onOpenDomain,
}: {
  onOpenFiles?: (path: string) => void
  onOpenDomain?: (domainID: string) => void
} = {}) {
  const qc = useQueryClient()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editingSite, setEditingSite] = useState<components['schemas']['Website'] | null>(null)
  const [search, setSearch] = useState('')
  const [runtimeFilter, setRuntimeFilter] = useState<'all' | 'static' | 'php' | 'proxy'>('all')

  const [domain, setDomain] = useState('')
  const [aliasesText, setAliasesText] = useState('')
  const [docRoot, setDocRoot] = useState('')
  const [runtime, setRuntime] = useState<'static' | 'php' | 'proxy'>('static')
  const [phpVersion, setPhpVersion] = useState('')
  const [upstreamPort, setUpstreamPort] = useState('3000')
  const [siteStatus, setSiteStatus] = useState<'active' | 'suspended'>('active')
  const [issueSSL, setIssueSSL] = useState(true)
  const [err, setErr] = useState('')
  const [rowErr, setRowErr] = useState('')
  const [pendingSslID, setPendingSslID] = useState<string | null>(null)

  const [deleteTarget, setDeleteTarget] = useState<{ id: string; domain: string; doc_root: string } | null>(null)
  const [deleteFiles, setDeleteFiles] = useState(false)
  const [delErr, setDelErr] = useState('')

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isReadOnly = (authQ.data?.role ?? '').toLowerCase() === 'readonly'

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
  const domainNameById = useMemo(
    () => new Map((domainsQ.data?.items ?? []).map((d) => [d.id, d.name])),
    [domainsQ.data?.items],
  )

  const sitesQ = useQuery({
    queryKey: ['hosting-websites'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/websites')),
  })

  const runtimesQ = useQuery({
    queryKey: ['hosting-runtimes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/runtimes')),
  })
  const phpRuntimes = useMemo(() => runtimesQ.data?.php ?? [], [runtimesQ.data?.php])
  const defaultPHPVersion = useMemo(
    () => phpRuntimes.find((r) => r.active)?.version ?? phpRuntimes[0]?.version ?? '',
    [phpRuntimes],
  )

  useEffect(() => {
    if (!editingSite && runtime === 'php' && !phpVersion && defaultPHPVersion) {
      setPhpVersion(defaultPHPVersion)
    }
  }, [editingSite, runtime, phpVersion, defaultPHPVersion])

  const filteredSites = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (sitesQ.data?.items ?? []).filter((s) => {
      if (runtimeFilter !== 'all' && s.runtime_type !== runtimeFilter) return false
      if (q && !s.domain.toLowerCase().includes(q) && !s.doc_root.toLowerCase().includes(q)) return false
      return true
    })
  }, [sitesQ.data?.items, runtimeFilter, search])

  const openCreateSite = () => {
    setEditingSite(null)
    setDomain('')
    setAliasesText('')
    setDocRoot('')
    setRuntime('static')
    setPhpVersion(defaultPHPVersion)
    setUpstreamPort('3000')
    setSiteStatus('active')
    setIssueSSL(true)
    setErr('')
    setDrawerOpen(true)
  }

  const openEditSite = (site: components['schemas']['Website']) => {
    setEditingSite(site)
    setDomain(site.domain)
    setAliasesText((site.aliases ?? []).join(', '))
    setDocRoot(site.doc_root)
    setRuntime((site.runtime_type as 'static' | 'php' | 'proxy') || 'static')
    setPhpVersion(site.php_version || defaultPHPVersion)
    setUpstreamPort(String(site.upstream_port || 3000))
    setSiteStatus((site.status as 'active' | 'suspended') || 'active')
    setErr('')
    setDrawerOpen(true)
  }

  const saveMut = useMutation({
    mutationFn: async () => {
      const aliases = aliasesText
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
      if (editingSite) {
        return unwrap(
          await api.PUT('/api/v1/hosting/websites/{id}', {
            params: { path: { id: editingSite.id } },
            body: {
              aliases,
              doc_root: docRoot.trim() || editingSite.doc_root,
              runtime_type: runtime,
              php_version: runtime === 'php' ? phpVersion || undefined : undefined,
              upstream_port: runtime === 'proxy' ? Number(upstreamPort) : undefined,
              status: siteStatus,
            },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/hosting/websites', {
          body: {
            domain: domain.trim(),
            aliases: aliases.length > 0 ? aliases : undefined,
            doc_root: docRoot.trim() || undefined,
            runtime_type: runtime,
            php_version: runtime === 'php' ? phpVersion || undefined : undefined,
            upstream_port: runtime === 'proxy' ? Number(upstreamPort) : undefined,
            issue_ssl: issueSSL,
          },
        }),
      )
    },
    onSuccess: () => {
      setEditingSite(null)
      setDomain('')
      setAliasesText('')
      setDocRoot('')
      setErr('')
      setDrawerOpen(false)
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
      setRowErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
    },
    onError: (e) => {
      setPendingSslID(null)
      setRowErr((e as Error).message)
    },
  })

  const delMut = useMutation({
    mutationFn: async ({ id, withFiles }: { id: string; withFiles: boolean }) =>
      unwrap(
        await api.DELETE('/api/v1/hosting/websites/{id}', {
          params: { path: { id }, query: { delete_files: withFiles } },
        }),
      ),
    onSuccess: () => {
      setDeleteTarget(null)
      setDeleteFiles(false)
      setDelErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-websites'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setDelErr((e as Error).message),
  })

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Websites & AutoSSL"
        subtitle="Manage websites, PHP versions, reverse proxies, and automatic HTTPS certificates"
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search domain..."
                className="w-48 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            <select
              value={runtimeFilter}
              onChange={(e) => setRuntimeFilter(e.target.value as 'all' | 'static' | 'php' | 'proxy')}
              className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
            >
              <option value="all">All Runtimes</option>
              <option value="static">Static HTML / SPA</option>
              <option value="php">PHP-FPM</option>
              <option value="proxy">Reverse Proxy</option>
            </select>
            <Button size="sm" disabled={isReadOnly} onClick={openCreateSite}>
              <Plus className="h-3.5 w-3.5" /> Create Website
            </Button>
          </>
        }
      />

      {rowErr && <AlertBanner tone="danger">{rowErr}</AlertBanner>}

      <Card title={`Hosted Websites (${filteredSites.length})`} noPadding>
        {sitesQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={4} />
          </div>
        ) : sitesQ.isError ? (
          <div className="p-4">
            <AlertBanner tone="danger">{(sitesQ.error as Error).message}</AlertBanner>
          </div>
        ) : filteredSites.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={LayoutGrid}
              title={search || runtimeFilter !== 'all' ? 'No matching websites' : 'No hosted websites yet'}
              description="Deploy a static site, PHP app, or reverse proxy with automated Let's Encrypt SSL."
              action={
                !search &&
                runtimeFilter === 'all' && (
                  <Button size="sm" disabled={isReadOnly} onClick={openCreateSite}>
                    <Plus className="h-3.5 w-3.5" /> Create Website
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                <tr>
                  <th className="px-4 py-2.5">Domain &amp; Document Root</th>
                  <th className="px-4 py-2.5">Runtime</th>
                  <th className="px-4 py-2.5">SSL Certificate</th>
                  <th className="px-4 py-2.5">Linked Domain</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant">
                {filteredSites.map((site) => {
                  const isSslLoading = pendingSslID === site.id
                  return (
                    <tr key={site.id} className="hover:bg-surface-container/50">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2 font-mono text-[13px] font-medium text-on-surface">
                          <Globe className="h-4 w-4 text-primary" />
                          <span>{site.domain}</span>
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-on-surface-variant">{site.doc_root}</div>
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="info">
                          {site.runtime_type === 'php'
                            ? `PHP ${site.php_version || 'FPM'}`
                            : site.runtime_type === 'proxy'
                              ? `Proxy :${site.upstream_port}`
                              : 'Static'}
                        </Badge>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-col gap-1">
                          <div>
                            <Badge tone={site.ssl_enabled ? 'success' : 'warn'}>
                              {site.ssl_enabled ? 'HTTPS Active' : 'HTTP Only'}
                            </Badge>
                          </div>
                          {(() => {
                            const exp = pgStr(site.ssl_expires_at)
                            if (!exp) return null
                            const days = Math.ceil((new Date(exp).getTime() - Date.now()) / 86_400_000)
                            return (
                              <span
                                className={`font-mono text-[10px] ${
                                  days <= 14 ? 'text-on-warning-container font-semibold' : 'text-on-surface-variant'
                                }`}
                              >
                                {days >= 0 ? `${days}d left` : 'Expired'} · {new Date(exp).toLocaleDateString()}
                              </span>
                            )
                          })()}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {(() => {
                          const domID = pgStr(site.domain_id)
                          const domName = domID ? domainNameById.get(domID) : undefined
                          return domName ? (
                            onOpenDomain ? (
                              <button
                                type="button"
                                onClick={() => onOpenDomain(domID)}
                                className="hover:underline"
                                title={`Open ${domName} in Domains Hub`}
                              >
                                <Badge tone="primary">{domName}</Badge>
                              </button>
                            ) : (
                              <Badge tone="primary">{domName}</Badge>
                            )
                          ) : (
                            <span className="font-mono text-[11px] text-outline">Standalone</span>
                          )
                        })()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          {onOpenFiles && (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => onOpenFiles(site.doc_root)}
                              title={`Browse files in ${site.doc_root}`}
                            >
                              <FolderCode className="h-3.5 w-3.5" /> Files
                            </Button>
                          )}
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={isReadOnly || isSslLoading}
                            onClick={() => sslMut.mutate(site.id)}
                          >
                            {isSslLoading ? (
                              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Lock className="h-3.5 w-3.5" />
                            )}
                            {isSslLoading ? 'Working...' : site.ssl_enabled ? 'Renew SSL' : 'Issue AutoSSL'}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={isReadOnly}
                            aria-label={`Edit ${site.domain}`}
                            onClick={() => openEditSite(site)}
                          >
                            <Pencil className="h-3.5 w-3.5" /> Edit
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={isReadOnly}
                            aria-label={`Delete ${site.domain}`}
                            title="Delete website"
                            onClick={() => {
                              setDeleteFiles(false)
                              setDelErr('')
                              setDeleteTarget({ id: site.id, domain: site.domain, doc_root: site.doc_root })
                            }}
                          >
                            <Trash2 className="h-4 w-4 text-on-error-container" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Slide-Over Create / Edit Website Drawer */}
      <Drawer
        open={drawerOpen}
        onClose={() => {
          setDrawerOpen(false)
          setEditingSite(null)
        }}
        title={editingSite ? `Edit Website: ${editingSite.domain}` : 'Create Website'}
        subtitle="Compiles & validates Nginx virtual host automatically"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            saveMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Domain"
            required
            disabled={Boolean(editingSite)}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="app.example.com"
            className="font-mono"
          />

          <Input
            label="Aliases (comma-separated, optional)"
            value={aliasesText}
            onChange={(e) => setAliasesText(e.target.value)}
            placeholder="www.app.example.com"
            className="font-mono"
          />

          {editingSite && (
            <Input
              label="Document Root"
              value={docRoot}
              onChange={(e) => setDocRoot(e.target.value)}
              className="font-mono"
            />
          )}

          <Select
            label="Runtime"
            value={runtime}
            onChange={(e) => setRuntime(e.target.value as 'static' | 'php' | 'proxy')}
          >
            <option value="static">Static HTML / SPA</option>
            <option value="php">PHP-FPM</option>
            <option value="proxy">Reverse Proxy (Node / Go / Docker port)</option>
          </Select>

          {runtime === 'php' && (
            <div className="space-y-2">
              {phpRuntimes.length > 0 ? (
                <Select label="Installed PHP-FPM Version" value={phpVersion} onChange={(e) => setPhpVersion(e.target.value)}>
                  {phpVersion && !phpRuntimes.some((r) => r.version === phpVersion) && (
                    <option value={phpVersion}>PHP {phpVersion} (not detected on host)</option>
                  )}
                  {phpRuntimes.map((rt) => (
                    <option key={rt.version} value={rt.version}>
                      PHP {rt.version} {rt.active ? '(active)' : '(installed, socket inactive)'}
                    </option>
                  ))}
                </Select>
              ) : (
                <AlertBanner tone="warn">
                  No active PHP-FPM runtime detected on this server. Install a PHP version before creating PHP sites.
                </AlertBanner>
              )}
            </div>
          )}

          {runtime === 'proxy' && (
            <Input
              label="Upstream Local Port"
              type="number"
              min={1}
              max={65535}
              required
              value={upstreamPort}
              onChange={(e) => setUpstreamPort(e.target.value)}
              className="font-mono"
            />
          )}

          {editingSite ? (
            <Select
              label="Site Status"
              value={siteStatus}
              onChange={(e) => setSiteStatus(e.target.value as 'active' | 'suspended')}
            >
              <option value="active">Active</option>
              <option value="suspended">Suspended</option>
            </Select>
          ) : (
            <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs">
              <input
                type="checkbox"
                checked={issueSSL}
                onChange={(e) => setIssueSSL(e.target.checked)}
                className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <div>
                <span className="font-medium text-on-surface">Issue Let&apos;s Encrypt AutoSSL</span>
                <span className="mt-0.5 block text-[11px] text-on-surface-variant">
                  Requires domain DNS A-record pointing to this server.
                </span>
              </div>
            </label>
          )}

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setDrawerOpen(false)
                setEditingSite(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveMut.isPending}>
              {saveMut.isPending ? 'Saving...' : editingSite ? 'Save & Apply Nginx' : 'Deploy Website'}
            </Button>
          </div>
        </form>
      </Drawer>

      {/* Delete Website Modal (with error shown INSIDE modal) */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title={`Delete Website: ${deleteTarget?.domain ?? ''}`}
        subtitle="Removes Nginx vhost config, site SSL folder (never touches active panel hostname), and database record."
        maxWidth="max-w-md"
      >
        <div className="space-y-4">
          <label className="flex cursor-pointer items-start gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs">
            <input
              type="checkbox"
              checked={deleteFiles}
              onChange={(e) => setDeleteFiles(e.target.checked)}
              className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-error"
            />
            <div>
              <div className="font-medium text-on-surface">Also delete website files from disk</div>
              <div className="mt-0.5 break-all font-mono text-[11px] text-on-surface-variant">{deleteTarget?.doc_root}</div>
            </div>
          </label>

          {delErr && <AlertBanner tone="danger">{delErr}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)} disabled={delMut.isPending}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              disabled={delMut.isPending}
              onClick={() => deleteTarget && delMut.mutate({ id: deleteTarget.id, withFiles: deleteFiles })}
            >
              <Trash2 className="h-3.5 w-3.5" /> {delMut.isPending ? 'Deleting...' : 'Delete Website'}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
