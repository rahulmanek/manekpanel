import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, Database, Plus, Search, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { pgStr } from '@/lib/pg'
import type { components } from '@/api/schema'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  PageHeader,
  PasswordInput,
  Select,
  SkeletonRows,
} from '@/components/ui'

type ManagedDB = components['schemas']['ManagedDatabase']

function generateStrongPassword(len = 16): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#%'
  const buf = new Uint32Array(len)
  crypto.getRandomValues(buf)
  return Array.from(buf, (n) => chars[n % chars.length]).join('')
}

export function DatabasesView({
  initialDomainID,
}: {
  initialDomainID?: string | null
} = {}) {
  const qc = useQueryClient()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [search, setSearch] = useState('')
  const [engineFilter, setEngineFilter] = useState<'all' | 'postgresql' | 'mariadb'>('all')
  const [domainFilterID, setDomainFilterID] = useState(initialDomainID ?? 'all')
  const [copiedID, setCopiedID] = useState<string | null>(null)

  const [engine, setEngine] = useState<'postgresql' | 'mariadb'>('postgresql')
  const [domainId, setDomainId] = useState(initialDomainID ?? '')
  const [dbName, setDbName] = useState('')
  const [dbUser, setDbUser] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState('')

  const [delTarget, setDelTarget] = useState<ManagedDB | null>(null)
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

  const dbsQ = useQuery({
    queryKey: ['hosting-databases'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/databases')),
  })

  useEffect(() => {
    if (initialDomainID) {
      setDomainFilterID(initialDomainID)
      setDomainId(initialDomainID)
    } else {
      setDomainFilterID('all')
    }
  }, [initialDomainID])

  const filteredDBs = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (dbsQ.data?.items ?? []).filter((d) => {
      if (engineFilter !== 'all' && d.engine !== engineFilter) return false
      if (domainFilterID !== 'all' && pgStr(d.domain_id) !== domainFilterID) return false
      if (q && !d.db_name.toLowerCase().includes(q) && !d.db_username.toLowerCase().includes(q)) return false
      return true
    })
  }, [dbsQ.data?.items, engineFilter, domainFilterID, search])

  const createMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/hosting/databases', {
          body: {
            engine,
            domain_id: domainId || undefined,
            db_name: dbName.trim(),
            db_user: dbUser.trim(),
            password,
          },
        }),
      ),
    onSuccess: () => {
      setDbName('')
      setDbUser('')
      setPassword('')
      setDomainId('')
      setErr('')
      setDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['hosting-databases'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/hosting/databases/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setDelErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-databases'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setDelErr((e as Error).message),
  })

  const copyConn = (db: ManagedDB) => {
    const port = db.engine === 'postgresql' ? '5432' : '3306'
    const proto = db.engine === 'postgresql' ? 'postgres' : 'mysql'
    const str = `${proto}://${db.db_username}:PASSWORD@127.0.0.1:${port}/${db.db_name}`
    void navigator.clipboard.writeText(str)
    setCopiedID(db.id)
    setTimeout(() => setCopiedID((prev) => (prev === db.id ? null : prev)), 1500)
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Databases (PostgreSQL & MariaDB)"
        subtitle="Isolated native database instances, dedicated roles, and local socket/TCP bindings"
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search database or user..."
                className="w-48 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            {(domainsQ.data?.items ?? []).length > 0 && (
              <select
                aria-label="Filter databases by domain"
                value={domainFilterID}
                onChange={(e) => setDomainFilterID(e.target.value)}
                className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                <option value="all">All Domains</option>
                {(domainsQ.data?.items ?? []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            )}
            <select
              value={engineFilter}
              onChange={(e) => setEngineFilter(e.target.value as 'all' | 'postgresql' | 'mariadb')}
              className="rounded border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
            >
              <option value="all">All Engines</option>
              <option value="postgresql">PostgreSQL</option>
              <option value="mariadb">MariaDB</option>
            </select>
            <Button
              size="sm"
              disabled={isReadOnly}
              onClick={() => {
                setErr('')
                setDrawerOpen(true)
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Create Database &amp; User
            </Button>
          </>
        }
      />

      <Card title={`Managed Databases (${filteredDBs.length})`} noPadding>
        {dbsQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={4} />
          </div>
        ) : dbsQ.isError ? (
          <div className="p-4">
            <AlertBanner tone="danger">{(dbsQ.error as Error).message}</AlertBanner>
          </div>
        ) : filteredDBs.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={Database}
              title="No managed databases yet"
              description="Create a PostgreSQL or MariaDB database and user via manekpanel-agent."
              action={
                <Button size="sm" disabled={isReadOnly} onClick={() => setDrawerOpen(true)}>
                  <Plus className="h-3.5 w-3.5" /> Create Database &amp; User
                </Button>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-outline-variant bg-surface-container font-mono text-[11px] uppercase text-on-surface-variant">
                <tr>
                  <th className="px-4 py-2.5">Database</th>
                  <th className="px-4 py-2.5">Username &amp; Host</th>
                  <th className="px-4 py-2.5">Engine</th>
                  <th className="px-4 py-2.5">Domain Owner</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant">
                {filteredDBs.map((db) => {
                  const port = db.engine === 'postgresql' ? '5432' : '3306'
                  return (
                    <tr key={db.id} className="hover:bg-surface-container/50">
                      <td className="px-4 py-3 font-mono text-[13px] font-medium text-on-surface">
                        <div className="flex items-center gap-2">
                          <Database className="h-4 w-4 text-primary" />
                          <span>{db.db_name}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-on-surface-variant">
                        {db.db_username} @ 127.0.0.1:{port}
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="info">{db.engine}</Badge>
                      </td>
                      <td className="px-4 py-3">
                        {(() => {
                          const domID = pgStr(db.domain_id)
                          const domName = domID ? domainNameById.get(domID) : undefined
                          return domName ? <Badge tone="success">{domName}</Badge> : <span className="font-mono text-[11px] text-outline">Standalone</span>
                        })()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <Button variant="secondary" size="sm" onClick={() => copyConn(db)}>
                            {copiedID === db.id ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
                            {copiedID === db.id ? 'Copied' : 'Copy Connection Info'}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={isReadOnly}
                            aria-label={`Delete database ${db.db_name}`}
                            title="Drop database & user"
                            onClick={() => {
                              setDelErr('')
                              setDelTarget(db)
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

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Create Database & User"
        subtitle="Provisioned natively in PostgreSQL or MariaDB"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          <Select label="Engine" value={engine} onChange={(e) => setEngine(e.target.value as 'postgresql' | 'mariadb')}>
            <option value="postgresql">PostgreSQL</option>
            <option value="mariadb">MariaDB / MySQL</option>
          </Select>

          <Select label="Domain Owner (Optional)" value={domainId} onChange={(e) => setDomainId(e.target.value)}>
            <option value="">Standalone (No domain)</option>
            {(domainsQ.data?.items ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </Select>

          <Input
            label="Database Name"
            noAutofill
            name="create_db_name"
            required
            value={dbName}
            onChange={(e) => setDbName(e.target.value)}
            placeholder="app_prod"
            className="font-mono"
          />

          <Input
            label="Username"
            noAutofill
            name="create_db_user"
            required
            value={dbUser}
            onChange={(e) => setDbUser(e.target.value)}
            placeholder="app_user"
            className="font-mono"
          />

          <PasswordInput
            label="Password (min 8 chars)"
            name="create_db_secret"
            required
            minLength={8}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onGenerate={() => setPassword(generateStrongPassword())}
            placeholder="Strong DB password"
          />

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createMut.isPending}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Creating...' : 'Create Database'}
            </Button>
          </div>
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title={`Drop Database & User: ${delTarget?.db_name ?? ''}?`}
        description={`Permanently drops ${delTarget?.engine ?? ''} database "${delTarget?.db_name ?? ''}" and user "${delTarget?.db_username ?? ''}".`}
        confirmLabel="Drop Database"
        typedConfirmTarget={delTarget?.db_name}
        isPending={delMut.isPending}
        error={delErr}
      />
    </div>
  )
}
