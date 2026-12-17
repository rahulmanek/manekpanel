import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Terminal as XTerm } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { Activity, Clock, Pencil, Plus, RefreshCw, Server, Terminal as TermIcon, Trash2 } from 'lucide-react'
import { api, unwrap } from '@/api/client'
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
  Modal,
  PageHeader,
  PasswordInput,
  SkeletonRows,
} from '@/components/ui'

type CronJob = components['schemas']['CronJob']
type ServerNode = components['schemas']['ServerNodeDTO']

export function OpsTerminalView() {
  const qc = useQueryClient()
  const termRef = useRef<HTMLDivElement | null>(null)
  const [termConnected, setTermConnected] = useState(false)
  const [sessionNonce, setSessionNonce] = useState(0)

  // Cron modal
  const [cronModalOpen, setCronModalOpen] = useState(false)
  const [editingCron, setEditingCron] = useState<CronJob | null>(null)
  const [cronName, setCronName] = useState('')
  const [cronSchedule, setCronSchedule] = useState('0 * * * *')
  const [cronCmd, setCronCmd] = useState('')
  const [cronActive, setCronActive] = useState(true)
  const [cronErr, setCronErr] = useState('')
  const [delCron, setDelCron] = useState<CronJob | null>(null)

  // Nodes drawer
  const [nodeDrawerOpen, setNodeDrawerOpen] = useState(false)
  const [editingNode, setEditingNode] = useState<ServerNode | null>(null)
  const [nodeName, setNodeName] = useState('')
  const [nodeURL, setNodeURL] = useState('')
  const [nodeToken, setNodeToken] = useState('')
  const [nodeErr, setNodeErr] = useState('')
  const [pingNodeID, setPingNodeID] = useState<string | null>(null)
  const [pingStatusErr, setPingStatusErr] = useState('')
  const [delNode, setDelNode] = useState<ServerNode | null>(null)

  const cronQ = useQuery({
    queryKey: ['admin-cron'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/cron')),
  })
  const nodesQ = useQuery({
    queryKey: ['admin-nodes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/nodes')),
  })

  useEffect(() => {
    if (!termRef.current) return
    const term = new XTerm({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: '"JetBrains Mono", ui-monospace, monospace',
      theme: { background: '#070708', foreground: '#F5F5F4', cursor: '#FAC921' },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(termRef.current)
    fit.fit()

    const onResize = () => fit.fit()
    window.addEventListener('resize', onResize)

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/admin/terminal/ws`)
    ws.onopen = () => {
      setTermConnected(true)
      term.focus()
    }
    ws.onmessage = (ev) => term.write(typeof ev.data === 'string' ? ev.data : '')
    ws.onclose = () => {
      setTermConnected(false)
      term.writeln('\r\n[Terminal disconnected — click Reconnect above]')
    }
    const disp = term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(data)
    })

    return () => {
      window.removeEventListener('resize', onResize)
      disp.dispose()
      ws.close()
      term.dispose()
    }
  }, [sessionNonce])

  const openCreateCron = () => {
    setEditingCron(null)
    setCronName('')
    setCronSchedule('0 * * * *')
    setCronCmd('')
    setCronActive(true)
    setCronErr('')
    setCronModalOpen(true)
  }

  const openEditCron = (c: CronJob) => {
    setEditingCron(c)
    setCronName(c.name)
    setCronSchedule(c.schedule)
    setCronCmd(c.command)
    setCronActive(c.is_active)
    setCronErr('')
    setCronModalOpen(true)
  }

  const saveCronMut = useMutation({
    mutationFn: async () => {
      if (editingCron) {
        return unwrap(
          await api.PUT('/api/v1/admin/cron/{id}', {
            params: { path: { id: editingCron.id } },
            body: {
              name: cronName.trim(),
              schedule: cronSchedule.trim(),
              command: cronCmd.trim(),
              run_as: editingCron.run_as || 'root',
              is_active: cronActive,
            },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/admin/cron', {
          body: { name: cronName.trim(), schedule: cronSchedule.trim(), command: cronCmd.trim(), run_as: 'root' },
        }),
      )
    },
    onSuccess: () => {
      setEditingCron(null)
      setCronName('')
      setCronCmd('')
      setCronActive(true)
      setCronErr('')
      setCronModalOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin-cron'] })
    },
    onError: (e) => setCronErr((e as Error).message),
  })

  const delCronMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/cron/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelCron(null)
      setCronErr('')
      void qc.invalidateQueries({ queryKey: ['admin-cron'] })
    },
    onError: (e) => setCronErr((e as Error).message),
  })

  const openCreateNode = () => {
    setEditingNode(null)
    setNodeName('')
    setNodeURL('')
    setNodeToken('')
    setNodeErr('')
    setNodeDrawerOpen(true)
  }

  const openEditNode = (n: ServerNode) => {
    setEditingNode(n)
    setNodeName(n.name)
    setNodeURL(n.endpoint_url)
    setNodeToken('')
    setNodeErr('')
    setNodeDrawerOpen(true)
  }

  const saveNodeMut = useMutation({
    mutationFn: async () => {
      if (editingNode) {
        return unwrap(
          await api.PUT('/api/v1/admin/nodes/{id}', {
            params: { path: { id: editingNode.id } },
            body: { name: nodeName.trim(), endpoint_url: nodeURL.trim(), token: nodeToken || undefined },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/admin/nodes', {
          body: { name: nodeName.trim(), endpoint_url: nodeURL.trim(), token: nodeToken },
        }),
      )
    },
    onSuccess: () => {
      setEditingNode(null)
      setNodeName('')
      setNodeURL('')
      setNodeToken('')
      setNodeErr('')
      setNodeDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin-nodes'] })
    },
    onError: (e) => setNodeErr((e as Error).message),
  })

  const pingNodeMut = useMutation({
    mutationFn: async (id: string) => {
      setPingNodeID(id)
      setPingStatusErr('')
      return unwrap(await api.POST('/api/v1/admin/nodes/{id}/ping', { params: { path: { id } } }))
    },
    onSuccess: () => {
      setPingNodeID(null)
      void qc.invalidateQueries({ queryKey: ['admin-nodes'] })
    },
    onError: (e) => {
      setPingNodeID(null)
      setPingStatusErr((e as Error).message)
    },
  })

  const delNodeMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/admin/nodes/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelNode(null)
      setNodeErr('')
      void qc.invalidateQueries({ queryKey: ['admin-nodes'] })
    },
    onError: (e) => setNodeErr((e as Error).message),
  })

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        title="Server Console: Web Terminal, Cron & Nodes"
        subtitle="Interactive root shell via manekpanel-agent, scheduled cron jobs, and connected servers"
      />

      {/* Interactive Terminal */}
      <Card
        title="Web Terminal"
        subtitle="Interactive root shell via manekpanel-agent"
        action={
          <>
            <Badge tone={termConnected ? 'success' : 'danger'}>
              <TermIcon className="h-3 w-3" /> {termConnected ? 'Connected' : 'Disconnected'}
            </Badge>
            <Button variant="secondary" size="sm" onClick={() => setSessionNonce((n) => n + 1)}>
              <RefreshCw className="h-3.5 w-3.5" /> Reconnect
            </Button>
          </>
        }
      >
        <div ref={termRef} className="h-80 w-full overflow-hidden rounded border border-outline-variant bg-surface-container-lowest p-2" />
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Cron Jobs */}
        <Card
          title={`Cron Jobs (/etc/cron.d/manekpanel · ${(cronQ.data?.items ?? []).length})`}
          action={
            <Button size="sm" onClick={openCreateCron}>
              <Plus className="h-3.5 w-3.5" /> Add Cron Job
            </Button>
          }
          noPadding
        >
          {cronQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={2} />
            </div>
          ) : (cronQ.data?.items ?? []).length === 0 ? (
            <div className="p-5">
              <EmptyState icon={Clock} title="No cron jobs configured" description="Add scheduled system commands synced to /etc/cron.d/manekpanel." />
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {(cronQ.data?.items ?? []).map((c) => (
                <div key={c.id} className="flex items-center justify-between gap-3 px-4 py-3 text-xs">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-semibold text-on-surface">
                      <span>{c.name}</span>
                      {!c.is_active && <Badge tone="neutral">Paused</Badge>}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-on-surface-variant">
                      <span className="text-primary">{c.schedule}</span> → {c.command}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button variant="secondary" size="sm" onClick={() => openEditCron(c)} title="Edit cron job">
                      <Pencil className="h-3.5 w-3.5" /> Edit
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setCronErr('')
                        setDelCron(c)
                      }}
                      title="Delete cron job"
                    >
                      <Trash2 className="h-4 w-4 text-on-error-container" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Agent Nodes */}
        <Card
          title={`Connected Servers (${(nodesQ.data?.items ?? []).length})`}
          action={
            <Button size="sm" onClick={openCreateNode}>
              <Plus className="h-3.5 w-3.5" /> Add Node
            </Button>
          }
          noPadding
        >
          {pingStatusErr && (
            <div className="p-4 pb-0">
              <AlertBanner tone="danger">{pingStatusErr}</AlertBanner>
            </div>
          )}
          {nodesQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={2} />
            </div>
          ) : (nodesQ.data?.items ?? []).length === 0 ? (
            <div className="p-5">
              <EmptyState icon={Server} title="Single-server mode" description="Add secondary manekpanel-agent servers to manage multiple servers." />
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {(nodesQ.data?.items ?? []).map((n) => {
                const isPinging = pingNodeID === n.id
                return (
                  <div key={n.id} className="flex items-center justify-between gap-3 px-4 py-3 text-xs">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 font-semibold text-on-surface">
                        <span>{n.name}</span>
                        <Badge tone={n.status === 'online' ? 'success' : n.status === 'unreachable' ? 'danger' : 'info'}>
                          {n.status}
                        </Badge>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-on-surface-variant">{n.endpoint_url}</div>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={isPinging}
                        onClick={() => pingNodeMut.mutate(n.id)}
                        title="Check node /health reachability"
                      >
                        <Activity className={`h-3.5 w-3.5 ${isPinging ? 'animate-pulse' : ''}`} />{' '}
                        {isPinging ? 'Pinging...' : 'Ping'}
                      </Button>
                      <Button variant="secondary" size="sm" onClick={() => openEditNode(n)} title="Edit node">
                        <Pencil className="h-3.5 w-3.5" /> Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setNodeErr('')
                          setDelNode(n)
                        }}
                        title="Remove node"
                      >
                        <Trash2 className="h-4 w-4 text-on-error-container" />
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </div>

      {/* Add / Edit Cron Modal */}
      <Modal
        open={cronModalOpen}
        onClose={() => {
          setCronModalOpen(false)
          setEditingCron(null)
        }}
        title={editingCron ? `Edit Cron Job: ${editingCron.name}` : 'Add Cron Job'}
        maxWidth="max-w-md"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            saveCronMut.mutate()
          }}
          className="space-y-4"
        >
          <Input label="Job Name" required value={cronName} onChange={(e) => setCronName(e.target.value)} placeholder="nightly-prune" />

          <div className="space-y-2">
            <Input
              label="Schedule Expression (Cron)"
              required
              value={cronSchedule}
              onChange={(e) => setCronSchedule(e.target.value)}
              placeholder="0 * * * *"
              className="font-mono"
            />
            <div className="flex flex-wrap gap-1.5">
              {[
                ['Every 5m', '*/5 * * * *'],
                ['Hourly', '0 * * * *'],
                ['Daily 2 AM', '0 2 * * *'],
              ].map(([label, expr]) => (
                <button
                  key={label}
                  type="button"
                  onClick={() => setCronSchedule(expr)}
                  className="rounded border border-outline-variant bg-surface-container-low px-2 py-0.5 font-mono text-[11px] text-on-surface-variant hover:border-primary/60 hover:text-primary"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <Input
            label="Command (runs as root)"
            required
            value={cronCmd}
            onChange={(e) => setCronCmd(e.target.value)}
            placeholder="/usr/local/bin/manekpanel doctor"
            className="font-mono"
          />

          {editingCron && (
            <label className="flex cursor-pointer items-center gap-2.5 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
              <input
                type="checkbox"
                checked={cronActive}
                onChange={(e) => setCronActive(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Cron Job Active (synced to /etc/cron.d/manekpanel)</span>
            </label>
          )}

          {cronErr && <AlertBanner tone="danger">{cronErr}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setCronModalOpen(false)
                setEditingCron(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveCronMut.isPending}>
              {saveCronMut.isPending ? 'Saving...' : editingCron ? 'Save Changes' : 'Save Cron'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Enroll / Edit Node Drawer */}
      <Drawer
        open={nodeDrawerOpen}
        onClose={() => {
          setNodeDrawerOpen(false)
          setEditingNode(null)
        }}
        title={editingNode ? `Edit Server Node: ${editingNode.name}` : 'Add Server Node'}
        subtitle="Remote manekpanel-agent connection credentials"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            saveNodeMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Node Name"
            noAutofill
            name="node_name"
            required
            value={nodeName}
            onChange={(e) => setNodeName(e.target.value)}
            placeholder="eu-node-2"
            className="font-mono"
          />
          <Input
            label="Endpoint URL"
            noAutofill
            name="node_url"
            required
            value={nodeURL}
            onChange={(e) => setNodeURL(e.target.value)}
            placeholder="https://10.0.0.2:9443"
            className="font-mono"
          />
          <PasswordInput
            label={editingNode ? 'Agent Token (leave blank to keep existing)' : 'Agent Token (min 8 chars)'}
            name="node_token"
            required={!editingNode}
            minLength={editingNode ? undefined : 8}
            value={nodeToken}
            onChange={(e) => setNodeToken(e.target.value)}
          />
          {nodeErr && <AlertBanner tone="danger">{nodeErr}</AlertBanner>}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setNodeDrawerOpen(false)
                setEditingNode(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveNodeMut.isPending}>
              {saveNodeMut.isPending ? 'Saving...' : editingNode ? 'Save Changes' : 'Add Node'}
            </Button>
          </div>
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(delCron)}
        onClose={() => setDelCron(null)}
        onConfirm={() => delCron && delCronMut.mutate(delCron.id)}
        title={`Delete Cron Job: ${delCron?.name ?? ''}?`}
        description="Removes the scheduled command from /etc/cron.d/manekpanel immediately."
        confirmLabel="Remove"
        isPending={delCronMut.isPending}
        error={cronErr}
      />

      <ConfirmDialog
        open={Boolean(delNode)}
        onClose={() => setDelNode(null)}
        onConfirm={() => delNode && delNodeMut.mutate(delNode.id)}
        title={`Remove Agent Node: ${delNode?.name ?? ''}?`}
        description="Unregisters this node from the cluster registry."
        confirmLabel="Remove"
        isPending={delNodeMut.isPending}
        error={nodeErr}
      />
    </div>
  )
}
