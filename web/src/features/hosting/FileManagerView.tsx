import React, { useEffect, useMemo, useState } from 'react'
import { pgStr } from '@/lib/pg'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Archive,
  Check,
  ChevronRight,
  Copy,
  CornerLeftUp,
  FileCode,
  FilePlus,
  Folder,
  FolderOpen,
  FolderPlus,
  KeyRound,
  Pencil,
  Plus,
  Save,
  Search,
  Trash2,
  X,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { useViewSubTab } from '@/search'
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
  Select,
  SkeletonRows,
} from '@/components/ui'

type SftpAccount = components['schemas']['SftpAccount']

function formatFileSize(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  if (bytes >= 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`
  return `${bytes} B`
}

export function FileManagerView({
  initialPath,
  onClearInitialPath,
}: {
  initialPath?: string | null
  onClearInitialPath?: () => void
} = {}) {
  const qc = useQueryClient()
  const [subTab, setSubTab] = useViewSubTab<'files' | 'sftp'>('files', 'files')

  // File Manager state
  const [cwd, setCwd] = useState(initialPath || '/')

  useEffect(() => {
    if (initialPath) {
      setSubTab('files')
      setCwd(initialPath)
      onClearInitialPath?.()
    }
  }, [initialPath, onClearInitialPath, setSubTab])
  const [search, setSearch] = useState('')
  const [newDirOpen, setNewDirOpen] = useState(false)
  const [newDir, setNewDir] = useState('')
  const [newFileOpen, setNewFileOpen] = useState(false)
  const [newFileName, setNewFileName] = useState('')
  const [editingPath, setEditingPath] = useState<string | null>(null)
  const [editorText, setEditorText] = useState('')
  const [originalText, setOriginalText] = useState('')
  const [pendingSwitchPath, setPendingSwitchPath] = useState<string | null>(null)
  const [savedToast, setSavedToast] = useState(false)
  const [fileErr, setFileErr] = useState('')
  const [mkdirErr, setMkdirErr] = useState('')
  const [createFileErr, setCreateFileErr] = useState('')
  const [delPath, setDelPath] = useState<string | null>(null)

  // SFTP state
  const [copiedSftpID, setCopiedSftpID] = useState<string | null>(null)
  const [sftpDrawerOpen, setSftpDrawerOpen] = useState(false)
  const [editingSftp, setEditingSftp] = useState<SftpAccount | null>(null)
  const [sftpSearch, setSftpSearch] = useState('')
  const [sftpDomainId, setSftpDomainId] = useState('')
  const [sftpUser, setSftpUser] = useState('')
  const [sftpHome, setSftpHome] = useState('/var/www')
  const [sftpPass, setSftpPass] = useState('')
  const [sftpReadOnly, setSftpReadOnly] = useState(false)
  const [sftpActive, setSftpActive] = useState(true)
  const [sftpErr, setSftpErr] = useState('')
  const [delSftp, setDelSftp] = useState<SftpAccount | null>(null)

  const isDirty = editingPath !== null && editorText !== originalText

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const role = (authQ.data?.role ?? '').toLowerCase()
  const isReadOnly = role === 'readonly'
  const isTenant = role === 'tenant'

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
  const domainNameById = useMemo(
    () => new Map((domainsQ.data?.items ?? []).map((d) => [d.id, d.name])),
    [domainsQ.data?.items],
  )

  const filesQ = useQuery({
    queryKey: ['hosting-files', cwd],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/files', { params: { query: { path: cwd } } })),
  })

  const sftpQ = useQuery({
    queryKey: ['hosting-sftp'],
    queryFn: async () => unwrap(await api.GET('/api/v1/hosting/sftp')),
  })

  const openFileMut = useMutation({
    mutationFn: async (p: string) =>
      unwrap(await api.GET('/api/v1/hosting/files/content', { params: { query: { path: p } } })),
    onSuccess: (res, p) => {
      setFileErr('')
      setEditingPath(p)
      setEditorText(res.text)
      setOriginalText(res.text)
    },
    onError: (e) => setFileErr((e as Error).message),
  })

  const saveFileMut = useMutation({
    mutationFn: async () =>
      unwrap(await api.PUT('/api/v1/hosting/files/content', { body: { path: editingPath!, text: editorText } })),
    onSuccess: () => {
      setFileErr('')
      setOriginalText(editorText)
      setSavedToast(true)
      setTimeout(() => setSavedToast(false), 1800)
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setFileErr((e as Error).message),
  })

  const createFileMut = useMutation({
    mutationFn: async (target: string) =>
      unwrap(await api.PUT('/api/v1/hosting/files/content', { body: { path: target, text: '' } })),
    onSuccess: (_, target) => {
      setNewFileOpen(false)
      setNewFileName('')
      setCreateFileErr('')
      setFileErr('')
      setEditingPath(target)
      setEditorText('')
      setOriginalText('')
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setCreateFileErr((e as Error).message),
  })

  const mkdirMut = useMutation({
    mutationFn: async (target: string) =>
      unwrap(await api.POST('/api/v1/hosting/files/mkdir', { body: { path: target } })),
    onSuccess: () => {
      setNewDir('')
      setNewDirOpen(false)
      setMkdirErr('')
      setFileErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setMkdirErr((e as Error).message),
  })

  const zipMut = useMutation({
    mutationFn: async ({ src, dst }: { src: string; dst: string }) =>
      unwrap(await api.POST('/api/v1/hosting/files/zip', { body: { src, dst } })),
    onSuccess: () => {
      setFileErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setFileErr((e as Error).message),
  })

  const unzipMut = useMutation({
    mutationFn: async ({ src, dst }: { src: string; dst: string }) =>
      unwrap(await api.POST('/api/v1/hosting/files/unzip', { body: { src, dst } })),
    onSuccess: () => {
      setFileErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setFileErr((e as Error).message),
  })

  const delFileMut = useMutation({
    mutationFn: async (p: string) => unwrap(await api.DELETE('/api/v1/hosting/files', { params: { query: { path: p } } })),
    onSuccess: (_, deleted) => {
      if (editingPath === deleted) {
        setEditingPath(null)
        setEditorText('')
        setOriginalText('')
      }
      setDelPath(null)
      setFileErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-files', cwd] })
    },
    onError: (e) => setFileErr((e as Error).message),
  })

  const openCreateSftp = () => {
    setEditingSftp(null)
    setSftpUser('')
    setSftpHome('/var/www')
    setSftpPass('')
    setSftpDomainId('')
    setSftpReadOnly(false)
    setSftpActive(true)
    setSftpErr('')
    setSftpDrawerOpen(true)
  }

  const openEditSftp = (acct: SftpAccount) => {
    setEditingSftp(acct)
    setSftpUser(acct.username)
    setSftpHome(acct.home_dir)
    setSftpPass('')
    setSftpDomainId(pgStr(acct.domain_id))
    setSftpReadOnly(acct.read_only)
    setSftpActive(acct.is_active)
    setSftpErr('')
    setSftpDrawerOpen(true)
  }

  const saveSftpMut = useMutation({
    mutationFn: async () => {
      if (editingSftp) {
        return unwrap(
          await api.PUT('/api/v1/hosting/sftp/{id}', {
            params: { path: { id: editingSftp.id } },
            body: {
              domain_id: sftpDomainId || undefined,
              home_dir: sftpHome.trim(),
              password: sftpPass || undefined,
              read_only: sftpReadOnly,
              is_active: sftpActive,
            },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/hosting/sftp', {
          body: {
            username: sftpUser.trim(),
            domain_id: sftpDomainId || undefined,
            home_dir: sftpHome.trim(),
            password: sftpPass,
            read_only: sftpReadOnly,
          },
        }),
      )
    },
    onSuccess: () => {
      setEditingSftp(null)
      setSftpUser('')
      setSftpPass('')
      setSftpDomainId('')
      setSftpReadOnly(false)
      setSftpActive(true)
      setSftpErr('')
      setSftpDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['hosting-sftp'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setSftpErr((e as Error).message),
  })

  const delSftpMut = useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE('/api/v1/hosting/sftp/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelSftp(null)
      setSftpErr('')
      void qc.invalidateQueries({ queryKey: ['hosting-sftp'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setSftpErr((e as Error).message),
  })

  const goUp = () => {
    if (cwd === '/') return
    const parts = cwd.split('/').filter(Boolean)
    parts.pop()
    setCwd(parts.length ? '/' + parts.join('/') : '/')
  }

  const breadcrumbs = useMemo(() => {
    const segs = cwd.split('/').filter(Boolean)
    return segs.map((seg, i) => ({
      label: seg,
      path: '/' + segs.slice(0, i + 1).join('/'),
    }))
  }, [cwd])

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase()
    const list = filesQ.data?.entries ?? []
    const sorted = [...list].sort((a, b) => (a.is_dir === b.is_dir ? a.name.localeCompare(b.name) : a.is_dir ? -1 : 1))
    if (!q) return sorted
    return sorted.filter((e) => e.name.toLowerCase().includes(q))
  }, [filesQ.data?.entries, search])

  const filteredSftp = useMemo(() => {
    const q = sftpSearch.trim().toLowerCase()
    const items = sftpQ.data?.items ?? []
    if (!q) return items
    return items.filter((a) => a.username.toLowerCase().includes(q) || a.home_dir.toLowerCase().includes(q))
  }, [sftpQ.data?.items, sftpSearch])

  const requestOpenFile = (relPath: string) => {
    if (isDirty) {
      setPendingSwitchPath(relPath)
      return
    }
    openFileMut.mutate(relPath)
  }

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Files & SFTP"
        subtitle="Browse website directories, edit code files, manage zip archives, and configure SFTP logins"
        meta={
          <div className="inline-flex rounded border border-outline-variant bg-surface-container p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSubTab('files')}
              className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'files' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              <FolderOpen className="h-3.5 w-3.5" /> File Browser &amp; Code Editor
            </button>
            <button
              type="button"
              onClick={() => setSubTab('sftp')}
              className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1 font-medium transition ${
                subTab === 'sftp' ? 'bg-primary text-on-primary font-semibold' : 'text-on-surface-variant hover:text-on-surface'
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" /> SFTP Accounts (Port 2022)
            </button>
          </div>
        }
        actions={
          subTab === 'files' ? (
            <>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter current folder..."
                  className="w-44 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
              <Button
                variant="secondary"
                size="sm"
                disabled={isReadOnly}
                onClick={() => {
                  setMkdirErr('')
                  setNewDirOpen(true)
                }}
              >
                <FolderPlus className="h-3.5 w-3.5" /> New Folder
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={isReadOnly}
                onClick={() => {
                  setCreateFileErr('')
                  setNewFileOpen(true)
                }}
              >
                <FilePlus className="h-3.5 w-3.5" /> New File
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={isReadOnly || zipMut.isPending || (isTenant && cwd === '/')}
                onClick={() => {
                  const parts = cwd.split('/').filter(Boolean)
                  const baseName = parts.length === 0 ? 'www-archive.zip' : `${parts[parts.length - 1]}.zip`
                  const dst =
                    cwd === '/'
                      ? `/${baseName}`
                      : isTenant && parts.length === 1
                        ? `${cwd}/${baseName}`
                        : `${cwd}.zip`
                  zipMut.mutate({ src: cwd, dst })
                }}
              >
                <Archive className="h-3.5 w-3.5" /> Zip Folder
              </Button>
            </>
          ) : (
            <>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={sftpSearch}
                  onChange={(e) => setSftpSearch(e.target.value)}
                  placeholder="Search SFTP users..."
                  className="w-44 rounded border border-outline-variant bg-surface-container-low py-1.5 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
              <Button size="sm" disabled={isReadOnly} onClick={openCreateSftp}>
                <Plus className="h-3.5 w-3.5" /> Create SFTP Account
              </Button>
            </>
          )
        }
      />

      {subTab === 'files' ? (
        <div className="space-y-4">
          {fileErr && !delPath && <AlertBanner tone="danger">{fileErr}</AlertBanner>}

          {/* Interactive Clickable Breadcrumb Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-outline-variant bg-surface-container-low px-4 py-2.5">
            <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
              <button
                type="button"
                onClick={() => setCwd('/')}
                className="rounded px-1.5 py-0.5 text-primary hover:bg-surface-container"
              >
                /var/www
              </button>
              {breadcrumbs.map((bc) => (
                <React.Fragment key={bc.path}>
                  <ChevronRight className="h-3.5 w-3.5 text-outline" />
                  <button
                    type="button"
                    onClick={() => setCwd(bc.path)}
                    className="rounded px-1.5 py-0.5 text-on-surface hover:bg-surface-container"
                  >
                    {bc.label}
                  </button>
                </React.Fragment>
              ))}
            </div>
            {cwd !== '/' && (
              <Button variant="secondary" size="sm" onClick={goUp}>
                <CornerLeftUp className="h-3.5 w-3.5" /> Up
              </Button>
            )}
          </div>

          <div className="grid gap-6 lg:grid-cols-12">
            <Card title={`Directory Entries (${filteredEntries.length})`} className="lg:col-span-5" noPadding>
              {filesQ.isLoading ? (
                <div className="p-4">
                  <SkeletonRows count={4} />
                </div>
              ) : filteredEntries.length === 0 ? (
                <div className="p-5">
                  <EmptyState icon={FolderOpen} title="Empty directory" description="Create a folder or file inside this directory." />
                </div>
              ) : (
                <div className="divide-y divide-outline-variant">
                  {filteredEntries.map((entry) => {
                    const relPath = cwd === '/' ? `/${entry.name}` : `${cwd}/${entry.name}`
                    const isZip = !entry.is_dir && entry.name.toLowerCase().endsWith('.zip')
                    return (
                      <div
                        key={entry.name}
                        className={`flex items-center justify-between gap-2 px-4 py-2.5 text-xs ${
                          editingPath === relPath ? 'bg-surface-container' : 'hover:bg-surface-container/60'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => (entry.is_dir ? setCwd(relPath) : requestOpenFile(relPath))}
                          className="flex min-w-0 flex-1 items-center gap-2 text-left font-mono text-on-surface"
                        >
                          {entry.is_dir ? (
                            <Folder className="h-4 w-4 shrink-0 text-primary" />
                          ) : (
                            <FileCode className="h-4 w-4 shrink-0 text-info" />
                          )}
                          <span className="truncate">{entry.name}</span>
                        </button>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <span className="font-mono text-[11px] tabular-nums text-on-surface-variant">
                            {entry.is_dir ? 'folder' : formatFileSize(entry.size)}
                          </span>
                          {isZip && (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={isReadOnly || unzipMut.isPending}
                              onClick={() => unzipMut.mutate({ src: relPath, dst: cwd })}
                              title="Extract archive here"
                            >
                              Extract
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={isReadOnly}
                            aria-label={`Delete ${entry.name}`}
                            onClick={() => {
                              setFileErr('')
                              setDelPath(relPath)
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-on-error-container" />
                          </Button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </Card>

            <Card
              className="lg:col-span-7"
              title={editingPath ? `Editing: ${editingPath}` : 'Inline Code Editor'}
              action={
                editingPath && (
                  <>
                    {isDirty && <Badge tone="warn">Unsaved Changes</Badge>}
                    {savedToast && (
                      <span className="inline-flex items-center gap-1 font-mono text-xs text-on-success-container">
                        <Check className="h-3.5 w-3.5" /> Saved
                      </span>
                    )}
                    <Button size="sm" onClick={() => saveFileMut.mutate()} disabled={isReadOnly || saveFileMut.isPending}>
                      <Save className="h-3.5 w-3.5" /> {saveFileMut.isPending ? 'Saving...' : 'Save'}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        if (isDirty) {
                          setPendingSwitchPath('__CLOSE__')
                          return
                        }
                        setEditingPath(null)
                      }}
                    >
                      <X className="h-3.5 w-3.5" /> Close
                    </Button>
                  </>
                )
              }
            >
              {editingPath === null ? (
                <EmptyState
                  icon={FileCode}
                  title="No file open"
                  description="Click any file on the left to inspect and edit its contents safely."
                />
              ) : (
                <textarea
                  value={editorText}
                  onChange={(e) => setEditorText(e.target.value)}
                  className="h-[420px] w-full rounded border border-outline-variant bg-surface-container-lowest p-3 font-mono text-xs text-on-surface focus:border-primary focus:outline-none"
                />
              )}
            </Card>
          </div>
        </div>
      ) : (
        <Card title={`Chrooted SFTP Accounts · Port 2022 (${filteredSftp.length})`} noPadding>
          {sftpQ.isLoading ? (
            <div className="p-4">
              <SkeletonRows count={3} />
            </div>
          ) : filteredSftp.length === 0 ? (
            <div className="p-5">
              <EmptyState
                icon={KeyRound}
                title="No SFTP accounts yet"
                description="Create SFTP users locked inside their /var/www/... folder on TCP port 2022."
                action={
                  <Button size="sm" disabled={isReadOnly} onClick={openCreateSftp}>
                    <Plus className="h-3.5 w-3.5" /> Create SFTP Account
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-outline-variant">
              {filteredSftp.map((acct) => (
                <div key={acct.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-surface-container/50">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <KeyRound className="h-4 w-4 text-primary" />
                      <span className="font-mono text-[13px] font-medium text-on-surface">{acct.username}</span>
                      <Badge tone={acct.read_only ? 'warn' : 'success'}>
                        {acct.read_only ? 'Read-Only' : 'Read/Write'}
                      </Badge>
                      {!acct.is_active && <Badge tone="danger">Suspended</Badge>}
                      {(() => {
                        const domID = pgStr(acct.domain_id)
                        const domName = domID ? domainNameById.get(domID) : undefined
                        return domName ? <Badge tone="info">{domName}</Badge> : null
                      })()}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-on-surface-variant">
                      <span>Home: {acct.home_dir}</span>
                      <span className="text-outline">·</span>
                      <span className="text-outline">
                        sftp -P 2022 {acct.username}@{authQ.data?.panel_hostname || window.location.hostname}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        const host = authQ.data?.panel_hostname || window.location.hostname
                        void navigator.clipboard.writeText(`sftp -P 2022 ${acct.username}@${host}`)
                        setCopiedSftpID(acct.id)
                        setTimeout(() => setCopiedSftpID((prev) => (prev === acct.id ? null : prev)), 1500)
                      }}
                      title="Copy SFTP command"
                    >
                      {copiedSftpID === acct.id ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedSftpID === acct.id ? 'Copied' : 'Copy Login'}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={isReadOnly}
                      aria-label={`Edit SFTP user ${acct.username}`}
                      onClick={() => openEditSftp(acct)}
                    >
                      <Pencil className="h-3.5 w-3.5" /> Edit
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isReadOnly}
                      aria-label={`Delete SFTP user ${acct.username}`}
                      onClick={() => {
                        setSftpErr('')
                        setDelSftp(acct)
                      }}
                    >
                      <Trash2 className="h-4 w-4 text-on-error-container" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* New Folder Modal */}
      <Modal open={newDirOpen} onClose={() => setNewDirOpen(false)} title="Create Folder" maxWidth="max-w-md">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setMkdirErr('')
            const target = cwd === '/' ? `/${newDir.trim()}` : `${cwd}/${newDir.trim()}`
            mkdirMut.mutate(target)
          }}
          className="space-y-4"
        >
          <Input
            label="Folder Name"
            required
            value={newDir}
            onChange={(e) => setNewDir(e.target.value)}
            placeholder="assets"
            className="font-mono"
            autoFocus
          />
          {mkdirErr && <AlertBanner tone="danger">{mkdirErr}</AlertBanner>}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setNewDirOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={mkdirMut.isPending}>
              Create Folder
            </Button>
          </div>
        </form>
      </Modal>

      {/* New File Modal */}
      <Modal open={newFileOpen} onClose={() => setNewFileOpen(false)} title="Create File" maxWidth="max-w-md">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setCreateFileErr('')
            const target = cwd === '/' ? `/${newFileName.trim()}` : `${cwd}/${newFileName.trim()}`
            createFileMut.mutate(target)
          }}
          className="space-y-4"
        >
          <Input
            label="File Name"
            required
            value={newFileName}
            onChange={(e) => setNewFileName(e.target.value)}
            placeholder="index.html"
            className="font-mono"
            autoFocus
          />
          {createFileErr && <AlertBanner tone="danger">{createFileErr}</AlertBanner>}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setNewFileOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createFileMut.isPending}>
              Create &amp; Open
            </Button>
          </div>
        </form>
      </Modal>

      {/* Create / Edit SFTP Drawer */}
      <Drawer
        open={sftpDrawerOpen}
        onClose={() => {
          setSftpDrawerOpen(false)
          setEditingSftp(null)
        }}
        title={editingSftp ? `Edit SFTP Account: ${editingSftp.username}` : 'Create SFTP Account'}
        subtitle="SFTP server on port 2022"
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            saveSftpMut.mutate()
          }}
          className="space-y-4"
        >
          <Select
            label="Domain Owner (Optional)"
            value={sftpDomainId}
            onChange={(e) => {
              const id = e.target.value
              setSftpDomainId(id)
              const dName = domainNameById.get(id)
              if (dName && !editingSftp) setSftpHome(`/var/www/${dName}`)
            }}
          >
            <option value="">Auto-detect from folder path</option>
            {(domainsQ.data?.items ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </Select>

          <Input
            label="Username"
            noAutofill
            name="create_sftp_user"
            required
            disabled={Boolean(editingSftp)}
            value={sftpUser}
            onChange={(e) => setSftpUser(e.target.value)}
            placeholder="deploy"
            className="font-mono"
          />

          <Input
            label="Home Directory"
            noAutofill
            name="create_sftp_home"
            required
            value={sftpHome}
            onChange={(e) => setSftpHome(e.target.value)}
            className="font-mono"
          />

          <PasswordInput
            label={editingSftp ? 'New Password (leave blank to keep existing)' : 'Password (min 8 chars)'}
            name="create_sftp_secret"
            required={!editingSftp}
            minLength={editingSftp ? undefined : 8}
            value={sftpPass}
            onChange={(e) => setSftpPass(e.target.value)}
          />

          <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
            <input
              type="checkbox"
              checked={sftpReadOnly}
              onChange={(e) => setSftpReadOnly(e.target.checked)}
              className="rounded border-outline-variant bg-surface-container-lowest text-primary"
            />
            <span>Read-Only Access (block uploads, edits, and deletions)</span>
          </label>

          {editingSftp && (
            <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
              <input
                type="checkbox"
                checked={sftpActive}
                onChange={(e) => setSftpActive(e.target.checked)}
                className="rounded border-outline-variant bg-surface-container-lowest text-primary"
              />
              <span>Account Active (uncheck to suspend SFTP logins)</span>
            </label>
          )}

          {sftpErr && <AlertBanner tone="danger">{sftpErr}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setSftpDrawerOpen(false)
                setEditingSftp(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveSftpMut.isPending}>
              {saveSftpMut.isPending ? 'Saving...' : editingSftp ? 'Save Changes' : 'Create SFTP User'}
            </Button>
          </div>
        </form>
      </Drawer>

      {/* Unsaved Editor Guard */}
      <ConfirmDialog
        open={Boolean(pendingSwitchPath)}
        onClose={() => setPendingSwitchPath(null)}
        onConfirm={() => {
          const target = pendingSwitchPath
          setPendingSwitchPath(null)
          if (target === '__CLOSE__') {
            setEditingPath(null)
            setEditorText('')
            setOriginalText('')
          } else if (target) {
            openFileMut.mutate(target)
          }
        }}
        title="Discard Unsaved Changes?"
        description="You have unsaved edits in the active file. Switching or closing now will lose them."
        confirmLabel="Discard Edits"
      />

      <ConfirmDialog
        open={Boolean(delPath)}
        onClose={() => setDelPath(null)}
        onConfirm={() => delPath && delFileMut.mutate(delPath)}
        title="Delete File or Folder?"
        description={`Permanently deletes "${delPath ?? ''}" from disk inside /var/www.`}
        confirmLabel="Delete"
        isPending={delFileMut.isPending}
        error={fileErr}
      />

      <ConfirmDialog
        open={Boolean(delSftp)}
        onClose={() => setDelSftp(null)}
        onConfirm={() => delSftp && delSftpMut.mutate(delSftp.id)}
        title={`Delete SFTP User: ${delSftp?.username ?? ''}?`}
        description="Revokes SFTP access immediately without deleting files in the home directory."
        confirmLabel="Delete User"
        isPending={delSftpMut.isPending}
        error={sftpErr}
      />
    </div>
  )
}
