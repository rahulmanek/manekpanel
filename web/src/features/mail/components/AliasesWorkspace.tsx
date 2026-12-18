import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Forward, Pencil, Plus, Search, Trash2, X } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { ForwardTargetsInput, validateForwardTargets } from '@/components/ForwardTargetsInput'
import {
  AlertBanner,
  Badge,
  BareInput,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  Modal,
  SkeletonRows,
} from '@/components/ui'

type AliasDTO = components['schemas']['Alias']
type DomainDTO = components['schemas']['DomainDTO']

export function AliasesWorkspace({
  domains,
  selectedDomainID,
  lockedDomainID,
  onSelectDomainID,
  isReadOnly,
}: {
  domains: DomainDTO[]
  selectedDomainID?: string | null
  lockedDomainID?: string
  onSelectDomainID?: (id: string) => void
  isReadOnly: boolean
}) {
  const qc = useQueryClient()
  const [fallbackDomainID, setFallbackDomainID] = useState('')
  const [search, setSearch] = useState('')
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [sourceLocal, setSourceLocal] = useState('')
  const [destinationsText, setDestinationsText] = useState('')
  const [editTarget, setEditTarget] = useState<AliasDTO | null>(null)
  const [editDestsText, setEditDestsText] = useState('')
  const [delTarget, setDelTarget] = useState<AliasDTO | null>(null)
  const [err, setErr] = useState('')
  const [listErr, setListErr] = useState('')
  const [modalErr, setModalErr] = useState('')

  // Inline Catch-All state
  const [editingCatchAll, setEditingCatchAll] = useState(false)
  const [catchAllDraft, setCatchAllDraft] = useState('')
  const [catchAllSaved, setCatchAllSaved] = useState(false)

  const activeDomainID = lockedDomainID || selectedDomainID || fallbackDomainID || domains[0]?.id || ''
  const activeDomain = domains.find((d) => d.id === activeDomainID) ?? null
  const activeDomainName = activeDomain?.name ?? 'domain.com'

  useEffect(() => {
    setEditingCatchAll(false)
    setCatchAllDraft(activeDomain?.catch_all_email ?? '')
    setCatchAllSaved(false)
    setListErr('')
  }, [activeDomainID, activeDomain?.catch_all_email])

  const aliasesQ = useQuery({
    queryKey: ['mail-aliases', activeDomainID],
    enabled: Boolean(activeDomainID),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/aliases', {
          params: { query: { domain_id: activeDomainID } },
        }),
      ),
  })

  const filteredAliases = useMemo(() => {
    const q = search.trim().toLowerCase()
    const items = aliasesQ.data?.items ?? []
    if (!q) return items
    return items.filter(
      (a) =>
        a.source_email.toLowerCase().includes(q) ||
        (a.destination_emails ?? []).some((d) => d.toLowerCase().includes(q)),
    )
  }, [aliasesQ.data?.items, search])

  const createMut = useMutation({
    mutationFn: async () => {
      const local = sourceLocal.trim().replace(/@.*/, '')
      const sourceEmail = `${local}@${activeDomainName}`
      const check = validateForwardTargets(destinationsText, sourceEmail)
      if (check.error) throw new Error(check.error)
      if (check.emails.length === 0) throw new Error('Add at least one destination email address.')
      return unwrap(
        await api.POST('/api/v1/mail/aliases', {
          body: {
            domain_id: activeDomainID,
            source_email: sourceEmail,
            destination_emails: check.emails,
          },
        }),
      )
    },
    onSuccess: () => {
      setSourceLocal('')
      setDestinationsText('')
      setErr('')
      setDrawerOpen(false)
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  const updateAliasMut = useMutation({
    mutationFn: async ({ id, dests, active }: { id: string; dests: string[]; active: boolean; fromModal?: boolean }) =>
      unwrap(
        await api.PUT('/api/v1/mail/aliases/{id}', {
          params: { path: { id } },
          body: { destination_emails: dests, is_active: active },
        }),
      ),
    onSuccess: () => {
      setEditTarget(null)
      setModalErr('')
      setListErr('')
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e, vars) => {
      const msg = (e as Error).message
      if (vars.fromModal) setModalErr(msg)
      else setListErr(msg)
    },
  })

  const delMut = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE('/api/v1/mail/aliases/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelTarget(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-aliases', activeDomainID] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const catchAllMut = useMutation({
    mutationFn: async (nextCatchAll: string) => {
      if (!activeDomain) return
      return unwrap(
        await api.PUT('/api/v1/mail/domains/{id}/settings', {
          params: { path: { id: activeDomain.id } },
          body: {
            catch_all_email: nextCatchAll.trim(),
            mail_routing: activeDomain.mail_routing === 'remote' ? 'remote' : 'local',
            mta_sts_enabled: Boolean(activeDomain.mta_sts_enabled),
          },
        }),
      )
    },
    onSuccess: () => {
      setListErr('')
      setEditingCatchAll(false)
      setCatchAllSaved(true)
      setTimeout(() => setCatchAllSaved(false), 2000)
      void qc.invalidateQueries({ queryKey: ['mail-domains'] })
    },
    onError: (e) => setListErr((e as Error).message),
  })

  return (
    <div className="space-y-4">
      {listErr && <AlertBanner tone="danger">{listErr}</AlertBanner>}

      {/* Unified Catch-All Delivery Strip */}
      {activeDomain && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-variant bg-surface-container-low px-4 py-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-semibold text-on-surface">Domain Catch-All</span>
              <span className="font-mono text-on-surface-variant">(*@{activeDomain.name})</span>
              {activeDomain.catch_all_email ? (
                <Badge tone="info">{activeDomain.catch_all_email}</Badge>
              ) : (
                <Badge tone="neutral">Off</Badge>
              )}
              {catchAllSaved && (
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-on-success-container">
                  <Check className="h-3 w-3" /> Updated
                </span>
              )}
            </div>
            <p className="text-[11px] text-on-surface-variant">
              Catches mail sent to unmatched addresses on {activeDomain.name}.
            </p>
          </div>

          {editingCatchAll ? (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                catchAllMut.mutate(catchAllDraft)
              }}
              className="flex flex-wrap items-center gap-2"
            >
              <Input
                type="email"
                value={catchAllDraft}
                onChange={(e) => setCatchAllDraft(e.target.value)}
                placeholder={`catchall@${activeDomain.name} (leave empty to turn off)`}
                className="w-64 font-mono"
              />
              <Button type="submit" size="sm" disabled={isReadOnly || catchAllMut.isPending}>
                {catchAllMut.isPending ? 'Saving...' : 'Save'}
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  setEditingCatchAll(false)
                  setCatchAllDraft(activeDomain.catch_all_email ?? '')
                }}
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </form>
          ) : (
            <div className="flex items-center gap-2">
              {activeDomain.catch_all_email && (
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={isReadOnly || catchAllMut.isPending}
                  onClick={() => catchAllMut.mutate('')}
                >
                  Disable
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                disabled={isReadOnly}
                onClick={() => {
                  setCatchAllDraft(activeDomain.catch_all_email ?? '')
                  setEditingCatchAll(true)
                }}
              >
                <Pencil className="h-3 w-3" /> {activeDomain.catch_all_email ? 'Edit Catch-All' : 'Set Catch-All'}
              </Button>
            </div>
          )}
        </div>
      )}

      <Card
        title={`Forwarders & Aliases (${filteredAliases.length})`}
        action={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search alias or target..."
                className="w-44 rounded border border-outline-variant bg-surface-container-lowest py-1 pr-3 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
            {!lockedDomainID && !selectedDomainID && domains.length > 0 && (
              <select
                value={activeDomainID}
                onChange={(e) => {
                  setFallbackDomainID(e.target.value)
                  onSelectDomainID?.(e.target.value)
                }}
                className="rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-1 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                {domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            )}
            <Button
              size="sm"
              disabled={isReadOnly || !activeDomainID}
              onClick={() => {
                setErr('')
                setDrawerOpen(true)
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Create Forwarder / Alias
            </Button>
          </>
        }
        noPadding
      >
        {aliasesQ.isLoading ? (
          <div className="p-4">
            <SkeletonRows count={3} />
          </div>
        ) : filteredAliases.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={Forward}
              title="No aliases for this domain"
              description="Forward role addresses like info@, support@, or sales@ to one or more recipients."
              action={
                activeDomainID && (
                  <Button size="sm" onClick={() => setDrawerOpen(true)}>
                    <Plus className="h-3.5 w-3.5" /> Create Forwarder / Alias
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-outline-variant">
            {filteredAliases.map((al) => (
              <div key={al.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-surface-container/50">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-mono text-[13px] font-medium text-on-surface">
                    <span>{al.source_email}</span>
                    {!al.is_active && <Badge tone="warn">Paused</Badge>}
                  </div>
                  <p className="mt-1 font-mono text-xs text-on-surface-variant">→ {(al.destination_emails ?? []).join(', ')}</p>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isReadOnly}
                    onClick={() => {
                      setModalErr('')
                      setEditTarget(al)
                      setEditDestsText((al.destination_emails ?? []).join(', '))
                    }}
                  >
                    <Pencil className="h-3 w-3" /> Edit
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isReadOnly || updateAliasMut.isPending}
                    onClick={() => {
                      setListErr('')
                      updateAliasMut.mutate({
                        id: al.id,
                        dests: al.destination_emails ?? [],
                        active: !al.is_active,
                      })
                    }}
                  >
                    {al.is_active ? 'Pause' : 'Enable'}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={isReadOnly}
                    aria-label={`Delete ${al.source_email}`}
                    onClick={() => {
                      setModalErr('')
                      setDelTarget(al)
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

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Create Forwarder / Alias"
        subtitle={`Adds a forward-only address on ${activeDomainName}`}
      >
        <form
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="space-y-4"
        >
          {!lockedDomainID && (
            <label className="block space-y-1.5 text-xs">
              <span className="font-medium text-on-surface-variant">Domain</span>
              <select
                value={activeDomainID}
                onChange={(e) => {
                  setFallbackDomainID(e.target.value)
                  onSelectDomainID?.(e.target.value)
                }}
                required
                className="w-full rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs text-on-surface focus:border-primary focus:outline-none"
              >
                {domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            </label>
          )}

          <label className="block space-y-1.5 text-xs">
            <span className="font-medium text-on-surface-variant">Alias Address</span>
            <div className="flex overflow-hidden rounded border border-outline-variant bg-surface-container-lowest focus-within:border-primary">
              <BareInput
                noAutofill
                name="create_alias_local"
                required
                value={sourceLocal}
                onChange={(e) => setSourceLocal(e.target.value.replace(/@.*/, ''))}
                placeholder="info"
                className="w-full bg-transparent px-3 py-2 font-mono text-[13px] text-on-surface outline-none placeholder:text-outline"
              />
              <span className="flex items-center border-l border-outline-variant bg-surface-container px-2.5 font-mono text-xs text-on-surface-variant">
                @{activeDomainName}
              </span>
            </div>
          </label>

          <ForwardTargetsInput
            label="Forward To Email(s)"
            required
            value={destinationsText}
            onChange={setDestinationsText}
            selfEmail={sourceLocal.trim() ? `${sourceLocal.trim().replace(/@.*/, '')}@${activeDomainName}` : undefined}
            placeholder={`alias@${activeDomainName}, team@example.com`}
            helperText="Press Enter or comma (,) to add multiple recipients. Forward-only address (no separate inbox)."
          />

          {err && <AlertBanner tone="danger">{err}</AlertBanner>}

          <div className="flex justify-end gap-2 border-t border-outline-variant pt-4">
            <Button type="button" variant="secondary" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={createMut.isPending || !activeDomainID}>
              <Plus className="h-3.5 w-3.5" /> {createMut.isPending ? 'Creating...' : 'Create Forwarder / Alias'}
            </Button>
          </div>
        </form>
      </Drawer>

      <Modal
        open={Boolean(editTarget)}
        onClose={() => setEditTarget(null)}
        title={`Edit Destinations · ${editTarget?.source_email ?? ''}`}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (!editTarget) return
            const check = validateForwardTargets(editDestsText, editTarget.source_email)
            if (check.error) {
              setModalErr(check.error)
              return
            }
            if (check.emails.length === 0) {
              setModalErr('Add at least one destination email address.')
              return
            }
            updateAliasMut.mutate({ id: editTarget.id, dests: check.emails, active: editTarget.is_active, fromModal: true })
          }}
          className="space-y-4"
        >
          <ForwardTargetsInput
            label="Destination Email(s)"
            required
            value={editDestsText}
            onChange={(val) => {
              setEditDestsText(val)
              if (modalErr) setModalErr('')
            }}
            selfEmail={editTarget?.source_email}
            helperText="Press Enter or comma (,) to add multiple recipients."
          />
          {modalErr && <AlertBanner tone="danger">{modalErr}</AlertBanner>}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button type="button" variant="secondary" size="sm" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={updateAliasMut.isPending}>
              {updateAliasMut.isPending ? 'Saving...' : 'Save Changes'}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(delTarget)}
        onClose={() => setDelTarget(null)}
        onConfirm={() => delTarget && delMut.mutate(delTarget.id)}
        title="Delete Forwarder / Alias?"
        description={`Removes ${delTarget?.source_email ?? ''} from mail routing and database.`}
        confirmLabel="Delete Alias"
        isPending={delMut.isPending}
        error={modalErr}
      />
    </div>
  )
}
