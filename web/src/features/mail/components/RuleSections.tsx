import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  ArrowDown,
  ArrowUp,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Forward,
  Pause,
  Pencil,
  Play,
  Plus,
  ShieldAlert,
  Tag,
  Trash2,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import type { components } from '@/api/schema'
import { AlertBanner, Badge, Button, Input, Modal, Select, SkeletonRows } from '@/components/ui'

export type Direction = 'inbound' | 'outbound'
export type RuleDTO = components['schemas']['MailRuleDTO']
export type PolicyDTO = components['schemas']['PolicyDTO']
export type MailboxDTO = components['schemas']['MailboxDTO']

export const ACTION_OPTIONS = [
  {
    value: 'allow',
    label: 'Allow',
    sub: 'Deliver & stop',
    placeholder: 'Optional note (e.g. Approved sender)',
    tone: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
    icon: CheckCircle2,
  },
  {
    value: 'block_logged',
    label: 'Fail & Bounce',
    sub: 'SMTP 550 reject',
    placeholder: 'Rejection notice sent to sender (e.g. Policy rejection [POL-01])',
    tone: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
    icon: XCircle,
  },
  {
    value: 'quarantine',
    label: 'Quarantine',
    sub: 'Hold for review',
    placeholder: 'Hold reason shown in Quarantine tab',
    tone: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
    icon: ShieldAlert,
  },
  {
    value: 'redirect',
    label: 'Forward Copy',
    sub: 'Send copy to...',
    placeholder: 'Destination email',
    tone: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
    icon: Forward,
  },
  {
    value: 'discard_logged',
    label: 'Discard',
    sub: 'Silent drop + log',
    placeholder: 'Ledger reason (never bounces to sender)',
    tone: 'border-outline-variant bg-surface-container-high text-on-surface-variant',
    icon: Ban,
  },
  {
    value: 'tag_subject',
    label: 'Tag Subject',
    sub: 'Prepend prefix',
    placeholder: 'Prefix (e.g. [EXTERNAL] )',
    tone: 'border-indigo-400/40 bg-indigo-500/10 text-indigo-300',
    icon: Tag,
  },
  {
    value: 'add_header',
    label: 'Add Header',
    sub: 'Inject MIME header',
    placeholder: 'Header value (e.g. verified)',
    tone: 'border-violet-400/40 bg-violet-500/10 text-violet-300',
    icon: Code2,
  },
] as const

export function actionLabel(type?: string): string {
  const norm = type === 'forward' ? 'redirect' : type
  return ACTION_OPTIONS.find((a) => a.value === norm)?.label ?? type ?? 'Allow'
}

export function actionTone(type?: string): 'success' | 'danger' | 'warn' | 'info' | 'neutral' {
  switch (type) {
    case 'allow':
      return 'success'
    case 'block_logged':
    case 'discard_logged':
      return 'danger'
    case 'quarantine':
      return 'warn'
    default:
      return 'info'
  }
}

export function formatActionDetail(act?: components['schemas']['Action']): string {
  if (!act) return ''
  const norm = act.type === 'forward' ? 'redirect' : act.type
  const val = (act.value ?? '').trim()
  const hdr = (act.header_name ?? '').trim()
  if (norm === 'redirect' && val) return `→ ${val}`
  if (norm === 'add_header') {
    if (hdr && val) return `${hdr}: ${val}`
    if (hdr || val) return hdr || val
  }
  if (val) return `"${val}"`
  return ''
}

export function formatRuleConditionsRaw(r: RuleDTO): string {
  return (r.conditions ?? [])
    .map((c) => {
      if (c.field === 'all_messages') return 'All Messages'
      const val = c.field === 'size_bytes' ? `${Math.round(Number(c.value) / 1024)} KB` : c.value
      return `${c.field}${c.header_name ? `(${c.header_name})` : ''} ${c.operator} "${val}"`
    })
    .join(r.match_mode === 'any' ? '  OR  ' : '  AND  ')
}

export function VisualRuleList({
  rules,
  onReorder,
  onToggleActive,
  onDuplicate,
  onEdit,
  onDelete,
  disabled = false,
  reordering = false,
  emptyLabel,
  emptyAddLabel,
  onEmptyAdd,
}: {
  rules: RuleDTO[]
  onReorder: (ids: string[]) => void
  onToggleActive: (r: RuleDTO) => void
  onDuplicate: (r: RuleDTO) => void
  onEdit: (r: RuleDTO) => void
  onDelete: (r: RuleDTO) => void
  disabled?: boolean
  reordering?: boolean
  emptyLabel: string
  emptyAddLabel?: string
  onEmptyAdd?: () => void
}) {
  const move = (idx: number, delta: -1 | 1) => {
    if (reordering) return
    const next = [...rules]
    const target = idx + delta
    if (target < 0 || target >= next.length) return
    ;[next[idx], next[target]] = [next[target], next[idx]]
    onReorder(next.map((r) => r.id))
  }

  if (rules.length === 0) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs text-on-surface-variant">
        <span>{emptyLabel}</span>
        {onEmptyAdd && emptyAddLabel && !disabled && (
          <button
            type="button"
            onClick={onEmptyAdd}
            className="inline-flex items-center gap-1 font-medium text-primary hover:underline"
          >
            <Plus className="h-3 w-3" /> {emptyAddLabel}
          </button>
        )}
      </div>
    )
  }

  return (
    <div className="divide-y divide-outline-variant">
      {rules.map((r, idx) => {
        const primaryAction = r.actions?.[0]
        const actionDetail = formatActionDetail(primaryAction)
        return (
          <div
            key={r.id}
            className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 transition hover:bg-surface-container/30 ${
              !r.is_active ? 'opacity-55' : ''
            }`}
          >
            <div className="flex min-w-0 flex-1 items-start gap-3">
              <span className="mt-0.5 flex h-6 w-7 shrink-0 items-center justify-center rounded border border-outline-variant bg-surface-container font-mono text-[11px] font-semibold text-primary">
                #{idx + 1}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[13px] font-semibold text-on-surface">{r.name}</span>
                  <Badge tone={actionTone(primaryAction?.type)}>{actionLabel(primaryAction?.type)}</Badge>
                  {actionDetail && (
                    <span className="max-w-md truncate font-mono text-[11.5px] text-on-surface" title={actionDetail}>
                      {actionDetail}
                    </span>
                  )}
                  {!r.is_active && <Badge tone="neutral">Paused</Badge>}
                  {(r.conditions?.length ?? 0) > 1 && (
                    <Badge tone="neutral">{r.match_mode === 'any' ? 'ANY (OR)' : 'ALL (AND)'}</Badge>
                  )}
                </div>
                <p className="mt-1 break-words font-mono text-[11px] text-on-surface-variant [overflow-wrap:anywhere]">
                  {formatRuleConditionsRaw(r)}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-0.5">
              <Button
                variant="ghost"
                size="sm"
                disabled={disabled || reordering || idx === 0}
                onClick={() => move(idx, -1)}
                title="Move up"
              >
                <ArrowUp className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={disabled || reordering || idx === rules.length - 1}
                onClick={() => move(idx, 1)}
                title="Move down"
              >
                <ArrowDown className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={disabled}
                onClick={() => onToggleActive(r)}
                title={r.is_active ? 'Pause rule' : 'Enable rule'}
              >
                {r.is_active ? <Pause className="h-3.5 w-3.5 text-warning" /> : <Play className="h-3.5 w-3.5 text-success" />}
              </Button>
              <Button variant="ghost" size="sm" disabled={disabled} onClick={() => onDuplicate(r)} title="Duplicate rule">
                <Copy className="h-3.5 w-3.5 text-on-surface-variant" />
              </Button>
              <Button variant="ghost" size="sm" disabled={disabled} onClick={() => onEdit(r)} title="Edit rule">
                <Pencil className="h-3.5 w-3.5 text-primary" />
              </Button>
              <Button variant="ghost" size="sm" disabled={disabled} onClick={() => onDelete(r)} title="Delete rule">
                <Trash2 className="h-4 w-4 text-on-error-container" />
              </Button>
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function DualDirectionRuleSections({
  rules,
  isLoading,
  disabled = false,
  reordering = false,
  onAdd,
  onReorder,
  onToggleActive,
  onDuplicate,
  onEdit,
  onDelete,
}: {
  rules: RuleDTO[]
  isLoading: boolean
  disabled?: boolean
  reordering?: boolean
  onAdd: (direction: Direction) => void
  onReorder: (ids: string[]) => void
  onToggleActive: (r: RuleDTO) => void
  onDuplicate: (r: RuleDTO) => void
  onEdit: (r: RuleDTO) => void
  onDelete: (r: RuleDTO) => void
}) {
  if (isLoading) {
    return (
      <div className="p-4">
        <SkeletonRows count={3} />
      </div>
    )
  }

  const inbound = rules.filter((r) => r.direction === 'inbound')
  const outbound = rules.filter((r) => r.direction === 'outbound')

  const sections: Array<{
    dir: Direction
    title: string
    hint: string
    items: RuleDTO[]
    emptyLabel: string
    addLabel: string
  }> = [
    {
      dir: 'inbound',
      title: 'Incoming Rules',
      hint: 'Mail arriving before inbox delivery',
      items: inbound,
      emptyLabel: 'No incoming rules yet — mail continues to the next step',
      addLabel: 'Add Incoming Rule',
    },
    {
      dir: 'outbound',
      title: 'Outgoing Rules',
      hint: 'Mail sent before external relay or MX delivery',
      items: outbound,
      emptyLabel: 'No outgoing rules yet — mail continues to the next step',
      addLabel: 'Add Outgoing Rule',
    },
  ]

  return (
    <div className="divide-y divide-outline-variant">
      {sections.map((sec) => (
        <div key={sec.dir}>
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-outline-variant/60 bg-surface-container/50 px-4 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-on-surface">
                {sec.title} ({sec.items.length})
              </span>
              <span className="text-[11px] text-on-surface-variant">{sec.hint}</span>
            </div>
            <Button
              size="sm"
              variant="secondary"
              disabled={disabled}
              onClick={() => onAdd(sec.dir)}
            >
              <Plus className="h-3.5 w-3.5" /> Add {sec.dir === 'inbound' ? 'Incoming' : 'Outgoing'}
            </Button>
          </div>
          <VisualRuleList
            rules={sec.items}
            disabled={disabled}
            reordering={reordering}
            emptyLabel={sec.emptyLabel}
            emptyAddLabel={sec.addLabel}
            onEmptyAdd={() => onAdd(sec.dir)}
            onReorder={onReorder}
            onToggleActive={onToggleActive}
            onDuplicate={onDuplicate}
            onEdit={onEdit}
            onDelete={onDelete}
          />
        </div>
      ))}
    </div>
  )
}

export function ExpandablePolicyRulesRow({
  policy,
  index,
  disabled,
  canMoveUp,
  canMoveDown,
  isBusy,
  onMove,
  onDetach,
  onOpenPolicy,
}: {
  policy: PolicyDTO
  index: number
  disabled: boolean
  canMoveUp: boolean
  canMoveDown: boolean
  isBusy: boolean
  onMove: (delta: -1 | 1) => void
  onDetach: () => void
  onOpenPolicy: () => void
}) {
  const [expanded, setExpanded] = useState(false)

  const rulesQ = useQuery({
    queryKey: ['mail-policy-rules-all', policy.id],
    enabled: expanded,
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/rules', {
          params: { query: { policy_id: policy.id } },
        }),
      ),
  })

  const previewRules = rulesQ.data?.items ?? []

  return (
    <div>
      <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
        >
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-on-surface-variant" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-on-surface-variant" />
          )}
          <span className="font-mono text-xs font-semibold text-primary">#{index + 1}</span>
          <span className="truncate text-xs font-semibold text-on-surface">{policy.name}</span>
          <Badge tone="info">
            {policy.rule_count} {policy.rule_count === 1 ? 'rule' : 'rules'}
          </Badge>
        </button>

        <div className="flex shrink-0 items-center gap-0.5">
          <Button variant="ghost" size="sm" disabled={disabled || isBusy || !canMoveUp} onClick={() => onMove(-1)} title="Move up">
            <ArrowUp className="h-3.5 w-3.5" />
          </Button>
          <Button variant="ghost" size="sm" disabled={disabled || isBusy || !canMoveDown} onClick={() => onMove(1)} title="Move down">
            <ArrowDown className="h-3.5 w-3.5" />
          </Button>
          <Button variant="ghost" size="sm" disabled={disabled || isBusy} onClick={onDetach} title="Detach policy">
            <Trash2 className="h-4 w-4 text-on-error-container" />
          </Button>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-outline-variant/60 bg-surface-container/40 px-4 py-2.5">
          {policy.description && (
            <p className="mb-2 text-[11px] text-on-surface-variant">{policy.description}</p>
          )}
          {rulesQ.isLoading ? (
            <p className="text-[11px] text-on-surface-variant">Loading policy rules...</p>
          ) : previewRules.length === 0 ? (
            <p className="text-[11px] text-on-surface-variant">No rules inside this policy yet.</p>
          ) : (
            <div className="space-y-1.5">
              {previewRules.map((pr) => {
                const act = pr.actions?.[0]
                const detail = formatActionDetail(act)
                return (
                  <div
                    key={pr.id}
                    className={`flex flex-wrap items-center justify-between gap-2 text-[11px] ${!pr.is_active ? 'opacity-55' : ''}`}
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] uppercase text-on-surface-variant">
                        {pr.direction === 'outbound' ? 'out' : 'in'}
                      </span>
                      <span className="font-medium text-on-surface">{pr.name}</span>
                      {!pr.is_active && <Badge tone="neutral">Paused</Badge>}
                      <span className="truncate font-mono text-on-surface-variant">{formatRuleConditionsRaw(pr)}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Badge tone={actionTone(act?.type)}>{actionLabel(act?.type)}</Badge>
                      {detail && <span className="font-mono text-on-surface">{detail}</span>}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
          <div className="mt-2 border-t border-outline-variant/50 pt-1.5 text-right">
            <button type="button" onClick={onOpenPolicy} className="text-[11px] font-medium text-primary hover:underline">
              Edit {policy.name} in Policies →
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export function DuplicatePolicyModal({
  source,
  onClose,
  onDuplicated,
}: {
  source: PolicyDTO | null
  onClose: () => void
  onDuplicated: (newPolicyID: string) => void
}) {
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!source) return
    setName(`${source.name} (Copy)`)
    setDesc(source.description || '')
    setErr('')
  }, [source])

  const dupMut = useMutation({
    mutationFn: async () => {
      if (!source) throw new Error('No source policy selected')
      const created = await unwrap(
        await api.POST('/api/v1/mail/policies', {
          body: { name: name.trim(), description: desc.trim() || undefined },
        }),
      )
      const rulesRes = await unwrap(
        await api.GET('/api/v1/mail/rules', {
          params: { query: { policy_id: source.id } },
        }),
      )
      for (const r of rulesRes.items ?? []) {
        await unwrap(
          await api.POST('/api/v1/mail/rules', {
            body: {
              policy_id: created.id,
              direction: r.direction === 'outbound' ? 'outbound' : 'inbound',
              name: r.name,
              priority: r.priority,
              match_mode: r.match_mode === 'any' ? 'any' : 'all',
              conditions: r.conditions ?? [],
              actions: r.actions ?? [],
              is_active: r.is_active,
            },
          }),
        )
      }
      return created
    },
    onSuccess: (created) => {
      setErr('')
      onDuplicated(created.id)
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  return (
    <Modal open={Boolean(source)} onClose={onClose} title={`Duplicate Policy: ${source?.name ?? ''}`} maxWidth="max-w-md">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          dupMut.mutate()
        }}
        className="space-y-4"
      >
        <p className="text-xs text-on-surface-variant">
          Copies all incoming and outgoing rules from <strong>{source?.name}</strong> into a brand new policy template.
        </p>
        <Input
          label="New Policy Name"
          required
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="e.g. Kotak Bank Only"
        />
        <Input
          label="Description (optional)"
          value={desc}
          onChange={(e) => setDesc(e.target.value)}
          placeholder="Policy description"
        />
        {err && <AlertBanner tone="danger">{err}</AlertBanner>}
        <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
          <Button type="button" variant="secondary" size="sm" onClick={onClose} disabled={dupMut.isPending}>
            Cancel
          </Button>
          <Button type="submit" size="sm" disabled={dupMut.isPending || !name.trim()}>
            <Copy className="h-3.5 w-3.5" /> {dupMut.isPending ? 'Cloning Rules...' : 'Duplicate Policy'}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

export function DuplicateRuleModal({
  rule,
  defaultTarget,
  policies,
  mailboxes,
  onClose,
  onDuplicated,
}: {
  rule: RuleDTO | null
  defaultTarget: { kind: 'policy' | 'mailbox'; id: string } | null
  policies: PolicyDTO[]
  mailboxes: MailboxDTO[]
  onClose: () => void
  onDuplicated: (target: { kind: 'policy' | 'mailbox'; id: string }) => void
}) {
  const [name, setName] = useState('')
  const [direction, setDirection] = useState<Direction>('inbound')
  const [destValue, setDestValue] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!rule || !defaultTarget) return
    setName(`${rule.name} (Copy)`)
    setDirection(rule.direction === 'outbound' ? 'outbound' : 'inbound')
    setDestValue(`${defaultTarget.kind}:${defaultTarget.id}`)
    setErr('')
  }, [rule, defaultTarget])

  const dupMut = useMutation({
    mutationFn: async () => {
      if (!rule) throw new Error('No source rule selected')
      const [kind, id] = destValue.split(':') as ['policy' | 'mailbox', string]
      if (!id) throw new Error('Select a destination policy or mailbox')
      await unwrap(
        await api.POST('/api/v1/mail/rules', {
          body: {
            policy_id: kind === 'policy' ? id : undefined,
            mailbox_id: kind === 'mailbox' ? id : undefined,
            direction,
            name: name.trim(),
            priority: 100,
            match_mode: rule.match_mode === 'any' ? 'any' : 'all',
            conditions: rule.conditions ?? [],
            actions: rule.actions ?? [],
            is_active: rule.is_active,
          },
        }),
      )
      return { kind, id }
    },
    onSuccess: (target) => {
      setErr('')
      onDuplicated(target)
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  return (
    <Modal open={Boolean(rule)} onClose={onClose} title={`Duplicate Rule: ${rule?.name ?? ''}`} maxWidth="max-w-md">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          dupMut.mutate()
        }}
        className="space-y-4"
      >
        <Input
          label="New Rule Name"
          required
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <div className="grid gap-3 sm:grid-cols-12">
          <div className="sm:col-span-8">
            <Select label="Copy Into" value={destValue} onChange={(e) => setDestValue(e.target.value)}>
              {policies.length > 0 && (
                <optgroup label="Policy Templates">
                  {policies.map((p) => (
                    <option key={p.id} value={`policy:${p.id}`}>
                      Policy: {p.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {mailboxes.length > 0 && (
                <optgroup label="Mailbox Custom Rules">
                  {mailboxes.map((m) => (
                    <option key={m.id} value={`mailbox:${m.id}`}>
                      Mailbox: {m.email}
                    </option>
                  ))}
                </optgroup>
              )}
            </Select>
          </div>
          <div className="sm:col-span-4">
            <Select label="Direction" value={direction} onChange={(e) => setDirection(e.target.value as Direction)}>
              <option value="inbound">Incoming</option>
              <option value="outbound">Outgoing</option>
            </Select>
          </div>
        </div>
        {err && <AlertBanner tone="danger">{err}</AlertBanner>}
        <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
          <Button type="button" variant="secondary" size="sm" onClick={onClose} disabled={dupMut.isPending}>
            Cancel
          </Button>
          <Button type="submit" size="sm" disabled={dupMut.isPending || !name.trim() || !destValue}>
            <Copy className="h-3.5 w-3.5" /> {dupMut.isPending ? 'Copying...' : 'Copy Rule'}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
