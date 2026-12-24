import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  Copy,
  FlaskConical,
  Globe,
  Mail,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
  XCircle,
} from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { ForwardTargetsInput, validateForwardTargets } from '@/components/ForwardTargetsInput'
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
  PageTabs,
  Select,
} from '@/components/ui'
import {
  ACTION_OPTIONS,
  actionLabel,
  actionTone,
  type Direction,
  DualDirectionRuleSections,
  DuplicatePolicyModal,
  DuplicateRuleModal,
  ExpandablePolicyRulesRow,
  type MailboxDTO,
  type PolicyDTO,
  type RuleDTO,
} from './components/RuleSections'

type SubTab = 'policies' | 'accounts'
type Condition = components['schemas']['Condition']

const FIELD_OPTIONS = [
  { value: 'sender', label: 'From' },
  { value: 'sender_domain', label: 'From Domain' },
  { value: 'recipient', label: 'To' },
  { value: 'recipient_domain', label: 'To Domain' },
  { value: 'subject', label: 'Subject' },
  { value: 'reply_to', label: 'Reply-To' },
  { value: 'header', label: 'Any Header' },
  { value: 'body', label: 'Body' },
  { value: 'attachment_ext', label: 'Attachment Type' },
  { value: 'client_ip', label: 'Client IP' },
  { value: 'size_bytes', label: 'Message Size (KB)' },
  { value: 'spam_score', label: 'Spam Score' },
  { value: 'all_messages', label: 'All Messages' },
] as const

const IP_OPERATORS = [
  { value: 'cidr', label: 'in IP/CIDR' },
  { value: 'not_cidr', label: 'not in IP/CIDR' },
] as const

const TEXT_OPERATORS = [
  { value: 'equals', label: 'equals' },
  { value: 'not_equals', label: 'does not equal' },
  { value: 'contains', label: 'contains' },
  { value: 'not_contains', label: 'does not contain' },
  { value: 'begins_with', label: 'starts with' },
  { value: 'not_begins_with', label: 'does not start with' },
  { value: 'ends_with', label: 'ends with' },
  { value: 'not_ends_with', label: 'does not end with' },
  { value: 'regex', label: 'matches regex' },
  { value: 'not_regex', label: 'does not match regex' },
] as const

const NUM_OPERATORS = [
  { value: 'gt', label: 'is greater than' },
  { value: 'lt', label: 'is less than' },
] as const

const FIELD_HINTS: Record<string, string> = {
  sender: 'Full email address (e.g. billing@partner.example)',
  sender_domain: 'Domain after @ — comma splits multiple domains',
  recipient: 'Full To or CC recipient address',
  recipient_domain: 'Domain in To/CC — ideal for restricting outgoing recipients',
  subject: 'Matches text inside email subject line',
  reply_to: 'Address set in the Reply-To header',
  header: 'Checks a custom MIME header name & value',
  body: 'Scans plain-text / HTML message body text',
  attachment_ext: 'File extensions without dot (e.g. zip, exe, js)',
  client_ip: 'IPv4/IPv6 CIDR range of sending relay',
  size_bytes: 'Total message size threshold in KB',
  spam_score: 'Built-in spam score (higher = riskier)',
  all_messages: 'Applies to every message reaching this rule',
}

const RULE_PRESETS: Record<
  Direction,
  Array<{
    label: string
    name: string
    matchMode: 'all' | 'any'
    conditions: Condition[]
    actionType: string
    actionValue: string
  }>
> = {
  inbound: [
    {
      label: 'Allow Approved Domains',
      name: 'Allow Approved Senders',
      matchMode: 'any',
      conditions: [{ field: 'sender_domain', operator: 'contains', value: 'trusted.example, partner.example' }],
      actionType: 'allow',
      actionValue: 'Approved sender domain',
    },
    {
      label: 'Quarantine Risky Files',
      name: 'Quarantine Executables & Archives',
      matchMode: 'any',
      conditions: [{ field: 'attachment_ext', operator: 'equals', value: 'exe, js, vbs, bat, scr' }],
      actionType: 'quarantine',
      actionValue: 'Blocked executable attachment',
    },
    {
      label: 'Forward Team Copy',
      name: 'Copy Mail to Archive',
      matchMode: 'all',
      conditions: [{ field: 'all_messages', operator: 'equals', value: '*' }],
      actionType: 'redirect',
      actionValue: '',
    },
  ],
  outbound: [
    {
      label: 'Restrict Recipient Domains',
      name: 'Restrict Outgoing Destinations',
      matchMode: 'all',
      conditions: [{ field: 'recipient_domain', operator: 'not_contains', value: 'trusted.example, partner.example' }],
      actionType: 'block_logged',
      actionValue: 'Message rejected by outbound policy [POL-OUT]',
    },
    {
      label: 'Allow Specific Recipients',
      name: 'Allow Partner Outbound',
      matchMode: 'all',
      conditions: [{ field: 'recipient_domain', operator: 'contains', value: 'partner.example' }],
      actionType: 'allow',
      actionValue: 'Authorized recipient domain',
    },
    {
      label: 'Prefix Subject Line',
      name: 'Tag Outbound Notice',
      matchMode: 'all',
      conditions: [{ field: 'subject', operator: 'not_contains', value: '[CONFIDENTIAL]' }],
      actionType: 'tag_subject',
      actionValue: '[CONFIDENTIAL] ',
    },
  ],
}

function splitCommaTokens(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function fieldLabelFor(val: string): string {
  return FIELD_OPTIONS.find((f) => f.value === val)?.label ?? val
}

function opLabelFor(val: string): string {
  return [...TEXT_OPERATORS, ...IP_OPERATORS, ...NUM_OPERATORS].find((o) => o.value === val)?.label ?? val
}

export function RulesStudioView() {
  const [subTab, setSubTab] = useViewSubTab<SubTab>('rules', 'policies')
  const [selectedPolicyID, setSelectedPolicyID] = useState<string | null>(null)
  const [selectedMailboxID, setSelectedMailboxID] = useState<string | null>(null)

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Email Filters & Policies"
        subtitle="Rules run top-to-bottom. Attached Policies execute first, followed by Custom Account Rules."
        tabs={
          <PageTabs<SubTab>
            value={subTab}
            onChange={setSubTab}
            tabs={[
              { id: 'policies', label: 'Policies (Templates)' },
              { id: 'accounts', label: 'Account Rules & Simulator' },
            ]}
          />
        }
      />

      {subTab === 'policies' ? (
        <PoliciesTab
          selectedID={selectedPolicyID}
          onSelectID={setSelectedPolicyID}
          onOpenMailbox={(mbID) => {
            if (mbID) setSelectedMailboxID(mbID)
            setSubTab('accounts')
          }}
        />
      ) : (
        <AccountFiltersTab
          selectedMailboxID={selectedMailboxID}
          onSelectMailboxID={setSelectedMailboxID}
          onOpenPolicy={(polID) => {
            setSelectedPolicyID(polID)
            setSubTab('policies')
          }}
        />
      )}
    </div>
  )
}

function RuleBuilderDrawer({
  open,
  onClose,
  target,
  direction,
  editingRule,
  selfEmail,
  onSaved,
}: {
  open: boolean
  onClose: () => void
  target: { policy_id?: string; mailbox_id?: string }
  direction: Direction
  editingRule: RuleDTO | null
  selfEmail?: string
  onSaved: () => void
}) {
  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isAdmin = ['owner', 'admin'].includes((authQ.data?.role ?? '').toLowerCase())

  const spamQ = useQuery({
    queryKey: ['admin-spam'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/spam')),
  })
  const spamEnabled = Boolean(spamQ.data?.enabled)

  const [name, setName] = useState('')
  const [matchMode, setMatchMode] = useState<'all' | 'any'>('all')
  const [conditions, setConditions] = useState<Condition[]>([{ field: 'sender_domain', operator: 'equals', value: '' }])
  const [actionType, setActionType] = useState('allow')
  const [actionHeader, setActionHeader] = useState('')
  const [actionValue, setActionValue] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!open) return
    if (editingRule) {
      setName(editingRule.name)
      setMatchMode(editingRule.match_mode === 'any' ? 'any' : 'all')
      setConditions(
        (editingRule.conditions ?? []).length > 0
          ? (editingRule.conditions ?? []).map((c) => {
              const normField = c.field === 'to_addr' ? 'recipient' : c.field
              return normField === 'size_bytes'
                ? { ...c, field: normField, value: String(Math.round(Number(c.value) / 1024)) }
                : { ...c, field: normField }
            })
          : [{ field: 'sender_domain', operator: 'equals', value: '' }],
      )
      const act = editingRule.actions?.[0]
      setActionType(act?.type === 'forward' ? 'redirect' : (act?.type ?? 'allow'))
      setActionHeader(act?.header_name ?? '')
      setActionValue(act?.value ?? '')
      setErr('')
    } else {
      setName('')
      setMatchMode('all')
      setConditions([
        {
          field: direction === 'outbound' ? 'recipient_domain' : 'sender_domain',
          operator: direction === 'outbound' ? 'not_contains' : 'equals',
          value: '',
        },
      ])
      setActionType('allow')
      setActionHeader('')
      setActionValue('')
      setErr('')
    }
  }, [open, editingRule, direction])

  const saveMut = useMutation({
    mutationFn: async () => {
      const normalizedConds = conditions.map((c) => {
        if (c.field === 'all_messages') {
          return { field: 'all_messages', operator: 'equals', value: '*' }
        }
        if (c.field === 'size_bytes') {
          const kb = Number(c.value)
          return { ...c, value: String(Number.isFinite(kb) ? Math.round(kb * 1024) : 0) }
        }
        return c
      })
      let finalActionValue = actionValue
      if (actionType === 'redirect') {
        const check = validateForwardTargets(actionValue, selfEmail)
        if (check.error) {
          throw new Error(check.error)
        }
        if (check.emails.length === 0) {
          throw new Error('Add at least one destination email address.')
        }
        finalActionValue = check.emails.join(', ')
      }
      const actionsPayload = [
        {
          type: actionType,
          header_name: actionType === 'add_header' ? actionHeader : undefined,
          value: finalActionValue || undefined,
        },
      ]
      if (editingRule) {
        return unwrap(
          await api.PUT('/api/v1/mail/rules/{id}', {
            params: { path: { id: editingRule.id } },
            body: {
              name,
              priority: editingRule.priority,
              match_mode: matchMode,
              conditions: normalizedConds,
              actions: actionsPayload,
              is_active: editingRule.is_active,
            },
          }),
        )
      }
      return unwrap(
        await api.POST('/api/v1/mail/rules', {
          body: {
            ...target,
            direction,
            name,
            priority: 100,
            match_mode: matchMode,
            conditions: normalizedConds,
            actions: actionsPayload,
            is_active: true,
          },
        }),
      )
    },
    onSuccess: () => {
      setErr('')
      onSaved()
      onClose()
    },
    onError: (e) => setErr((e as Error).message),
  })

  const updateCond = (idx: number, patch: Partial<Condition>) => {
    setConditions((prev) =>
      prev.map((c, i) => {
        if (i !== idx) return c
        const next = { ...c, ...patch }
        if (patch.field) {
          if (patch.field === 'size_bytes' || patch.field === 'spam_score') {
            next.operator = 'gt'
          } else if (patch.field === 'client_ip') {
            next.operator = 'cidr'
          } else if (patch.field === 'all_messages') {
            next.operator = 'equals'
            next.value = '*'
          } else if (
            next.operator === 'gt' ||
            next.operator === 'lt' ||
            next.operator === 'cidr' ||
            next.operator === 'not_cidr'
          ) {
            next.operator = 'equals'
          }
        }
        return next
      }),
    )
  }

  const actionMeta = ACTION_OPTIONS.find((a) => a.value === actionType) ?? ACTION_OPTIONS[0]
  const presets = RULE_PRESETS[direction]
  const isOutbound = direction === 'outbound'

  const applyPreset = (p: (typeof presets)[number]) => {
    setName(p.name)
    setMatchMode(p.matchMode)
    setConditions(p.conditions.map((c) => ({ ...c })))
    setActionType(p.actionType)
    setActionHeader('')
    setActionValue(p.actionValue)
    setErr('')
  }

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title={editingRule ? `Edit ${isOutbound ? 'Outgoing' : 'Incoming'} Rule` : `Create ${isOutbound ? 'Outgoing' : 'Incoming'} Filter Rule`}
      subtitle={
        isOutbound
          ? 'Runs on mail leaving your server before external delivery or relay.'
          : 'Runs on mail arriving at this server before inbox delivery.'
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault()
          saveMut.mutate()
        }}
        className="space-y-5"
      >
        {!editingRule && (
          <div className="rounded-lg border border-outline-variant/80 bg-surface-container-lowest p-3">
            <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-primary">
              <Sparkles className="h-3.5 w-3.5" />
              Quick Starters ({isOutbound ? 'Outgoing' : 'Incoming'})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {presets.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => applyPreset(p)}
                  className="rounded-md border border-outline-variant bg-surface-container-low px-2.5 py-1 text-[11.5px] font-medium text-on-surface transition-colors hover:border-primary/60 hover:bg-primary/10 hover:text-primary"
                >
                  + {p.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="rounded-lg border border-primary/25 bg-gradient-to-br from-surface-container-low to-surface-container-lowest px-3.5 py-3">
          <div className="mb-1.5 flex items-center justify-between text-[10.5px] font-semibold uppercase tracking-wider text-on-surface-variant">
            <span>Live Rule Logic</span>
            <span className="font-mono text-primary">{isOutbound ? 'OUTBOUND -> EGRESS' : 'INBOUND -> INBOX'}</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs leading-relaxed">
            <span className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[11px] font-bold text-on-surface">
              IF {matchMode === 'all' ? 'ALL' : 'ANY'}
            </span>
            {conditions.map((c, idx) => (
              <span key={idx} className="inline-flex flex-wrap items-center gap-1">
                {idx > 0 && (
                  <span className="font-mono text-[10.5px] font-bold text-primary">
                    {matchMode === 'all' ? 'AND' : 'OR'}
                  </span>
                )}
                <span className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-0.5 text-[11.5px] text-on-surface">
                  <strong className="text-primary">{fieldLabelFor(c.field)}</strong>{' '}
                  {c.field !== 'all_messages' && (
                    <>
                      <span className="text-on-surface-variant">{opLabelFor(c.operator)}</span>{' '}
                      <code className="font-mono text-sky-300">{c.value.trim() || '...'}</code>
                    </>
                  )}
                </span>
              </span>
            ))}
            <ArrowRight className="h-3.5 w-3.5 text-primary" />
            <span className={`rounded border px-2 py-0.5 text-[11.5px] font-semibold ${actionMeta.tone}`}>
              {actionMeta.label}
              {actionValue.trim() ? `: ${actionValue.trim().slice(0, 36)}${actionValue.trim().length > 36 ? '...' : ''}` : ''}
            </span>
          </div>
        </div>

        <Input
          label="Rule Name"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder={isOutbound ? 'e.g. Allow Only Partner Recipient Domains' : 'e.g. Allow Trusted Senders'}
        />

        <div className="space-y-2.5 rounded-lg border border-outline-variant bg-surface-container-lowest p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-outline-variant/60 pb-2.5">
            <div className="flex items-center gap-2">
              <span className="rounded bg-primary/15 px-2 py-0.5 font-mono text-[11px] font-bold text-primary">WHEN</span>
              <span className="text-xs font-semibold text-on-surface">Match Criteria</span>
            </div>

            <div className="flex items-center gap-2">
              <div
                className="inline-flex rounded-md border border-outline-variant bg-surface-container-low p-0.5 text-[11px]"
                role="group"
                aria-label="Match logic"
              >
                <button
                  type="button"
                  onClick={() => setMatchMode('all')}
                  className={`rounded px-2 py-0.5 font-semibold transition-colors ${
                    matchMode === 'all' ? 'bg-primary text-on-primary' : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  ALL (AND)
                </button>
                <button
                  type="button"
                  onClick={() => setMatchMode('any')}
                  className={`rounded px-2 py-0.5 font-semibold transition-colors ${
                    matchMode === 'any' ? 'bg-primary text-on-primary' : 'text-on-surface-variant hover:text-on-surface'
                  }`}
                >
                  ANY (OR)
                </button>
              </div>

              <button
                type="button"
                onClick={() =>
                  setConditions((prev) => [
                    ...prev,
                    { field: isOutbound ? 'recipient_domain' : 'subject', operator: 'contains', value: '' },
                  ])
                }
                className="inline-flex items-center gap-1 rounded-md border border-primary/40 bg-primary/10 px-2.5 py-1 text-[11.5px] font-semibold text-primary transition-colors hover:bg-primary/20"
              >
                <Plus className="h-3.5 w-3.5" /> Add Condition
              </button>
            </div>
          </div>

          <div className="space-y-1">
            {conditions.map((c, idx) => {
              const isNumeric = c.field === 'size_bytes' || c.field === 'spam_score'
              const isIP = c.field === 'client_ip'
              const isCatchAll = c.field === 'all_messages'
              const ops = isNumeric ? NUM_OPERATORS : isIP ? IP_OPERATORS : TEXT_OPERATORS
              const parsedTokens = !isCatchAll && !isNumeric ? splitCommaTokens(c.value) : []

              return (
                <div key={idx}>
                  {idx > 0 && (
                    <div className="flex items-center gap-2 py-1 pl-4">
                      <div className="h-4 w-px bg-outline-variant" />
                      <span className="rounded border border-primary/35 bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-bold text-primary">
                        {matchMode === 'all' ? 'AND' : 'OR'}
                      </span>
                    </div>
                  )}

                  <div className="rounded-lg border border-outline-variant bg-surface-container-low p-3">
                    <div className="grid gap-2.5 sm:grid-cols-12 sm:items-start">
                      <div className={isCatchAll ? (conditions.length > 1 ? 'sm:col-span-11' : 'sm:col-span-12') : 'sm:col-span-4'}>
                        <Select label="Field" value={c.field} onChange={(e) => updateCond(idx, { field: e.target.value })}>
                          {FIELD_OPTIONS.filter((f) => f.value !== 'spam_score' || spamEnabled || c.field === 'spam_score').map(
                            (f) => (
                              <option key={f.value} value={f.value}>
                                {f.label}
                              </option>
                            ),
                          )}
                        </Select>
                      </div>

                      {!isCatchAll && (
                        <div className="sm:col-span-3">
                          <Select label="Operator" value={c.operator} onChange={(e) => updateCond(idx, { operator: e.target.value })}>
                            {ops.map((o) => (
                              <option key={o.value} value={o.value}>
                                {o.label}
                              </option>
                            ))}
                          </Select>
                        </div>
                      )}

                      {!isCatchAll && (
                        <div className={conditions.length > 1 ? 'sm:col-span-4' : 'sm:col-span-5'}>
                          <div className="space-y-2">
                            {c.field === 'header' && (
                              <Input
                                label="Header Name"
                                placeholder="X-Mailer"
                                required
                                value={c.header_name ?? ''}
                                onChange={(e) => updateCond(idx, { header_name: e.target.value })}
                                className="font-mono"
                              />
                            )}
                            <Input
                              label="Value(s)"
                              placeholder={
                                isNumeric
                                  ? 'Number'
                                  : isIP
                                    ? '203.0.113.0/24, 198.51.100.5'
                                    : c.field.includes('domain')
                                      ? 'trusted.example, partner.example'
                                      : c.field === 'attachment_ext'
                                        ? 'zip, exe, js'
                                        : 'Enter value or comma list'
                              }
                              required
                              value={c.value}
                              onChange={(e) => updateCond(idx, { value: e.target.value })}
                              className="font-mono"
                            />
                          </div>
                        </div>
                      )}

                      {conditions.length > 1 && (
                        <div className="flex justify-end pt-6 sm:col-span-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            aria-label="Remove condition"
                            onClick={() => setConditions((prev) => prev.filter((_, i) => i !== idx))}
                          >
                            <Trash2 className="h-4 w-4 text-on-error-container" />
                          </Button>
                        </div>
                      )}
                    </div>

                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-on-surface-variant">
                      <span>{FIELD_HINTS[c.field] ?? ''}</span>
                      {parsedTokens.length > 1 && (
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="text-[10.5px] text-on-surface-variant">Matches any:</span>
                          {parsedTokens.map((tok, tIdx) => (
                            <span
                              key={`${tok}-${tIdx}`}
                              className="inline-flex items-center gap-1 rounded border border-outline-variant bg-surface-container-lowest px-1.5 py-0.5 font-mono text-[10.5px] text-on-surface"
                            >
                              {tok}
                              <button
                                type="button"
                                aria-label={`Remove ${tok}`}
                                onClick={() => {
                                  const nextTokens = parsedTokens.filter((_, k) => k !== tIdx)
                                  updateCond(idx, { value: nextTokens.join(', ') })
                                }}
                                className="text-on-surface-variant hover:text-rose-400"
                              >
                                <X className="h-2.5 w-2.5" />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        <div className="space-y-3 rounded-lg border border-outline-variant bg-surface-container-lowest p-3.5">
          <div className="flex items-center gap-2 border-b border-outline-variant/60 pb-2">
            <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-emerald-300">
              THEN
            </span>
            <span className="text-xs font-semibold text-on-surface">Action When Matched</span>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {ACTION_OPTIONS.map((opt) => {
              const Icon = opt.icon
              const selected = actionType === opt.value
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setActionType(opt.value)}
                  className={`flex flex-col items-start gap-1 rounded-lg border p-2.5 text-left transition-all ${
                    selected
                      ? `${opt.tone} ring-1 ring-primary/50 shadow-sm`
                      : 'border-outline-variant bg-surface-container-low text-on-surface-variant hover:border-outline hover:text-on-surface'
                  }`}
                >
                  <div className="flex w-full items-center justify-between">
                    <Icon className="h-3.5 w-3.5" />
                    {selected && <span className="h-1.5 w-1.5 rounded-full bg-primary" />}
                  </div>
                  <div className="text-[12px] font-bold text-on-surface">{opt.label}</div>
                  <div className="text-[10.5px] opacity-80">{opt.sub}</div>
                </button>
              )
            })}
          </div>

          {actionType === 'add_header' && (
            <Input
              label="Header Name"
              required
              value={actionHeader}
              onChange={(e) => setActionHeader(e.target.value)}
              placeholder="X-Policy-Verified"
              className="font-mono"
            />
          )}

          {actionType === 'redirect' ? (
            <ForwardTargetsInput
              label="Forward To Email(s)"
              required
              value={actionValue}
              onChange={setActionValue}
              selfEmail={selfEmail}
              placeholder="forward@example.com, team@example.com"
              helperText="Press Enter or comma (,) to add multiple recipients. Original email stays in this mailbox."
            />
          ) : (
            <div className="space-y-1.5">
              <Input
                label={actionType === 'block_logged' ? 'Bounce Notice Sent To Sender' : 'Action Details / Reason'}
                required={actionType === 'tag_subject' || actionType === 'add_header'}
                value={actionValue}
                onChange={(e) => setActionValue(e.target.value)}
                placeholder={actionMeta.placeholder}
              />
              {actionType === 'block_logged' && (
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-on-surface-variant">
                  <span>Keep bounces neutral (don&apos;t leak rule internals):</span>
                  <button
                    type="button"
                    onClick={() => setActionValue('Delivery blocked by mail policy [POL-01]')}
                    className="rounded border border-outline-variant bg-surface-container-low px-2 py-0.5 font-mono text-[10.5px] text-on-surface hover:border-primary/50"
                  >
                    Use Neutral Notice
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {err && <AlertBanner tone="danger">{err}</AlertBanner>}

        <div className="flex items-center justify-between gap-2 border-t border-outline-variant pt-4">
          <span className="text-[11px] text-on-surface-variant">
            Rules evaluate top-to-bottom until Allow, Fail, Quarantine, or Discard stops processing.
          </span>
          <div className="flex items-center gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={saveMut.isPending}>
              {saveMut.isPending ? 'Saving...' : editingRule ? 'Save Changes' : 'Add Rule'}
            </Button>
          </div>
        </div>
      </form>
    </Drawer>
  )
}

function PoliciesTab({
  selectedID,
  onSelectID,
  onOpenMailbox,
}: {
  selectedID: string | null
  onSelectID: (id: string | null) => void
  onOpenMailbox: (mailboxID?: string) => void
}) {
  const qc = useQueryClient()
  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const isReadOnly = (authQ.data?.role ?? '').toLowerCase() === 'readonly'

  const [policySearch, setPolicySearch] = useState('')
  const [createPolOpen, setCreatePolOpen] = useState(false)
  const [editingPolicy, setEditingPolicy] = useState<{ id: string; name: string; description: string } | null>(null)
  const [dupPolicySource, setDupPolicySource] = useState<PolicyDTO | null>(null)
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')

  const [drawerOpen, setDrawerOpen] = useState(false)
  const [drawerDir, setDrawerDir] = useState<Direction>('inbound')
  const [editingRule, setEditingRule] = useState<RuleDTO | null>(null)
  const [dupRuleTarget, setDupRuleTarget] = useState<RuleDTO | null>(null)
  const [delPolicy, setDelPolicy] = useState<{ id: string; name: string } | null>(null)
  const [delRule, setDelRule] = useState<RuleDTO | null>(null)
  const [err, setErr] = useState('')
  const [modalErr, setModalErr] = useState('')

  const policiesQ = useQuery({
    queryKey: ['mail-policies'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/policies')),
  })
  const mbsQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })

  const policies = policiesQ.data?.items ?? []
  const mailboxes = mbsQ.data?.items ?? []

  const filteredPolicies = useMemo(() => {
    const q = policySearch.trim().toLowerCase()
    if (!q) return policies
    return policies.filter((p) => p.name.toLowerCase().includes(q) || p.description?.toLowerCase().includes(q))
  }, [policies, policySearch])

  const activePolicy = policies.find((p) => p.id === selectedID) ?? filteredPolicies[0] ?? policies[0] ?? null

  const mbByEmail = useMemo(() => {
    const map = new Map<string, MailboxDTO>()
    for (const m of mailboxes) map.set(m.email.toLowerCase(), m)
    return map
  }, [mailboxes])

  const rulesQ = useQuery({
    queryKey: ['mail-policy-rules-all', activePolicy?.id],
    enabled: Boolean(activePolicy?.id),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/rules', {
          params: { query: { policy_id: activePolicy!.id } },
        }),
      ),
  })

  const savePolMut = useMutation({
    mutationFn: async () => {
      if (editingPolicy) {
        return unwrap(
          await api.PUT('/api/v1/mail/policies/{id}', {
            params: { path: { id: editingPolicy.id } },
            body: { name: name.trim(), description: desc || undefined },
          }),
        )
      }
      return unwrap(await api.POST('/api/v1/mail/policies', { body: { name: name.trim(), description: desc || undefined } }))
    },
    onSuccess: (saved) => {
      setEditingPolicy(null)
      setName('')
      setDesc('')
      setModalErr('')
      setCreatePolOpen(false)
      onSelectID(saved.id)
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const delPolMut = useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE('/api/v1/mail/policies/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      onSelectID(null)
      setDelPolicy(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const reorderMut = useMutation({
    mutationFn: async (ids: string[]) => unwrap(await api.POST('/api/v1/mail/rules/reorder', { body: { ids } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', activePolicy?.id] }),
    onError: (e) => setErr((e as Error).message),
  })

  const toggleRuleMut = useMutation({
    mutationFn: async (r: RuleDTO) =>
      unwrap(
        await api.PUT('/api/v1/mail/rules/{id}', {
          params: { path: { id: r.id } },
          body: {
            name: r.name,
            priority: r.priority,
            match_mode: (r.match_mode === 'any' ? 'any' : 'all') as 'all' | 'any',
            conditions: r.conditions,
            actions: r.actions,
            is_active: !r.is_active,
          },
        }),
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', activePolicy?.id] }),
    onError: (e) => setErr((e as Error).message),
  })

  const delRuleMut = useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE('/api/v1/mail/rules/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelRule(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', activePolicy?.id] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  return (
    <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
      <Card
        title={`Policies (${policies.length})`}
        className="lg:col-span-4"
        action={
          <Button
            size="sm"
            variant="secondary"
            disabled={isReadOnly}
            onClick={() => {
              setEditingPolicy(null)
              setName('')
              setDesc('')
              setModalErr('')
              setCreatePolOpen(true)
            }}
          >
            <Plus className="h-3.5 w-3.5" /> New
          </Button>
        }
        noPadding
      >
        {policies.length > 0 && (
          <div className="border-b border-outline-variant bg-surface-container px-3 py-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={policySearch}
                onChange={(e) => setPolicySearch(e.target.value)}
                placeholder="Filter policies..."
                aria-label="Filter policies"
                className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-2.5 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
          </div>
        )}

        {policiesQ.isLoading ? (
          <div className="p-4">
            <span className="text-xs text-on-surface-variant">Loading policies...</span>
          </div>
        ) : policies.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={ShieldAlert}
              title="No reusable policies yet"
              description="Create named rule templates like 'Trusted Senders Only' and assign them across multiple mailboxes."
              action={
                <Button size="sm" disabled={isReadOnly} onClick={() => setCreatePolOpen(true)}>
                  <Plus className="h-3.5 w-3.5" /> Create Policy
                </Button>
              }
            />
          </div>
        ) : filteredPolicies.length === 0 ? (
          <div className="p-5 text-center text-xs text-on-surface-variant">No matching policies</div>
        ) : (
          <div className="divide-y divide-outline-variant">
            {filteredPolicies.map((p) => {
              const isSel = activePolicy?.id === p.id
              return (
                <div
                  key={p.id}
                  onClick={() => {
                    onSelectID(p.id)
                    setEditingRule(null)
                  }}
                  className={`flex cursor-pointer items-center justify-between gap-2 border-l-2 px-4 py-3 transition ${
                    isSel ? 'border-l-primary bg-surface-container' : 'border-l-transparent hover:bg-surface-container/60'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-semibold text-on-surface">{p.name}</div>
                    <div className="mt-1 flex gap-1.5">
                      <Badge tone="info">
                        {p.rule_count} {p.rule_count === 1 ? 'rule' : 'rules'}
                      </Badge>
                      <Badge tone="neutral">
                        {p.mailbox_count} {p.mailbox_count === 1 ? 'account' : 'accounts'}
                      </Badge>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-0.5">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isReadOnly}
                      onClick={(e) => {
                        e.stopPropagation()
                        setDupPolicySource(p)
                      }}
                      title="Duplicate policy & rules"
                    >
                      <Copy className="h-3.5 w-3.5 text-on-surface-variant" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isReadOnly}
                      onClick={(e) => {
                        e.stopPropagation()
                        setModalErr('')
                        setEditingPolicy({ id: p.id, name: p.name, description: p.description || '' })
                        setName(p.name)
                        setDesc(p.description || '')
                        setCreatePolOpen(true)
                      }}
                      title="Edit policy"
                    >
                      <Pencil className="h-3.5 w-3.5 text-on-surface-variant" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={isReadOnly}
                      onClick={(e) => {
                        e.stopPropagation()
                        setModalErr('')
                        setDelPolicy({ id: p.id, name: p.name })
                      }}
                      title="Delete policy"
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

      <Card
        className="lg:col-span-8"
        title={activePolicy ? activePolicy.name : 'Policy Rules'}
        subtitle={activePolicy?.description || 'Ordered priority list — Incoming and Outgoing rules evaluated top-to-bottom'}
        noPadding
      >
        {err && (
          <div className="border-b border-outline-variant p-4">
            <AlertBanner tone="danger">{err}</AlertBanner>
          </div>
        )}
        {!activePolicy ? (
          <div className="p-5">
            <EmptyState
              icon={ShieldAlert}
              title="Select a policy"
              description="Choose or create a policy on the left to build ordered mail filter rules."
            />
          </div>
        ) : (
          <div>
            {/* Used By Accounts (Read-Only Links -> Account Rules Tab Owns Priority) */}
            <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-outline-variant bg-surface-container/30 px-4 py-2.5 text-xs">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <span className="font-medium text-on-surface-variant">Used by:</span>
                {(activePolicy.mailboxes ?? []).length === 0 ? (
                  <span className="text-on-surface-variant">Not assigned to any mailbox yet</span>
                ) : (
                  (activePolicy.mailboxes ?? []).map((email) => {
                    const matchedMb = mbByEmail.get(email.toLowerCase())
                    return (
                      <button
                        key={email}
                        type="button"
                        onClick={() => onOpenMailbox(matchedMb?.id)}
                        className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-0.5 font-mono text-[11px] text-on-surface transition hover:border-primary/60 hover:text-primary"
                        title="Open mailbox in Account Rules to inspect or reorder priority"
                      >
                        {email}
                      </button>
                    )
                  })
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  const firstEmail = activePolicy.mailboxes?.[0]
                  const firstMb = firstEmail ? mbByEmail.get(firstEmail.toLowerCase()) : undefined
                  onOpenMailbox(firstMb?.id)
                }}
                className="shrink-0 text-[11px] font-medium text-primary hover:underline"
              >
                {(activePolicy.mailboxes ?? []).length === 0 ? 'Assign in Account Rules →' : 'Manage Priority in Account Rules →'}
              </button>
            </div>

            <DualDirectionRuleSections
              rules={rulesQ.data?.items ?? []}
              isLoading={rulesQ.isLoading}
              disabled={isReadOnly}
              reordering={reorderMut.isPending}
              onAdd={(dir) => {
                setDrawerDir(dir)
                setEditingRule(null)
                setDrawerOpen(true)
              }}
              onReorder={(ids) => reorderMut.mutate(ids)}
              onToggleActive={(r) => toggleRuleMut.mutate(r)}
              onDuplicate={(r) => setDupRuleTarget(r)}
              onEdit={(r) => {
                setDrawerDir(r.direction === 'outbound' ? 'outbound' : 'inbound')
                setEditingRule(r)
                setDrawerOpen(true)
              }}
              onDelete={(r) => {
                setModalErr('')
                setDelRule(r)
              }}
            />
          </div>
        )}
      </Card>

      {activePolicy && (
        <RuleBuilderDrawer
          open={drawerOpen}
          onClose={() => {
            setDrawerOpen(false)
            setEditingRule(null)
          }}
          target={{ policy_id: activePolicy.id }}
          direction={drawerDir}
          editingRule={editingRule}
          onSaved={() => {
            void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', activePolicy.id] })
            void qc.invalidateQueries({ queryKey: ['mail-policies'] })
          }}
        />
      )}

      <DuplicatePolicyModal
        source={dupPolicySource}
        onClose={() => setDupPolicySource(null)}
        onDuplicated={(newID) => {
          onSelectID(newID)
          void qc.invalidateQueries({ queryKey: ['mail-policies'] })
        }}
      />

      <DuplicateRuleModal
        rule={dupRuleTarget}
        defaultTarget={activePolicy ? { kind: 'policy', id: activePolicy.id } : null}
        policies={policies}
        mailboxes={mailboxes}
        onClose={() => setDupRuleTarget(null)}
        onDuplicated={(target) => {
          if (target.kind === 'policy') {
            void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', target.id] })
            void qc.invalidateQueries({ queryKey: ['mail-policies'] })
          } else {
            void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', target.id] })
          }
        }}
      />

      <Modal
        open={createPolOpen}
        onClose={() => {
          setCreatePolOpen(false)
          setEditingPolicy(null)
        }}
        title={editingPolicy ? `Edit Filter Policy: ${editingPolicy.name}` : 'Create Filter Policy'}
        maxWidth="max-w-md"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            savePolMut.mutate()
          }}
          className="space-y-4"
        >
          <Input
            label="Policy Name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Trusted Senders Only"
          />
          <Input
            label="Description (optional)"
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            placeholder="Allow approved senders and block others"
          />
          {modalErr && <AlertBanner tone="danger">{modalErr}</AlertBanner>}
          <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => {
                setCreatePolOpen(false)
                setEditingPolicy(null)
              }}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={savePolMut.isPending}>
              {savePolMut.isPending ? 'Saving...' : editingPolicy ? 'Save Changes' : 'Create Policy'}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(delPolicy)}
        onClose={() => {
          setModalErr('')
          setDelPolicy(null)
        }}
        onConfirm={() => delPolicy && delPolMut.mutate(delPolicy.id)}
        title={`Delete Policy: ${delPolicy?.name ?? ''}?`}
        description="Detaches this policy from assigned mailboxes and permanently removes its template rules."
        confirmLabel="Delete Policy"
        isPending={delPolMut.isPending}
        error={modalErr}
      />

      <ConfirmDialog
        open={Boolean(delRule)}
        onClose={() => {
          setModalErr('')
          setDelRule(null)
        }}
        onConfirm={() => delRule && delRuleMut.mutate(delRule.id)}
        title={`Delete Rule: ${delRule?.name ?? ''}?`}
        description="Removes this rule from the evaluation sequence."
        confirmLabel="Delete Rule"
        isPending={delRuleMut.isPending}
        error={modalErr}
      />
    </div>
  )
}

function AccountFiltersTab({
  selectedMailboxID,
  onSelectMailboxID,
  onOpenPolicy,
}: {
  selectedMailboxID: string | null
  onSelectMailboxID: (id: string) => void
  onOpenPolicy: (policyID: string) => void
}) {
  const qc = useQueryClient()
  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const role = (authQ.data?.role ?? '').toLowerCase()
  const isAdmin = role === 'owner' || role === 'admin'
  const isReadOnly = role === 'readonly'

  const [mailboxSearch, setMailboxSearch] = useState('')
  const [selectedDomain, setSelectedDomain] = useState<string>('')
  const [pickingDomain, setPickingDomain] = useState(false)
  const [domainSearch, setDomainSearch] = useState('')
  const [attachPolicyID, setAttachPolicyID] = useState('')
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [customDir, setCustomDir] = useState<Direction>('inbound')
  const [editingRule, setEditingRule] = useState<RuleDTO | null>(null)
  const [dupRuleTarget, setDupRuleTarget] = useState<RuleDTO | null>(null)
  const [delRule, setDelRule] = useState<RuleDTO | null>(null)
  const [acctErr, setAcctErr] = useState('')
  const [modalErr, setModalErr] = useState('')

  // Full-Width Simulator state
  const [testDir, setTestDir] = useState<Direction>('inbound')
  const [simSender, setSimSender] = useState('sender@trusted.example')
  const [simRcpt, setSimRcpt] = useState('')
  const [simSubject, setSimSubject] = useState('Test email')
  const [simClientIP, setSimClientIP] = useState('')
  const [simSpamScore, setSimSpamScore] = useState('')

  const mbsQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })
  const allMbs = mbsQ.data?.items ?? []

  const policiesQ = useQuery({
    queryKey: ['mail-policies'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/policies')),
  })
  const allPolicies = policiesQ.data?.items ?? []

  const policyCountByEmail = useMemo(() => {
    const map = new Map<string, number>()
    for (const p of allPolicies) {
      for (const em of p.mailboxes ?? []) {
        const key = em.toLowerCase()
        map.set(key, (map.get(key) ?? 0) + 1)
      }
    }
    return map
  }, [allPolicies])

  const domainOptions = useMemo(() => {
    const counts = new Map<string, { count: number; withPolicies: number }>()
    for (const m of allMbs) {
      const dom = m.email.includes('@') ? m.email.split('@')[1].toLowerCase() : 'other'
      const cur = counts.get(dom) ?? { count: 0, withPolicies: 0 }
      cur.count++
      if ((policyCountByEmail.get(m.email.toLowerCase()) ?? 0) > 0) {
        cur.withPolicies++
      }
      counts.set(dom, cur)
    }
    return Array.from(counts.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([domain, stats]) => ({ domain, count: stats.count, withPolicies: stats.withPolicies }))
  }, [allMbs, policyCountByEmail])

  const selectedMbObj = useMemo(
    () => (selectedMailboxID ? allMbs.find((m) => m.id === selectedMailboxID) ?? null : null),
    [allMbs, selectedMailboxID],
  )

  useEffect(() => {
    if (!selectedMbObj) return
    const dom = selectedMbObj.email.includes('@') ? selectedMbObj.email.split('@')[1].toLowerCase() : 'other'
    setSelectedDomain(dom)
    setPickingDomain(false)
  }, [selectedMbObj])

  const activeDomain = useMemo(() => {
    if (selectedDomain && domainOptions.some((d) => d.domain === selectedDomain)) {
      return selectedDomain
    }
    if (selectedMbObj) {
      const dom = selectedMbObj.email.includes('@') ? selectedMbObj.email.split('@')[1].toLowerCase() : 'other'
      if (domainOptions.some((d) => d.domain === dom)) return dom
    }
    return domainOptions[0]?.domain ?? ''
  }, [selectedDomain, selectedMbObj, domainOptions])

  const activeDomainInfo = useMemo(
    () => domainOptions.find((d) => d.domain === activeDomain) ?? null,
    [domainOptions, activeDomain],
  )

  const filteredDomains = useMemo(() => {
    const q = domainSearch.trim().toLowerCase()
    if (!q) return domainOptions
    return domainOptions.filter((d) => d.domain.includes(q))
  }, [domainOptions, domainSearch])

  const domainMailboxes = useMemo(() => {
    return allMbs
      .filter((m) => (m.email.includes('@') ? m.email.split('@')[1].toLowerCase() : 'other') === activeDomain)
      .sort((a, b) => a.email.localeCompare(b.email))
  }, [allMbs, activeDomain])

  const isGlobalSearch = mailboxSearch.trim() !== ''

  const visibleMailboxes = useMemo(() => {
    const q = mailboxSearch.trim().toLowerCase()
    if (q) {
      return allMbs
        .filter((m) => m.email.toLowerCase().includes(q))
        .sort((a, b) => a.email.localeCompare(b.email))
    }
    return domainMailboxes
  }, [allMbs, domainMailboxes, mailboxSearch])

  const spamQ = useQuery({
    queryKey: ['admin-spam'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/spam')),
  })
  const spamEnabled = Boolean(spamQ.data?.enabled)

  const activeMB =
    domainMailboxes.find((m) => m.id === selectedMailboxID) ??
    (isGlobalSearch ? visibleMailboxes.find((m) => m.id === selectedMailboxID) : undefined) ??
    domainMailboxes[0] ??
    visibleMailboxes[0] ??
    allMbs[0] ??
    null

  const attachedQ = useQuery({
    queryKey: ['mail-mailbox-policies', activeMB?.id],
    enabled: Boolean(activeMB?.id),
    queryFn: async () =>
      unwrap(await api.GET('/api/v1/mail/mailboxes/{id}/policies', { params: { path: { id: activeMB!.id } } })),
  })
  const acctRulesQ = useQuery({
    queryKey: ['mail-account-rules-all', activeMB?.id],
    enabled: Boolean(activeMB?.id),
    queryFn: async () =>
      unwrap(
        await api.GET('/api/v1/mail/rules', {
          params: { query: { mailbox_id: activeMB!.id } },
        }),
      ),
  })

  const setPoliciesMut = useMutation({
    mutationFn: async (ids: string[]) =>
      unwrap(
        await api.PUT('/api/v1/mail/mailboxes/{id}/policies', {
          params: { path: { id: activeMB!.id } },
          body: { policy_ids: ids },
        }),
      ),
    onSuccess: () => {
      setAcctErr('')
      setAttachPolicyID('')
      void qc.invalidateQueries({ queryKey: ['mail-mailbox-policies', activeMB?.id] })
      void qc.invalidateQueries({ queryKey: ['mail-policies'] })
    },
    onError: (e) => setAcctErr((e as Error).message),
  })

  const reorderAcctMut = useMutation({
    mutationFn: async (ids: string[]) => unwrap(await api.POST('/api/v1/mail/rules/reorder', { body: { ids } })),
    onSuccess: () => {
      setAcctErr('')
      void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', activeMB?.id] })
    },
    onError: (e) => setAcctErr((e as Error).message),
  })

  const toggleAcctRuleMut = useMutation({
    mutationFn: async (r: RuleDTO) =>
      unwrap(
        await api.PUT('/api/v1/mail/rules/{id}', {
          params: { path: { id: r.id } },
          body: {
            name: r.name,
            priority: r.priority,
            match_mode: (r.match_mode === 'any' ? 'any' : 'all') as 'all' | 'any',
            conditions: r.conditions,
            actions: r.actions,
            is_active: !r.is_active,
          },
        }),
      ),
    onSuccess: () => {
      setAcctErr('')
      void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', activeMB?.id] })
    },
    onError: (e) => setAcctErr((e as Error).message),
  })

  const delRuleMut = useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE('/api/v1/mail/rules/{id}', { params: { path: { id } } })),
    onSuccess: () => {
      setDelRule(null)
      setModalErr('')
      void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', activeMB?.id] })
    },
    onError: (e) => setModalErr((e as Error).message),
  })

  const simMut = useMutation({
    mutationFn: async () => {
      const mbEmail = activeMB!.email
      const sender =
        simSender.trim() || (testDir === 'outbound' ? mbEmail : 'sender@trusted.example')
      const rcpt =
        simRcpt.trim() || (testDir === 'outbound' ? 'recipient@partner.example' : mbEmail)
      return unwrap(
        await api.POST('/api/v1/mail/rules/simulate', {
          body: {
            mailbox_email: mbEmail,
            direction: testDir,
            sender,
            recipients: [rcpt],
            subject: simSubject,
            client_ip: simClientIP.trim() || undefined,
            spam_score: simSpamScore.trim() ? Number(simSpamScore) : undefined,
          },
        }),
      )
    },
  })

  useEffect(() => {
    simMut.reset()
    setAttachPolicyID('')
    setAcctErr('')
    if (testDir === 'outbound' && activeMB) {
      setSimSender(activeMB.email)
      setSimRcpt('')
    } else if (testDir === 'inbound') {
      setSimSender('sender@trusted.example')
      setSimRcpt('')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeMB?.id])

  const switchTestDir = (dir: Direction) => {
    setTestDir(dir)
    simMut.reset()
    if (!activeMB) return
    if (dir === 'outbound') {
      if (!simSender.trim() || simSender === 'sender@trusted.example') {
        setSimSender(activeMB.email)
      }
      if (!simRcpt.trim() || simRcpt === activeMB.email) {
        setSimRcpt('recipient@partner.example')
      }
    } else {
      if (!simSender.trim() || simSender === activeMB.email) {
        setSimSender('sender@trusted.example')
      }
      if (simRcpt === 'recipient@partner.example') {
        setSimRcpt('')
      }
    }
  }

  const attached = attachedQ.data?.items ?? []
  const unassigned = allPolicies.filter((p) => !attached.some((a) => a.id === p.id))

  const movePolicy = (idx: number, delta: -1 | 1) => {
    if (setPoliciesMut.isPending) return
    const ids = attached.map((p) => p.id)
    const target = idx + delta
    if (target < 0 || target >= ids.length) return
    ;[ids[idx], ids[target]] = [ids[target], ids[idx]]
    setPoliciesMut.mutate(ids)
  }

  const switchToDomain = (dom: string) => {
    setSelectedDomain(dom)
    setPickingDomain(false)
    setDomainSearch('')
    setMailboxSearch('')
    setEditingRule(null)
    const inDom = allMbs
      .filter((m) => (m.email.includes('@') ? m.email.split('@')[1].toLowerCase() : 'other') === dom)
      .sort((a, b) => a.email.localeCompare(b.email))
    const preferred = inDom.find((m) => (policyCountByEmail.get(m.email.toLowerCase()) ?? 0) > 0) ?? inDom[0]
    if (preferred) onSelectMailboxID(preferred.id)
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[290px_minmax(0,1fr)] lg:items-start">
      {/* Left Rail — Strictly 1 Domain At A Time (Zero Multi-Domain Clutter) */}
      <aside className="flex flex-col overflow-hidden rounded border border-outline-variant bg-surface-container-low lg:sticky lg:top-6 lg:max-h-[calc(100vh-11rem)]">
        {pickingDomain ? (
          <>
            <div className="flex items-center justify-between gap-2 border-b border-outline-variant bg-surface-container px-3.5 py-2.5">
              <div className="text-xs font-semibold text-on-surface">
                Select Domain ({domainOptions.length})
              </div>
              <button
                type="button"
                onClick={() => {
                  setPickingDomain(false)
                  setDomainSearch('')
                }}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-on-surface-variant hover:text-on-surface"
              >
                <ChevronLeft className="h-3.5 w-3.5" /> Back
              </button>
            </div>
            <div className="border-b border-outline-variant bg-surface-container px-3 py-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  autoFocus
                  value={domainSearch}
                  onChange={(e) => setDomainSearch(e.target.value)}
                  placeholder="Filter domains..."
                  aria-label="Filter domains"
                  className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
                {domainSearch && (
                  <button
                    type="button"
                    onClick={() => setDomainSearch('')}
                    aria-label="Clear domain filter"
                    className="absolute top-2 right-2 text-on-surface-variant hover:text-on-surface"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
            <div className="flex-1 divide-y divide-outline-variant/60 overflow-y-auto">
              {filteredDomains.length === 0 ? (
                <div className="p-6 text-center text-xs text-on-surface-variant">No matching domains</div>
              ) : (
                filteredDomains.map((d) => {
                  const isCurrent = d.domain === activeDomain
                  return (
                    <button
                      key={d.domain}
                      type="button"
                      onClick={() => switchToDomain(d.domain)}
                      className={`flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left transition ${
                        isCurrent ? 'bg-primary/10 text-primary' : 'text-on-surface hover:bg-surface-container'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        {isCurrent ? (
                          <Check className="h-3.5 w-3.5 shrink-0 text-primary" />
                        ) : (
                          <Globe className="h-3.5 w-3.5 shrink-0 text-on-surface-variant" />
                        )}
                        <span className={`truncate font-mono text-xs ${isCurrent ? 'font-semibold' : 'font-medium'}`}>
                          {d.domain}
                        </span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1.5">
                        {d.withPolicies > 0 && (
                          <span className="rounded bg-primary/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary">
                            {d.withPolicies} filtered
                          </span>
                        )}
                        <span className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                          {d.count}
                        </span>
                      </span>
                    </button>
                  )
                })
              )}
            </div>
          </>
        ) : (
          <>
            {/* Selected Domain Switcher Header */}
            <div className="border-b border-outline-variant bg-surface-container px-3.5 py-3">
              {domainOptions.length > 1 ? (
                <button
                  type="button"
                  onClick={() => setPickingDomain(true)}
                  className="group flex w-full items-center justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest px-2.5 py-2 text-left transition hover:border-primary/60"
                  title="Switch client domain"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <Globe className="h-3.5 w-3.5 shrink-0 text-primary" />
                      <span className="truncate font-mono text-xs font-semibold text-on-surface">
                        {activeDomain || 'No domains'}
                      </span>
                    </div>
                    {activeDomainInfo && (
                      <div className="mt-0.5 font-mono text-[10px] text-on-surface-variant">
                        {activeDomainInfo.count} {activeDomainInfo.count === 1 ? 'account' : 'accounts'}
                        {activeDomainInfo.withPolicies > 0 && ` · ${activeDomainInfo.withPolicies} filtered`}
                      </div>
                    )}
                  </div>
                  <span className="inline-flex shrink-0 items-center gap-1 rounded bg-surface-container px-1.5 py-1 text-[11px] font-medium text-on-surface-variant transition group-hover:text-primary">
                    Switch <ChevronDown className="h-3 w-3" />
                  </span>
                </button>
              ) : (
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Globe className="h-3.5 w-3.5 shrink-0 text-primary" />
                    <span className="truncate font-mono text-xs font-semibold text-on-surface">
                      {activeDomain || 'Mailboxes'}
                    </span>
                  </div>
                  {activeDomainInfo && (
                    <span className="font-mono text-[10px] text-on-surface-variant">
                      {activeDomainInfo.count}
                    </span>
                  )}
                </div>
              )}

              <div className="relative mt-2.5">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  value={mailboxSearch}
                  onChange={(e) => setMailboxSearch(e.target.value)}
                  placeholder={domainOptions.length > 1 ? 'Find account across all domains...' : 'Filter accounts...'}
                  aria-label="Find mailbox"
                  className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
                {mailboxSearch && (
                  <button
                    type="button"
                    onClick={() => setMailboxSearch('')}
                    aria-label="Clear search"
                    className="absolute top-2 right-2 text-on-surface-variant hover:text-on-surface"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>

            {/* Mailbox List (ONLY Selected Domain, or Cross-Domain Search Hits) */}
            {mbsQ.isLoading ? (
              <div className="p-4 text-xs text-on-surface-variant">Loading accounts...</div>
            ) : visibleMailboxes.length === 0 ? (
              <div className="p-6 text-center text-xs text-on-surface-variant">
                {isGlobalSearch ? 'No matching email accounts' : 'No email accounts in this domain'}
              </div>
            ) : (
              <div className="flex-1 divide-y divide-outline-variant/50 overflow-y-auto">
                {isGlobalSearch && (
                  <div className="bg-surface-container/50 px-3.5 py-1.5 font-mono text-[10px] text-on-surface-variant">
                    {visibleMailboxes.length} match{visibleMailboxes.length === 1 ? '' : 'es'} across all domains
                  </div>
                )}
                {visibleMailboxes.map((m) => {
                  const isSel = activeMB?.id === m.id
                  const pCount = policyCountByEmail.get(m.email.toLowerCase()) ?? 0
                  const [localPart, domPart] = m.email.includes('@') ? m.email.split('@') : [m.email, '']
                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => {
                        if (isGlobalSearch && domPart) setSelectedDomain(domPart.toLowerCase())
                        onSelectMailboxID(m.id)
                        setEditingRule(null)
                      }}
                      className={`flex w-full items-center justify-between gap-2 border-l-2 px-3.5 py-2.5 text-left transition ${
                        isSel
                          ? 'border-l-primary bg-primary/10'
                          : 'border-l-transparent hover:bg-surface-container/60'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Mail className={`h-3.5 w-3.5 shrink-0 ${isSel ? 'text-primary' : 'text-on-surface-variant'}`} />
                        <span className="min-w-0">
                          <span className={`block truncate font-mono text-xs ${isSel ? 'font-semibold text-primary' : 'font-medium text-on-surface'}`}>
                            {localPart}
                          </span>
                          {isGlobalSearch && domPart && (
                            <span className="block truncate font-mono text-[10px] text-on-surface-variant">
                              @{domPart}
                            </span>
                          )}
                        </span>
                      </span>
                      {pCount > 0 && (
                        <span className="shrink-0 rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                          {pCount} {pCount === 1 ? 'policy' : 'policies'}
                        </span>
                      )}
                    </button>
                  )
                })}
              </div>
            )}
          </>
        )}
      </aside>

      {/* Right Workspace — Full Pipeline + Full-Width Simulator */}
      <div className="min-w-0 space-y-5">
        {!activeMB ? (
          <Card>
            <EmptyState
              icon={Mail}
              title="No mailboxes yet"
              description="Create a mailbox first to attach filter policies and custom account rules."
            />
          </Card>
        ) : (
          <>
            {acctErr && <AlertBanner tone="danger">{acctErr}</AlertBanner>}

            {/* Step 1: Attached Policies */}
            <Card
              title={`1. Attached Policies · ${activeMB.email}`}
              subtitle="Policies run first from top to bottom. Click any policy row to preview its rules."
              noPadding
            >
              <div className="divide-y divide-outline-variant">
                {attached.length === 0 ? (
                  <div className="px-4 py-3 text-xs text-on-surface-variant">
                    No global policy templates attached yet — attach one below or rely on custom rules.
                  </div>
                ) : (
                  attached.map((p, idx) => (
                    <ExpandablePolicyRulesRow
                      key={p.id}
                      policy={p}
                      ruleCountOverride={allPolicies.find((ap) => ap.id === p.id)?.rule_count}
                      index={idx}
                      disabled={isReadOnly}
                      canMoveUp={idx > 0}
                      canMoveDown={idx < attached.length - 1}
                      isBusy={setPoliciesMut.isPending}
                      onMove={(delta) => movePolicy(idx, delta)}
                      onDetach={() => setPoliciesMut.mutate(attached.filter((x) => x.id !== p.id).map((x) => x.id))}
                      onOpenPolicy={() => onOpenPolicy(p.id)}
                    />
                  ))
                )}

                {unassigned.length > 0 && !isReadOnly && (
                  <div className="flex flex-wrap items-center gap-2 bg-surface-container/30 px-4 py-2.5">
                    <select
                      value={attachPolicyID}
                      onChange={(e) => setAttachPolicyID(e.target.value)}
                      className="min-w-[200px] flex-1 rounded border border-outline-variant bg-surface-container-lowest px-3 py-1.5 text-xs text-on-surface focus:border-primary focus:outline-none"
                    >
                      <option value="">Attach a policy template...</option>
                      {unassigned.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.rule_count} {p.rule_count === 1 ? 'rule' : 'rules'})
                        </option>
                      ))}
                    </select>
                    <Button
                      type="button"
                      size="sm"
                      variant={attachPolicyID ? 'primary' : 'secondary'}
                      disabled={!attachPolicyID || setPoliciesMut.isPending}
                      onClick={() => setPoliciesMut.mutate([...attached.map((p) => p.id), attachPolicyID])}
                    >
                      <Plus className="h-3.5 w-3.5" /> Assign Policy
                    </Button>
                  </div>
                )}
              </div>
            </Card>

            {/* Step 2: Custom Account Rules (Both Incoming & Outgoing Visible) */}
            <Card
              title={`2. Custom Account Rules (${(acctRulesQ.data?.items ?? []).length})`}
              subtitle="Evaluated only if none of the attached policies stopped the message."
              noPadding
            >
              <DualDirectionRuleSections
                rules={acctRulesQ.data?.items ?? []}
                isLoading={acctRulesQ.isLoading}
                disabled={isReadOnly}
                reordering={reorderAcctMut.isPending}
                onAdd={(dir) => {
                  setCustomDir(dir)
                  setEditingRule(null)
                  setDrawerOpen(true)
                }}
                onReorder={(ids) => reorderAcctMut.mutate(ids)}
                onToggleActive={(r) => toggleAcctRuleMut.mutate(r)}
                onDuplicate={(r) => setDupRuleTarget(r)}
                onEdit={(r) => {
                  setCustomDir(r.direction === 'outbound' ? 'outbound' : 'inbound')
                  setEditingRule(r)
                  setDrawerOpen(true)
                }}
                onDelete={(r) => {
                  setModalErr('')
                  setDelRule(r)
                }}
              />
            </Card>

            {/* Step 3: Full-Width Live Filter Test Simulator (Option B) */}
            <Card
              title="3. Live Filter Test Simulator"
              subtitle={`Trace every policy and custom rule step-by-step for ${activeMB.email}`}
              action={
                <div className="inline-flex rounded border border-outline-variant bg-surface-container-lowest p-0.5 text-xs">
                  {(['inbound', 'outbound'] as const).map((dir) => (
                    <button
                      key={dir}
                      type="button"
                      onClick={() => switchTestDir(dir)}
                      className={`rounded-sm px-2.5 py-1 font-medium transition ${
                        testDir === dir
                          ? 'bg-surface-container-high text-on-surface font-semibold'
                          : 'text-on-surface-variant hover:text-on-surface'
                      }`}
                    >
                      {dir === 'inbound' ? 'Incoming' : 'Outgoing'}
                    </button>
                  ))}
                </div>
              }
            >
              <div className="grid gap-5 lg:grid-cols-12 lg:items-start">
                <div className="space-y-3 lg:col-span-6">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Input
                      label="From"
                      value={simSender}
                      onChange={(e) => setSimSender(e.target.value)}
                      placeholder={testDir === 'outbound' ? activeMB.email : 'sender@trusted.example'}
                      className="font-mono"
                    />
                    <Input
                      label="To"
                      value={simRcpt}
                      onChange={(e) => setSimRcpt(e.target.value)}
                      placeholder={testDir === 'outbound' ? 'recipient@partner.example' : activeMB.email}
                      className="font-mono"
                    />
                  </div>
                  <Input label="Subject" value={simSubject} onChange={(e) => setSimSubject(e.target.value)} />
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Input
                      label="Client IP (optional)"
                      value={simClientIP}
                      onChange={(e) => setSimClientIP(e.target.value)}
                      placeholder="203.0.113.10"
                      className="font-mono"
                    />
                    {spamEnabled && (
                      <Input
                        label="Spam Score (optional)"
                        type="number"
                        step="0.5"
                        value={simSpamScore}
                        onChange={(e) => setSimSpamScore(e.target.value)}
                        placeholder="6.5"
                      />
                    )}
                  </div>
                  <Button
                    type="button"
                    className="w-full"
                    disabled={simMut.isPending}
                    onClick={() => simMut.mutate()}
                  >
                    <FlaskConical className="h-4 w-4" /> Test {testDir === 'inbound' ? 'Incoming' : 'Outgoing'} Mail
                  </Button>
                  {simMut.isError && <AlertBanner tone="danger">{(simMut.error as Error).message}</AlertBanner>}
                </div>

                <div className="space-y-3 lg:col-span-6">
                  {!simMut.data ? (
                    <div className="flex min-h-[180px] flex-col items-center justify-center rounded-lg border border-dashed border-outline-variant bg-surface-container-lowest px-4 py-6 text-center text-xs text-on-surface-variant">
                      <FlaskConical className="mb-2 h-5 w-5 text-outline" />
                      Run a test on the left to inspect which policy or rule matches first and whether processing stops.
                    </div>
                  ) : (
                    <>
                      <div className="rounded border border-outline-variant bg-surface-container-lowest p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-on-surface">Final Decision</span>
                          <Badge tone={actionTone(simMut.data.decision)}>{actionLabel(simMut.data.decision)}</Badge>
                        </div>
                        {simMut.data.matched_rule_name && (
                          <p className="mt-1.5 text-on-surface-variant">
                            Matched:{' '}
                            <span className="font-mono text-primary">
                              {simMut.data.matched_policy_name} → {simMut.data.matched_rule_name}
                            </span>
                          </p>
                        )}
                        <p className="mt-1 font-mono text-[11px] text-outline">{simMut.data.reason}</p>
                      </div>

                      <div className="space-y-1.5">
                        <div className="font-mono text-[11px] uppercase text-on-surface-variant">
                          Step-by-Step Execution Trace
                        </div>
                        {(simMut.data.trace ?? []).length === 0 ? (
                          <p className="text-xs text-on-surface-variant">No active rules in this direction.</p>
                        ) : (
                          (simMut.data.trace ?? []).map((t) => (
                            <div
                              key={t.rule_id || `${t.order}-${t.rule_name}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-xs"
                            >
                              <div className="flex min-w-0 flex-1 items-center gap-2">
                                {t.matched ? (
                                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
                                ) : (
                                  <XCircle className="h-3.5 w-3.5 shrink-0 text-outline" />
                                )}
                                <div className="min-w-0">
                                  <div className="truncate text-on-surface">
                                    #{t.order} [{t.policy_name}] {t.rule_name}
                                  </div>
                                  {t.matched && t.reason && (
                                    <div className="truncate font-mono text-[10.5px] text-on-surface-variant">{t.reason}</div>
                                  )}
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-1.5">
                                {t.matched && t.action && (
                                  <Badge tone={actionTone(t.action)}>{actionLabel(t.action)}</Badge>
                                )}
                                <Badge tone={t.stopped ? 'primary' : t.matched ? 'info' : 'neutral'}>
                                  {t.stopped ? 'Stopped' : t.matched ? 'Continued' : 'No match'}
                                </Badge>
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </>
                  )}
                </div>
              </div>
            </Card>
          </>
        )}
      </div>

      {activeMB && (
        <RuleBuilderDrawer
          open={drawerOpen}
          onClose={() => {
            setDrawerOpen(false)
            setEditingRule(null)
          }}
          target={{ mailbox_id: activeMB.id }}
          direction={customDir}
          editingRule={editingRule}
          selfEmail={activeMB.email}
          onSaved={() => void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', activeMB.id] })}
        />
      )}

      <DuplicateRuleModal
        rule={dupRuleTarget}
        defaultTarget={activeMB ? { kind: 'mailbox', id: activeMB.id } : null}
        policies={allPolicies}
        mailboxes={allMbs}
        onClose={() => setDupRuleTarget(null)}
        onDuplicated={(target) => {
          if (target.kind === 'policy') {
            void qc.invalidateQueries({ queryKey: ['mail-policy-rules-all', target.id] })
            void qc.invalidateQueries({ queryKey: ['mail-policies'] })
          } else {
            void qc.invalidateQueries({ queryKey: ['mail-account-rules-all', target.id] })
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(delRule)}
        onClose={() => {
          setModalErr('')
          setDelRule(null)
        }}
        onConfirm={() => delRule && delRuleMut.mutate(delRule.id)}
        title={`Delete Custom Rule: ${delRule?.name ?? ''}?`}
        description="Removes this rule from the mailbox."
        confirmLabel="Delete Rule"
        isPending={delRuleMut.isPending}
        error={modalErr}
      />
    </div>
  )
}
