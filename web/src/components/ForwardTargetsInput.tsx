import { useState, type KeyboardEvent } from 'react'
import { AlertCircle, MailPlus, X } from 'lucide-react'
import { Badge } from '@/components/ui'

const EMAIL_RE = /^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/i

export interface ForwardValidationResult {
  emails: string[]
  error: string
}

/**
 * Parses and validates comma/newline/space-separated forward target emails.
 * Prevents invalid addresses, duplicates, and self-forwarding loops in the UI.
 */
export function validateForwardTargets(raw: string, selfEmail?: string): ForwardValidationResult {
  const parts = raw
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)

  const self = (selfEmail ?? '').trim().toLowerCase()
  const seen = new Set<string>()
  const emails: string[] = []

  for (const addr of parts) {
    if (!EMAIL_RE.test(addr)) {
      return { emails, error: `"${addr}" is not a valid email address.` }
    }
    if (self && addr === self) {
      return { emails, error: `Cannot forward ${self} to itself.` }
    }
    if (seen.has(addr)) {
      return { emails, error: `"${addr}" is already added. Each address can only be added once.` }
    }
    seen.add(addr)
    emails.push(addr)
  }

  return { emails, error: '' }
}

export function ForwardTargetsInput({
  label = 'Forward To Email(s)',
  value,
  onChange,
  selfEmail,
  placeholder = 'hello@domain.com, team@gmail.com',
  helperText = 'Type an email and press Enter or comma (,) to add multiple recipients.',
  required = false,
}: {
  label?: string
  value: string
  onChange: (nextValue: string) => void
  selfEmail?: string
  placeholder?: string
  helperText?: string
  required?: boolean
}) {
  const [draft, setDraft] = useState('')
  const [inlineErr, setInlineErr] = useState('')

  const committed = value
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)

  const self = (selfEmail ?? '').trim().toLowerCase()

  const commitTokens = (rawText: string) => {
    const tokens = rawText
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
    if (tokens.length === 0) {
      setDraft('')
      setInlineErr('')
      return
    }

    const next = [...committed]
    const seen = new Set(committed)

    for (const tok of tokens) {
      if (!EMAIL_RE.test(tok)) {
        setInlineErr(`"${tok}" is not a valid email address.`)
        return
      }
      if (self && tok === self) {
        setInlineErr(`Cannot forward ${self} to itself.`)
        return
      }
      if (seen.has(tok)) {
        setInlineErr(`"${tok}" is already in the list.`)
        return
      }
      seen.add(tok)
      next.push(tok)
    }

    setInlineErr('')
    setDraft('')
    onChange(next.join(', '))
  }

  const removeAt = (idx: number) => {
    const next = committed.filter((_, i) => i !== idx)
    setInlineErr('')
    onChange(next.join(', '))
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',' || e.key === 'Tab') {
      if (draft.trim()) {
        e.preventDefault()
        commitTokens(draft)
      }
    } else if (e.key === 'Backspace' && draft === '' && committed.length > 0) {
      removeAt(committed.length - 1)
    }
  }

  return (
    <div className="space-y-1.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-on-surface-variant">{label}</span>
        <Badge tone="info">Multiple emails allowed</Badge>
      </div>

      <div
        className={`flex min-h-[42px] flex-wrap items-center gap-1.5 rounded border bg-surface-container-lowest px-2.5 py-1.5 transition focus-within:border-primary ${
          inlineErr ? 'border-error' : 'border-outline-variant'
        }`}
      >
        {committed.map((email, idx) => (
          <span
            key={email}
            className="inline-flex items-center gap-1 rounded border border-primary/35 bg-primary-container/30 px-2 py-0.5 font-mono text-[11px] font-medium text-primary"
          >
            <MailPlus className="h-3 w-3 shrink-0 opacity-75" />
            {email}
            <button
              type="button"
              onClick={() => removeAt(idx)}
              aria-label={`Remove ${email}`}
              className="ml-0.5 rounded p-0.5 text-primary/70 hover:bg-primary/15 hover:text-primary"
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
        <input
          type="text"
          value={draft}
          required={required && committed.length === 0}
          onChange={(e) => {
            const v = e.target.value
            if (/[\s,;]$/.test(v)) {
              commitTokens(v)
            } else {
              setDraft(v)
              if (inlineErr) setInlineErr('')
            }
          }}
          onKeyDown={handleKeyDown}
          onBlur={() => {
            if (draft.trim()) commitTokens(draft)
          }}
          onPaste={(e) => {
            const text = e.clipboardData.getData('text')
            if (/[\s,;\n]/.test(text)) {
              e.preventDefault()
              commitTokens(`${draft} ${text}`)
            }
          }}
          placeholder={committed.length === 0 ? placeholder : 'Add another email...'}
          className="min-w-[180px] flex-1 bg-transparent py-0.5 font-mono text-[12px] text-on-surface outline-none placeholder:text-outline"
        />
      </div>

      {inlineErr ? (
        <p className="flex items-center gap-1 text-[11px] font-medium text-error">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          {inlineErr}
        </p>
      ) : (
        <p className="text-[11px] text-on-surface-variant">{helperText}</p>
      )}
    </div>
  )
}
