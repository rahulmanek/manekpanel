import React, { useEffect, useState } from 'react'
import { AlertCircle, Check, CheckCircle2, ChevronLeft, ChevronRight, Copy, Eye, EyeOff, Info, Search, Sparkles, X } from 'lucide-react'
import { buildRoutePath, handleSpaLinkClick } from '@/lib/router'
import type { NavTab } from '@/navigation'
import { toSearchTargetId } from '@/search'

export function Card({
  title,
  subtitle,
  action,
  children,
  className = '',
  noPadding = false,
}: {
  title?: string
  subtitle?: string
  action?: React.ReactNode
  children: React.ReactNode
  className?: string
  noPadding?: boolean
}) {
  return (
    <div data-search-target={toSearchTargetId(title)} className={`rounded border border-outline-variant bg-surface-container-low ${className}`}>
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-outline-variant bg-surface-container px-4 py-3">
          <div className="min-w-0">
            {title && <h3 className="text-[13px] font-semibold text-on-surface">{title}</h3>}
            {subtitle && <p className="mt-0.5 text-xs text-on-surface-variant">{subtitle}</p>}
          </div>
          {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
        </div>
      )}
      <div className={noPadding ? '' : 'p-4'}>{children}</div>
    </div>
  )
}

export function PageTabs<T extends string>({
  tabs,
  value,
  onChange,
}: {
  tabs: ReadonlyArray<{
    id: T
    label: React.ReactNode
    icon?: React.ReactNode
    tone?: 'primary' | 'danger'
  }>
  value: T
  onChange: (next: T) => void
}) {
  return (
    <div
      role="tablist"
      className="inline-flex flex-wrap items-center gap-0.5 rounded border border-outline-variant bg-surface-container p-0.5 text-xs"
    >
      {tabs.map((tab) => {
        const active = value === tab.id
        const activeClass =
          tab.tone === 'danger'
            ? 'bg-error font-semibold text-on-error'
            : 'bg-primary font-semibold text-on-primary'
        return (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onChange(tab.id)}
            className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1 font-medium transition ${
              active ? activeClass : 'text-on-surface-variant hover:text-on-surface'
            }`}
          >
            {tab.icon}
            {tab.label}
          </button>
        )
      })}
    </div>
  )
}

export function SettingsSection({
  title,
  description,
  children,
}: {
  title: string
  description: string
  children: React.ReactNode
}) {
  return (
    <div className="grid gap-5 p-5 lg:grid-cols-12">
      <div className="space-y-1 lg:col-span-4">
        <h4 className="text-[13px] font-semibold text-on-surface">{title}</h4>
        <p className="text-xs leading-relaxed text-on-surface-variant">{description}</p>
      </div>
      <div className="space-y-4 lg:col-span-8">{children}</div>
    </div>
  )
}

export function PageHeader({
  title,
  subtitle,
  meta,
  tabs,
  actions,
}: {
  title: string
  subtitle?: string
  meta?: React.ReactNode
  tabs?: React.ReactNode
  actions?: React.ReactNode
}) {
  return (
    <div className="space-y-3 border-b border-outline-variant pb-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight text-on-surface">{title}</h1>
            {meta}
          </div>
          {subtitle && <p className="text-xs text-on-surface-variant">{subtitle}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {tabs && <div className="flex flex-wrap items-center">{tabs}</div>}
    </div>
  )
}

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost'
export type ButtonSize = 'sm' | 'md'

export function buttonClasses(
  variant: ButtonVariant = 'primary',
  size: ButtonSize = 'md',
  className = '',
): string {
  const variants: Record<ButtonVariant, string> = {
    primary: 'bg-primary text-on-primary hover:bg-primary-hover font-semibold',
    secondary: 'bg-surface-container-high text-on-surface border border-outline-variant hover:border-primary/60',
    danger: 'bg-error-container text-on-error-container border border-error/50 hover:bg-error hover:text-on-error',
    ghost: 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface',
  }
  const sizes: Record<ButtonSize, string> = {
    sm: 'px-2.5 py-1.5 text-xs',
    md: 'px-3.5 py-2 text-[13px]',
  }
  return `inline-flex items-center justify-center gap-1.5 rounded font-medium transition-colors duration-100 disabled:cursor-not-allowed disabled:opacity-45 ${variants[variant]} ${sizes[size]} ${className}`
}

export function Button({
  variant = 'primary',
  size = 'md',
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant
  size?: ButtonSize
}) {
  return <button className={buttonClasses(variant, size, className)} {...props} />
}

export function TabLink({
  tab,
  subTab,
  href,
  onNavigate,
  onClick,
  children,
  ...props
}: Omit<React.AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> & {
  tab: NavTab
  subTab?: string
  href?: string
  onNavigate?: (tab: NavTab) => void
}) {
  const targetHref = href ?? buildRoutePath(tab, subTab)
  return (
    <a
      href={targetHref}
      onClick={(e) => {
        onClick?.(e)
        handleSpaLinkClick(e, () => onNavigate?.(tab))
      }}
      {...props}
    >
      {children}
    </a>
  )
}

export function BareInput({
  allowAutofill = false,
  noAutofill,
  className = '',
  ...props
}: React.InputHTMLAttributes<HTMLInputElement> & {
  allowAutofill?: boolean
  noAutofill?: boolean
}) {
  const shield = !allowAutofill && (noAutofill ?? props.type === 'password')
  const [unlocked, setUnlocked] = useState(!shield)
  const { onFocus, onPointerDown, readOnly, autoComplete, ...rest } = props
  return (
    <input
      className={className}
      autoComplete={autoComplete ?? (allowAutofill ? undefined : props.type === 'password' ? 'new-password' : 'off')}
      readOnly={readOnly ?? (shield && !unlocked)}
      data-lpignore={allowAutofill ? undefined : 'true'}
      data-1p-ignore={allowAutofill ? undefined : 'true'}
      data-bwignore={allowAutofill ? undefined : 'true'}
      data-form-type={allowAutofill ? undefined : 'other'}
      onFocus={(e) => {
        if (shield && !unlocked) setUnlocked(true)
        onFocus?.(e)
      }}
      onPointerDown={(e) => {
        if (shield && !unlocked) setUnlocked(true)
        onPointerDown?.(e)
      }}
      {...rest}
    />
  )
}

export const inputSurfaceClass =
  'w-full rounded border border-outline-variant bg-surface-container-lowest px-3 py-2 text-[13px] text-on-surface placeholder:text-outline focus:border-primary focus:outline-none focus:ring-1 focus:ring-primary/40 disabled:opacity-50'

export function Input({
  label,
  hint,
  className = '',
  allowAutofill = false,
  noAutofill,
  ...props
}: React.InputHTMLAttributes<HTMLInputElement> & {
  label?: string
  hint?: string
  allowAutofill?: boolean
  noAutofill?: boolean
}) {
  return (
    <label data-search-target={toSearchTargetId(label)} className="block space-y-1.5">
      {label && <span className="block text-xs font-medium text-on-surface-variant">{label}</span>}
      <BareInput
        allowAutofill={allowAutofill}
        noAutofill={noAutofill}
        className={`${inputSurfaceClass} ${className}`}
        {...props}
      />
      {hint && <span className="block text-[11px] text-on-surface-variant">{hint}</span>}
    </label>
  )
}

export function PasswordInput({
  label,
  onGenerate,
  className = '',
  allowAutofill = false,
  noAutofill = true,
  ...props
}: Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> & {
  label?: string
  onGenerate?: () => void
  allowAutofill?: boolean
  noAutofill?: boolean
}) {
  const [visible, setVisible] = useState(false)
  return (
    <div data-search-target={toSearchTargetId(label)} className="space-y-1.5">
      {(label || onGenerate) && (
        <div className="flex items-center justify-between gap-2">
          {label && <span className="text-xs font-medium text-on-surface-variant">{label}</span>}
          {onGenerate && (
            <button
              type="button"
              onClick={() => {
                setVisible(true)
                onGenerate()
              }}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
            >
              <Sparkles className="h-3 w-3" /> Generate
            </button>
          )}
        </div>
      )}
      <div className="relative flex items-center">
        <BareInput
          {...props}
          allowAutofill={allowAutofill}
          noAutofill={noAutofill}
          type={visible ? 'text' : 'password'}
          className={`${inputSurfaceClass} pr-9 font-mono ${className}`}
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          className="absolute right-2.5 text-on-surface-variant hover:text-on-surface"
        >
          {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        </button>
      </div>
    </div>
  )
}

export function Textarea({
  label,
  className = '',
  ...props
}: React.TextareaHTMLAttributes<HTMLTextAreaElement> & { label?: string }) {
  return (
    <label data-search-target={toSearchTargetId(label)} className="block space-y-1.5">
      {label && <span className="block text-xs font-medium text-on-surface-variant">{label}</span>}
      <textarea className={`${inputSurfaceClass} ${className}`} {...props} />
    </label>
  )
}

export function Select({
  label,
  children,
  className = '',
  ...props
}: React.SelectHTMLAttributes<HTMLSelectElement> & { label?: string }) {
  return (
    <label data-search-target={toSearchTargetId(label)} className="block space-y-1.5">
      {label && <span className="block text-xs font-medium text-on-surface-variant">{label}</span>}
      <select className={`${inputSurfaceClass} ${className}`} {...props}>
        {children}
      </select>
    </label>
  )
}

export function Badge({
  tone = 'neutral',
  children,
  className = '',
}: {
  tone?: 'neutral' | 'primary' | 'success' | 'warn' | 'danger' | 'info'
  children: React.ReactNode
  className?: string
}) {
  const styles = {
    neutral: 'bg-surface-container-high text-on-surface-variant border-outline-variant',
    primary: 'bg-primary-container text-on-primary-container border-primary/30',
    success: 'bg-success-container text-on-success-container border-success/30',
    warn: 'bg-warning-container text-on-warning-container border-warning/30',
    danger: 'bg-error-container text-on-error-container border-error/40',
    info: 'bg-info-container text-on-info-container border-info/30',
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium whitespace-nowrap ${styles[tone]} ${className}`}
    >
      {children}
    </span>
  )
}

export function AlertBanner({
  tone = 'danger',
  title,
  onDismiss,
  children,
}: {
  tone?: 'danger' | 'warn' | 'success' | 'info'
  title?: string
  onDismiss?: () => void
  children: React.ReactNode
}) {
  const styles = {
    danger: 'border-error/50 bg-error-container text-on-error-container',
    warn: 'border-warning/50 bg-warning-container text-on-warning-container',
    success: 'border-success/50 bg-success-container text-on-success-container',
    info: 'border-info/50 bg-info-container text-on-info-container',
  }
  const Icon = tone === 'success' ? CheckCircle2 : tone === 'info' ? Info : AlertCircle
  return (
    <div role="alert" className={`flex items-start gap-2.5 rounded border p-3 text-xs ${styles[tone]}`}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1 space-y-0.5">
        {title && <p className="font-semibold">{title}</p>}
        <div className="break-words">{children}</div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notice"
          title="Dismiss"
          className="shrink-0 rounded p-0.5 opacity-70 transition hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  )
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  width = 'max-w-lg',
  children,
  footer,
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  width?: 'max-w-md' | 'max-w-lg' | 'max-w-xl' | 'max-w-2xl'
  children: React.ReactNode
  footer?: React.ReactNode
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        className={`flex h-full w-full ${width} flex-col border-l border-outline-variant bg-surface-container shadow-2xl`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-outline-variant bg-surface-container-low px-5 py-4">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-on-surface">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-on-surface-variant">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="rounded p-1 text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
        {footer && (
          <div className="flex items-center justify-end gap-2 border-t border-outline-variant bg-surface-container-low px-5 py-3.5">
            {footer}
          </div>
        )}
      </div>
    </div>
  )
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  maxWidth = 'max-w-lg',
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  maxWidth?: 'max-w-md' | 'max-w-lg' | 'max-w-xl' | 'max-w-2xl'
  children: React.ReactNode
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        className={`w-full ${maxWidth} max-h-[92vh] overflow-y-auto rounded-md border border-outline-variant bg-surface-container shadow-2xl`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-outline-variant bg-surface-container-low px-5 py-4">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-on-surface">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-on-surface-variant">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded p-1 text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel = 'Delete',
  pendingLabel = 'Deleting...',
  isPending = false,
  error = '',
  typedConfirmTarget,
  tone = 'danger',
  children,
}: {
  open: boolean
  onClose: () => void
  onConfirm: () => void
  title: string
  description?: string
  confirmLabel?: string
  pendingLabel?: string
  isPending?: boolean
  error?: string
  typedConfirmTarget?: string
  tone?: 'danger' | 'primary'
  children?: React.ReactNode
}) {
  const [typed, setTyped] = useState('')
  useEffect(() => {
    if (open) setTyped('')
  }, [open, typedConfirmTarget])

  if (!open) return null
  const blocked =
    isPending ||
    Boolean(typedConfirmTarget && typed.trim().toLowerCase() !== typedConfirmTarget.trim().toLowerCase())

  return (
    <Modal open={open} onClose={onClose} title={title} maxWidth="max-w-md">
      <div className="space-y-4">
        {description && <p className="text-xs leading-relaxed text-on-surface-variant">{description}</p>}
        {children}
        {typedConfirmTarget && (
          <Input
            label={`Type "${typedConfirmTarget}" to confirm`}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            placeholder={typedConfirmTarget}
            autoFocus
            className="font-mono"
          />
        )}
        {error && <AlertBanner tone="danger">{error}</AlertBanner>}
        <div className="flex justify-end gap-2 border-t border-outline-variant pt-3">
          <Button type="button" variant="secondary" size="sm" onClick={onClose} disabled={isPending}>
            Cancel
          </Button>
          <Button type="button" variant={tone} size="sm" onClick={onConfirm} disabled={blocked}>
            {isPending ? pendingLabel : confirmLabel}
          </Button>
        </div>
      </div>
    </Modal>
  )
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: {
  icon: React.ComponentType<{ className?: string }>
  title: string
  description: string
  action?: React.ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded border border-dashed border-outline-variant bg-surface-container-lowest px-6 py-10 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded bg-surface-container border border-outline-variant text-primary">
        <Icon className="h-5 w-5" />
      </div>
      <h4 className="text-sm font-semibold text-on-surface">{title}</h4>
      <p className="mt-1 max-w-md text-xs text-on-surface-variant">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function SkeletonRows({ count = 4 }: { count?: number }) {
  return (
    <div className="space-y-2.5">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="h-12 animate-pulse rounded border border-outline-variant bg-surface-container-low" />
      ))}
    </div>
  )
}

export function CopyChip({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  if (!value) return null
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(value)
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
      className="inline-flex shrink-0 items-center gap-1 rounded border border-outline-variant bg-surface-container px-2 py-0.5 font-mono text-[11px] text-primary hover:border-primary/60"
      title={`Copy ${label ?? 'value'}`}
    >
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {copied ? 'Copied' : label ?? 'Copy'}
    </button>
  )
}

export type QRMatrix = Array<boolean[] | null>

export function TotpQrSvg({ matrix, label = '2FA Authenticator QR Code' }: { matrix?: QRMatrix | null; label?: string }) {
  if (!matrix || matrix.length === 0) return null
  const n = matrix.length
  const pad = 4
  const total = n + pad * 2
  return (
    <div className="inline-flex rounded border border-outline-variant bg-white p-2 shadow-sm">
      <svg
        width={156}
        height={156}
        viewBox={`0 0 ${total} ${total}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <rect x={0} y={0} width={total} height={total} fill="#FFFFFF" />
        {matrix.map((row, y) =>
          row?.map((dark, x) =>
            dark ? <rect key={`${x}-${y}`} x={x + pad} y={y + pad} width={1} height={1} fill="#0B0B0C" /> : null,
          ),
        )}
      </svg>
    </div>
  )
}

function buildPaginationItems(currentPage: number, totalPages: number): Array<number | 'ellipsis-left' | 'ellipsis-right'> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1)
  }
  const items: Array<number | 'ellipsis-left' | 'ellipsis-right'> = [1]
  const start = Math.max(2, currentPage - 1)
  const end = Math.min(totalPages - 1, currentPage + 1)
  if (start > 2) items.push('ellipsis-left')
  for (let p = start; p <= end; p++) {
    items.push(p)
  }
  if (end < totalPages - 1) items.push('ellipsis-right')
  items.push(totalPages)
  return items
}

export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [25, 50, 100, 200],
  itemLabel = 'records',
  disabled = false,
}: {
  page: number
  pageSize: number
  total: number
  onPageChange: (nextPage: number) => void
  onPageSizeChange?: (nextSize: number) => void
  pageSizeOptions?: number[]
  itemLabel?: string
  disabled?: boolean
}) {
  const safeSize = Math.max(1, pageSize)
  const totalPages = Math.max(1, Math.ceil(total / safeSize))
  const current = Math.min(Math.max(1, page), totalPages)
  const from = total === 0 ? 0 : (current - 1) * safeSize + 1
  const to = total === 0 ? 0 : Math.min(total, current * safeSize)
  const pageItems = buildPaginationItems(current, totalPages)

  if (total === 0) return null

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-outline-variant bg-surface-container/60 px-4 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-3 text-on-surface-variant">
        <span className="font-mono text-[11px]">
          Showing <strong className="text-on-surface">{from}</strong>–<strong className="text-on-surface">{to}</strong> of{' '}
          <strong className="text-on-surface">{total}</strong> {itemLabel}
        </span>
        {onPageSizeChange && (
          <label className="inline-flex items-center gap-1.5 text-[11px]">
            <span>Rows</span>
            <select
              aria-label="Rows per page"
              value={safeSize}
              disabled={disabled}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              className="rounded border border-outline-variant bg-surface-container-lowest px-2 py-1 font-mono text-[11px] text-on-surface focus:border-primary focus:outline-none disabled:opacity-50"
            >
              {pageSizeOptions.map((sz) => (
                <option key={sz} value={sz}>
                  {sz}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      <nav aria-label="Pagination" className="flex flex-wrap items-center gap-1">
        <button
          type="button"
          aria-label="Previous page"
          disabled={disabled || current <= 1}
          onClick={() => onPageChange(current - 1)}
          className="inline-flex h-7 items-center gap-1 rounded border border-outline-variant bg-surface-container-lowest px-2 font-mono text-[11px] text-on-surface transition hover:border-primary/60 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <ChevronLeft className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Prev</span>
        </button>

        {pageItems.map((it) =>
          typeof it === 'string' ? (
            <span key={it} className="px-1.5 font-mono text-[11px] text-on-surface-variant" aria-hidden="true">
              …
            </span>
          ) : (
            <button
              key={it}
              type="button"
              aria-current={it === current ? 'page' : undefined}
              disabled={disabled}
              onClick={() => onPageChange(it)}
              className={`inline-flex h-7 min-w-[28px] items-center justify-center rounded border px-2 font-mono text-[11px] transition ${
                it === current
                  ? 'border-primary bg-primary font-semibold text-on-primary'
                  : 'border-outline-variant bg-surface-container-lowest text-on-surface hover:border-primary/60'
              }`}
            >
              {it}
            </button>
          ),
        )}

        <button
          type="button"
          aria-label="Next page"
          disabled={disabled || current >= totalPages}
          onClick={() => onPageChange(current + 1)}
          className="inline-flex h-7 items-center gap-1 rounded border border-outline-variant bg-surface-container-lowest px-2 font-mono text-[11px] text-on-surface transition hover:border-primary/60 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <span className="hidden sm:inline">Next</span>
          <ChevronRight className="h-3.5 w-3.5" />
        </button>
      </nav>
    </div>
  )
}

export function SearchInput({
  value,
  onChange,
  onClear,
  placeholder = 'Search...',
  ariaLabel,
  className = '',
}: {
  value: string
  onChange: (next: string) => void
  onClear?: () => void
  placeholder?: string
  ariaLabel?: string
  className?: string
}) {
  return (
    <div className={`relative ${className}`}>
      <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel || placeholder}
        className="h-[30px] w-full rounded border border-outline-variant bg-surface-container-lowest pr-7 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
      />
      {value && (
        <button
          type="button"
          aria-label="Clear search"
          onClick={() => {
            onChange('')
            onClear?.()
          }}
          className="absolute top-1.5 right-2 rounded p-0.5 text-on-surface-variant hover:text-on-surface"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  )
}

export function FilterChip({
  label,
  value,
  onClear,
  mono = false,
}: {
  label: string
  value: string
  onClear: () => void
  mono?: boolean
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2.5 py-0.5 font-medium text-on-surface ${
        mono ? 'font-mono' : ''
      }`}
    >
      <span>
        {label}: {value}
      </span>
      <button
        type="button"
        aria-label={`Clear ${label.toLowerCase()} filter`}
        onClick={onClear}
        className="text-on-surface-variant hover:text-on-surface"
      >
        <X className="h-3 w-3" />
      </button>
    </span>
  )
}

export function FilterChipBar({
  onClearAll,
  children,
}: {
  onClearAll: () => void
  children: React.ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 border-b border-outline-variant bg-surface-container-lowest/70 px-4 py-2 text-[11px]">
      <span className="mr-1 font-mono uppercase tracking-wide text-on-surface-variant">Active:</span>
      {children}
      <button
        type="button"
        onClick={onClearAll}
        className="ml-auto font-medium text-primary hover:underline"
      >
        Clear all
      </button>
    </div>
  )
}
