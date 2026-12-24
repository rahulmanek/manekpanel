import { useEffect, useMemo, useRef, useState } from 'react'
import { Check, ChevronDown, Search, X } from 'lucide-react'

export interface FilterOption {
  value: string
  label: string
  subLabel?: string
}

export function FilterDropdown({
  value,
  options,
  onChange,
  allLabel,
  icon,
  searchable = false,
  searchPlaceholder = 'Filter options...',
  disabled = false,
  disabledLabel,
  mono = false,
  ariaLabel,
}: {
  value: string
  options: FilterOption[]
  onChange: (next: string) => void
  allLabel: string
  icon?: React.ReactNode
  searchable?: boolean
  searchPlaceholder?: string
  disabled?: boolean
  disabledLabel?: string
  mono?: boolean
  ariaLabel?: string
}) {
  const [open, setOpen] = useState(false)
  const [alignRight, setAlignRight] = useState(true)
  const [query, setQuery] = useState('')
  const rootRef = useRef<HTMLDivElement | null>(null)
  const searchRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    if (!open) return
    const onDocDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false)
        setQuery('')
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false)
        setQuery('')
      }
    }
    document.addEventListener('mousedown', onDocDown)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [open])

  useEffect(() => {
    if (open && searchable) {
      const id = requestAnimationFrame(() => searchRef.current?.focus())
      return () => cancelAnimationFrame(id)
    }
  }, [open, searchable])

  const selectedOption = useMemo(
    () => options.find((o) => o.value === value) ?? null,
    [options, value],
  )

  const filteredOptions = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return options
    return options.filter(
      (o) => o.label.toLowerCase().includes(q) || (o.subLabel ?? '').toLowerCase().includes(q),
    )
  }, [options, query])

  const isActive = Boolean(value && !disabled)
  const displayLabel = disabled
    ? disabledLabel || allLabel
    : selectedOption
      ? selectedOption.label
      : allLabel

  return (
    <div ref={rootRef} className="relative inline-block">
      <div
        className={`inline-flex h-[30px] items-center rounded border text-xs transition ${
          disabled
            ? 'border-outline-variant bg-surface-container-lowest/60 text-on-surface-variant opacity-60'
            : isActive
              ? 'border-primary/60 bg-primary/10 text-on-surface'
              : open
                ? 'border-primary bg-surface-container-lowest text-on-surface'
                : 'border-outline-variant bg-surface-container-lowest text-on-surface hover:border-outline'
        }`}
      >
        <button
          type="button"
          disabled={disabled}
          aria-label={ariaLabel || allLabel}
          aria-expanded={open}
          onClick={() => {
            if (!open && rootRef.current && typeof window !== 'undefined') {
              const rect = rootRef.current.getBoundingClientRect()
              setAlignRight(rect.left + 256 > window.innerWidth - 16 && rect.right - 256 >= 8)
            }
            setOpen((v) => !v)
            setQuery('')
          }}
          className={`inline-flex h-full items-center gap-1.5 px-2.5 ${mono ? 'font-mono' : ''} disabled:cursor-not-allowed`}
        >
          {icon && (
            <span className={`shrink-0 ${isActive ? 'text-primary' : 'text-on-surface-variant'}`}>{icon}</span>
          )}
          <span className="max-w-[165px] truncate">{displayLabel}</span>
          {!isActive && <ChevronDown className="h-3.5 w-3.5 shrink-0 text-on-surface-variant" />}
        </button>
        {isActive && (
          <button
            type="button"
            aria-label={`Clear ${allLabel}`}
            onClick={(e) => {
              e.stopPropagation()
              onChange('')
              setOpen(false)
              setQuery('')
            }}
            className="inline-flex h-full items-center pr-2 pl-0.5 text-on-surface-variant hover:text-on-surface"
          >
            <X className="h-3 w-3" />
          </button>
        )}
      </div>

      {open && !disabled && (
        <div
          className={`absolute ${alignRight ? 'right-0' : 'left-0'} z-40 mt-1.5 w-64 overflow-hidden rounded-lg border border-outline-variant bg-surface-container shadow-2xl`}
        >
          {searchable && (
            <div className="border-b border-outline-variant bg-surface-container-low p-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
                <input
                  ref={searchRef}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={searchPlaceholder}
                  className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1 pr-2.5 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
                />
              </div>
            </div>
          )}

          <div className="max-h-60 divide-y divide-outline-variant/40 overflow-y-auto py-1">
            {!query.trim() && (
              <button
                type="button"
                onClick={() => {
                  onChange('')
                  setOpen(false)
                }}
                className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition ${
                  !value ? 'bg-primary/10 font-semibold text-primary' : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                }`}
              >
                <span>{allLabel}</span>
                {!value && <Check className="h-3.5 w-3.5 shrink-0 text-primary" />}
              </button>
            )}

            {filteredOptions.length === 0 ? (
              <div className="px-3 py-4 text-center text-xs text-on-surface-variant">No matches</div>
            ) : (
              filteredOptions.map((opt) => {
                const active = opt.value === value
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => {
                      onChange(opt.value)
                      setOpen(false)
                      setQuery('')
                    }}
                    className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition ${
                      active
                        ? 'bg-primary/10 text-primary'
                        : 'text-on-surface hover:bg-surface-container-high'
                    }`}
                  >
                    <span className="min-w-0">
                      <span className={`block truncate ${mono ? 'font-mono' : ''} ${active ? 'font-semibold' : ''}`}>
                        {opt.label}
                      </span>
                      {opt.subLabel && (
                        <span className="block truncate font-mono text-[10px] text-on-surface-variant">
                          {opt.subLabel}
                        </span>
                      )}
                    </span>
                    {active && <Check className="h-3.5 w-3.5 shrink-0 text-primary" />}
                  </button>
                )
              })
            )}
          </div>
        </div>
      )}
    </div>
  )
}
