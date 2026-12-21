import { useMemo, useState } from 'react'
import { AlertTriangle, Globe, Layers, Search } from 'lucide-react'
import type { components } from '@/api/schema'

type DomainDTO = components['schemas']['DomainDTO']

export function DomainRail({
  domains,
  selectedID,
  onSelect,
  showAllOption = false,
  allLabel = 'All Domains',
  allCount,
  countsByDomainID,
  failingDomainIDs,
  emptyLabel = 'No domains yet',
  headerSlot,
  hideList = false,
}: {
  domains: DomainDTO[]
  selectedID: string | null
  onSelect: (id: string | null) => void
  showAllOption?: boolean
  allLabel?: string
  allCount?: number
  countsByDomainID?: Map<string, number>
  failingDomainIDs?: Set<string>
  emptyLabel?: string
  headerSlot?: React.ReactNode
  hideList?: boolean
}) {
  const [filter, setFilter] = useState('')

  const visibleDomains = useMemo(() => {
    const q = filter.trim().toLowerCase()
    if (!q) return domains
    return domains.filter((d) => d.name.toLowerCase().includes(q))
  }, [domains, filter])

  return (
    <aside className="flex flex-col overflow-hidden rounded-xl border border-outline-variant bg-surface-container-low lg:sticky lg:top-6 lg:max-h-[calc(100vh-11rem)]">
      {headerSlot && (
        <div className="border-b border-outline-variant bg-surface-container px-2.5 py-2">
          {headerSlot}
        </div>
      )}
      {!hideList && (
        <>
          <div className="border-b border-outline-variant bg-surface-container px-3 py-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-on-surface-variant" />
              <input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter domains..."
                aria-label="Filter domains in rail"
                className="w-full rounded border border-outline-variant bg-surface-container-lowest py-1.5 pr-2.5 pl-8 text-xs text-on-surface placeholder:text-outline focus:border-primary focus:outline-none"
              />
            </div>
          </div>

          <div className="flex-1 space-y-0.5 overflow-y-auto p-1.5">
            {showAllOption && !filter.trim() && (
              <button
                type="button"
                onClick={() => onSelect(null)}
                className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition ${
                  selectedID === null
                    ? 'bg-primary/15 font-semibold text-primary'
                    : 'text-on-surface hover:bg-surface-container'
                }`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <Layers className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{allLabel}</span>
                </span>
                {allCount !== undefined && (
                  <span className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                    {allCount}
                  </span>
                )}
              </button>
            )}

            {visibleDomains.length === 0 ? (
              <div className="px-3 py-6 text-center text-xs text-on-surface-variant">{emptyLabel}</div>
            ) : (
              visibleDomains.map((d) => {
                const isSel = selectedID === d.id
                const count = countsByDomainID?.get(d.id)
                const hasDnsIssue = failingDomainIDs?.has(d.id)
                return (
                  <button
                    key={d.id}
                    type="button"
                    onClick={() => onSelect(d.id)}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition ${
                      isSel
                        ? 'bg-primary/15 font-semibold text-primary'
                        : 'text-on-surface hover:bg-surface-container'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <Globe className={`h-3.5 w-3.5 shrink-0 ${isSel ? 'text-primary' : 'text-on-surface-variant'}`} />
                      <span className="truncate font-mono">{d.name}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      {hasDnsIssue && (
                        <span title="DNS records need attention" className="text-warning">
                          <AlertTriangle className="h-3 w-3" />
                        </span>
                      )}
                      {d.mail_routing === 'remote' && (
                        <span
                          title="Remote MX"
                          className="rounded bg-warning-container px-1 py-0.5 font-mono text-[9px] font-semibold text-on-warning-container"
                        >
                          EXT
                        </span>
                      )}
                      {count !== undefined && (
                        <span className="rounded bg-surface-container-high px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant">
                          {count}
                        </span>
                      )}
                    </span>
                  </button>
                )
              })
            )}
          </div>
        </>
      )}
    </aside>
  )
}
