import { useQuery } from '@tanstack/react-query'
import { api, unwrap } from '@/api/client'
import { NAV_ITEMS, NavTab, canAccessTab } from '@/navigation'

const GROUPED_SETS: Array<{ groupTabs: NavTab[] }> = [
  { groupTabs: ['ledger', 'queue', 'quarantine'] },
  { groupTabs: ['rules', 'relays', 'spam', 'migration'] },
  { groupTabs: ['system', 'firewall', 'settings', 'ops'] },
]

export function GroupTabStrip({
  activeTab,
  userRole,
  onNavigate,
}: {
  activeTab: NavTab
  userRole: string
  onNavigate: (tab: NavTab) => void
}) {
  const matched = GROUPED_SETS.find((g) => g.groupTabs.includes(activeTab))
  const isAdmin = userRole.toLowerCase() === 'owner' || userRole.toLowerCase() === 'admin'
  const isMailGroup = matched?.groupTabs[0] === 'ledger'

  const ovQ = useQuery({
    queryKey: ['admin-overview'],
    enabled: Boolean(isMailGroup && isAdmin),
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/overview')),
  })

  if (!matched) return null

  const visibleTabs = matched.groupTabs.filter((id) => canAccessTab(id, userRole))
  if (visibleTabs.length <= 1) return null

  const queueCount = ovQ.data?.queue_count ?? 0
  const heldCount = ovQ.data?.counts?.quarantine_pending ?? 0

  return (
    <div className="border-b border-outline-variant bg-surface-container-low px-6 py-2.5">
      <div className="flex flex-wrap items-center gap-1.5">
        {visibleTabs.map((id) => {
          const item = NAV_ITEMS.find((n) => n.id === id)
          const isActive = activeTab === id
          const badgeCount =
            id === 'queue' && queueCount > 0
              ? queueCount
              : id === 'quarantine' && heldCount > 0
                ? heldCount
                : 0
          return (
            <button
              key={id}
              type="button"
              onClick={() => onNavigate(id)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1 text-xs font-medium transition ${
                isActive
                  ? 'border-primary bg-primary text-on-primary font-semibold'
                  : 'border-outline-variant bg-surface-container text-on-surface-variant hover:border-outline hover:text-on-surface'
              }`}
            >
              <span>{item?.subLabel ?? item?.label ?? id}</span>
              {badgeCount > 0 && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                    isActive
                      ? 'bg-on-primary/20 text-on-primary'
                      : 'bg-warning-container text-on-warning-container'
                  }`}
                >
                  {badgeCount}
                </span>
              )}
            </button>
          )
        })}
      </div>
    </div>
  )
}
