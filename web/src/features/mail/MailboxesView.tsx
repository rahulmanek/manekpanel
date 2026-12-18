import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, unwrap } from '@/api/client'
import { useViewSubTab } from '@/search'
import { PageHeader, SkeletonRows } from '@/components/ui'
import { DomainRail } from './components/DomainRail'
import { MailboxesWorkspace } from './components/MailboxesWorkspace'

export function MailboxesView({
  initialDomainID,
  initialSearch,
  onOpenDomainDNS,
}: {
  initialDomainID?: string | null
  initialSearch?: string
  onOpenDomainDNS?: (domainID: string) => void
} = {}) {
  const [subTab, setSubTab] = useViewSubTab<'accounts' | 'aliases'>('mailboxes', 'accounts')
  const [selectedDomainID, setSelectedDomainID] = useState<string | null>(initialDomainID ?? null)

  useEffect(() => {
    if (initialDomainID !== undefined) {
      setSelectedDomainID(initialDomainID)
    }
  }, [initialDomainID])

  const authQ = useQuery({
    queryKey: ['auth-status'],
    queryFn: async () => unwrap(await api.GET('/api/v1/auth/status')),
  })
  const role = (authQ.data?.role ?? '').toLowerCase()
  const isAdmin = role === 'owner' || role === 'admin'
  const isReadOnly = role === 'readonly'

  const domainsQ = useQuery({
    queryKey: ['mail-domains'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/domains')),
  })
  const mbsQ = useQuery({
    queryKey: ['mail-mailboxes'],
    queryFn: async () => unwrap(await api.GET('/api/v1/mail/mailboxes')),
  })
  const ovQ = useQuery({
    queryKey: ['admin-overview'],
    enabled: isAdmin,
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/overview')),
  })

  const domains = domainsQ.data?.items ?? []
  const mailboxes = mbsQ.data?.items ?? []

  const countsByDomainID = useMemo(() => {
    const map = new Map<string, number>()
    for (const d of domains) map.set(d.id, 0)
    for (const mb of mailboxes) {
      map.set(mb.domain_id, (map.get(mb.domain_id) ?? 0) + 1)
    }
    return map
  }, [domains, mailboxes])

  const failingDomainIDs = useMemo(() => {
    const set = new Set<string>()
    for (const item of ovQ.data?.failing_dns ?? []) {
      if (item.domain_id) set.add(item.domain_id)
    }
    return set
  }, [ovQ.data?.failing_dns])

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Mailboxes & Aliases"
        subtitle="Manage email accounts, quotas, outbound routes, forwarders, catch-all delivery, and webmail access by domain"
      />

      {domainsQ.isLoading ? (
        <SkeletonRows count={4} />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[260px_minmax(0,1fr)] lg:items-start">
          <DomainRail
            domains={domains}
            selectedID={selectedDomainID}
            onSelect={setSelectedDomainID}
            showAllOption
            allLabel="All Mailboxes"
            allCount={mailboxes.length}
            countsByDomainID={countsByDomainID}
            failingDomainIDs={failingDomainIDs}
            emptyLabel="No matching domains"
          />

          <MailboxesWorkspace
            domains={domains}
            selectedDomainID={selectedDomainID}
            onSelectDomainID={setSelectedDomainID}
            subTab={subTab}
            onSubTabChange={setSubTab}
            initialSearch={initialSearch}
            panelHost={authQ.data?.panel_hostname}
            isAdmin={isAdmin}
            isReadOnly={isReadOnly}
            onOpenDomainDNS={onOpenDomainDNS}
          />
        </div>
      )}
    </div>
  )
}
