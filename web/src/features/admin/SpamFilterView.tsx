import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, ShieldAlert } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { AlertBanner, Badge, Button, Card, Input, PageHeader, SkeletonRows } from '@/components/ui'

export function SpamFilterView() {
  const qc = useQueryClient()
  const [enabled, setEnabled] = useState(false)
  const [spamScore, setSpamScore] = useState('5')
  const [rejectScore, setRejectScore] = useState('15')
  const [discardScore, setDiscardScore] = useState('0')
  const [trustContacts, setTrustContacts] = useState(true)
  const [trustReplies, setTrustReplies] = useState(true)
  const [saved, setSaved] = useState(false)
  const [err, setErr] = useState('')

  const spamQ = useQuery({
    queryKey: ['admin-spam'],
    queryFn: async () => unwrap(await api.GET('/api/v1/admin/spam')),
  })

  useEffect(() => {
    if (spamQ.data) {
      setEnabled(Boolean(spamQ.data.enabled))
      setSpamScore(String(spamQ.data.spam_threshold ?? 5))
      setRejectScore(String(spamQ.data.reject_threshold ?? 15))
      setDiscardScore(String(spamQ.data.discard_threshold ?? 0))
      setTrustContacts(Boolean(spamQ.data.trust_contacts))
      setTrustReplies(Boolean(spamQ.data.trust_replies))
    }
  }, [spamQ.data])

  const parsedSpam = Number(spamScore)
  const parsedReject = Number(rejectScore)
  const parsedDiscard = Number(discardScore)
  const invalidReject =
    Number.isFinite(parsedReject) && parsedReject > 0 && Number.isFinite(parsedSpam) && parsedReject < parsedSpam

  const saveMut = useMutation({
    mutationFn: async () => {
      if (invalidReject) {
        throw new Error('Auto-Reject score must be 0 (Off) or greater than/equal to Mark as Spam score.')
      }
      return unwrap(
        await api.PUT('/api/v1/admin/spam', {
          body: {
            enabled,
            spam_threshold: Number.isFinite(parsedSpam) && parsedSpam >= 0 ? parsedSpam : 5,
            reject_threshold: Number.isFinite(parsedReject) && parsedReject >= 0 ? parsedReject : 0,
            discard_threshold: Number.isFinite(parsedDiscard) && parsedDiscard >= 0 ? parsedDiscard : 0,
            trust_contacts: trustContacts,
            trust_replies: trustReplies,
          },
        }),
      )
    },
    onSuccess: () => {
      setErr('')
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
      void qc.invalidateQueries({ queryKey: ['admin-spam'] })
      void qc.invalidateQueries({ queryKey: ['admin-overview'] })
    },
    onError: (e) => setErr((e as Error).message),
  })

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Spam Filter (Stalwart Built-in Scoring)"
        subtitle="Configure global spam scoring thresholds and trusted-sender exceptions pushed live to Stalwart"
        meta={
          <Badge tone={spamQ.data?.enabled ? 'success' : 'neutral'}>
            {spamQ.data?.enabled ? 'Enabled' : 'Disabled'}
          </Badge>
        }
      />

      <div className="max-w-3xl">
        <Card title="Stalwart Spam Scoring Configuration">
          {spamQ.isLoading ? (
            <SkeletonRows count={3} />
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveMut.mutate()
              }}
              className="space-y-5"
            >
              <label className="flex cursor-pointer items-start gap-3 rounded border border-outline-variant bg-surface-container p-4">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
                />
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold text-on-surface">
                    <ShieldAlert className="h-4 w-4 text-primary" /> Enable Built-in Stalwart Spam Filter
                  </div>
                  <p className="mt-1 text-xs text-on-surface-variant">
                    Scores incoming mail in Stalwart and unlocks <span className="font-mono text-primary">spam_score</span>{' '}
                    conditions inside Email Filters &amp; Live Simulator.
                  </p>
                </div>
              </label>

              {enabled && (
                <div className="space-y-4 rounded border border-outline-variant bg-surface-container-lowest p-4">
                  <div className="text-xs font-semibold uppercase tracking-wide text-on-surface-variant">
                    Scoring Thresholds
                  </div>
                  <div className="grid gap-4 sm:grid-cols-3">
                    <Input
                      label="Mark as Spam Score"
                      type="number"
                      step="0.5"
                      min="0"
                      value={spamScore}
                      onChange={(e) => setSpamScore(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Auto-Reject Score (0 = Off)"
                      type="number"
                      step="0.5"
                      min="0"
                      value={rejectScore}
                      onChange={(e) => setRejectScore(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Auto-Discard Score (0 = Off)"
                      type="number"
                      step="0.5"
                      min="0"
                      value={discardScore}
                      onChange={(e) => setDiscardScore(e.target.value)}
                      className="font-mono"
                    />
                  </div>

                  {invalidReject && (
                    <AlertBanner tone="warn">
                      Auto-Reject ({parsedReject}) should be 0 (Off) or greater than Mark as Spam ({parsedSpam}).
                    </AlertBanner>
                  )}

                  <div className="grid gap-3 pt-1 sm:grid-cols-2">
                    <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
                      <input
                        type="checkbox"
                        checked={trustContacts}
                        onChange={(e) => setTrustContacts(e.target.checked)}
                        className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                      />
                      <span>Trust known contacts</span>
                    </label>
                    <label className="flex cursor-pointer items-center gap-2 rounded border border-outline-variant bg-surface-container-low p-3 text-xs text-on-surface">
                      <input
                        type="checkbox"
                        checked={trustReplies}
                        onChange={(e) => setTrustReplies(e.target.checked)}
                        className="rounded border-outline-variant bg-surface-container-lowest text-primary"
                      />
                      <span>Trust replies to sent emails</span>
                    </label>
                  </div>
                </div>
              )}

              {err && <AlertBanner tone="danger">{err}</AlertBanner>}

              <div className="flex items-center justify-end gap-3 border-t border-outline-variant pt-4">
                {saved && (
                  <span className="inline-flex items-center gap-1 font-mono text-xs text-on-success-container">
                    <Check className="h-3.5 w-3.5" /> Saved &amp; synced to Stalwart
                  </span>
                )}
                <Button type="submit" disabled={saveMut.isPending}>
                  {saveMut.isPending ? 'Saving...' : 'Save & Apply'}
                </Button>
              </div>
            </form>
          )}
        </Card>
      </div>
    </div>
  )
}
