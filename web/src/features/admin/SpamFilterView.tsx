import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Info, ShieldAlert } from 'lucide-react'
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

  const markAt = Number.isFinite(parsedSpam) && parsedSpam >= 0 ? parsedSpam : 5
  const rejectAt = Number.isFinite(parsedReject) && parsedReject > 0 ? parsedReject : null
  const discardAt = Number.isFinite(parsedDiscard) && parsedDiscard > 0 ? parsedDiscard : null

  return (
    <div className="space-y-5 p-6">
      <PageHeader
        title="Spam Filtering"
        subtitle="Global spam scoring sensitivity and automatic trusted-sender exceptions"
        meta={
          <Badge tone={spamQ.data?.enabled ? 'success' : 'neutral'}>
            {spamQ.data?.enabled ? 'Protection Active' : 'Disabled'}
          </Badge>
        }
      />

      <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
        <Card title="Spam Scoring Controls" className="lg:col-span-7">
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
              <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-outline-variant bg-surface-container p-4">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="mt-0.5 rounded border-outline-variant bg-surface-container-lowest text-primary"
                />
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold text-on-surface">
                    <ShieldAlert className="h-4 w-4 text-primary" /> Enable Built-in Spam Protection
                  </div>
                  <p className="mt-1 text-xs text-on-surface-variant">
                    Scores incoming messages automatically and enables <span className="font-mono text-primary">spam_score</span>{' '}
                    conditions inside Email Filters &amp; Rules.
                  </p>
                </div>
              </label>

              {enabled && (
                <div className="space-y-4 rounded-lg border border-outline-variant bg-surface-container-lowest p-4">
                  <div className="text-xs font-semibold uppercase tracking-wide text-on-surface-variant">
                    Sensitivity Thresholds
                  </div>
                  <div className="grid gap-4 sm:grid-cols-3">
                    <Input
                      label="Mark as Spam Score"
                      hint="Deliver to Junk folder (default: 5)"
                      type="number"
                      step="0.5"
                      min="0"
                      value={spamScore}
                      onChange={(e) => setSpamScore(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Auto-Reject Score (0 = Off)"
                      hint="Bounce obvious spam (default: 15)"
                      type="number"
                      step="0.5"
                      min="0"
                      value={rejectScore}
                      onChange={(e) => setRejectScore(e.target.value)}
                      className="font-mono"
                    />
                    <Input
                      label="Auto-Discard Score (0 = Off)"
                      hint="Drop silently without notice"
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
                    <Check className="h-3.5 w-3.5" /> Settings applied live
                  </span>
                )}
                <Button type="submit" disabled={saveMut.isPending}>
                  {saveMut.isPending ? 'Saving...' : 'Save & Apply'}
                </Button>
              </div>
            </form>
          )}
        </Card>

        {/* Live Scoring Spectrum Explanation Card */}
        <Card
          title="How Scores Are Handled"
          subtitle="Live preview of what happens to incoming emails"
          className="lg:col-span-5"
        >
          {!enabled ? (
            <div className="flex items-start gap-2.5 text-xs text-on-surface-variant">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-on-surface-variant" />
              <p>
                Built-in spam scoring is currently turned off. Custom allow, block, and quarantine rules you create in{' '}
                <strong className="text-on-surface">Filters &amp; Rules</strong> still run on every email.
              </p>
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between rounded-lg border border-outline-variant bg-surface-container-lowest p-3">
                <div>
                  <div className="font-semibold text-on-surface">Delivered to Inbox</div>
                  <div className="text-[11px] text-on-surface-variant">Normal legitimate messages</div>
                </div>
                <Badge tone="success">Score &lt; {markAt}</Badge>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-outline-variant bg-surface-container-lowest p-3">
                <div>
                  <div className="font-semibold text-on-surface">Moved to Junk / Spam</div>
                  <div className="text-[11px] text-on-surface-variant">Delivered safely to the user&apos;s Spam folder</div>
                </div>
                <Badge tone="warn">
                  Score {markAt}
                  {rejectAt ? ` – ${rejectAt}` : '+'}
                </Badge>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-outline-variant bg-surface-container-lowest p-3">
                <div>
                  <div className="font-semibold text-on-surface">Rejected at SMTP</div>
                  <div className="text-[11px] text-on-surface-variant">
                    {rejectAt ? 'Blocked with clear bounce notice to sender' : 'Disabled — emails are never auto-rejected'}
                  </div>
                </div>
                <Badge tone={rejectAt ? 'danger' : 'neutral'}>{rejectAt ? `Score ≥ ${rejectAt}` : 'Off'}</Badge>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-outline-variant bg-surface-container-lowest p-3">
                <div>
                  <div className="font-semibold text-on-surface">Silent Discard</div>
                  <div className="text-[11px] text-on-surface-variant">
                    {discardAt ? 'Dropped completely without bounce' : 'Recommended Off so senders know if blocked'}
                  </div>
                </div>
                <Badge tone={discardAt ? 'danger' : 'neutral'}>{discardAt ? `Score ≥ ${discardAt}` : 'Off'}</Badge>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  )
}
