package analytics

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// RollupCounters mirrors aggregated recipient & message counts across any rollup slice.
type RollupCounters struct {
	MessagesTotal         int64 `json:"messages_total"`
	InboundMessages       int64 `json:"inbound_messages"`
	OutboundMessages      int64 `json:"outbound_messages"`
	InternalMessages      int64 `json:"internal_messages"`
	SystemMessages        int64 `json:"system_messages"`
	UniqueRecipients      int64 `json:"unique_recipients"`
	ConfirmedDelivered    int64 `json:"confirmed_delivered"`
	FirstAttemptDelivered int64 `json:"first_attempt_delivered"`
	RetriedDelivered      int64 `json:"retried_delivered"`
	RelayedHandoff        int64 `json:"relayed_handoff"`
	DeferredActive        int64 `json:"deferred_active"`
	BouncedHard           int64 `json:"bounced_hard"`
	BlockedPolicy         int64 `json:"blocked_policy"`
	BlockedSpam           int64 `json:"blocked_spam"`
	QuarantinedCount      int64 `json:"quarantined_count"`
	SpamComplaints        int64 `json:"spam_complaints"`
	PendingUnknown        int64 `json:"pending_unknown"`
	DeliveryAttemptsTotal int64 `json:"delivery_attempts_total"`
	TotalSizeBytes        int64 `json:"total_size_bytes"`
	TLSMessages           int64 `json:"tls_messages"`
	SPFPass               int64 `json:"spf_pass"`
	SPFFail               int64 `json:"spf_fail"`
	DKIMPass              int64 `json:"dkim_pass"`
	DKIMFail              int64 `json:"dkim_fail"`
	DMARCPass             int64 `json:"dmarc_pass"`
	DMARCFail             int64 `json:"dmarc_fail"`
	LatencySamples        int64 `json:"latency_samples"`
	LatencySumMs          int64 `json:"latency_sum_ms"`
	HistLt500             int64 `json:"hist_lt_500"`
	Hist500To2s           int64 `json:"hist_500_to_2s"`
	Hist2sTo10s           int64 `json:"hist_2s_to_10s"`
	Hist10sTo60s          int64 `json:"hist_10s_to_60s"`
	Hist60sTo5m           int64 `json:"hist_60s_to_5m"`
	HistGt5m              int64 `json:"hist_gt_5m"`
}

// DerivedRates stores unambiguous operational rates paired with exact denominators
// and data availability flags (never fabricates 100% when zero resolved outcomes exist,
// and never counts active deferrals as terminal failures).
type DerivedRates struct {
	HasDeliveryData          bool    `json:"has_delivery_data"`
	ConfirmedDeliveryPct     float64 `json:"confirmed_delivery_pct"`
	ConfirmedDenominator     int64   `json:"confirmed_denominator"`
	HasAcceptedHandoffData   bool    `json:"has_accepted_handoff_data"`
	AcceptedOrRelayedPct     float64 `json:"accepted_or_relayed_pct"`
	DeliveryAttemptedCount   int64   `json:"delivery_attempted_count"`
	FirstAttemptSuccessPct   float64 `json:"first_attempt_success_pct"`
	HardBounceRatePct        float64 `json:"hard_bounce_rate_pct"`
	DeferralRatePct          float64 `json:"deferral_rate_pct"`
	PendingCount             int64   `json:"pending_count"`
	DeferredCount            int64   `json:"deferred_count"`
	TerminalFailureCount     int64   `json:"terminal_failure_count"`
	RelayUnconfirmedSharePct float64 `json:"relay_unconfirmed_share_pct"`
	SpamComplaintRatePct     float64 `json:"spam_complaint_rate_pct"`
	PolicyBlockRatePct       float64 `json:"policy_block_rate_pct"`
	SpamBlockRatePct         float64 `json:"spam_block_rate_pct"`
	TLSEncryptionPct         float64 `json:"tls_encryption_pct"`
	SPFPassPct               float64 `json:"spf_pass_pct"`
	DKIMPassPct              float64 `json:"dkim_pass_pct"`
	DMARCPassPct             float64 `json:"dmarc_pass_pct"`
	AvgDeliveryAttempts      float64 `json:"avg_delivery_attempts"`
	AvgLatencyMs             float64 `json:"avg_latency_ms"`
}

// HistogramCensorThresholdMs marks the start of the open-ended "> 5m" latency bucket.
const HistogramCensorThresholdMs = 300000.0

// PercentileLatency holds latency percentiles and explicitly reports how they were computed,
// including whether quantiles exceeded the finite histogram bounds.
type PercentileLatency struct {
	Source       string  `json:"source"` // "exact" | "histogram_estimated" | "none"
	SampleCount  int64   `json:"sample_count"`
	AvgMs        float64 `json:"avg_ms"`
	P50Ms        float64 `json:"p50_ms"`
	P95Ms        float64 `json:"p95_ms"`
	P99Ms        float64 `json:"p99_ms"`
	P50Bounded   bool    `json:"p50_bounded"`
	P95Bounded   bool    `json:"p95_bounded"`
	P99Bounded   bool    `json:"p99_bounded"`
	CensoredNote string  `json:"censored_note,omitempty"`
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ComputeDerivedRates strictly separates confirmed final outcomes from active transient deferrals,
// unconfirmed relay handoffs, and intentional spam/policy blocks.
func ComputeDerivedRates(c RollupCounters) DerivedRates {
	out := DerivedRates{
		PendingCount:         c.PendingUnknown + c.DeferredActive,
		DeferredCount:        c.DeferredActive,
		TerminalFailureCount: c.BouncedHard,
	}

	// Confirmed deliverability denominator includes strictly resolved confirmed outcomes
	// (confirmed delivered vs permanent hard failures), never active transient deferrals.
	confirmedDenom := c.ConfirmedDelivered + c.BouncedHard
	out.ConfirmedDenominator = confirmedDenom
	if confirmedDenom > 0 {
		out.HasDeliveryData = true
		out.ConfirmedDeliveryPct = round2(float64(c.ConfirmedDelivered) * 100.0 / float64(confirmedDenom))
		out.FirstAttemptSuccessPct = round2(float64(c.FirstAttemptDelivered) * 100.0 / float64(confirmedDenom))
	}

	// Attempted recipients in active/resolved delivery (excludes policy/spam blocks and untried queue entries).
	attemptedDenom := c.ConfirmedDelivered + c.RelayedHandoff + c.BouncedHard + c.DeferredActive
	out.DeliveryAttemptedCount = attemptedDenom
	if attemptedDenom > 0 {
		out.HasAcceptedHandoffData = true
		out.AcceptedOrRelayedPct = round2(float64(c.ConfirmedDelivered+c.RelayedHandoff) * 100.0 / float64(attemptedDenom))
		out.HardBounceRatePct = round2(float64(c.BouncedHard) * 100.0 / float64(attemptedDenom))
		out.DeferralRatePct = round2(float64(c.DeferredActive) * 100.0 / float64(attemptedDenom))
		out.RelayUnconfirmedSharePct = round2(float64(c.RelayedHandoff) * 100.0 / float64(attemptedDenom))
		out.SpamComplaintRatePct = round2(float64(c.SpamComplaints) * 100.0 / float64(attemptedDenom))
		out.AvgDeliveryAttempts = round2(float64(c.DeliveryAttemptsTotal) / float64(attemptedDenom))
	}

	if c.MessagesTotal > 0 {
		out.TLSEncryptionPct = round2(float64(c.TLSMessages) * 100.0 / float64(c.MessagesTotal))
	}
	if c.UniqueRecipients > 0 {
		out.PolicyBlockRatePct = round2(float64(c.BlockedPolicy) * 100.0 / float64(c.UniqueRecipients))
		out.SpamBlockRatePct = round2(float64(c.BlockedSpam) * 100.0 / float64(c.UniqueRecipients))
	}
	if spfTotal := c.SPFPass + c.SPFFail; spfTotal > 0 {
		out.SPFPassPct = round2(float64(c.SPFPass) * 100.0 / float64(spfTotal))
	}
	if dkimTotal := c.DKIMPass + c.DKIMFail; dkimTotal > 0 {
		out.DKIMPassPct = round2(float64(c.DKIMPass) * 100.0 / float64(dkimTotal))
	}
	if dmarcTotal := c.DMARCPass + c.DMARCFail; dmarcTotal > 0 {
		out.DMARCPassPct = round2(float64(c.DMARCPass) * 100.0 / float64(dmarcTotal))
	}
	if c.LatencySamples > 0 {
		out.AvgLatencyMs = round1(float64(c.LatencySumMs) / float64(c.LatencySamples))
	}
	return out
}

// EstimateHistogramPercentiles interpolates p50, p95, and p99 from rollup latency buckets
// when raw ledger rows are no longer present. Quantiles landing in the open-ended > 5 min bucket
// never fabricate finite upper milliseconds — they clamp to the >= 5 min lower bound and flag *Bounded = false.
func EstimateHistogramPercentiles(c RollupCounters) PercentileLatency {
	buckets := []struct {
		lowMs     float64
		highMs    float64
		count     int64
		openEnded bool
	}{
		{0, 500, c.HistLt500, false},
		{500, 2000, c.Hist500To2s, false},
		{2000, 10000, c.Hist2sTo10s, false},
		{10000, 60000, c.Hist10sTo60s, false},
		{60000, HistogramCensorThresholdMs, c.Hist60sTo5m, false},
		{HistogramCensorThresholdMs, math.Inf(1), c.HistGt5m, true},
	}

	var total int64
	for _, b := range buckets {
		total += b.count
	}
	if total == 0 {
		return PercentileLatency{Source: "none"}
	}

	avg := 0.0
	if c.LatencySamples > 0 {
		avg = round1(float64(c.LatencySumMs) / float64(c.LatencySamples))
	}

	interp := func(q float64) (float64, bool) {
		target := q * float64(total)
		var cum float64
		for _, b := range buckets {
			if b.count <= 0 {
				continue
			}
			next := cum + float64(b.count)
			if target <= next {
				if b.openEnded {
					return HistogramCensorThresholdMs, false
				}
				frac := (target - cum) / float64(b.count)
				if frac < 0 {
					frac = 0
				} else if frac > 1 {
					frac = 1
				}
				return round1(b.lowMs + frac*(b.highMs-b.lowMs)), true
			}
			cum = next
		}
		return HistogramCensorThresholdMs, false
	}

	p50, p50Ok := interp(0.50)
	p95, p95Ok := interp(0.95)
	p99, p99Ok := interp(0.99)

	var unbounded []string
	if !p50Ok {
		unbounded = append(unbounded, "P50")
	}
	if !p95Ok {
		unbounded = append(unbounded, "P95")
	}
	if !p99Ok {
		unbounded = append(unbounded, "P99")
	}
	note := ""
	if len(unbounded) > 0 {
		note = fmt.Sprintf("%s landed in the open-ended >= 5 min bucket (%d delayed deliveries); displayed as >= 5.0 min lower bound because exact duration exceeds finite histogram bounds.", strings.Join(unbounded, ", "), c.HistGt5m)
	}

	return PercentileLatency{
		Source:       "histogram_estimated",
		SampleCount:  total,
		AvgMs:        avg,
		P50Ms:        p50,
		P95Ms:        p95,
		P99Ms:        p99,
		P50Bounded:   p50Ok,
		P95Bounded:   p95Ok,
		P99Bounded:   p99Ok,
		CensoredNote: note,
	}
}

// ComputeDeltaPct compares current vs previous cleanly without dividing by zero.
func ComputeDeltaPct(curr, prev float64) (pct float64, comparable bool) {
	if prev == 0 {
		if curr == 0 {
			return 0, true
		}
		return 0, false
	}
	return round2(((curr - prev) / prev) * 100.0), true
}

// RobustStats computes median and MAD-scaled dispersion over baseline slices.
func RobustStats(vals []float64) (median float64, mad float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	median = percentileSorted(sorted, 0.50)
	devs := make([]float64, len(sorted))
	for i, v := range sorted {
		devs[i] = math.Abs(v - median)
	}
	sort.Float64s(devs)
	mad = percentileSorted(devs, 0.50) * 1.4826 // consistent with Gaussian std dev
	return median, mad
}

func percentileSorted(sorted []float64, q float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	pos := q * float64(n-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}
