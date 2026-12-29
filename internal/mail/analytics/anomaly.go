package analytics

import (
	"fmt"
	"math"
	"strings"
)

// DailyBaselinePoint represents one historical day of traffic and delivery health for baseline comparison.
type DailyBaselinePoint struct {
	DateLabel        string
	MessagesTotal    int64
	OutboundMessages int64
	Attempted        int64
	BouncedHard      int64
	DeferredActive   int64
}

// ProviderHealthPoint captures destination provider delivery stats over the recent evaluation window.
type ProviderHealthPoint struct {
	RecipientDomain    string
	RouteUsed          string
	RecipientsTotal    int64
	ConfirmedDelivered int64
	RelayedHandoff     int64
	DeferredCount      int64
	BouncedCount       int64
	AvgLatencyMs       float64
}

// AnomalyInput collects the strictly measured signals passed into the explainable intelligence evaluator.
type AnomalyInput struct {
	TenantID              string
	DomainName            string
	RecentWindowHours     int
	RecentCounters        RollupCounters
	BaselineDays          []DailyBaselinePoint
	Providers             []ProviderHealthPoint
	QueueDepth            int
	AuthFailedRecent      int64
	AuthUniqueIPsRecent   int64
	AuthTargetedAccounts  int64
	MinVolume             int64
	BouncePctThreshold    float64
	DeferralPctThreshold  float64
	AuthFailHourThreshold int64
}

// DetectedAlert is a deterministic, explainable operational finding (never initiates destructive actions).
type DetectedAlert struct {
	DedupKey         string         `json:"dedup_key"`
	TenantID         string         `json:"tenant_id,omitempty"`
	DomainName       string         `json:"domain_name,omitempty"`
	MailboxEmail     string         `json:"mailbox_email,omitempty"`
	Severity         string         `json:"severity"` // info | warning | critical
	Category         string         `json:"category"`
	Title            string         `json:"title"`
	Summary          string         `json:"summary"`
	Evidence         map[string]any `json:"evidence"`
	Recommendation   string         `json:"recommendation"`
	RecommendedRoute string         `json:"recommended_route"`
}

// EvaluateAnomalies applies bounded statistical and threshold rules to detect operational regressions,
// provider degradation, auth attacks, and anomalous traffic surges/drops.
func EvaluateAnomalies(in AnomalyInput) []DetectedAlert {
	var alerts []DetectedAlert

	minVol := in.MinVolume
	if minVol <= 0 {
		minVol = 20
	}
	bounceThresh := in.BouncePctThreshold
	if bounceThresh <= 0 {
		bounceThresh = 5.0
	}
	deferThresh := in.DeferralPctThreshold
	if deferThresh <= 0 {
		deferThresh = 15.0
	}
	authThresh := in.AuthFailHourThreshold
	if authThresh <= 0 {
		authThresh = 25
	}

	scopeTag := "global"
	if in.DomainName != "" {
		scopeTag = "domain:" + strings.ToLower(in.DomainName)
	} else if in.TenantID != "" {
		scopeTag = "tenant:" + in.TenantID
	}

	rates := ComputeDerivedRates(in.RecentCounters)

	// Build historical rate & volume slices from baseline days (excluding zero-traffic noise where appropriate).
	var bounceHist, deferHist, outboundHist, totalHist []float64
	for _, d := range in.BaselineDays {
		totalHist = append(totalHist, float64(d.MessagesTotal))
		outboundHist = append(outboundHist, float64(d.OutboundMessages))
		if d.Attempted >= minVol/2 && d.Attempted > 0 {
			bounceHist = append(bounceHist, float64(d.BouncedHard)*100.0/float64(d.Attempted))
			deferHist = append(deferHist, float64(d.DeferredActive)*100.0/float64(d.Attempted))
		}
	}

	// 1. Hard Bounce Spike Detection.
	if rates.DeliveryAttemptedCount >= minVol {
		baseMed, baseMad := RobustStats(bounceHist)
		dynamicGate := bounceThresh
		if len(bounceHist) >= 4 {
			if candidate := baseMed + math.Max(3.0, 3.0*baseMad); candidate < dynamicGate {
				dynamicGate = candidate
			}
		}
		if rates.HardBounceRatePct >= bounceThresh || (len(bounceHist) >= 4 && rates.HardBounceRatePct >= dynamicGate && rates.HardBounceRatePct > baseMed*2.0 && in.RecentCounters.BouncedHard >= 5) {
			sev := "warning"
			if rates.HardBounceRatePct >= bounceThresh*2.5 || in.RecentCounters.BouncedHard >= 50 {
				sev = "critical"
			}
			alerts = append(alerts, DetectedAlert{
				DedupKey:   "bounce_spike:" + scopeTag,
				TenantID:   in.TenantID,
				DomainName: in.DomainName,
				Severity:   sev,
				Category:   "bounce_spike",
				Title:      fmt.Sprintf("Elevated hard bounce rate (%.1f%%)", rates.HardBounceRatePct),
				Summary:    fmt.Sprintf("%d hard bounces across %d attempted recipients in the recent window (vs %.1f%% historical median).", in.RecentCounters.BouncedHard, rates.DeliveryAttemptedCount, round1(baseMed)),
				Evidence: map[string]any{
					"bounced_hard":       in.RecentCounters.BouncedHard,
					"attempted":          rates.DeliveryAttemptedCount,
					"bounce_rate_pct":    rates.HardBounceRatePct,
					"baseline_median":    round1(baseMed),
					"configured_gate":    bounceThresh,
					"evaluation_hours":   in.RecentWindowHours,
					"is_domain_specific": in.DomainName != "",
				},
				Recommendation:   "Inspect SMTP 5xx response codes in the SMTP Errors tab, verify SPF/DKIM/DMARC alignment on sending domains, and audit recipient hygiene.",
				RecommendedRoute: "/analytics?tab=providers",
			})
		}
	}

	// 2. Deferral / Temporary Failure Spike Detection.
	if rates.DeliveryAttemptedCount >= minVol {
		baseMed, baseMad := RobustStats(deferHist)
		if rates.DeferralRatePct >= deferThresh || (len(deferHist) >= 4 && rates.DeferralRatePct >= baseMed+math.Max(8.0, 3.0*baseMad) && in.RecentCounters.DeferredActive >= 10) {
			sev := "warning"
			if rates.DeferralRatePct >= deferThresh*2.0 || in.RecentCounters.DeferredActive >= 75 {
				sev = "critical"
			}
			alerts = append(alerts, DetectedAlert{
				DedupKey:   "deferral_spike:" + scopeTag,
				TenantID:   in.TenantID,
				DomainName: in.DomainName,
				Severity:   sev,
				Category:   "deferral_spike",
				Title:      fmt.Sprintf("Elevated temporary deferral rate (%.1f%%)", rates.DeferralRatePct),
				Summary:    fmt.Sprintf("%d recipients are currently deferred across %d attempted deliveries (baseline median %.1f%%).", in.RecentCounters.DeferredActive, rates.DeliveryAttemptedCount, round1(baseMed)),
				Evidence: map[string]any{
					"deferred_active":   in.RecentCounters.DeferredActive,
					"attempted":         rates.DeliveryAttemptedCount,
					"deferral_rate_pct": rates.DeferralRatePct,
					"baseline_median":   round1(baseMed),
				},
				Recommendation:   "Check Mail Queue retry schedules and destination SMTP 4xx rate-limiting diagnostics. Consider routing throttled domains via an outbound relay.",
				RecommendedRoute: "/mail-queue",
			})
		}
	}

	// 3. Destination Provider / MX Degradation.
	provThreshold := minVol / 2
	if provThreshold < 10 {
		provThreshold = 10
	}
	for _, p := range in.Providers {
		if p.RecipientsTotal < provThreshold || p.RecipientDomain == "" {
			continue
		}
		failCount := p.DeferredCount + p.BouncedCount
		failPct := float64(failCount) * 100.0 / float64(p.RecipientsTotal)
		if failPct >= 25.0 || (p.BouncedCount >= 5 && float64(p.BouncedCount)*100.0/float64(p.RecipientsTotal) >= 10.0) {
			sev := "warning"
			if failPct >= 50.0 && failCount >= 20 {
				sev = "critical"
			}
			alerts = append(alerts, DetectedAlert{
				DedupKey:   fmt.Sprintf("provider_degradation:%s:%s", scopeTag, strings.ToLower(p.RecipientDomain)),
				TenantID:   in.TenantID,
				DomainName: in.DomainName,
				Severity:   sev,
				Category:   "provider_degradation",
				Title:      fmt.Sprintf("Delivery degradation to %s (%.1f%% failing/deferred)", p.RecipientDomain, failPct),
				Summary:    fmt.Sprintf("%d of %d deliveries to %s via route %s resulted in bounces (%d) or deferrals (%d).", failCount, p.RecipientsTotal, p.RecipientDomain, p.RouteUsed, p.BouncedCount, p.DeferredCount),
				Evidence: map[string]any{
					"recipient_domain": p.RecipientDomain,
					"route_used":       p.RouteUsed,
					"recipients_total": p.RecipientsTotal,
					"bounced_count":    p.BouncedCount,
					"deferred_count":   p.DeferredCount,
					"fail_pct":         round1(failPct),
					"avg_latency_ms":   round1(p.AvgLatencyMs),
				},
				Recommendation:   fmt.Sprintf("Review recent %s SMTP error responses and rDNS/IPv4/IPv6 reputation or assign an outbound relay for %s.", p.RecipientDomain, p.RecipientDomain),
				RecommendedRoute: "/analytics?tab=providers",
			})
		}
	}

	// 4. Outbound Volume Surge vs Unexpected Traffic Drop (requires >= 5 baseline days).
	if len(in.BaselineDays) >= 5 {
		outMed, outMad := RobustStats(outboundHist)
		if outMed >= 15 && in.RecentCounters.OutboundMessages >= 50 {
			surgeThreshold := math.Max(outMed*3.0, outMed+4.0*outMad)
			if float64(in.RecentCounters.OutboundMessages) >= surgeThreshold {
				alerts = append(alerts, DetectedAlert{
					DedupKey:   "outbound_surge:" + scopeTag,
					TenantID:   in.TenantID,
					DomainName: in.DomainName,
					Severity:   "warning",
					Category:   "outbound_surge",
					Title:      fmt.Sprintf("Unusual outbound sending surge (%d messages)", in.RecentCounters.OutboundMessages),
					Summary:    fmt.Sprintf("Outbound volume (%d in %dh) exceeded 3x historical daily median (%.0f). Review top sending mailboxes for potential credential abuse or bulk campaign activity.", in.RecentCounters.OutboundMessages, in.RecentWindowHours, outMed),
					Evidence: map[string]any{
						"outbound_messages": in.RecentCounters.OutboundMessages,
						"baseline_median":   round1(outMed),
						"baseline_mad":      round1(outMad),
						"surge_threshold":   round1(surgeThreshold),
					},
					Recommendation:   "Inspect the Domains & Mailboxes breakdown to identify the top sending account; verify legitimate bulk send or rotate credentials manually if unauthorized.",
					RecommendedRoute: "/analytics?tab=domains",
				})
			}
		}

		totMed, _ := RobustStats(totalHist)
		if totMed >= 30 && float64(in.RecentCounters.MessagesTotal) <= totMed*0.15 {
			alerts = append(alerts, DetectedAlert{
				DedupKey:   "traffic_drop:" + scopeTag,
				TenantID:   in.TenantID,
				DomainName: in.DomainName,
				Severity:   "warning",
				Category:   "traffic_drop",
				Title:      fmt.Sprintf("Sharp mail traffic drop (%d vs %.0f typical)", in.RecentCounters.MessagesTotal, totMed),
				Summary:    fmt.Sprintf("Observed only %d messages in the past %dh compared to a %.0f daily median. Check MTA listeners, DNS MX records, or upstream relay status.", in.RecentCounters.MessagesTotal, in.RecentWindowHours, totMed),
				Evidence: map[string]any{
					"recent_messages": in.RecentCounters.MessagesTotal,
					"baseline_median": round1(totMed),
				},
				Recommendation:   "Verify Stalwart service status, firewall ports 25/465/587, webhook health, and DNS MX resolution.",
				RecommendedRoute: "/system-health",
			})
		}
	}

	// 5. Queue Buildup (global server scope).
	if in.DomainName == "" && in.TenantID == "" && in.QueueDepth >= 25 {
		sev := "warning"
		if in.QueueDepth >= 150 {
			sev = "critical"
		}
		alerts = append(alerts, DetectedAlert{
			DedupKey:   "queue_buildup:global",
			Severity:   sev,
			Category:   "queue_buildup",
			Title:      fmt.Sprintf("Outbound queue depth elevated (%d messages queued)", in.QueueDepth),
			Summary:    fmt.Sprintf("%d messages are currently waiting in Stalwart delivery queues.", in.QueueDepth),
			Evidence: map[string]any{
				"queue_depth": in.QueueDepth,
			},
			Recommendation:   "Open Mail Queue to inspect stalled recipients, connection errors, or rate limits.",
			RecommendedRoute: "/mail-queue",
		})
	}

	// 6. Authentication Attack Pattern Detection.
	if in.AuthFailedRecent >= authThresh {
		sev := "warning"
		if in.AuthFailedRecent >= authThresh*4 || in.AuthUniqueIPsRecent >= 25 {
			sev = "critical"
		}
		alerts = append(alerts, DetectedAlert{
			DedupKey:   "auth_attack:" + scopeTag,
			TenantID:   in.TenantID,
			DomainName: in.DomainName,
			Severity:   sev,
			Category:   "auth_attack",
			Title:      fmt.Sprintf("SMTP/IMAP brute-force spike (%d failed logins)", in.AuthFailedRecent),
			Summary:    fmt.Sprintf("Detected %d authentication failures from %d distinct IPs targeting %d accounts.", in.AuthFailedRecent, in.AuthUniqueIPsRecent, in.AuthTargetedAccounts),
			Evidence: map[string]any{
				"auth_failed":       in.AuthFailedRecent,
				"unique_ips":        in.AuthUniqueIPsRecent,
				"targeted_accounts": in.AuthTargetedAccounts,
				"threshold":         authThresh,
			},
			Recommendation:   "Review attacking IPs in the Security & Auth tab and verify Fail2ban mail jails are active.",
			RecommendedRoute: "/analytics?tab=security",
		})
	}

	return alerts
}
