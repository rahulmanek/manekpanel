package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/analytics"
)

const maxAnalyticsWindowDays = 405

type resolvedAnalyticsScope struct {
	User        *authUser
	TenantID    *uuid.UUID
	PgTenantID  pgtype.UUID
	TenantKey   string
	Domain      string
	Direction   string
	RouteUsed   string
	From        time.Time
	To          time.Time
	Timezone    string
	Granularity string
}

func (s *server) resolveAnalyticsScope(
	ctx context.Context,
	u *authUser,
	fromStr, toStr, tzParam, domainParam, directionParam, routeParam, tenantParam, granParam string,
	defaultWindow time.Duration,
) (resolvedAnalyticsScope, error) {
	sc := resolvedAnalyticsScope{
		User:      u,
		Direction: strings.ToLower(strings.TrimSpace(directionParam)),
		RouteUsed: strings.TrimSpace(routeParam),
	}

	switch sc.Direction {
	case "", "inbound", "outbound", "internal", "system":
	default:
		return sc, huma.Error400BadRequest("invalid direction filter (must be inbound, outbound, internal, or system)")
	}

	tz := strings.TrimSpace(tzParam)
	if tz == "" {
		tz = s.effectiveServerTimezone(ctx)
	}
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return sc, huma.Error400BadRequest("invalid timezone identifier")
	}
	sc.Timezone = tz

	now := time.Now().UTC()
	toTs := now
	if strings.TrimSpace(toStr) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(toStr))
		if err != nil {
			return sc, huma.Error400BadRequest("invalid 'to' timestamp (RFC3339 required)")
		}
		toTs = parsed.UTC()
	}
	if defaultWindow <= 0 {
		defaultWindow = 7 * 24 * time.Hour
	}
	fromTs := toTs.Add(-defaultWindow)
	if strings.TrimSpace(fromStr) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(fromStr))
		if err != nil {
			return sc, huma.Error400BadRequest("invalid 'from' timestamp (RFC3339 required)")
		}
		fromTs = parsed.UTC()
	}
	if !fromTs.Before(toTs) {
		return sc, huma.Error400BadRequest("'from' must be earlier than 'to'")
	}
	span := toTs.Sub(fromTs)
	if span > maxAnalyticsWindowDays*24*time.Hour {
		return sc, huma.Error400BadRequest(fmt.Sprintf("date range cannot exceed %d days", maxAnalyticsWindowDays))
	}
	sc.From = fromTs
	sc.To = toTs

	gran := strings.ToLower(strings.TrimSpace(granParam))
	if gran == "" {
		switch {
		case span <= 48*time.Hour:
			gran = "hour"
		case span <= 90*24*time.Hour:
			gran = "day"
		case span <= 240*24*time.Hour:
			gran = "week"
		default:
			gran = "month"
		}
	}
	switch gran {
	case "hour":
		if span > 14*24*time.Hour {
			gran = "day"
		}
	case "day", "week", "month":
	default:
		return sc, huma.Error400BadRequest("invalid granularity (must be hour, day, week, or month)")
	}
	sc.Granularity = gran

	// Tenant Isolation
	if u.isGlobalAdmin() {
		if strings.TrimSpace(tenantParam) != "" {
			tid, err := uuid.Parse(strings.TrimSpace(tenantParam))
			if err != nil {
				return sc, huma.Error400BadRequest("invalid tenant_id UUID")
			}
			sc.TenantID = &tid
			sc.PgTenantID = pgtype.UUID{Bytes: tid, Valid: true}
			sc.TenantKey = tid.String()
		}
	} else {
		if u.TenantID == uuid.Nil {
			return sc, huma.Error403Forbidden("workspace tenant context required")
		}
		if strings.TrimSpace(tenantParam) != "" && strings.TrimSpace(tenantParam) != u.TenantID.String() {
			return sc, huma.Error403Forbidden("cross-tenant analytics access denied")
		}
		tid := u.TenantID
		sc.TenantID = &tid
		sc.PgTenantID = pgtype.UUID{Bytes: tid, Valid: true}
		sc.TenantKey = tid.String()
	}

	dom := strings.ToLower(strings.TrimSpace(domainParam))
	if dom != "" {
		if !u.isGlobalAdmin() {
			domRow, err := s.store.Q.GetDomainByName(ctx, dom)
			if err != nil {
				return sc, huma.Error403Forbidden("domain access denied or unavailable")
			}
			if !u.canAccessTenant(domRow.TenantID) {
				return sc, huma.Error403Forbidden("cross-tenant domain analytics access denied")
			}
		}
		sc.Domain = dom
	}

	return sc, nil
}

type AnalyticsDeltaMetric struct {
	DeltaPct   float64 `json:"delta_pct"`
	Comparable bool    `json:"comparable"`
}

type AnalyticsScopeDomain struct {
	Name        string `json:"name"`
	MailRouting string `json:"mail_routing"`
	Status      string `json:"status"`
}

type AnalyticsDataCoverage struct {
	RawLedgerMessages      int64    `json:"raw_ledger_messages"`
	EarliestLedgerAt       string   `json:"earliest_ledger_at,omitempty"`
	LatestLedgerAt         string   `json:"latest_ledger_at,omitempty"`
	LatestTelemetryAt      string   `json:"latest_telemetry_at,omitempty"`
	LastReconcileAt        string   `json:"last_reconcile_at,omitempty"`
	LastReconcileError     string   `json:"last_reconcile_error,omitempty"`
	PendingDirtyHours      int      `json:"pending_dirty_hours"`
	AuthHeaderCovered      int64    `json:"auth_header_covered"`
	AuthCoveragePct        float64  `json:"auth_coverage_pct"`
	RelayUnconfirmedCount  int64    `json:"relay_unconfirmed_count"`
	PendingUnresolvedCount int64    `json:"pending_unresolved_count"`
	Notes                  []string `json:"notes"`
}

type AnalyticsRuleBlockItem struct {
	RuleName    string `json:"rule_name"`
	RuleID      string `json:"rule_id,omitempty"`
	Direction   string `json:"direction"`
	FinalStatus string `json:"final_status"`
	HitCount    int64  `json:"hit_count"`
}

type AnalyticsTimeSeriesPoint struct {
	BucketTs              string `json:"bucket_ts"`
	MessagesTotal         int64  `json:"messages_total"`
	InboundMessages       int64  `json:"inbound_messages"`
	OutboundMessages      int64  `json:"outbound_messages"`
	InternalMessages      int64  `json:"internal_messages"`
	UniqueRecipients      int64  `json:"unique_recipients"`
	ConfirmedDelivered    int64  `json:"confirmed_delivered"`
	FirstAttemptDelivered int64  `json:"first_attempt_delivered"`
	RetriedDelivered      int64  `json:"retried_delivered"`
	RelayedHandoff        int64  `json:"relayed_handoff"`
	DeferredActive        int64  `json:"deferred_active"`
	BouncedHard           int64  `json:"bounced_hard"`
	BlockedPolicy         int64  `json:"blocked_policy"`
	BlockedSpam           int64  `json:"blocked_spam"`
	SpamComplaints        int64  `json:"spam_complaints"`
	TotalSizeBytes        int64  `json:"total_size_bytes"`
	AvgLatencyMs          int64  `json:"avg_latency_ms"`
}

type AnalyticsDomainItem struct {
	DomainName         string  `json:"domain_name"`
	MessagesTotal      int64   `json:"messages_total"`
	InboundMessages    int64   `json:"inbound_messages"`
	OutboundMessages   int64   `json:"outbound_messages"`
	UniqueRecipients   int64   `json:"unique_recipients"`
	ConfirmedDelivered int64   `json:"confirmed_delivered"`
	RelayedHandoff     int64   `json:"relayed_handoff"`
	DeferredActive     int64   `json:"deferred_active"`
	BouncedHard        int64   `json:"bounced_hard"`
	BlockedTotal       int64   `json:"blocked_total"`
	SpamComplaints     int64   `json:"spam_complaints"`
	TotalSizeBytes     int64   `json:"total_size_bytes"`
	ConfirmedRatePct   float64 `json:"confirmed_rate_pct"`
	HasConfirmedData   bool    `json:"has_confirmed_data"`
	SPFPassPct         float64 `json:"spf_pass_pct"`
	DKIMPassPct        float64 `json:"dkim_pass_pct"`
	DMARCPassPct       float64 `json:"dmarc_pass_pct"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
}

type AnalyticsMailboxItem struct {
	MailboxEmail       string  `json:"mailbox_email"`
	DomainName         string  `json:"domain_name"`
	MessagesTotal      int64   `json:"messages_total"`
	InboundMessages    int64   `json:"inbound_messages"`
	OutboundMessages   int64   `json:"outbound_messages"`
	UniqueRecipients   int64   `json:"unique_recipients"`
	ConfirmedDelivered int64   `json:"confirmed_delivered"`
	RelayedHandoff     int64   `json:"relayed_handoff"`
	DeferredActive     int64   `json:"deferred_active"`
	BouncedHard        int64   `json:"bounced_hard"`
	BlockedTotal       int64   `json:"blocked_total"`
	SpamComplaints     int64   `json:"spam_complaints"`
	TotalSizeBytes     int64   `json:"total_size_bytes"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
}

type AnalyticsProviderItem struct {
	RecipientDomain       string  `json:"recipient_domain"`
	PrimaryMxHost         string  `json:"primary_mx_host"`
	RouteUsed             string  `json:"route_used"`
	RecipientsTotal       int64   `json:"recipients_total"`
	ConfirmedDelivered    int64   `json:"confirmed_delivered"`
	FirstAttemptDelivered int64   `json:"first_attempt_delivered"`
	RelayedHandoff        int64   `json:"relayed_handoff"`
	DeferredCount         int64   `json:"deferred_count"`
	BouncedCount          int64   `json:"bounced_count"`
	AttemptsTotal         int64   `json:"attempts_total"`
	Smtp4xxCount          int64   `json:"smtp_4xx_count"`
	Smtp5xxCount          int64   `json:"smtp_5xx_count"`
	AvgLatencyMs          float64 `json:"avg_latency_ms"`
	MaxLatencyMs          int32   `json:"max_latency_ms"`
	ConfirmedRatePct      float64 `json:"confirmed_rate_pct"`
	HasConfirmedData      bool    `json:"has_confirmed_data"`
}

type AnalyticsSmtpErrorItem struct {
	Direction             string `json:"direction"`
	SmtpCode              int32  `json:"smtp_code"`
	EnhancedCode          string `json:"enhanced_code"`
	OutcomeStatus         string `json:"outcome_status"`
	SampleRecipientDomain string `json:"sample_recipient_domain"`
	SampleDiagnostic      string `json:"sample_diagnostic"`
	EventCount            int64  `json:"event_count"`
}

type AnalyticsSecurityIPItem struct {
	RemoteIP         string `json:"remote_ip"`
	FailCount        int64  `json:"fail_count"`
	BanCount         int64  `json:"ban_count"`
	TargetedAccounts int64  `json:"targeted_accounts"`
	LastSeenAt       string `json:"last_seen_at"`
}

type AnalyticsTargetedAccountItem struct {
	Username     string `json:"username"`
	DomainName   string `json:"domain_name"`
	FailCount    int64  `json:"fail_count"`
	SuccessCount int64  `json:"success_count"`
	DistinctIPs  int64  `json:"distinct_ips"`
	LastSeenAt   string `json:"last_seen_at"`
}

type AnalyticsSecurityTSItem struct {
	BucketTs     string `json:"bucket_ts"`
	AuthFailed   int64  `json:"auth_failed"`
	AuthSuccess  int64  `json:"auth_success"`
	Bans         int64  `json:"bans"`
	SmtpConnects int64  `json:"smtp_connects"`
}

type AnalyticsInfraPoint struct {
	SampledAt           string            `json:"sampled_at"`
	CPUPercent          float64           `json:"cpu_percent"`
	Load1m              float64           `json:"load_1m"`
	Load5m              float64           `json:"load_5m"`
	MemUsedMB           int64             `json:"mem_used_mb"`
	MemTotalMB          int64             `json:"mem_total_mb"`
	DiskUsedGB          float64           `json:"disk_used_gb"`
	DiskTotalGB         float64           `json:"disk_total_gb"`
	NetRxBps            int64             `json:"net_rx_bps"`
	NetTxBps            int64             `json:"net_tx_bps"`
	MailQueueDepth      int32             `json:"mail_queue_depth"`
	Fail2banBannedCount int32             `json:"fail2ban_banned_count"`
	ServicesStatus      map[string]string `json:"services_status"`
}

func formatTimeISO(t time.Time) string {
	if t.IsZero() || t.Year() <= 1971 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *server) registerAnalyticsRoutes() {
	// 1. Executive Analytics Overview + Period Comparison + Data Quality Coverage
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-overview",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/overview",
		Summary:     "Advanced mail analytics overview, rates, percentiles, comparison deltas, and telemetry coverage",
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		From      string `query:"from"`
		To        string `query:"to"`
		Tz        string `query:"tz"`
		Domain    string `query:"domain"`
		Direction string `query:"direction"`
		Route     string `query:"route"`
		TenantID  string `query:"tenant_id"`
		Compare   bool   `query:"compare"`
	}) (*struct {
		Body struct {
			Window struct {
				From        string `json:"from"`
				To          string `json:"to"`
				Timezone    string `json:"timezone"`
				Granularity string `json:"granularity"`
			} `json:"window"`
			Scope struct {
				IsGlobalAdmin bool                   `json:"is_global_admin"`
				TenantKey     string                 `json:"tenant_key"`
				Domain        string                 `json:"domain"`
				Domains       []AnalyticsScopeDomain `json:"domains"`
			} `json:"scope"`
			Summary         analytics.RollupCounters    `json:"summary"`
			Rates           analytics.DerivedRates      `json:"rates"`
			Latency         analytics.PercentileLatency `json:"latency"`
			PreviousSummary analytics.RollupCounters    `json:"previous_summary"`
			Deltas          struct {
				Messages           AnalyticsDeltaMetric `json:"messages"`
				ConfirmedDelivered AnalyticsDeltaMetric `json:"confirmed_delivered"`
				Bounced            AnalyticsDeltaMetric `json:"bounced"`
				Deferred           AnalyticsDeltaMetric `json:"deferred"`
				Blocked            AnalyticsDeltaMetric `json:"blocked"`
				AvgLatencyMs       AnalyticsDeltaMetric `json:"avg_latency_ms"`
			} `json:"deltas"`
			RuleBlocks          []AnalyticsRuleBlockItem `json:"rule_blocks"`
			DataCoverage        AnalyticsDataCoverage    `json:"data_coverage"`
			OpenAlertsCount     int64                    `json:"open_alerts_count"`
			CriticalAlertsCount int64                    `json:"critical_alerts_count"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, in.Domain, in.Direction, in.Route, in.TenantID, "", 7*24*time.Hour)
		if err != nil {
			return nil, err
		}

		// Ensure dirty hours settle quickly on demand if rollup queue is small
		if dirtyHrs, dErr := s.store.Q.ListDirtyAnalyticsHours(ctx, 8); dErr == nil && len(dirtyHrs) > 0 {
			_ = s.reconcileAnalyticsIncremental(ctx)
		}

		sumRow, err := s.store.Q.QueryAnalyticsSummary(ctx, db.QueryAnalyticsSummaryParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantKey:  sc.TenantKey,
			DomainName: sc.Domain,
			Direction:  sc.Direction,
			RouteUsed:  sc.RouteUsed,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		counters := rollupRowToCounters(sumRow)
		rates := analytics.ComputeDerivedRates(counters)
		latency := analytics.EstimateHistogramPercentiles(counters)

		if sc.To.Sub(sc.From) <= 14*24*time.Hour {
			if ex, exErr := s.store.Q.QueryExactLatencyPercentiles(ctx, db.QueryExactLatencyPercentilesParams{
				FromTs:     sc.From,
				ToTs:       sc.To,
				TenantKey:  sc.TenantKey,
				DomainName: sc.Domain,
				Direction:  sc.Direction,
				RouteUsed:  sc.RouteUsed,
			}); exErr == nil && ex.SampleCount > 0 {
				latency = analytics.PercentileLatency{
					Source:      "exact",
					SampleCount: ex.SampleCount,
					AvgMs:       rates.AvgLatencyMs,
					P50Ms:       ex.P50Ms,
					P95Ms:       ex.P95Ms,
					P99Ms:       ex.P99Ms,
					P50Bounded:  true,
					P95Bounded:  true,
					P99Bounded:  true,
				}
			}
		}

		span := sc.To.Sub(sc.From)
		prevFrom := sc.From.Add(-span)
		prevTo := sc.From
		var prevCounters analytics.RollupCounters
		if in.Compare || in.From == "" {
			if pRow, pErr := s.store.Q.QueryAnalyticsSummary(ctx, db.QueryAnalyticsSummaryParams{
				FromTs:     prevFrom,
				ToTs:       prevTo,
				TenantKey:  sc.TenantKey,
				DomainName: sc.Domain,
				Direction:  sc.Direction,
				RouteUsed:  sc.RouteUsed,
			}); pErr == nil {
				prevCounters = rollupRowToCounters(pRow)
			}
		}
		prevRates := analytics.ComputeDerivedRates(prevCounters)

		pct := func(cVal, pVal float64) AnalyticsDeltaMetric {
			d, ok := analytics.ComputeDeltaPct(cVal, pVal)
			return AnalyticsDeltaMetric{DeltaPct: d, Comparable: ok}
		}

		ruleRows, _ := s.store.Q.ListRuleBlockBreakdown(ctx, db.ListRuleBlockBreakdownParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantKey:  sc.TenantKey,
			DomainName: sc.Domain,
			RowLimit:   10,
		})
		rulesOut := make([]AnalyticsRuleBlockItem, 0, len(ruleRows))
		for _, r := range ruleRows {
			rulesOut = append(rulesOut, AnalyticsRuleBlockItem{
				RuleName:    r.RuleName,
				RuleID:      r.RuleID,
				Direction:   r.Direction,
				FinalStatus: r.FinalStatus,
				HitCount:    r.HitCount,
			})
		}

		covRow, _ := s.store.Q.QueryDataCoverageStats(ctx, db.QueryDataCoverageStatsParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantKey:  sc.TenantKey,
			DomainName: sc.Domain,
		})
		rollupState, _ := s.store.Q.GetAnalyticsRollupState(ctx)
		pendingDirty, _ := s.store.Q.ListDirtyAnalyticsHours(ctx, 100)

		covNotes := make([]string, 0, 4)
		if counters.MessagesTotal > covRow.RawLedgerMessages {
			covNotes = append(covNotes, fmt.Sprintf("Older messages (%d rolled up vs %d raw remaining) rely on durable historical rollups after raw ledger pruning.", counters.MessagesTotal, covRow.RawLedgerMessages))
		}
		if counters.RelayedHandoff > 0 {
			covNotes = append(covNotes, fmt.Sprintf("%d recipients were handed off to an SMTP relay without final downstream delivery webhooks.", counters.RelayedHandoff))
		}
		authCovPct := 0.0
		if covRow.RawLedgerMessages > 0 {
			authCovPct = float64(covRow.AuthHeaderCovered) * 100.0 / float64(covRow.RawLedgerMessages)
		}
		if covRow.RawLedgerMessages > 0 && authCovPct < 90 {
			covNotes = append(covNotes, fmt.Sprintf("SPF/DKIM/DMARC header telemetry is present on %.1f%% of raw messages in this window (outbound submission or pre-DATA rejects lack Authentication-Results headers).", authCovPct))
		}
		if len(covNotes) == 0 && counters.MessagesTotal > 0 {
			covNotes = append(covNotes, "Full rollup and telemetry coverage across the selected period.")
		}

		domScopeRows, _ := s.store.Q.ListAnalyticsDomainsScope(ctx, sc.PgTenantID)
		domainsOut := make([]AnalyticsScopeDomain, 0, len(domScopeRows))
		for _, d := range domScopeRows {
			domainsOut = append(domainsOut, AnalyticsScopeDomain{
				Name:        d.DomainName,
				MailRouting: d.MailRouting,
				Status:      d.Status,
			})
		}

		alertCounts, _ := s.store.Q.ListOpenAnalyticsAlertsCount(ctx, sc.PgTenantID)

		resp := &struct {
			Body struct {
				Window struct {
					From        string `json:"from"`
					To          string `json:"to"`
					Timezone    string `json:"timezone"`
					Granularity string `json:"granularity"`
				} `json:"window"`
				Scope struct {
					IsGlobalAdmin bool                   `json:"is_global_admin"`
					TenantKey     string                 `json:"tenant_key"`
					Domain        string                 `json:"domain"`
					Domains       []AnalyticsScopeDomain `json:"domains"`
				} `json:"scope"`
				Summary         analytics.RollupCounters    `json:"summary"`
				Rates           analytics.DerivedRates      `json:"rates"`
				Latency         analytics.PercentileLatency `json:"latency"`
				PreviousSummary analytics.RollupCounters    `json:"previous_summary"`
				Deltas          struct {
					Messages           AnalyticsDeltaMetric `json:"messages"`
					ConfirmedDelivered AnalyticsDeltaMetric `json:"confirmed_delivered"`
					Bounced            AnalyticsDeltaMetric `json:"bounced"`
					Deferred           AnalyticsDeltaMetric `json:"deferred"`
					Blocked            AnalyticsDeltaMetric `json:"blocked"`
					AvgLatencyMs       AnalyticsDeltaMetric `json:"avg_latency_ms"`
				} `json:"deltas"`
				RuleBlocks          []AnalyticsRuleBlockItem `json:"rule_blocks"`
				DataCoverage        AnalyticsDataCoverage    `json:"data_coverage"`
				OpenAlertsCount     int64                    `json:"open_alerts_count"`
				CriticalAlertsCount int64                    `json:"critical_alerts_count"`
			}
		}{}
		resp.Body.Window.From = sc.From.Format(time.RFC3339)
		resp.Body.Window.To = sc.To.Format(time.RFC3339)
		resp.Body.Window.Timezone = sc.Timezone
		resp.Body.Window.Granularity = sc.Granularity
		resp.Body.Scope.IsGlobalAdmin = u.isGlobalAdmin()
		resp.Body.Scope.TenantKey = sc.TenantKey
		resp.Body.Scope.Domain = sc.Domain
		resp.Body.Scope.Domains = domainsOut
		resp.Body.Summary = counters
		resp.Body.Rates = rates
		resp.Body.Latency = latency
		resp.Body.PreviousSummary = prevCounters
		resp.Body.Deltas.Messages = pct(float64(counters.MessagesTotal), float64(prevCounters.MessagesTotal))
		resp.Body.Deltas.ConfirmedDelivered = pct(float64(counters.ConfirmedDelivered), float64(prevCounters.ConfirmedDelivered))
		resp.Body.Deltas.Bounced = pct(float64(counters.BouncedHard), float64(prevCounters.BouncedHard))
		resp.Body.Deltas.Deferred = pct(float64(counters.DeferredActive), float64(prevCounters.DeferredActive))
		resp.Body.Deltas.Blocked = pct(float64(counters.BlockedPolicy+counters.BlockedSpam), float64(prevCounters.BlockedPolicy+prevCounters.BlockedSpam))
		resp.Body.Deltas.AvgLatencyMs = pct(rates.AvgLatencyMs, prevRates.AvgLatencyMs)
		resp.Body.RuleBlocks = rulesOut
		resp.Body.DataCoverage = AnalyticsDataCoverage{
			RawLedgerMessages:      covRow.RawLedgerMessages,
			EarliestLedgerAt:       formatTimeISO(covRow.EarliestLedgerAt),
			LatestLedgerAt:         formatTimeISO(covRow.LatestLedgerAt),
			LatestTelemetryAt:      formatTimeISO(covRow.LatestTelemetryAt),
			LastReconcileAt:        formatTimeISO(rollupState.LastReconcileAt.Time),
			LastReconcileError:     rollupState.LastError,
			PendingDirtyHours:      len(pendingDirty),
			AuthHeaderCovered:      covRow.AuthHeaderCovered,
			AuthCoveragePct:        authCovPct,
			RelayUnconfirmedCount:  covRow.RelayUnconfirmedCount,
			PendingUnresolvedCount: covRow.PendingUnresolvedCount,
			Notes:                  covNotes,
		}
		resp.Body.OpenAlertsCount = alertCounts.OpenCount
		resp.Body.CriticalAlertsCount = alertCounts.CriticalCount
		return resp, nil
	})

	// 2. Zero-Filled Timezone-Safe Time-Series
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-timeseries",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/timeseries",
		Summary:     "Zero-filled time-series across hours, days, weeks, or months in selected timezone",
	}, func(ctx context.Context, in *struct {
		Cookie      string `header:"Cookie"`
		From        string `query:"from"`
		To          string `query:"to"`
		Tz          string `query:"tz"`
		Granularity string `query:"granularity"`
		Domain      string `query:"domain"`
		Direction   string `query:"direction"`
		Route       string `query:"route"`
		TenantID    string `query:"tenant_id"`
		Compare     bool   `query:"compare"`
	}) (*struct {
		Body struct {
			Granularity    string                     `json:"granularity"`
			Timezone       string                     `json:"timezone"`
			Points         []AnalyticsTimeSeriesPoint `json:"points"`
			PreviousPoints []AnalyticsTimeSeriesPoint `json:"previous_points"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, in.Domain, in.Direction, in.Route, in.TenantID, in.Granularity, 7*24*time.Hour)
		if err != nil {
			return nil, err
		}

		mapRows := func(rows []db.QueryAnalyticsTimeSeriesZeroFilledRow) []AnalyticsTimeSeriesPoint {
			out := make([]AnalyticsTimeSeriesPoint, 0, len(rows))
			for _, r := range rows {
				var avgLat int64
				if r.LatencySamples > 0 {
					avgLat = r.LatencySumMs / r.LatencySamples
				}
				out = append(out, AnalyticsTimeSeriesPoint{
					BucketTs:              r.BucketTs.UTC().Format(time.RFC3339),
					MessagesTotal:         r.MessagesTotal,
					InboundMessages:       r.InboundMessages,
					OutboundMessages:      r.OutboundMessages,
					InternalMessages:      r.InternalMessages,
					UniqueRecipients:      r.UniqueRecipients,
					ConfirmedDelivered:    r.ConfirmedDelivered,
					FirstAttemptDelivered: r.FirstAttemptDelivered,
					RetriedDelivered:      r.RetriedDelivered,
					RelayedHandoff:        r.RelayedHandoff,
					DeferredActive:        r.DeferredActive,
					BouncedHard:           r.BouncedHard,
					BlockedPolicy:         r.BlockedPolicy,
					BlockedSpam:           r.BlockedSpam,
					SpamComplaints:        r.SpamComplaints,
					TotalSizeBytes:        r.TotalSizeBytes,
					AvgLatencyMs:          avgLat,
				})
			}
			return out
		}

		curRows, err := s.store.Q.QueryAnalyticsTimeSeriesZeroFilled(ctx, db.QueryAnalyticsTimeSeriesZeroFilledParams{
			Granularity: sc.Granularity,
			Tz:          sc.Timezone,
			FromTs:      sc.From,
			ToTs:        sc.To,
			TenantKey:   sc.TenantKey,
			DomainName:  sc.Domain,
			Direction:   sc.Direction,
			RouteUsed:   sc.RouteUsed,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}

		var prevPts []AnalyticsTimeSeriesPoint
		if in.Compare {
			span := sc.To.Sub(sc.From)
			if pRows, pErr := s.store.Q.QueryAnalyticsTimeSeriesZeroFilled(ctx, db.QueryAnalyticsTimeSeriesZeroFilledParams{
				Granularity: sc.Granularity,
				Tz:          sc.Timezone,
				FromTs:      sc.From.Add(-span),
				ToTs:        sc.From,
				TenantKey:   sc.TenantKey,
				DomainName:  sc.Domain,
				Direction:   sc.Direction,
				RouteUsed:   sc.RouteUsed,
			}); pErr == nil {
				prevPts = mapRows(pRows)
			}
		}
		if prevPts == nil {
			prevPts = []AnalyticsTimeSeriesPoint{}
		}

		out := &struct {
			Body struct {
				Granularity    string                     `json:"granularity"`
				Timezone       string                     `json:"timezone"`
				Points         []AnalyticsTimeSeriesPoint `json:"points"`
				PreviousPoints []AnalyticsTimeSeriesPoint `json:"previous_points"`
			}
		}{}
		out.Body.Granularity = sc.Granularity
		out.Body.Timezone = sc.Timezone
		out.Body.Points = mapRows(curRows)
		out.Body.PreviousPoints = prevPts
		return out, nil
	})

	// 3. Domain Performance Breakdown
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-domains",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/domains",
		Summary:     "Per-domain delivery, compliance, and volume performance breakdown",
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		From      string `query:"from"`
		To        string `query:"to"`
		Tz        string `query:"tz"`
		Direction string `query:"direction"`
		TenantID  string `query:"tenant_id"`
		Limit     int32  `query:"limit"`
	}) (*struct {
		Body struct {
			Items []AnalyticsDomainItem `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, "", in.Direction, "", in.TenantID, "", 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		lim := in.Limit
		if lim <= 0 || lim > 200 {
			lim = 100
		}
		rows, err := s.store.Q.ListAnalyticsDomainsBreakdown(ctx, db.ListAnalyticsDomainsBreakdownParams{
			FromTs:    sc.From,
			ToTs:      sc.To,
			TenantKey: sc.TenantKey,
			Direction: sc.Direction,
			RowLimit:  lim,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]AnalyticsDomainItem, 0, len(rows))
		for _, r := range rows {
			denom := r.ConfirmedDelivered + r.BouncedHard
			confPct := 0.0
			if denom > 0 {
				confPct = float64(r.ConfirmedDelivered) * 100.0 / float64(denom)
			}
			authPct := func(p, f int64) float64 {
				if p+f == 0 {
					return 0
				}
				return float64(p) * 100.0 / float64(p+f)
			}
			avgLat := 0.0
			if r.LatencySamples > 0 {
				avgLat = float64(r.LatencySumMs) / float64(r.LatencySamples)
			}
			items = append(items, AnalyticsDomainItem{
				DomainName:         r.DomainName,
				MessagesTotal:      r.MessagesTotal,
				InboundMessages:    r.InboundMessages,
				OutboundMessages:   r.OutboundMessages,
				UniqueRecipients:   r.UniqueRecipients,
				ConfirmedDelivered: r.ConfirmedDelivered,
				RelayedHandoff:     r.RelayedHandoff,
				DeferredActive:     r.DeferredActive,
				BouncedHard:        r.BouncedHard,
				BlockedTotal:       r.BlockedTotal,
				SpamComplaints:     r.SpamComplaints,
				TotalSizeBytes:     r.TotalSizeBytes,
				ConfirmedRatePct:   confPct,
				HasConfirmedData:   denom > 0,
				SPFPassPct:         authPct(r.SpfPass, r.SpfFail),
				DKIMPassPct:        authPct(r.DkimPass, r.DkimFail),
				DMARCPassPct:       authPct(r.DmarcPass, r.DmarcFail),
				AvgLatencyMs:       avgLat,
			})
		}
		out := &struct {
			Body struct {
				Items []AnalyticsDomainItem `json:"items"`
			}
		}{}
		out.Body.Items = items
		return out, nil
	})

	// 4. Mailbox Performance & Volume Breakdown
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-mailboxes",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/mailboxes",
		Summary:     "Mailbox-level sending and receiving volume, bounces, and blocks",
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		From      string `query:"from"`
		To        string `query:"to"`
		Tz        string `query:"tz"`
		Domain    string `query:"domain"`
		Direction string `query:"direction"`
		TenantID  string `query:"tenant_id"`
		Limit     int32  `query:"limit"`
	}) (*struct {
		Body struct {
			Items []AnalyticsMailboxItem `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, in.Domain, in.Direction, "", in.TenantID, "", 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		lim := in.Limit
		if lim <= 0 || lim > 250 {
			lim = 100
		}
		mbDir := sc.Direction
		if mbDir == "internal" {
			mbDir = ""
		}
		rows, err := s.store.Q.ListAnalyticsMailboxesBreakdown(ctx, db.ListAnalyticsMailboxesBreakdownParams{
			FromDate:   pgtype.Date{Time: sc.From.UTC(), Valid: true},
			ToDate:     pgtype.Date{Time: sc.To.UTC(), Valid: true},
			TenantKey:  sc.TenantKey,
			DomainName: sc.Domain,
			Direction:  mbDir,
			RowLimit:   lim,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]AnalyticsMailboxItem, 0, len(rows))
		for _, r := range rows {
			avgLat := 0.0
			if r.LatencySamples > 0 {
				avgLat = float64(r.LatencySumMs) / float64(r.LatencySamples)
			}
			items = append(items, AnalyticsMailboxItem{
				MailboxEmail:       r.MailboxEmail,
				DomainName:         r.DomainName,
				MessagesTotal:      r.MessagesTotal,
				InboundMessages:    r.InboundMessages,
				OutboundMessages:   r.OutboundMessages,
				UniqueRecipients:   r.UniqueRecipients,
				ConfirmedDelivered: r.ConfirmedDelivered,
				RelayedHandoff:     r.RelayedHandoff,
				DeferredActive:     r.DeferredActive,
				BouncedHard:        r.BouncedHard,
				BlockedTotal:       r.BlockedTotal,
				SpamComplaints:     r.SpamComplaints,
				TotalSizeBytes:     r.TotalSizeBytes,
				AvgLatencyMs:       avgLat,
			})
		}
		out := &struct {
			Body struct {
				Items []AnalyticsMailboxItem `json:"items"`
			}
		}{}
		out.Body.Items = items
		return out, nil
	})

	// 5. Destination Providers, MX Hosts, Delivery Routes & SMTP Response Codes
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-providers",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/providers",
		Summary:     "External recipient domains, MX hosts, delivery routes, and SMTP response breakdown",
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		From     string `query:"from"`
		To       string `query:"to"`
		Tz       string `query:"tz"`
		Route    string `query:"route"`
		TenantID string `query:"tenant_id"`
		Limit    int32  `query:"limit"`
	}) (*struct {
		Body struct {
			Providers  []AnalyticsProviderItem  `json:"providers"`
			SmtpErrors []AnalyticsSmtpErrorItem `json:"smtp_errors"`
			QueueDepth int                      `json:"queue_depth"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, "", "", in.Route, in.TenantID, "", 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		lim := in.Limit
		if lim <= 0 || lim > 250 {
			lim = 100
		}
		provRows, err := s.store.Q.ListAnalyticsProvidersBreakdown(ctx, db.ListAnalyticsProvidersBreakdownParams{
			FromDate:  pgtype.Date{Time: sc.From.UTC(), Valid: true},
			ToDate:    pgtype.Date{Time: sc.To.UTC(), Valid: true},
			TenantKey: sc.TenantKey,
			RouteUsed: sc.RouteUsed,
			RowLimit:  lim,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		providers := make([]AnalyticsProviderItem, 0, len(provRows))
		for _, r := range provRows {
			denom := r.ConfirmedDelivered + r.BouncedCount
			confPct := 0.0
			if denom > 0 {
				confPct = float64(r.ConfirmedDelivered) * 100.0 / float64(denom)
			}
			avgLat := 0.0
			if r.LatencySamples > 0 {
				avgLat = float64(r.LatencySumMs) / float64(r.LatencySamples)
			}
			providers = append(providers, AnalyticsProviderItem{
				RecipientDomain:       r.RecipientDomain,
				PrimaryMxHost:         r.PrimaryMxHost,
				RouteUsed:             r.RouteUsed,
				RecipientsTotal:       r.RecipientsTotal,
				ConfirmedDelivered:    r.ConfirmedDelivered,
				FirstAttemptDelivered: r.FirstAttemptDelivered,
				RelayedHandoff:        r.RelayedHandoff,
				DeferredCount:         r.DeferredCount,
				BouncedCount:          r.BouncedCount,
				AttemptsTotal:         r.AttemptsTotal,
				Smtp4xxCount:          r.Smtp4xxCount,
				Smtp5xxCount:          r.Smtp5xxCount,
				AvgLatencyMs:          avgLat,
				MaxLatencyMs:          r.LatencyMaxMs,
				ConfirmedRatePct:      confPct,
				HasConfirmedData:      denom > 0,
			})
		}

		errRows, _ := s.store.Q.ListAnalyticsSmtpErrors(ctx, db.ListAnalyticsSmtpErrorsParams{
			FromDate:  pgtype.Date{Time: sc.From.UTC(), Valid: true},
			ToDate:    pgtype.Date{Time: sc.To.UTC(), Valid: true},
			TenantKey: sc.TenantKey,
			Direction: sc.Direction,
			RowLimit:  100,
		})
		smtpErrs := make([]AnalyticsSmtpErrorItem, 0, len(errRows))
		for _, se := range errRows {
			smtpErrs = append(smtpErrs, AnalyticsSmtpErrorItem{
				Direction:             se.Direction,
				SmtpCode:              se.SmtpCode,
				EnhancedCode:          se.EnhancedCode,
				OutcomeStatus:         se.OutcomeStatus,
				SampleRecipientDomain: se.SampleRecipientDomain,
				SampleDiagnostic:      se.SampleDiagnostic,
				EventCount:            se.EventCount,
			})
		}

		queueDepth := 0
		if u.isGlobalAdmin() && s.stalwart != nil {
			if qi, qErr := s.stalwart.ListQueue(ctx); qErr == nil {
				queueDepth = len(qi)
			}
		}

		out := &struct {
			Body struct {
				Providers  []AnalyticsProviderItem  `json:"providers"`
				SmtpErrors []AnalyticsSmtpErrorItem `json:"smtp_errors"`
				QueueDepth int                      `json:"queue_depth"`
			}
		}{}
		out.Body.Providers = providers
		out.Body.SmtpErrors = smtpErrs
		out.Body.QueueDepth = queueDepth
		return out, nil
	})

	// 6. Security, SMTP Authentication Failures, Bans & Targeted Accounts
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-security",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/security",
		Summary:     "SMTP/IMAP authentication failures, brute-force IPs, targeted mailboxes, and bans",
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		From     string `query:"from"`
		To       string `query:"to"`
		Tz       string `query:"tz"`
		Domain   string `query:"domain"`
		TenantID string `query:"tenant_id"`
	}) (*struct {
		Body struct {
			Summary struct {
				AuthFailed             int64 `json:"auth_failed"`
				AuthSuccess            int64 `json:"auth_success"`
				AuthBans               int64 `json:"auth_bans"`
				Fail2banBans           int64 `json:"fail2ban_bans"`
				SmtpConnections        int64 `json:"smtp_connections"`
				SmtpTlsErrors          int64 `json:"smtp_tls_errors"`
				UniqueAttackingIPs     int64 `json:"unique_attacking_ips"`
				UniqueTargetedAccounts int64 `json:"unique_targeted_accounts"`
				UsingRollups           bool  `json:"using_rollups"`
				TsGranularity          string `json:"ts_granularity"`
				RawRetentionDays       int32 `json:"raw_retention_days"`
				AggregateRetentionDays int32 `json:"aggregate_retention_days"`
			} `json:"summary"`
			TimeSeries       []AnalyticsSecurityTSItem      `json:"timeseries"`
			TopAttackingIPs  []AnalyticsSecurityIPItem      `json:"top_attacking_ips"`
			TargetedAccounts []AnalyticsTargetedAccountItem `json:"targeted_accounts"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, in.Tz, in.Domain, "", "", in.TenantID, "", 7*24*time.Hour)
		if err != nil {
			return nil, err
		}

		liveSum, _ := s.store.Q.QuerySecuritySummary(ctx, db.QuerySecuritySummaryParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantID:   sc.PgTenantID,
			DomainName: sc.Domain,
		})

		// If querying beyond raw security_events retention (default 90d), supplement counts cleanly from daily rollups.
		settings, _ := s.store.Q.GetAnalyticsSettings(ctx)
		usingRollups := false
		authFailed := liveSum.AuthFailed
		authSuccess := liveSum.AuthSuccess
		authBans := liveSum.AuthBans
		f2bBans := liveSum.Fail2banBans
		smtpConn := liveSum.SmtpConnections
		tlsErrs := liveSum.SmtpTlsErrors
		useDailyRollupTS := sc.To.Sub(sc.From) > 14*24*time.Hour ||
			(settings.SecurityEventsRetentionDays > 0 && time.Since(sc.From) > time.Duration(settings.SecurityEventsRetentionDays)*24*time.Hour)
		if useDailyRollupTS {
			if rSum, rErr := s.store.Q.QuerySecuritySummaryFromRollups(ctx, db.QuerySecuritySummaryFromRollupsParams{
				FromDate:   pgtype.Date{Time: sc.From.UTC(), Valid: true},
				ToDate:     pgtype.Date{Time: sc.To.UTC(), Valid: true},
				TenantKey:  sc.TenantKey,
				DomainName: sc.Domain,
			}); rErr == nil {
				if rSum.AuthFailed > authFailed || rSum.AuthSuccess > authSuccess || rSum.AuthBans > authBans || rSum.Fail2banBans > f2bBans || rSum.SmtpConnections > smtpConn || rSum.SmtpTlsErrors > tlsErrs {
					usingRollups = true
				}
				if rSum.AuthFailed > authFailed {
					authFailed = rSum.AuthFailed
				}
				if rSum.AuthSuccess > authSuccess {
					authSuccess = rSum.AuthSuccess
				}
				if rSum.AuthBans > authBans {
					authBans = rSum.AuthBans
				}
				if rSum.Fail2banBans > f2bBans {
					f2bBans = rSum.Fail2banBans
				}
				if rSum.SmtpConnections > smtpConn {
					smtpConn = rSum.SmtpConnections
				}
				if rSum.SmtpTlsErrors > tlsErrs {
					tlsErrs = rSum.SmtpTlsErrors
				}
			}
		}

		tsOut := make([]AnalyticsSecurityTSItem, 0, 64)
		tsGran := "hour"
		if useDailyRollupTS {
			tsGran = "day"
			rRows, _ := s.store.Q.ListSecurityTimeSeriesFromRollups(ctx, db.ListSecurityTimeSeriesFromRollupsParams{
				FromDate:   pgtype.Date{Time: sc.From.UTC(), Valid: true},
				ToDate:     pgtype.Date{Time: sc.To.UTC(), Valid: true},
				TenantKey:  sc.TenantKey,
				DomainName: sc.Domain,
			})
			for _, r := range rRows {
				tsOut = append(tsOut, AnalyticsSecurityTSItem{
					BucketTs:     r.BucketDate.Time.UTC().Format(time.RFC3339),
					AuthFailed:   r.AuthFailed,
					AuthSuccess:  r.AuthSuccess,
					Bans:         r.Bans,
					SmtpConnects: r.SmtpConnects,
				})
			}
		} else {
			tsRows, _ := s.store.Q.ListSecurityTimeSeriesZeroFilled(ctx, db.ListSecurityTimeSeriesZeroFilledParams{
				FromTs:     sc.From,
				ToTs:       sc.To,
				TenantID:   sc.PgTenantID,
				DomainName: sc.Domain,
			})
			for _, r := range tsRows {
				tsOut = append(tsOut, AnalyticsSecurityTSItem{
					BucketTs:     r.BucketTs.UTC().Format(time.RFC3339),
					AuthFailed:   r.AuthFailed,
					AuthSuccess:  r.AuthSuccess,
					Bans:         r.Bans,
					SmtpConnects: r.SmtpConnects,
				})
			}
		}

		ipRows, _ := s.store.Q.ListTopAttackingIPs(ctx, db.ListTopAttackingIPsParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantID:   sc.PgTenantID,
			DomainName: sc.Domain,
			RowLimit:   25,
		})
		ipOut := make([]AnalyticsSecurityIPItem, 0, len(ipRows))
		for _, r := range ipRows {
			ipAddr := r.RemoteIp
			// Privacy boundary: tenants only see truncated/masked remote source IPs unless global admin.
			if !u.isGlobalAdmin() {
				ipAddr = maskIPAddress(ipAddr)
			}
			ipOut = append(ipOut, AnalyticsSecurityIPItem{
				RemoteIP:         ipAddr,
				FailCount:        r.FailCount,
				BanCount:         r.BanCount,
				TargetedAccounts: r.TargetedAccounts,
				LastSeenAt:       formatTimeISO(r.LastSeenAt),
			})
		}

		acctRows, _ := s.store.Q.ListTopTargetedAccounts(ctx, db.ListTopTargetedAccountsParams{
			FromTs:     sc.From,
			ToTs:       sc.To,
			TenantID:   sc.PgTenantID,
			DomainName: sc.Domain,
			RowLimit:   25,
		})
		acctOut := make([]AnalyticsTargetedAccountItem, 0, len(acctRows))
		for _, r := range acctRows {
			acctOut = append(acctOut, AnalyticsTargetedAccountItem{
				Username:     r.Username,
				DomainName:   r.DomainName,
				FailCount:    r.FailCount,
				SuccessCount: r.SuccessCount,
				DistinctIPs:  r.DistinctIps,
				LastSeenAt:   formatTimeISO(r.LastSeenAt),
			})
		}

		out := &struct {
			Body struct {
				Summary struct {
					AuthFailed             int64 `json:"auth_failed"`
					AuthSuccess            int64 `json:"auth_success"`
					AuthBans               int64 `json:"auth_bans"`
					Fail2banBans           int64 `json:"fail2ban_bans"`
					SmtpConnections        int64 `json:"smtp_connections"`
					SmtpTlsErrors          int64 `json:"smtp_tls_errors"`
					UniqueAttackingIPs     int64 `json:"unique_attacking_ips"`
					UniqueTargetedAccounts int64 `json:"unique_targeted_accounts"`
					UsingRollups           bool  `json:"using_rollups"`
					TsGranularity          string `json:"ts_granularity"`
					RawRetentionDays       int32 `json:"raw_retention_days"`
					AggregateRetentionDays int32 `json:"aggregate_retention_days"`
				} `json:"summary"`
				TimeSeries       []AnalyticsSecurityTSItem      `json:"timeseries"`
				TopAttackingIPs  []AnalyticsSecurityIPItem      `json:"top_attacking_ips"`
				TargetedAccounts []AnalyticsTargetedAccountItem `json:"targeted_accounts"`
			}
		}{}
		out.Body.Summary.AuthFailed = authFailed
		out.Body.Summary.AuthSuccess = authSuccess
		out.Body.Summary.AuthBans = authBans
		out.Body.Summary.Fail2banBans = f2bBans
		out.Body.Summary.SmtpConnections = smtpConn
		out.Body.Summary.SmtpTlsErrors = tlsErrs
		out.Body.Summary.UniqueAttackingIPs = liveSum.UniqueAttackingIps
		out.Body.Summary.UniqueTargetedAccounts = liveSum.UniqueTargetedAccounts
		out.Body.Summary.UsingRollups = usingRollups || useDailyRollupTS
		out.Body.Summary.TsGranularity = tsGran
		out.Body.Summary.RawRetentionDays = settings.SecurityEventsRetentionDays
		out.Body.Summary.AggregateRetentionDays = settings.AnalyticsRetentionDays
		out.Body.TimeSeries = tsOut
		out.Body.TopAttackingIPs = ipOut
		out.Body.TargetedAccounts = acctOut
		return out, nil
	})

	// 7. Historical Infrastructure Metrics (Admin-Only)
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-infrastructure",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/infrastructure",
		Summary:     "Historical CPU, RAM, disk, network RX/TX, queue depth, and service uptime telemetry (admin only)",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		From   string `query:"from"`
		To     string `query:"to"`
	}) (*struct {
		Body struct {
			Points                 []AnalyticsInfraPoint `json:"points"`
			Latest                 *AnalyticsInfraPoint  `json:"latest,omitempty"`
			Resolution             string                `json:"resolution"`
			RawRetentionDays       int32                 `json:"raw_retention_days"`
			AggregateRetentionDays int32                 `json:"aggregate_retention_days"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		sc, err := s.resolveAnalyticsScope(ctx, u, in.From, in.To, "UTC", "", "", "", "", "", 24*time.Hour)
		if err != nil {
			return nil, err
		}

		settings, _ := s.store.Q.GetAnalyticsSettings(ctx)
		span := sc.To.Sub(sc.From)
		useRollups := span > 14*24*time.Hour ||
			(settings.InfraRetentionDays > 0 && time.Since(sc.From) > time.Duration(settings.InfraRetentionDays)*24*time.Hour)
		useHourlySeries := !useRollups && span > 32*time.Hour
		resLabel := "1m_samples"

		toInfraPoint := func(r db.ServerMetricsSample) AnalyticsInfraPoint {
			svcs := map[string]string{}
			_ = json.Unmarshal(r.ServicesStatus, &svcs)
			return AnalyticsInfraPoint{
				SampledAt:           r.SampledAt.UTC().Format(time.RFC3339),
				CPUPercent:          r.CpuPercent,
				Load1m:              r.Load1m,
				Load5m:              r.Load5m,
				MemUsedMB:           r.MemUsedMb,
				MemTotalMB:          r.MemTotalMb,
				DiskUsedGB:          r.DiskUsedGb,
				DiskTotalGB:         r.DiskTotalGb,
				NetRxBps:            r.NetRxBps,
				NetTxBps:            r.NetTxBps,
				MailQueueDepth:      r.MailQueueDepth,
				Fail2banBannedCount: r.Fail2banBannedCount,
				ServicesStatus:      svcs,
			}
		}

		var latestPtr *AnalyticsInfraPoint
		if latestSample, lErr := s.store.Q.GetLatestServerMetricsSample(ctx); lErr == nil {
			lp := toInfraPoint(latestSample)
			latestPtr = &lp
		}

		pts := make([]AnalyticsInfraPoint, 0, 256)
		if useRollups {
			resLabel = "daily_rollups"
			rRows, err := s.store.Q.ListServerMetricsDailyRollups(ctx, db.ListServerMetricsDailyRollupsParams{
				FromDate: pgtype.Date{Time: sc.From.UTC(), Valid: true},
				ToDate:   pgtype.Date{Time: sc.To.UTC(), Valid: true},
			})
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
			memTotalBaseline := int64(0)
			if latestPtr != nil && latestPtr.MemTotalMB > 0 {
				memTotalBaseline = latestPtr.MemTotalMB
			}
			for _, rr := range rRows {
				var memUsedEst int64
				memTot := int64(100)
				if memTotalBaseline > 0 {
					memTot = memTotalBaseline
					memUsedEst = int64(rr.MemUsedPctAvg * float64(memTot) / 100.0)
				} else {
					memUsedEst = int64(rr.MemUsedPctAvg)
				}
				pts = append(pts, AnalyticsInfraPoint{
					SampledAt:           rr.BucketDate.Time.UTC().Format(time.RFC3339),
					CPUPercent:          rr.CpuAvg,
					Load1m:              rr.Load1mAvg,
					Load5m:              0,
					MemUsedMB:           memUsedEst,
					MemTotalMB:          memTot,
					DiskUsedGB:          rr.DiskUsedGbMax,
					DiskTotalGB:         0,
					NetRxBps:            rr.NetRxBpsAvg,
					NetTxBps:            rr.NetTxBpsAvg,
					MailQueueDepth:      int32(rr.QueueDepthMax),
					Fail2banBannedCount: rr.Fail2banBannedMax,
					ServicesStatus:      map[string]string{},
				})
			}
		} else if useHourlySeries {
			resLabel = "hourly_samples"
			hRows, err := s.store.Q.ListServerMetricsHourlySeries(ctx, db.ListServerMetricsHourlySeriesParams{
				FromTs: sc.From,
				ToTs:   sc.To,
			})
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
			for _, hr := range hRows {
				pts = append(pts, AnalyticsInfraPoint{
					SampledAt:           hr.SampledAt.UTC().Format(time.RFC3339),
					CPUPercent:          hr.CpuPercent,
					Load1m:              hr.Load1m,
					Load5m:              hr.Load5m,
					MemUsedMB:           hr.MemUsedMb,
					MemTotalMB:          hr.MemTotalMb,
					DiskUsedGB:          hr.DiskUsedGb,
					DiskTotalGB:         hr.DiskTotalGb,
					NetRxBps:            hr.NetRxBps,
					NetTxBps:            hr.NetTxBps,
					MailQueueDepth:      hr.MailQueueDepth,
					Fail2banBannedCount: hr.Fail2banBannedCount,
					ServicesStatus:      map[string]string{},
				})
			}
		}

		if len(pts) == 0 && !useRollups {
			resLabel = "1m_samples"
			rows, err := s.store.Q.ListServerMetricsSeries(ctx, db.ListServerMetricsSeriesParams{
				FromTs: sc.From,
				ToTs:   sc.To,
			})
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
			step := 1
			if len(rows) > 300 {
				step = len(rows) / 300
				if step < 1 {
					step = 1
				}
			}
			for i := 0; i < len(rows); i += step {
				pts = append(pts, toInfraPoint(rows[i]))
			}
			if latestPtr == nil && len(rows) > 0 {
				lp := toInfraPoint(rows[len(rows)-1])
				latestPtr = &lp
			}
		}
		if latestPtr == nil && s.agent != nil {
			// Live snapshot fallback before first ticker fires
			if st, aErr := s.agent.SystemStatus(ctx); aErr == nil && st != nil {
				svcs := map[string]string{}
				for _, svc := range st.Services {
					svcs[svc.Name] = svc.State
				}
				lp := AnalyticsInfraPoint{
					SampledAt:      time.Now().UTC().Format(time.RFC3339),
					CPUPercent:     st.CPUPercent,
					Load1m:         st.LoadAvg1,
					Load5m:         st.LoadAvg5,
					MemUsedMB:      int64(st.MemUsedMB),
					MemTotalMB:     int64(st.MemTotalMB),
					DiskUsedGB:     float64(st.DiskUsedGB),
					DiskTotalGB:    float64(st.DiskTotalGB),
					NetRxBps:       st.NetRxBps,
					NetTxBps:       st.NetTxBps,
					ServicesStatus: svcs,
				}
				latestPtr = &lp
			}
		}

		out := &struct {
			Body struct {
				Points                 []AnalyticsInfraPoint `json:"points"`
				Latest                 *AnalyticsInfraPoint  `json:"latest,omitempty"`
				Resolution             string                `json:"resolution"`
				RawRetentionDays       int32                 `json:"raw_retention_days"`
				AggregateRetentionDays int32                 `json:"aggregate_retention_days"`
			}
		}{}
		out.Body.Points = pts
		out.Body.Latest = latestPtr
		out.Body.Resolution = resLabel
		out.Body.RawRetentionDays = settings.InfraRetentionDays
		out.Body.AggregateRetentionDays = settings.AnalyticsRetentionDays
		return out, nil
	})

	// 8. Proactive Operational Alerts (List, Acknowledge, Resolve)
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-alerts-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/alerts",
		Summary:     "List tenant-isolated anomaly detection and operational health alerts",
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		Status   string `query:"status"`
		TenantID string `query:"tenant_id"`
		Limit    int32  `query:"limit"`
	}) (*struct {
		Body struct {
			Items []db.AnalyticsAlert `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var pgTid pgtype.UUID
		if u.isGlobalAdmin() {
			if strings.TrimSpace(in.TenantID) != "" {
				tid, pErr := uuid.Parse(strings.TrimSpace(in.TenantID))
				if pErr != nil {
					return nil, huma.Error400BadRequest("invalid tenant_id")
				}
				pgTid = pgtype.UUID{Bytes: tid, Valid: true}
			}
		} else {
			if u.TenantID == uuid.Nil {
				return nil, huma.Error403Forbidden("tenant context required")
			}
			pgTid = pgtype.UUID{Bytes: u.TenantID, Valid: true}
		}
		lim := in.Limit
		if lim <= 0 || lim > 200 {
			lim = 50
		}
		rows, err := s.store.Q.ListAnalyticsAlerts(ctx, db.ListAnalyticsAlertsParams{
			TenantID: pgTid,
			Status:   strings.TrimSpace(in.Status),
			RowLimit: lim,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.AnalyticsAlert{}
		}
		out := &struct {
			Body struct {
				Items []db.AnalyticsAlert `json:"items"`
			}
		}{}
		out.Body.Items = rows
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-alert-ack",
		Method:      http.MethodPost,
		Path:        "/api/v1/analytics/alerts/{id}/acknowledge",
		Summary:     "Acknowledge an active operational analytics alert",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body db.AnalyticsAlert
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, pErr := uuid.Parse(in.ID)
		if pErr != nil {
			return nil, huma.Error400BadRequest("invalid alert id")
		}
		al, err := s.store.Q.GetAnalyticsAlert(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("alert not found")
		}
		if !u.isGlobalAdmin() && (!al.TenantID.Valid || !u.canAccessTenant(uuid.UUID(al.TenantID.Bytes))) {
			return nil, huma.Error403Forbidden("cross-tenant alert access denied")
		}
		updated, err := s.store.Q.AcknowledgeAnalyticsAlert(ctx, db.AcknowledgeAnalyticsAlertParams{
			ID:             id,
			AcknowledgedBy: pgtype.UUID{Bytes: u.ID, Valid: true},
		})
		if err != nil {
			return nil, huma.Error400BadRequest("alert cannot be acknowledged")
		}
		s.audit(ctx, &u.ID, "analytics.alert.ack", "analytics_alert", id.String(), map[string]any{"category": al.Category})
		out := &struct{ Body db.AnalyticsAlert }{Body: updated}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-alert-resolve",
		Method:      http.MethodPost,
		Path:        "/api/v1/analytics/alerts/{id}/resolve",
		Summary:     "Mark an operational analytics alert resolved",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body db.AnalyticsAlert
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, pErr := uuid.Parse(in.ID)
		if pErr != nil {
			return nil, huma.Error400BadRequest("invalid alert id")
		}
		al, err := s.store.Q.GetAnalyticsAlert(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("alert not found")
		}
		if !u.isGlobalAdmin() && (!al.TenantID.Valid || !u.canAccessTenant(uuid.UUID(al.TenantID.Bytes))) {
			return nil, huma.Error403Forbidden("cross-tenant alert access denied")
		}
		updated, err := s.store.Q.ResolveAnalyticsAlert(ctx, id)
		if err != nil {
			return nil, huma.Error400BadRequest("alert already resolved or unavailable")
		}
		s.audit(ctx, &u.ID, "analytics.alert.resolve", "analytics_alert", id.String(), map[string]any{"category": al.Category})
		out := &struct{ Body db.AnalyticsAlert }{Body: updated}
		return out, nil
	})

	// 9. Analytics Reconcile Trigger (Admin-Only)
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-reconcile",
		Method:      http.MethodPost,
		Path:        "/api/v1/analytics/reconcile",
		Summary:     "Requeue historical window and run analytics rollup & anomaly reconciliation",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			From string `json:"from,omitempty"`
			To   string `json:"to,omitempty"`
		}
	}) (*struct {
		Body struct {
			OK                bool `json:"ok"`
			PendingDirtyHours int  `json:"pending_dirty_hours"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		toTs := now
		fromTs := now.Add(-7 * 24 * time.Hour)
		if in.Body.From != "" {
			if parsed, pErr := time.Parse(time.RFC3339, in.Body.From); pErr == nil {
				fromTs = parsed.UTC()
			}
		}
		if in.Body.To != "" {
			if parsed, pErr := time.Parse(time.RFC3339, in.Body.To); pErr == nil {
				toTs = parsed.UTC()
			}
		}
		if toTs.Sub(fromTs) > maxAnalyticsWindowDays*24*time.Hour {
			return nil, huma.Error400BadRequest("reconcile window exceeds max retention limit")
		}
		_ = s.store.Q.QueueDirtyAnalyticsHoursInRange(ctx, db.QueueDirtyAnalyticsHoursInRangeParams{
			CreatedAt:   fromTs,
			CreatedAt_2: toTs,
		})
		if err := s.reconcileAnalyticsIncremental(ctx); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.evaluateAndStoreAnomalies(ctx)
		rem, _ := s.store.Q.ListDirtyAnalyticsHours(ctx, 100)
		s.audit(ctx, &u.ID, "analytics.reconcile", "analytics", "global", map[string]any{"from": fromTs, "to": toTs})
		out := &struct {
			Body struct {
				OK                bool `json:"ok"`
				PendingDirtyHours int  `json:"pending_dirty_hours"`
			}
		}{}
		out.Body.OK = true
		out.Body.PendingDirtyHours = len(rem)
		return out, nil
	})

	// 10. Analytics Retention & Intelligence Settings (Admin-Only)
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-settings-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/settings",
		Summary:     "Read analytics retention and anomaly detection settings",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body db.AnalyticsSetting
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		cfg, err := s.store.Q.GetAnalyticsSettings(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body db.AnalyticsSetting }{Body: cfg}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/analytics/settings",
		Summary:     "Update analytics retention windows and anomaly alert thresholds",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			AnalyticsRetentionDays       int32   `json:"analytics_retention_days"`
			InfraRetentionDays           int32   `json:"infra_retention_days"`
			SecurityEventsRetentionDays  int32   `json:"security_events_retention_days"`
			AnomalyAlertsEnabled         bool    `json:"anomaly_alerts_enabled"`
			AnomalyMinVolume             int32   `json:"anomaly_min_volume"`
			AnomalyBouncePctThreshold    float64 `json:"anomaly_bounce_pct_threshold"`
			AnomalyDeferralPctThreshold  float64 `json:"anomaly_deferral_pct_threshold"`
			AnomalyAuthFailHourThreshold int32   `json:"anomaly_auth_fail_per_hour_threshold"`
		}
	}) (*struct {
		Body db.AnalyticsSetting
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		b := in.Body
		if b.AnalyticsRetentionDays < 0 || (b.AnalyticsRetentionDays > 0 && b.AnalyticsRetentionDays < 365) {
			return nil, huma.Error400BadRequest("analytics_retention_days must be 0 (unlimited) or >= 365 days (12 months)")
		}
		if b.InfraRetentionDays < 0 || (b.InfraRetentionDays > 0 && b.InfraRetentionDays < 7) {
			return nil, huma.Error400BadRequest("infra_retention_days must be 0 or >= 7 days")
		}
		if b.SecurityEventsRetentionDays < 0 || (b.SecurityEventsRetentionDays > 0 && b.SecurityEventsRetentionDays < 7) {
			return nil, huma.Error400BadRequest("security_events_retention_days must be 0 or >= 7 days")
		}
		if b.AnomalyMinVolume < 5 {
			return nil, huma.Error400BadRequest("anomaly_min_volume must be >= 5")
		}
		if b.AnomalyBouncePctThreshold <= 0 || b.AnomalyDeferralPctThreshold <= 0 || b.AnomalyAuthFailHourThreshold <= 0 {
			return nil, huma.Error400BadRequest("anomaly thresholds must be positive")
		}

		updated, err := s.store.Q.UpdateAnalyticsSettings(ctx, db.UpdateAnalyticsSettingsParams{
			AnalyticsRetentionDays:       b.AnalyticsRetentionDays,
			InfraRetentionDays:           b.InfraRetentionDays,
			SecurityEventsRetentionDays:  b.SecurityEventsRetentionDays,
			AnomalyAlertsEnabled:         b.AnomalyAlertsEnabled,
			AnomalyMinVolume:             b.AnomalyMinVolume,
			AnomalyBouncePctThreshold:    b.AnomalyBouncePctThreshold,
			AnomalyDeferralPctThreshold:  b.AnomalyDeferralPctThreshold,
			AnomalyAuthFailPerHourThreshold: b.AnomalyAuthFailHourThreshold,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "analytics.settings.update", "analytics_settings", "1", b)
		return &struct{ Body db.AnalyticsSetting }{Body: updated}, nil
	})

	// 11. Scheduled Analytics Reports CRUD (Tenant-Isolated)
	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-reports-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/analytics/reports",
		Summary:     "List scheduled mail analytics reports",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []db.AnalyticsReportSchedule `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var pgTid pgtype.UUID
		if !u.isGlobalAdmin() {
			if u.TenantID == uuid.Nil {
				return nil, huma.Error403Forbidden("tenant context required")
			}
			pgTid = pgtype.UUID{Bytes: u.TenantID, Valid: true}
		}
		rows, err := s.store.Q.ListAnalyticsReportSchedules(ctx, pgTid)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.AnalyticsReportSchedule{}
		}
		out := &struct {
			Body struct {
				Items []db.AnalyticsReportSchedule `json:"items"`
			}
		}{}
		out.Body.Items = rows
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-reports-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/analytics/reports",
		Summary:     "Create a scheduled mail analytics report",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name         string   `json:"name"`
			ReportType   string   `json:"report_type"`
			Cadence      string   `json:"cadence"`
			Format       string   `json:"format"`
			Timezone     string   `json:"timezone"`
			DomainFilter string   `json:"domain_filter"`
			Recipients   []string `json:"recipients"`
			Enabled      bool     `json:"enabled"`
		}
	}) (*struct {
		Body db.AnalyticsReportSchedule
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		b := in.Body
		if strings.TrimSpace(b.Name) == "" {
			return nil, huma.Error400BadRequest("report name is required")
		}
		switch b.ReportType {
		case "executive", "deliverability", "domains", "providers", "security":
		default:
			return nil, huma.Error400BadRequest("invalid report_type")
		}
		switch b.Cadence {
		case "daily", "weekly", "monthly":
		default:
			return nil, huma.Error400BadRequest("invalid cadence")
		}
		switch b.Format {
		case "html", "csv", "json":
		default:
			return nil, huma.Error400BadRequest("invalid format")
		}
		tz := strings.TrimSpace(b.Timezone)
		if tz == "" {
			tz = s.effectiveServerTimezone(ctx)
		}
		if _, lErr := time.LoadLocation(tz); lErr != nil {
			return nil, huma.Error400BadRequest("invalid timezone")
		}
		if len(b.Recipients) == 0 {
			return nil, huma.Error400BadRequest("at least one recipient email is required")
		}

		var pgTid pgtype.UUID
		if !u.isGlobalAdmin() {
			if u.TenantID == uuid.Nil {
				return nil, huma.Error403Forbidden("tenant context required")
			}
			pgTid = pgtype.UUID{Bytes: u.TenantID, Valid: true}
			if strings.TrimSpace(b.DomainFilter) != "" {
				domRow, dErr := s.store.Q.GetDomainByName(ctx, strings.ToLower(strings.TrimSpace(b.DomainFilter)))
				if dErr != nil || !u.canAccessTenant(domRow.TenantID) {
					return nil, huma.Error403Forbidden("cross-tenant domain filter denied")
				}
			}
		}

		created, err := s.store.Q.CreateAnalyticsReportSchedule(ctx, db.CreateAnalyticsReportScheduleParams{
			TenantID:   pgTid,
			CreatedBy:  pgtype.UUID{Bytes: u.ID, Valid: true},
			Name:       strings.TrimSpace(b.Name),
			ReportType: b.ReportType,
			Cadence:    b.Cadence,
			Format:     b.Format,
			Timezone:   tz,
			Lower:      strings.ToLower(strings.TrimSpace(b.DomainFilter)),
			Recipients: b.Recipients,
			Enabled:    b.Enabled,
			NextRunAt:  computeNextReportRun(b.Cadence, tz, time.Now().UTC()),
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "analytics.report.create", "analytics_report", created.ID.String(), b.Name)
		return &struct{ Body db.AnalyticsReportSchedule }{Body: created}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "analytics-reports-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/analytics/reports/{id}",
		Summary:     "Delete a scheduled mail analytics report",
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, pErr := uuid.Parse(in.ID)
		if pErr != nil {
			return nil, huma.Error400BadRequest("invalid schedule id")
		}
		row, err := s.store.Q.GetAnalyticsReportSchedule(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("report schedule not found")
		}
		if !u.isGlobalAdmin() && (!row.TenantID.Valid || !u.canAccessTenant(uuid.UUID(row.TenantID.Bytes))) {
			return nil, huma.Error403Forbidden("cross-tenant report deletion denied")
		}
		if err := s.store.Q.DeleteAnalyticsReportSchedule(ctx, id); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "analytics.report.delete", "analytics_report", id.String(), row.Name)
		out := &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{}
		out.Body.Deleted = true
		return out, nil
	})

	// 12. Synchronous Tenant-Isolated Report & Export Endpoint (CSV / JSON / Printable HTML-PDF)
	s.mux.HandleFunc("GET /api/v1/analytics/export", s.handleAnalyticsExport)
}

func (s *server) handleAnalyticsExport(w http.ResponseWriter, r *http.Request) {
	u, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner", "admin", "tenant", "readonly")
	if err != nil {
		http.Error(w, "unauthorized or forbidden", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	sc, sErr := s.resolveAnalyticsScope(
		r.Context(), u,
		q.Get("from"), q.Get("to"), q.Get("tz"), q.Get("domain"),
		q.Get("direction"), q.Get("route"), q.Get("tenant_id"), "", 30*24*time.Hour,
	)
	if sErr != nil {
		code := http.StatusBadRequest
		if strings.Contains(strings.ToLower(sErr.Error()), "denied") || strings.Contains(strings.ToLower(sErr.Error()), "cross-tenant") {
			code = http.StatusForbidden
		}
		http.Error(w, sErr.Error(), code)
		return
	}

	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	switch format {
	case "csv", "json", "html":
	default:
		http.Error(w, "invalid format (must be csv, json, or html)", http.StatusBadRequest)
		return
	}

	repType := strings.ToLower(strings.TrimSpace(q.Get("report_type")))
	if repType == "" {
		repType = "executive"
	}
	switch repType {
	case "executive", "deliverability", "domains", "providers", "security":
	default:
		http.Error(w, "invalid report_type", http.StatusBadRequest)
		return
	}

	payload, pErr := s.buildAnalyticsReportPayload(r.Context(), analyticsReportQuery{
		Title:      fmt.Sprintf("Mail Analytics Report (%s)", strings.ToUpper(repType)),
		ReportType: repType,
		From:       sc.From,
		To:         sc.To,
		Timezone:   sc.Timezone,
		TenantID:   sc.TenantID,
		TenantKey:  sc.TenantKey,
		Domain:     sc.Domain,
	})
	if pErr != nil {
		http.Error(w, pErr.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	stamp := time.Now().UTC().Format("20060102-1504")

	switch format {
	case "json":
		raw, mErr := json.MarshalIndent(payload, "", "  ")
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="manekpanel-mail-analytics-%s-%s.json"`, repType, stamp))
		_, _ = w.Write(raw)
	case "html":
		raw, hErr := analytics.RenderReportHTML(payload)
		if hErr != nil {
			http.Error(w, hErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="manekpanel-mail-analytics-%s-%s.html"`, repType, stamp))
		_, _ = w.Write(raw)
	default:
		raw, cErr := analytics.RenderReportCSV(payload)
		if cErr != nil {
			http.Error(w, cErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="manekpanel-mail-analytics-%s-%s.csv"`, repType, stamp))
		_, _ = w.Write(raw)
	}
}

func maskIPAddress(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if strings.Contains(ip, ".") {
		parts := strings.Split(ip, ".")
		if len(parts) == 4 {
			return parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
		}
	}
	if strings.Contains(ip, ":") {
		parts := strings.Split(ip, ":")
		if len(parts) >= 3 {
			return parts[0] + ":" + parts[1] + ":" + parts[2] + "::/48"
		}
	}
	return "masked"
}
