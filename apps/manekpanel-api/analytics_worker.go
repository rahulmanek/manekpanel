package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/analytics"
)

func (s *server) startAnalyticsWorkers(ctx context.Context) {
	if s.store == nil || s.store.Q == nil || s.store.Pool == nil {
		return
	}

	// Fast initial warmup catch-up without blocking server startup.
	go func() {
		defer recoverWorkerPanic("analytics-warmup")
		wCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		_ = s.reconcileAnalyticsIncremental(wCtx)
	}()

	// Rollup reconciler & host infrastructure telemetry ticker (every 1 minute).
	go func() {
		defer recoverWorkerPanic("analytics-1m")
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c1, cancel1 := context.WithTimeout(ctx, 20*time.Second)
				s.sampleHostInfrastructure(c1)
				cancel1()

				c2, cancel2 := context.WithTimeout(ctx, 25*time.Second)
				_ = s.reconcileAnalyticsIncremental(c2)
				cancel2()
			}
		}
	}()

	// Anomaly intelligence evaluator & due report dispatcher (every 5 minutes).
	go func() {
		defer recoverWorkerPanic("analytics-5m")
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c1, cancel1 := context.WithTimeout(ctx, 30*time.Second)
				s.evaluateAndStoreAnomalies(c1)
				s.runDueAnalyticsReports(c1)
				cancel1()
			}
		}
	}()
}

func recoverWorkerPanic(name string) {
	if r := recover(); r != nil {
		log.Printf("%s worker recovered panic: %v", name, r)
	}
}

func (s *server) reconcileAnalyticsIncremental(ctx context.Context) error {
	if s.store == nil || s.store.Q == nil || s.store.Pool == nil {
		return nil
	}

	sweepStart := time.Now().UTC()
	state, err := s.store.Q.GetAnalyticsRollupState(ctx)
	if err == nil && state.LastLedgerUpdatedAt.Valid {
		// Sweep any rows modified outside triggers (e.g. bulk SQL edits).
		_ = s.store.Q.EnqueueDirtyHoursSinceCursor(ctx, state.LastLedgerUpdatedAt.Time)
	}

	sysCfg, _ := s.store.Q.GetSystemSettings(ctx)
	ledgerRetentionCutoff := time.Time{}
	if sysCfg.LedgerRetentionDays > 0 {
		ledgerRetentionCutoff = time.Now().UTC().AddDate(0, 0, -int(sysCfg.LedgerRetentionDays))
	}

	dirtyDates := map[string]time.Time{}
	var lastErr error

	// Process up to 64 dirty UTC hours per sweep.
	hours, hErr := s.store.Q.ListDirtyAnalyticsHours(ctx, 64)
	if hErr != nil {
		lastErr = hErr
	} else {
		for _, item := range hours {
			hrUTC := item.BucketHour.UTC().Truncate(time.Hour)
			cnt, cErr := s.store.Q.CountLedgerInHour(ctx, hrUTC)
			if cErr != nil {
				lastErr = cErr
				continue
			}

			tx, txErr := s.store.Pool.Begin(ctx)
			if txErr != nil {
				lastErr = txErr
				continue
			}
			q := s.store.Q.WithTx(tx)

			if cnt > 0 {
				_ = q.DeleteHourlyRollupsForHour(ctx, hrUTC)
				if rErr := q.RebuildHourlyRollupsForHour(ctx, hrUTC); rErr != nil {
					_ = tx.Rollback(ctx)
					lastErr = rErr
					continue
				}
				dKey := hrUTC.Format("2006-01-02")
				if _, ok := dirtyDates[dKey]; !ok {
					dirtyDates[dKey] = time.Date(hrUTC.Year(), hrUTC.Month(), hrUTC.Day(), 0, 0, 0, 0, time.UTC)
				}
			} else if ledgerRetentionCutoff.IsZero() || !hrUTC.Before(ledgerRetentionCutoff) {
				// Only clear empty hourly bucket if inside raw ledger window; never erase historical rollups whose raw rows expired.
				_ = q.DeleteHourlyRollupsForHour(ctx, hrUTC)
				dKey := hrUTC.Format("2006-01-02")
				if _, ok := dirtyDates[dKey]; !ok {
					dirtyDates[dKey] = time.Date(hrUTC.Year(), hrUTC.Month(), hrUTC.Day(), 0, 0, 0, 0, time.UTC)
				}
			}

			// Compare-and-delete by dirty_gen: if a concurrent transaction wrote to hrUTC
			// while Rebuild ran, its trigger bumped dirty_gen and 0 rows are deleted.
			_ = q.ClearDirtyAnalyticsHour(ctx, db.ClearDirtyAnalyticsHourParams{
				BucketHour: hrUTC,
				DirtyGen:   item.DirtyGen,
			})
			if cmErr := tx.Commit(ctx); cmErr != nil {
				lastErr = cmErr
				continue
			}
		}

		for _, dayStart := range dirtyDates {
			pgDay := pgtype.Date{Time: dayStart, Valid: true}
			tx, txErr := s.store.Pool.Begin(ctx)
			if txErr != nil {
				lastErr = txErr
				continue
			}
			q := s.store.Q.WithTx(tx)
			_ = q.DeleteDailyMailboxRollupsForDate(ctx, pgDay)
			_ = q.RebuildDailyMailboxRollupsForDate(ctx, pgDay)
			_ = q.DeleteDailyProviderRollupsForDate(ctx, pgDay)
			_ = q.RebuildDailyProviderRollupsForDate(ctx, pgDay)
			_ = q.DeleteDailySmtpErrorRollupsForDate(ctx, pgDay)
			_ = q.RebuildDailySmtpErrorRollupsForDate(ctx, pgDay)
			if cmErr := tx.Commit(ctx); cmErr != nil {
				lastErr = cmErr
			}
		}
	}

	// Security events daily rollup incremental sync
	maxSecID, secErr := s.store.Q.GetMaxSecurityEventID(ctx)
	if secErr == nil && maxSecID > state.LastSecurityEventID {
		secDates, dErr := s.store.Q.ListSecurityDirtyDatesBetween(ctx, db.ListSecurityDirtyDatesBetweenParams{
			ID:   state.LastSecurityEventID,
			ID_2: maxSecID,
		})
		if dErr == nil {
			for _, sd := range secDates {
				tx, txErr := s.store.Pool.Begin(ctx)
				if txErr != nil {
					continue
				}
				q := s.store.Q.WithTx(tx)
				_ = q.DeleteSecurityDailyRollupsForDate(ctx, sd)
				_ = q.RebuildSecurityDailyRollupsForDate(ctx, sd)
				_ = tx.Commit(ctx)
			}
		}
	}

	nowUTC := time.Now().UTC()
	// Hold cursor slightly behind sweepStart so concurrent transactions with older NOW()
	// timestamps remain visible to future cursor sweeps.
	cursorTs := sweepStart.Add(-5 * time.Second)
	errText := ""
	if lastErr != nil {
		errText = lastErr.Error()
	}
	_ = s.store.Q.UpdateAnalyticsRollupState(ctx, db.UpdateAnalyticsRollupStateParams{
		LastLedgerUpdatedAt: pgtype.Timestamptz{Time: cursorTs, Valid: true},
		LastSecurityEventID: maxSecID,
		LastReconcileAt:     pgtype.Timestamptz{Time: nowUTC, Valid: true},
		LastError:           errText,
	})
	return lastErr
}

func (s *server) sampleHostInfrastructure(ctx context.Context) {
	if s.store == nil || s.store.Q == nil || s.agent == nil {
		return
	}
	st, err := s.agent.SystemStatus(ctx)
	if err != nil || st == nil {
		return
	}

	svcStatus := make(map[string]string, len(st.Services))
	for _, svc := range st.Services {
		svcStatus[svc.Name] = svc.State
	}
	svcJSON, _ := json.Marshal(svcStatus)
	if len(svcJSON) == 0 {
		svcJSON = []byte("{}")
	}

	queueDepth := 0
	if s.stalwart != nil {
		if qItems, qErr := s.stalwart.ListQueue(ctx); qErr == nil {
			queueDepth = len(qItems)
		}
	}

	bannedCount := 0
	if f2b, fErr := s.agent.Fail2banStatus(ctx); fErr == nil && f2b != nil {
		for _, j := range f2b.Jails {
			bannedCount += len(j.BannedIPs)
		}
	}

	nowUTC := time.Now().UTC()
	_ = s.store.Q.InsertServerMetricsSample(ctx, db.InsertServerMetricsSampleParams{
		SampledAt:           nowUTC,
		CpuPercent:          st.CPUPercent,
		Load1m:              st.LoadAvg1,
		Load5m:              st.LoadAvg5,
		MemUsedMb:           int64(st.MemUsedMB),
		MemTotalMb:          int64(st.MemTotalMB),
		DiskUsedGb:          float64(st.DiskUsedGB),
		DiskTotalGb:         float64(st.DiskTotalGB),
		NetRxBps:            st.NetRxBps,
		NetTxBps:            st.NetTxBps,
		MailQueueDepth:      int32(queueDepth),
		Fail2banBannedCount: int32(bannedCount),
		ServicesStatus:      svcJSON,
	})
	_ = s.store.Q.RebuildServerMetricsDailyRollupForDate(ctx, pgtype.Date{Time: nowUTC, Valid: true})
}

func (s *server) evaluateAndStoreAnomalies(ctx context.Context) {
	if s.store == nil || s.store.Q == nil {
		return
	}
	cfg, err := s.store.Q.GetAnalyticsSettings(ctx)
	if err != nil || !cfg.AnomalyAlertsEnabled {
		return
	}

	now := time.Now().UTC()
	recentFrom := now.Add(-24 * time.Hour)
	baseFrom := now.Add(-15 * 24 * time.Hour)
	secFrom := now.Add(-1 * time.Hour)

	queueDepth := 0
	if s.stalwart != nil {
		if qi, qErr := s.stalwart.ListQueue(ctx); qErr == nil {
			queueDepth = len(qi)
		}
	}

	evalScope := func(tenantID *uuid.UUID, tenantKey, domainName string, includeQueue bool) {
		summaryRow, sErr := s.store.Q.QueryAnalyticsSummary(ctx, db.QueryAnalyticsSummaryParams{
			FromTs:     recentFrom,
			ToTs:       now,
			TenantKey:  tenantKey,
			DomainName: domainName,
			Direction:  "",
			RouteUsed:  "",
		})
		if sErr != nil {
			return
		}
		recentCounters := rollupRowToCounters(summaryRow)

		baseSeries, _ := s.store.Q.QueryAnalyticsTimeSeriesZeroFilled(ctx, db.QueryAnalyticsTimeSeriesZeroFilledParams{
			Granularity: "day",
			Tz:          "UTC",
			FromTs:      baseFrom,
			ToTs:        recentFrom,
			TenantKey:   tenantKey,
			DomainName:  domainName,
			Direction:   "",
			RouteUsed:   "",
		})
		basePoints := make([]analytics.DailyBaselinePoint, 0, len(baseSeries))
		for _, b := range baseSeries {
			basePoints = append(basePoints, analytics.DailyBaselinePoint{
				DateLabel:        b.BucketTs.Format("2006-01-02"),
				MessagesTotal:    b.MessagesTotal,
				OutboundMessages: b.OutboundMessages,
				Attempted:        b.ConfirmedDelivered + b.RelayedHandoff + b.BouncedHard + b.DeferredActive,
				BouncedHard:      b.BouncedHard,
				DeferredActive:   b.DeferredActive,
			})
		}

		var provPoints []analytics.ProviderHealthPoint
		if domainName == "" {
			provRows, _ := s.store.Q.ListAnalyticsProvidersBreakdown(ctx, db.ListAnalyticsProvidersBreakdownParams{
				FromDate:  pgtype.Date{Time: recentFrom, Valid: true},
				ToDate:    pgtype.Date{Time: now, Valid: true},
				TenantKey: tenantKey,
				RouteUsed: "",
				RowLimit:  25,
			})
			for _, pr := range provRows {
				avgLat := 0.0
				if pr.LatencySamples > 0 {
					avgLat = float64(pr.LatencySumMs) / float64(pr.LatencySamples)
				}
				provPoints = append(provPoints, analytics.ProviderHealthPoint{
					RecipientDomain:    pr.RecipientDomain,
					RouteUsed:          pr.RouteUsed,
					RecipientsTotal:    pr.RecipientsTotal,
					ConfirmedDelivered: pr.ConfirmedDelivered,
					RelayedHandoff:     pr.RelayedHandoff,
					DeferredCount:      pr.DeferredCount,
					BouncedCount:       pr.BouncedCount,
					AvgLatencyMs:       avgLat,
				})
			}
		}

		var pgTid pgtype.UUID
		if tenantID != nil && *tenantID != uuid.Nil {
			pgTid = pgtype.UUID{Bytes: *tenantID, Valid: true}
		}
		secSum, _ := s.store.Q.QuerySecuritySummary(ctx, db.QuerySecuritySummaryParams{
			FromTs:     secFrom,
			ToTs:       now,
			TenantID:   pgTid,
			DomainName: domainName,
		})

		qDepthArg := 0
		if includeQueue {
			qDepthArg = queueDepth
		}
		tidStr := ""
		if tenantID != nil && *tenantID != uuid.Nil {
			tidStr = tenantID.String()
		}
		detected := analytics.EvaluateAnomalies(analytics.AnomalyInput{
			TenantID:              tidStr,
			DomainName:            domainName,
			RecentWindowHours:     24,
			RecentCounters:        recentCounters,
			BaselineDays:          basePoints,
			Providers:             provPoints,
			QueueDepth:            qDepthArg,
			AuthFailedRecent:      secSum.AuthFailed,
			AuthUniqueIPsRecent:   secSum.UniqueAttackingIps,
			AuthTargetedAccounts:  secSum.UniqueTargetedAccounts,
			MinVolume:             int64(cfg.AnomalyMinVolume),
			BouncePctThreshold:    cfg.AnomalyBouncePctThreshold,
			DeferralPctThreshold:  cfg.AnomalyDeferralPctThreshold,
			AuthFailHourThreshold: int64(cfg.AnomalyAuthFailPerHourThreshold),
		})

		for _, a := range detected {
			evBytes, _ := json.Marshal(a.Evidence)
			_, _ = s.store.Q.UpsertAnalyticsAlert(ctx, db.UpsertAnalyticsAlertParams{
				DedupKey:         a.DedupKey,
				TenantID:         pgTid,
				Lower:            a.DomainName,
				Lower_2:          a.MailboxEmail,
				Severity:         a.Severity,
				Category:         a.Category,
				Title:            a.Title,
				Summary:          a.Summary,
				EvidenceJson:     evBytes,
				Recommendation:   a.Recommendation,
				RecommendedRoute: a.RecommendedRoute,
			})
		}
	}

	// Global scope
	evalScope(nil, "", "", true)

	// Per-domain scopes (top active mail domains)
	domains, dErr := s.store.Q.ListAnalyticsDomainsScope(ctx, pgtype.UUID{Valid: false})
	if dErr == nil {
		limit := len(domains)
		if limit > 100 {
			limit = 100
		}
		for _, dom := range domains[:limit] {
			tid := dom.TenantID
			evalScope(&tid, tid.String(), dom.DomainName, false)
		}
	}

	// Auto-resolve stale open alerts not seen for > 12h.
	staleBefore := now.Add(-12 * time.Hour)
	for _, cat := range []string{"bounce_spike", "deferral_spike", "provider_degradation", "queue_buildup", "outbound_surge", "traffic_drop", "auth_attack"} {
		_ = s.store.Q.ResolveStaleAnalyticsAlerts(ctx, db.ResolveStaleAnalyticsAlertsParams{
			Category:   cat,
			LastSeenAt: staleBefore,
		})
	}
}

func (s *server) runAnalyticsMaintenancePruning(ctx context.Context) {
	if s.store == nil || s.store.Q == nil {
		return
	}
	// Crucial ordering: reconcile pending/dirty hours and today's/yesterday's infra rollups
	// BEFORE pruning raw mail_ledger or 1-minute server_metrics_samples!
	_ = s.reconcileAnalyticsIncremental(ctx)
	nowUTC := time.Now().UTC()
	_ = s.store.Q.RebuildServerMetricsDailyRollupForDate(ctx, pgtype.Date{Time: nowUTC, Valid: true})
	_ = s.store.Q.RebuildServerMetricsDailyRollupForDate(ctx, pgtype.Date{Time: nowUTC.AddDate(0, 0, -1), Valid: true})

	cfg, err := s.store.Q.GetAnalyticsSettings(ctx)
	if err != nil {
		return
	}
	if cfg.AnalyticsRetentionDays > 0 {
		_ = s.store.Q.PruneOldHourlyRollups(ctx, cfg.AnalyticsRetentionDays)
		_ = s.store.Q.PruneOldMailboxRollups(ctx, cfg.AnalyticsRetentionDays)
		_ = s.store.Q.PruneOldProviderRollups(ctx, cfg.AnalyticsRetentionDays)
		_ = s.store.Q.PruneOldSmtpErrorRollups(ctx, cfg.AnalyticsRetentionDays)
		_ = s.store.Q.PruneOldSecurityDailyRollups(ctx, cfg.AnalyticsRetentionDays)
		_ = s.store.Q.PruneOldServerMetricsDailyRollups(ctx, cfg.AnalyticsRetentionDays)
	}
	if cfg.SecurityEventsRetentionDays > 0 {
		_ = s.store.Q.PruneOldSecurityEvents(ctx, cfg.SecurityEventsRetentionDays)
	}
	if cfg.InfraRetentionDays > 0 {
		_ = s.store.Q.PruneOldServerMetricsSamples(ctx, cfg.InfraRetentionDays)
	}
}

func (s *server) runDueAnalyticsReports(ctx context.Context) {
	if s.store == nil || s.store.Q == nil {
		return
	}
	due, err := s.store.Q.ListDueAnalyticsReportSchedules(ctx)
	if err != nil || len(due) == 0 {
		return
	}
	fromAddr := s.systemReportSender(ctx)

	for _, sched := range due {
		nextAt := computeNextReportRun(sched.Cadence, sched.Timezone, time.Now().UTC())
		if len(sched.Recipients) == 0 || s.stalwart == nil {
			_ = s.store.Q.MarkAnalyticsReportScheduleRun(ctx, db.MarkAnalyticsReportScheduleRunParams{
				ID:         sched.ID,
				LastStatus: "skipped",
				LastError:  "no recipients or Stalwart mailer unavailable",
				NextRunAt:  nextAt,
			})
			continue
		}

		toTs := time.Now().UTC()
		var fromTs time.Time
		switch sched.Cadence {
		case "weekly":
			fromTs = toTs.Add(-7 * 24 * time.Hour)
		case "monthly":
			fromTs = toTs.Add(-30 * 24 * time.Hour)
		default:
			fromTs = toTs.Add(-24 * time.Hour)
		}

		var tenantPtr *uuid.UUID
		tenantKey := ""
		if sched.TenantID.Valid {
			id := uuid.UUID(sched.TenantID.Bytes)
			tenantPtr = &id
			tenantKey = id.String()
		}
		payload, pErr := s.buildAnalyticsReportPayload(ctx, analyticsReportQuery{
			Title:      sched.Name,
			ReportType: sched.ReportType,
			From:       fromTs,
			To:         toTs,
			Timezone:   sched.Timezone,
			TenantID:   tenantPtr,
			TenantKey:  tenantKey,
			Domain:     sched.DomainFilter,
		})
		if pErr != nil {
			_ = s.store.Q.MarkAnalyticsReportScheduleRun(ctx, db.MarkAnalyticsReportScheduleRunParams{
				ID:         sched.ID,
				LastStatus: "failed",
				LastError:  pErr.Error(),
				NextRunAt:  nextAt,
			})
			continue
		}

		subj := fmt.Sprintf("[ManekPanel] %s (%s)", sched.Name, toTs.Format("2006-01-02"))
		var sendErr error
		var bodyBytes, attachBytes []byte
		var bodyMIME, attachMIME, attachName string

		switch sched.Format {
		case "csv":
			attachBytes, sendErr = analytics.RenderReportCSV(payload)
			bodyMIME = "text/plain; charset=UTF-8"
			bodyBytes = []byte(fmt.Sprintf("Attached is your scheduled ManekPanel %s mail analytics CSV report (%s -> %s).", sched.ReportType, fromTs.Format("2006-01-02"), toTs.Format("2006-01-02")))
			attachMIME = "text/csv; charset=UTF-8"
			attachName = fmt.Sprintf("mail-analytics-%s-%s.csv", sched.ReportType, toTs.Format("2006-01-02"))
		case "json":
			attachBytes, sendErr = json.MarshalIndent(payload, "", "  ")
			bodyMIME = "text/plain; charset=UTF-8"
			bodyBytes = []byte(fmt.Sprintf("Attached is your scheduled ManekPanel %s mail analytics JSON report (%s -> %s).", sched.ReportType, fromTs.Format("2006-01-02"), toTs.Format("2006-01-02")))
			attachMIME = "application/json"
			attachName = fmt.Sprintf("mail-analytics-%s-%s.json", sched.ReportType, toTs.Format("2006-01-02"))
		default:
			bodyBytes, sendErr = analytics.RenderReportHTML(payload)
			bodyMIME = "text/html; charset=UTF-8"
		}

		if sendErr == nil {
			var errs []string
			for _, rcpt := range sched.Recipients {
				rcpt = strings.TrimSpace(rcpt)
				if rcpt == "" {
					continue
				}
				if sErr := s.stalwart.SendSystemReport(fromAddr, rcpt, subj, bodyMIME, bodyBytes, attachName, attachMIME, attachBytes); sErr != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", rcpt, sErr))
				}
			}
			if len(errs) > 0 {
				sendErr = fmt.Errorf("%s", strings.Join(errs, "; "))
			}
		}

		status := "sent"
		errMsg := ""
		if sendErr != nil {
			status = "failed"
			errMsg = sendErr.Error()
		}
		_ = s.store.Q.MarkAnalyticsReportScheduleRun(ctx, db.MarkAnalyticsReportScheduleRunParams{
			ID:         sched.ID,
			LastStatus: status,
			LastError:  errMsg,
			NextRunAt:  nextAt,
		})
	}
}

func computeNextReportRun(cadence, tzName string, now time.Time) time.Time {
	loc := time.UTC
	if tzName != "" {
		if l, err := time.LoadLocation(tzName); err == nil {
			loc = l
		}
	}
	localNow := now.In(loc)
	switch cadence {
	case "weekly":
		return time.Date(localNow.Year(), localNow.Month(), localNow.Day()+7, 6, 0, 0, 0, loc).UTC()
	case "monthly":
		return time.Date(localNow.Year(), localNow.Month()+1, 1, 6, 0, 0, 0, loc).UTC()
	default:
		return time.Date(localNow.Year(), localNow.Month(), localNow.Day()+1, 6, 0, 0, 0, loc).UTC()
	}
}

func (s *server) systemReportSender(ctx context.Context) string {
	host := strings.TrimSpace(s.effectiveHostname(ctx))
	user, _, hasColon := strings.Cut(strings.TrimSpace(s.cfg.StalwartAdminKey), ":")
	user = strings.TrimSpace(user)
	if hasColon && user != "" {
		if strings.Contains(user, "@") {
			return strings.ToLower(user)
		}
		if host != "" {
			return strings.ToLower(user) + "@" + strings.ToLower(host)
		}
	}
	if host != "" {
		return "admin@" + strings.ToLower(host)
	}
	return "admin@localhost"
}

type analyticsReportQuery struct {
	Title      string
	ReportType string
	From       time.Time
	To         time.Time
	Timezone   string
	TenantID   *uuid.UUID
	TenantKey  string
	Domain     string
}

func rollupRowToCounters(r db.QueryAnalyticsSummaryRow) analytics.RollupCounters {
	return analytics.RollupCounters{
		MessagesTotal:         r.MessagesTotal,
		InboundMessages:       r.InboundMessages,
		OutboundMessages:      r.OutboundMessages,
		InternalMessages:      r.InternalMessages,
		SystemMessages:        r.SystemMessages,
		UniqueRecipients:      r.UniqueRecipients,
		ConfirmedDelivered:    r.ConfirmedDelivered,
		FirstAttemptDelivered: r.FirstAttemptDelivered,
		RetriedDelivered:      r.RetriedDelivered,
		RelayedHandoff:        r.RelayedHandoff,
		DeferredActive:        r.DeferredActive,
		BouncedHard:           r.BouncedHard,
		BlockedPolicy:         r.BlockedPolicy,
		BlockedSpam:           r.BlockedSpam,
		QuarantinedCount:      r.QuarantinedCount,
		SpamComplaints:        r.SpamComplaints,
		PendingUnknown:        r.PendingUnknown,
		DeliveryAttemptsTotal: r.DeliveryAttemptsTotal,
		TotalSizeBytes:        r.TotalSizeBytes,
		TLSMessages:           r.TlsMessages,
		SPFPass:               r.SpfPass,
		SPFFail:               r.SpfFail,
		DKIMPass:              r.DkimPass,
		DKIMFail:              r.DkimFail,
		DMARCPass:             r.DmarcPass,
		DMARCFail:             r.DmarcFail,
		LatencySamples:        r.LatencySamples,
		LatencySumMs:          r.LatencySumMs,
		HistLt500:             r.LatencyHistLt500,
		Hist500To2s:           r.LatencyHist5002s,
		Hist2sTo10s:           r.LatencyHist2s10s,
		Hist10sTo60s:          r.LatencyHist10s60s,
		Hist60sTo5m:           r.LatencyHist60s5m,
		HistGt5m:              r.LatencyHistGt5m,
	}
}

func (s *server) buildAnalyticsReportPayload(ctx context.Context, req analyticsReportQuery) (analytics.ReportPayload, error) {
	sumRow, err := s.store.Q.QueryAnalyticsSummary(ctx, db.QueryAnalyticsSummaryParams{
		FromTs:     req.From,
		ToTs:       req.To,
		TenantKey:  req.TenantKey,
		DomainName: req.Domain,
		Direction:  "",
		RouteUsed:  "",
	})
	if err != nil {
		return analytics.ReportPayload{}, err
	}
	counters := rollupRowToCounters(sumRow)
	rates := analytics.ComputeDerivedRates(counters)
	latency := analytics.EstimateHistogramPercentiles(counters)

	// Use exact percentiles when evaluating a short live window (<= 14 days) and raw samples exist.
	if req.To.Sub(req.From) <= 14*24*time.Hour {
		if ex, exErr := s.store.Q.QueryExactLatencyPercentiles(ctx, db.QueryExactLatencyPercentilesParams{
			FromTs:     req.From,
			ToTs:       req.To,
			TenantKey:  req.TenantKey,
			DomainName: req.Domain,
			Direction:  "",
			RouteUsed:  "",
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

	var pgTid pgtype.UUID
	if req.TenantID != nil && *req.TenantID != uuid.Nil {
		pgTid = pgtype.UUID{Bytes: *req.TenantID, Valid: true}
	}
	covRow, _ := s.store.Q.QueryDataCoverageStats(ctx, db.QueryDataCoverageStatsParams{
		FromTs:     req.From,
		ToTs:       req.To,
		TenantKey:  req.TenantKey,
		DomainName: req.Domain,
	})
	covNote := fmt.Sprintf("Raw ledger messages in range: %d; pending/unresolved: %d; unconfirmed relay handoffs: %d; messages with SPF/DKIM/DMARC telemetry: %d.",
		covRow.RawLedgerMessages, covRow.PendingUnresolvedCount, covRow.RelayUnconfirmedCount, covRow.AuthHeaderCovered)

	scopeLabel := "Global Server"
	if req.Domain != "" {
		scopeLabel = "Domain: " + req.Domain
	} else if req.TenantKey != "" {
		scopeLabel = "Workspace Tenant"
	}

	payload := analytics.ReportPayload{
		Title:        req.Title,
		ReportType:   req.ReportType,
		GeneratedAt:  time.Now().UTC(),
		From:         req.From,
		To:           req.To,
		Timezone:     req.Timezone,
		ScopeLabel:   scopeLabel,
		Summary:      counters,
		Rates:        rates,
		Latency:      latency,
		CoverageNote: covNote,
	}

	fromDate := pgtype.Date{Time: req.From.UTC(), Valid: true}
	toDate := pgtype.Date{Time: req.To.UTC(), Valid: true}

	if req.ReportType == "executive" || req.ReportType == "domains" || req.ReportType == "deliverability" {
		domRows, _ := s.store.Q.ListAnalyticsDomainsBreakdown(ctx, db.ListAnalyticsDomainsBreakdownParams{
			FromTs:    req.From,
			ToTs:      req.To,
			TenantKey: req.TenantKey,
			Direction: "",
			RowLimit:  100,
		})
		for _, d := range domRows {
			denom := d.ConfirmedDelivered + d.BouncedHard
			pct := 0.0
			if denom > 0 {
				pct = float64(d.ConfirmedDelivered) * 100.0 / float64(denom)
			}
			payload.Domains = append(payload.Domains, analytics.DomainReportRow{
				DomainName:         d.DomainName,
				MessagesTotal:      d.MessagesTotal,
				InboundMessages:    d.InboundMessages,
				OutboundMessages:   d.OutboundMessages,
				ConfirmedDelivered: d.ConfirmedDelivered,
				RelayedHandoff:     d.RelayedHandoff,
				DeferredActive:     d.DeferredActive,
				BouncedHard:        d.BouncedHard,
				BlockedTotal:       d.BlockedTotal,
				ConfirmedRatePct:   pct,
			})
		}

		mbRows, _ := s.store.Q.ListAnalyticsMailboxesBreakdown(ctx, db.ListAnalyticsMailboxesBreakdownParams{
			FromDate:   fromDate,
			ToDate:     toDate,
			TenantKey:  req.TenantKey,
			DomainName: req.Domain,
			Direction:  "",
			RowLimit:   100,
		})
		for _, m := range mbRows {
			payload.Mailboxes = append(payload.Mailboxes, analytics.MailboxReportRow{
				MailboxEmail:       m.MailboxEmail,
				DomainName:         m.DomainName,
				MessagesTotal:      m.MessagesTotal,
				InboundMessages:    m.InboundMessages,
				OutboundMessages:   m.OutboundMessages,
				ConfirmedDelivered: m.ConfirmedDelivered,
				BouncedHard:        m.BouncedHard,
				BlockedTotal:       m.BlockedTotal,
				TotalSizeBytes:     m.TotalSizeBytes,
			})
		}
	}

	if req.ReportType == "executive" || req.ReportType == "providers" || req.ReportType == "deliverability" {
		prRows, _ := s.store.Q.ListAnalyticsProvidersBreakdown(ctx, db.ListAnalyticsProvidersBreakdownParams{
			FromDate:  fromDate,
			ToDate:    toDate,
			TenantKey: req.TenantKey,
			RouteUsed: "",
			RowLimit:  100,
		})
		for _, pr := range prRows {
			avgMs := 0.0
			if pr.LatencySamples > 0 {
				avgMs = float64(pr.LatencySumMs) / float64(pr.LatencySamples)
			}
			payload.Providers = append(payload.Providers, analytics.ProviderReportRow{
				RecipientDomain:    pr.RecipientDomain,
				PrimaryMxHost:      pr.PrimaryMxHost,
				RouteUsed:          pr.RouteUsed,
				RecipientsTotal:    pr.RecipientsTotal,
				ConfirmedDelivered: pr.ConfirmedDelivered,
				RelayedHandoff:     pr.RelayedHandoff,
				DeferredCount:      pr.DeferredCount,
				BouncedCount:       pr.BouncedCount,
				Smtp4xxCount:       pr.Smtp4xxCount,
				Smtp5xxCount:       pr.Smtp5xxCount,
				AvgLatencyMs:       avgMs,
			})
		}

		errRows, _ := s.store.Q.ListAnalyticsSmtpErrors(ctx, db.ListAnalyticsSmtpErrorsParams{
			FromDate:  fromDate,
			ToDate:    toDate,
			TenantKey: req.TenantKey,
			Direction: "",
			RowLimit:  50,
		})
		for _, se := range errRows {
			payload.SmtpErrors = append(payload.SmtpErrors, analytics.SmtpErrorReportRow{
				Direction:             se.Direction,
				SmtpCode:              se.SmtpCode,
				EnhancedCode:          se.EnhancedCode,
				OutcomeStatus:         se.OutcomeStatus,
				SampleRecipientDomain: se.SampleRecipientDomain,
				SampleDiagnostic:      se.SampleDiagnostic,
				EventCount:            se.EventCount,
			})
		}
	}

	if req.ReportType == "executive" || req.ReportType == "security" {
		secSum, _ := s.store.Q.QuerySecuritySummary(ctx, db.QuerySecuritySummaryParams{
			FromTs:     req.From,
			ToTs:       req.To,
			TenantID:   pgTid,
			DomainName: req.Domain,
		})
		payload.SecuritySummary = &analytics.SecurityReportBlock{
			AuthFailed:          secSum.AuthFailed,
			AuthSuccess:         secSum.AuthSuccess,
			AuthBans:            secSum.AuthBans,
			Fail2banBans:        secSum.Fail2banBans,
			UniqueAttackingIPs:  secSum.UniqueAttackingIps,
			UniqueTargetedUsers: secSum.UniqueTargetedAccounts,
		}
	}

	alerts, _ := s.store.Q.ListAnalyticsAlerts(ctx, db.ListAnalyticsAlertsParams{
		TenantID: pgTid,
		Status:   "open",
		RowLimit: 25,
	})
	for _, a := range alerts {
		payload.ActiveAlerts = append(payload.ActiveAlerts, analytics.DetectedAlertBrief{
			Severity: a.Severity,
			Category: a.Category,
			Title:    a.Title,
			Summary:  a.Summary,
		})
	}

	return payload, nil
}
