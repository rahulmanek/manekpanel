package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/diag"
	"github.com/rahulmanek/manekpanel/internal/mail/telemetry"
)

func (s *server) ingestSecurityTelemetryBatch(ctx context.Context, rawBody []byte) int {
	if s.store == nil || s.store.Q == nil || len(rawBody) == 0 {
		return 0
	}
	secEvents := telemetry.ParseSecurityEvents(rawBody)
	inserted := 0
	for _, sev := range secEvents {
		var tid pgtype.UUID
		if sev.DomainName != "" {
			if id, err := s.store.Q.ResolveDomainTenantID(ctx, sev.DomainName); err == nil && id != uuid.Nil {
				tid = pgtype.UUID{Bytes: id, Valid: true}
			}
		}
		mbEmail := ""
		if strings.Contains(sev.Username, "@") {
			mbEmail = strings.ToLower(strings.TrimSpace(sev.Username))
		}
		n, err := s.store.Q.InsertMailSecurityEvent(ctx, db.InsertMailSecurityEventParams{
			ExternalEventID: sev.ExternalID,
			Source:          "stalwart_webhook",
			TenantID:        tid,
			Lower:           strings.ToLower(strings.TrimSpace(sev.DomainName)),
			Lower_2:         mbEmail,
			EventType:       sev.EventType,
			Protocol:        sev.Protocol,
			RemoteIp:        sev.RemoteIP,
			Lower_3:         strings.ToLower(strings.TrimSpace(sev.Username)),
			Reason:          sev.Reason,
			OccurredAt:      sev.OccurredAt,
		})
		if err == nil && n > 0 {
			inserted += int(n)
		}
	}
	return inserted
}

func isNonMailSecurityEventType(evType string) bool {
	switch strings.ToLower(strings.TrimSpace(evType)) {
	case "auth.failed", "authentication.failed",
		"auth.token-expired", "auth.credential-expired", "auth.error", "auth.too-many-attempts",
		"auth.success", "authentication.success",
		"security.authentication-ban", "auth.ban", "security.abuse-ban", "security.ip-blocked",
		"smtp.connection-start", "smtp.connection-end", "smtp.tls-error":
		return true
	default:
		return false
	}
}

func clampDeliveryLatencyMs(occurredAt, createdAt time.Time, elapsedMs int) int32 {
	if !createdAt.IsZero() && !occurredAt.IsZero() {
		diff := occurredAt.Sub(createdAt).Milliseconds()
		if diff > 0 && diff < math.MaxInt32 {
			return int32(diff)
		}
	}
	if elapsedMs > 0 {
		return int32(elapsedMs)
	}
	return 0
}

func telemetryAttemptDeltas(evType string, rcptStatus string) (attemptDelta int32, minAttempts int32, isTerminal bool) {
	switch strings.ToLower(strings.TrimSpace(evType)) {
	case "delivery.attempt-start":
		return 1, 1, false
	case "delivery.mx-lookup", "delivery.ip-lookup", "delivery.connect", "delivery.start-tls", "delivery.domain-delivery-start":
		return 0, 0, false
	case "queue.message-queued", "queue.authenticated-message-queued", "queue.report-queued", "queue.dsn-queued", "queue.rescheduled":
		return 0, 0, false
	}
	switch rcptStatus {
	case "delivered", "bounced", "blocked", "discarded":
		return 0, 1, true
	case "deferred", "relayed":
		return 0, 1, false
	default:
		return 0, 0, false
	}
}

func (s *server) ingestStalwartTelemetryEnhanced(ctx context.Context, ev telemetry.RawEvent) bool {
	if isNonMailSecurityEventType(ev.Type) {
		// Security & SMTP auth/connection events are stored cleanly in mail_security_events, never mail_ledger.
		return false
	}
	if ev.QueueIDHex == "" && ev.QueueIDDec == "" && ev.MessageID == "" && !isSystemTelemetryEvent(ev) {
		return false
	}
	if s.store == nil || s.store.Q == nil {
		return false
	}

	now := time.Now().UTC()
	occurredAt := telemetry.ParseEventTime(ev.CreatedAt, now)

	ledger, ok := s.resolveLedgerForTelemetryEvent(ctx, ev)
	if !ok {
		return false
	}

	isRelay := strings.HasPrefix(ledger.RouteUsed, "relay:") || (ledger.RouteUsed != "" && ledger.RouteUsed != "direct" && ledger.RouteUsed != "quarantine_release")
	stage, stStatus, rcptStatus, reasonOverride := mapTelemetryEvent(ev, ledger.RouteUsed, isRelay)
	if stage == "" {
		return false
	}

	detailBytes, _ := json.Marshal(map[string]any{
		"type":          ev.Type,
		"code":          ev.Code,
		"enhanced_code": ev.EnhancedCode,
		"mx_host":       ev.Hostname,
		"ips":           ev.IPs,
		"details":       ev.Details,
		"elapsed_ms":    ev.ElapsedMs,
		"domain":        ev.Domain,
		"next_retry":    ev.NextRetry,
	})
	if len(detailBytes) == 0 || string(detailBytes) == "null" {
		detailBytes = []byte("{}")
	}

	insertedRows, err := s.store.Q.InsertMailEventIdempotent(ctx, db.InsertMailEventIdempotentParams{
		LedgerID:        ledger.ID,
		Stage:           stage,
		Status:          stStatus,
		DetailJson:      detailBytes,
		ExternalEventID: ev.ID,
		Source:          "stalwart_webhook",
		RawDomain:       strings.ToLower(strings.TrimSpace(ev.Domain)),
		OccurredAt:      occurredAt,
	})
	if err == nil && insertedRows == 0 && ev.ID != "" {
		// Duplicate webhook already ingested — idempotent no-op.
		return false
	}

	targetAddrs := append([]string{}, ev.To...)
	if len(targetAddrs) == 0 && ev.Recipient != "" {
		targetAddrs = []string{ev.Recipient}
	}
	if len(targetAddrs) == 0 && (rcptStatus != "" || ev.Hostname != "" || len(ev.IPs) > 0) {
		targetAddrs = append([]string{}, ledger.ToAddrs...)
	}

	remoteIP := strings.Join(ev.IPs, ", ")
	mxHost := strings.TrimSpace(ev.Hostname)
	if mxHost == "" && len(ev.HostList) > 0 {
		mxHost = strings.TrimSpace(ev.HostList[0])
	}
	enhancedCode := strings.TrimSpace(ev.EnhancedCode)
	if enhancedCode == "" {
		enhancedCode = telemetry.ParseEnhancedSMTPCode(ev.Details)
	}

	diagText := strings.TrimSpace(ev.Details)
	if reasonOverride != "" && diagText == "" {
		diagText = reasonOverride
	}
	smtpCode := int32(ev.Code)
	switch ev.Type {
	case "delivery.rate-limit-exceeded", "delivery.concurrency-limit-exceeded", "queue.rate-limit-exceeded", "queue.concurrency-limit-exceeded":
		if smtpCode == 0 {
			smtpCode = 421
		}
	case "delivery.auth-failed":
		if smtpCode == 0 {
			smtpCode = 535
		}
	}
	plainHint := ""
	if rcptStatus == "bounced" || rcptStatus == "deferred" || stStatus == "error" {
		plainHint = diag.ExplainSMTP(int(smtpCode), enhancedCode, diagText).Summary
	}
	if plainHint == "" && reasonOverride != "" {
		plainHint = reasonOverride
	}

	var nextRetry pgtype.Timestamptz
	if ev.NextRetry != "" {
		if ts := telemetry.ParseEventTime(ev.NextRetry, time.Time{}); !ts.IsZero() {
			nextRetry = pgtype.Timestamptz{Time: ts, Valid: true}
		}
	}

	attemptDelta, minAttempts, isTerminal := telemetryAttemptDeltas(ev.Type, rcptStatus)
	var deliveryLatencyMs int32
	var completedAt pgtype.Timestamptz
	if isTerminal {
		deliveryLatencyMs = clampDeliveryLatencyMs(occurredAt, ledger.CreatedAt, ev.ElapsedMs)
		completedAt = pgtype.Timestamptz{Time: occurredAt, Valid: true}
	}
	attemptAt := pgtype.Timestamptz{Time: occurredAt, Valid: true}

	upsertStatus := rcptStatus
	if upsertStatus == "" && (mxHost != "" || remoteIP != "") {
		// Enrich mx_host/remote_ip on lookup/connect events without upgrading final status.
		upsertStatus = "queued"
	}
	if upsertStatus != "" && len(targetAddrs) > 0 {
		for _, rAddr := range targetAddrs {
			rLower := strings.ToLower(strings.TrimSpace(rAddr))
			if rLower == "" {
				continue
			}
			_, _ = s.store.Q.UpsertLedgerRecipientTelemetry(ctx, db.UpsertLedgerRecipientTelemetryParams{
				LedgerID:          ledger.ID,
				RecipientEmail:    rLower,
				Status:            upsertStatus,
				MxHost:            mxHost,
				RemoteIp:          remoteIP,
				SmtpCode:          smtpCode,
				EnhancedCode:      enhancedCode,
				Diagnostic:        diagText,
				PlainHint:         plainHint,
				AttemptDelta:      attemptDelta,
				MinAttempts:       minAttempts,
				LatencyMs:         int32(ev.ElapsedMs),
				NextRetryAt:       nextRetry,
				AttemptAt:         attemptAt,
				CompletedAt:       completedAt,
				DeliveryLatencyMs: deliveryLatencyMs,
			})
		}
	}

	var touchTenant pgtype.UUID
	if !ledger.TenantID.Valid && ledger.DomainName != "" {
		if tid, tErr := s.store.Q.ResolveDomainTenantID(ctx, ledger.DomainName); tErr == nil && tid != uuid.Nil {
			touchTenant = pgtype.UUID{Bytes: tid, Valid: true}
		}
	}
	_ = s.store.Q.TouchLedgerTimingAndTenant(ctx, db.TouchLedgerTimingAndTenantParams{
		TenantID:       touchTenant,
		FirstAttemptAt: attemptAt,
		IsTerminal:     isTerminal,
		CompletedAt:    completedAt,
		ID:             ledger.ID,
	})

	rcpts, err := s.store.Q.ListLedgerRecipients(ctx, ledger.ID)
	overall := ledger.FinalStatus
	if err == nil && len(rcpts) > 0 {
		if computed := telemetry.ComputeOverallStatus(rcpts, ledger.RouteUsed); computed != "" {
			overall = computed
		}
	} else if rcptStatus != "" {
		overall = rcptStatus
	}
	reasonOut := ""
	if rcptStatus == "bounced" || rcptStatus == "deferred" || rcptStatus == "relayed" || rcptStatus == "delivered" {
		reasonOut = diagText
	}
	if overall != ledger.FinalStatus || reasonOut != "" {
		if overall == "delivered" && reasonOverride != "" && ledger.Direction == "system" {
			reasonOut = reasonOverride
		}
		_, _ = s.store.Q.UpdateLedgerStatus(ctx, db.UpdateLedgerStatusParams{
			ID:          ledger.ID,
			FinalStatus: overall,
			Reason:      reasonOut,
		})
	}
	s.broadcastLedgerEvent(map[string]any{
		"type":      "telemetry_event",
		"ledger_id": ledger.ID,
		"stage":     stage,
		"status":    overall,
	})
	return true
}

func (s *server) resolveLedgerForTelemetryEvent(ctx context.Context, ev telemetry.RawEvent) (db.MailLedger, bool) {
	if ev.QueueIDHex != "" || ev.QueueIDDec != "" {
		if found, lErr := s.store.Q.GetLedgerByQueueID(ctx, db.GetLedgerByQueueIDParams{
			StalwartQueueID:   ev.QueueIDHex,
			StalwartQueueID_2: ev.QueueIDDec,
		}); lErr == nil {
			return found, true
		}
	}
	if ev.MessageID != "" {
		if found, lErr := s.store.Q.GetLedgerByMessageID(ctx, ev.MessageID); lErr == nil {
			return found, true
		}
	}
	if !isSystemTelemetryEvent(ev) {
		return db.MailLedger{}, false
	}

	toAddrs := make([]string, 0, len(ev.To)+1)
	for _, t := range ev.To {
		if lt := strings.ToLower(strings.TrimSpace(t)); lt != "" {
			toAddrs = append(toAddrs, lt)
		}
	}
	if len(toAddrs) == 0 && ev.Recipient != "" {
		toAddrs = append(toAddrs, strings.ToLower(strings.TrimSpace(ev.Recipient)))
	}
	fromAddr := strings.TrimSpace(ev.From)
	if fromAddr == "" {
		if strings.Contains(ev.QueueName, "report") || strings.Contains(ev.Type, "report") {
			fromAddr = "noreply-report@" + s.effectiveHostname(ctx)
		} else {
			fromAddr = "mailer-daemon@" + s.effectiveHostname(ctx)
		}
	}
	domName := strings.ToLower(strings.TrimSpace(ev.Domain))
	if domName == "" {
		if at := strings.LastIndex(fromAddr, "@"); at > 0 {
			domName = strings.ToLower(strings.TrimSpace(fromAddr[at+1:]))
		}
	}
	qID := ev.QueueIDDec
	if qID == "" {
		qID = ev.QueueIDHex
	}
	sysRoute, sysRelayID := s.systemMailRoute(ctx)
	var sysTenant pgtype.UUID
	if domName != "" {
		if tid, err := s.store.Q.ResolveDomainTenantID(ctx, domName); err == nil && tid != uuid.Nil {
			sysTenant = pgtype.UUID{Bytes: tid, Valid: true}
		}
	}
	created, cErr := s.store.Q.CreateLedgerEntryWithMeta(ctx, db.CreateLedgerEntryWithMetaParams{
		MessageID:       ev.MessageID,
		StalwartQueueID: qID,
		Lower:           domName,
		Lower_2:         "",
		Direction:       "system",
		FromAddr:        fromAddr,
		ToAddrs:         toAddrs,
		Subject:         systemTelemetrySubject(ev, fromAddr),
		RouteUsed:       sysRoute,
		RelayProfileID:  sysRelayID,
		FinalStatus:     "queued",
		Reason:          fmt.Sprintf("Stalwart %s", ev.Type),
		TenantID:        sysTenant,
		RecipientCount:  int32(len(toAddrs)),
	})
	if cErr != nil {
		return db.MailLedger{}, false
	}
	return created, true
}
