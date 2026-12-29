package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/diag"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/relay"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/mail/telemetry"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

func (s *server) registerHookAndClientRoutes() {
	// Stalwart HTTP MTA Hook receiver (inbound + outbound stages).
	s.mux.HandleFunc("POST /internal/hooks/stalwart", func(w http.ResponseWriter, r *http.Request) {
		if s.hookProc == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !s.hookProc.VerifyBearer(r.Header.Get("Authorization")) {
			log.Printf("stalwart hook 401: auth=%q", r.Header.Get("Authorization"))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 50*1024*1024))
		if err != nil {
			log.Printf("stalwart hook read err: %v", err)
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		var req hooks.HookRequest
		if err := json.Unmarshal(rawBody, &req); err != nil {
			log.Printf("stalwart hook bad json: %v | sample=%s", err, string(rawBody[:min(len(rawBody), 400)]))
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		log.Printf("stalwart hook stage=%s listener=%s sasl=%s from=%s to=%v", req.Context.Stage, req.Context.Listener, req.Context.SASLLogin, req.Envelope.MailFrom, req.Envelope.RcptTo)
		resp, err := s.hookProc.Process(r.Context(), req)
		if err != nil {
			log.Printf("stalwart hook process err (failing closed): %v", err)
			http.Error(w, "policy evaluation error", http.StatusInternalServerError)
			return
		}
		if req.Context.Stage == "data" {
			s.broadcastLedgerEvent(map[string]any{
				"type":    "mail_event",
				"from":    req.Envelope.MailFrom,
				"to":      req.Envelope.RcptTo,
				"action":  resp.Action,
				"stage":   req.Context.Stage,
				"session": req.Context.SessionID,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	// Stalwart live delivery/queue telemetry WebHook receiver.
	s.mux.HandleFunc("POST /internal/hooks/stalwart-telemetry", func(w http.ResponseWriter, r *http.Request) {
		if s.hookProc == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !s.hookProc.VerifyBearer(r.Header.Get("Authorization")) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.store == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
		if err != nil {
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		if s.cfg.HookBearerSecret != "" && !stalwart.VerifyWebhookSignature(s.cfg.HookBearerSecret, rawBody, r.Header.Get("X-Signature")) {
			log.Printf("stalwart telemetry invalid X-Signature HMAC")
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		secCount := s.ingestSecurityTelemetryBatch(r.Context(), rawBody)
		events, err := telemetry.ParseStalwartPayload(rawBody)
		if err != nil && secCount == 0 {
			log.Printf("stalwart telemetry bad json: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		processed := secCount
		for _, ev := range events {
			if s.ingestStalwartTelemetryEvent(r.Context(), ev) {
				processed++
			}
		}
		if len(events) > 0 {
			log.Printf("stalwart telemetry batch: total=%d matched=%d first_type=%s first_qid=%s", len(events), processed, events[0].Type, events[0].QueueIDHex)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"processed":%d}`, processed)
	})

	// Provider-agnostic relay delivery/bounce/spam webhook ingestion + legacy /webhooks/brevo alias.
	s.mux.HandleFunc("POST /webhooks/relay/{provider}", func(w http.ResponseWriter, r *http.Request) {
		s.handleRelayWebhook(w, r, r.PathValue("provider"))
	})
	s.mux.HandleFunc("POST /webhooks/brevo", func(w http.ResponseWriter, r *http.Request) {
		s.handleRelayWebhook(w, r, "brevo")
	})

	// Real-time Server-Sent Events stream for live Mail Ledger UI updates.
	s.mux.HandleFunc("GET /api/v1/mail/ledger/stream", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner", "admin", "tenant", "readonly"); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := make(chan string, 32)
		s.sseMu.Lock()
		s.sseSubs[ch] = struct{}{}
		s.sseMu.Unlock()
		defer func() {
			s.sseMu.Lock()
			delete(s.sseSubs, ch)
			s.sseMu.Unlock()
		}()

		_, _ = fmt.Fprintf(w, "data: {\"type\":\"connected\"}\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
				flusher.Flush()
			}
		}
	})

	// MTA-STS Policy endpoint
	s.mux.HandleFunc("GET /.well-known/mta-sts.txt", func(w http.ResponseWriter, r *http.Request) {
		host := html.EscapeString(s.effectiveHostname(r.Context()))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "version: STSv1\nmode: testing\nmx: %s\nmax_age: 604800\n", host)
	})

	// Thunderbird Autoconfig XML
	s.mux.HandleFunc("GET /.well-known/autoconfig/mail/config-v1.1.xml", func(w http.ResponseWriter, r *http.Request) {
		mailHost := html.EscapeString(s.effectiveHostname(r.Context()))
		domain := html.EscapeString(r.URL.Query().Get("emailaddress"))
		if idx := strings.LastIndex(domain, "@"); idx >= 0 {
			domain = domain[idx+1:]
		}
		if domain == "" {
			domain = mailHost
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="%s">
    <domain>%s</domain>
    <displayName>%s Mail</displayName>
    <incomingServer type="imap">
      <hostname>%s</hostname><port>993</port><socketType>SSL</socketType>
      <authentication>password-cleartext</authentication><username>%%EMAILADDRESS%%</username>
    </incomingServer>
    <incomingServer type="pop3">
      <hostname>%s</hostname><port>995</port><socketType>SSL</socketType>
      <authentication>password-cleartext</authentication><username>%%EMAILADDRESS%%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>%s</hostname><port>465</port><socketType>SSL</socketType>
      <authentication>password-cleartext</authentication><username>%%EMAILADDRESS%%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>%s</hostname><port>587</port><socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication><username>%%EMAILADDRESS%%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>`, domain, domain, domain, mailHost, mailHost, mailHost, mailHost)
	})

	// Outlook Autodiscover XML
	s.mux.HandleFunc("/autodiscover/autodiscover.xml", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		email := html.EscapeString(extractXMLEmail(string(raw)))
		mailHost := html.EscapeString(s.effectiveHostname(r.Context()))
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType><Action>settings</Action>
      <Protocol><Type>IMAP</Type><Server>%s</Server><Port>993</Port><LoginName>%s</LoginName><SSL>on</SSL></Protocol>
      <Protocol><Type>POP3</Type><Server>%s</Server><Port>995</Port><LoginName>%s</LoginName><SSL>on</SSL></Protocol>
      <Protocol><Type>SMTP</Type><Server>%s</Server><Port>465</Port><LoginName>%s</LoginName><SSL>on</SSL></Protocol>
    </Account>
  </Response>
</Autodiscover>`, mailHost, email, mailHost, email, mailHost, email)
	})

	// Apple Mail / iOS .mobileconfig profile download
	s.mux.HandleFunc("GET /api/v1/mail/mobileconfig", func(w http.ResponseWriter, r *http.Request) {
		rawEmail := strings.TrimSpace(r.URL.Query().Get("email"))
		if rawEmail == "" || len(rawEmail) > 254 || strings.ContainsAny(rawEmail, "\r\n\x00") {
			http.Error(w, "valid email query parameter required", http.StatusBadRequest)
			return
		}
		parsed, pErr := mail.ParseAddress(rawEmail)
		if pErr != nil || parsed.Address == "" || !strings.EqualFold(parsed.Address, rawEmail) {
			http.Error(w, "invalid email address", http.StatusBadRequest)
			return
		}
		_, domPart, ok := strings.Cut(parsed.Address, "@")
		if !ok || !nginx.IsValidDomain(domPart) {
			http.Error(w, "invalid email domain", http.StatusBadRequest)
			return
		}
		email := html.EscapeString(strings.ToLower(parsed.Address))
		safeFile := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, strings.ToLower(parsed.Address))
		rawHost := s.effectiveHostname(r.Context())
		mailHost := html.EscapeString(rawHost)
		brandLabel := html.EscapeString(s.effectiveBrandName(r.Context()))
		revID := reverseDNSIdentifier(rawHost)
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.mobileconfig"`, safeFile))
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadContent</key><array><dict>
    <key>EmailAccountDescription</key><string>%s</string>
    <key>EmailAccountType</key><string>EmailTypeIMAP</string>
    <key>EmailAddress</key><string>%s</string>
    <key>IncomingMailServerHostName</key><string>%s</string>
    <key>IncomingMailServerPortNumber</key><integer>993</integer>
    <key>IncomingMailServerUseSSL</key><true/>
    <key>IncomingMailServerUsername</key><string>%s</string>
    <key>OutgoingMailServerHostName</key><string>%s</string>
    <key>OutgoingMailServerPortNumber</key><integer>465</integer>
    <key>OutgoingMailServerUseSSL</key><true/>
    <key>OutgoingMailServerUsername</key><string>%s</string>
    <key>PayloadIdentifier</key><string>%s.mail.%s</string>
    <key>PayloadType</key><string>com.apple.mail.managed</string>
    <key>PayloadUUID</key><string>%s.mail.%s</string>
    <key>PayloadVersion</key><integer>1</integer>
  </dict></array>
  <key>PayloadDisplayName</key><string>%s · %s Mail</string>
  <key>PayloadIdentifier</key><string>%s.profile.%s</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>%s.profile.%s</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict></plist>`, email, email, mailHost, email, mailHost, email, revID, email, revID, email, brandLabel, email, revID, email, revID, email)
	})
}

func reverseDNSIdentifier(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return "local.manekpanel"
	}
	parts := strings.Split(h, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return html.EscapeString(strings.Join(parts, "."))
}

func extractXMLEmail(xmlBody string) string {
	low := strings.ToLower(xmlBody)
	start := strings.Index(low, "<emailaddress>")
	end := strings.Index(low, "</emailaddress>")
	if start >= 0 && end > start+14 {
		return strings.TrimSpace(xmlBody[start+14 : end])
	}
	return ""
}

func (s *server) handleRelayWebhook(w http.ResponseWriter, r *http.Request, provider string) {
	if s.store == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	ad, ok := relay.Adapter(provider)
	if !ok {
		http.Error(w, "unsupported relay provider", http.StatusNotFound)
		return
	}
	if !ad.Info().WebhookReady {
		http.Error(w, ad.Info().Label+" webhook adapter is not enabled yet", http.StatusNotImplemented)
		return
	}

	profiles, err := s.store.Q.ListRelayProfiles(r.Context())
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	authorized := false
	for _, rp := range profiles {
		if strings.EqualFold(rp.Provider, provider) && len(rp.WebhookSecretEnc) > 0 {
			if sec, dErr := s.box.Decrypt(rp.WebhookSecretEnc); dErr == nil {
				if ad.VerifyAuth(r, string(sec)) {
					authorized = true
					break
				}
			}
		}
	}
	if !authorized {
		http.Error(w, "invalid webhook secret", http.StatusUnauthorized)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	events, err := ad.ParseEvents(raw)
	if err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}

	for _, ev := range events {
		if ev.MessageID == "" {
			continue
		}
		ledger, lErr := s.store.Q.GetLedgerByMessageID(r.Context(), ev.MessageID)
		if lErr != nil {
			continue
		}
		detail, _ := json.Marshal(ev)
		evTime := time.Now().UTC()
		if ev.TimestampUnix > 1500000000 {
			evTime = time.Unix(ev.TimestampUnix, 0).UTC()
		}
		extID := fmt.Sprintf("%s:%s:%s:%s:%d", provider, ev.MessageID, ev.Canonical, strings.ToLower(strings.TrimSpace(ev.Recipient)), ev.TimestampUnix)
		insertedRows, _ := s.store.Q.InsertMailEventIdempotent(r.Context(), db.InsertMailEventIdempotentParams{
			LedgerID:        ledger.ID,
			Stage:           "relay_webhook",
			Status:          ev.Canonical,
			DetailJson:      detail,
			ExternalEventID: extID,
			Source:          "relay_" + provider,
			RawDomain:       ledger.DomainName,
			OccurredAt:      evTime,
		})
		if insertedRows == 0 && ev.TimestampUnix > 0 {
			// Duplicate relay webhook replay; ignore to protect metrics and counts.
			continue
		}

		// Engagement events (opened, click, unsubscribed, proxy_open, etc.) are logged
		// for audit visibility without mutating delivery verdict or recipient status.
		if !isRelayDeliveryOutcome(ev.Canonical) {
			continue
		}

		rcptAddr := ev.Recipient
		if rcptAddr == "" && len(ledger.ToAddrs) > 0 {
			rcptAddr = ledger.ToAddrs[0]
		}
		existingRcpts, _ := s.store.Q.ListLedgerRecipients(r.Context(), ledger.ID)
		if rcptAddr != "" && shouldAdvanceRelayStatus(existingRcptStatus(existingRcpts, rcptAddr), ev.Canonical) {
			var hint string
			if ev.Canonical == "bounced" || ev.Canonical == "deferred" || ev.Canonical == "spam_complaint" {
				hint = diag.ExplainSMTP(0, "", ev.Reason).Summary
			}
			isTerm := ev.Canonical == "delivered" || ev.Canonical == "bounced"
			var completedAt pgtype.Timestamptz
			var delivLat int32
			if isTerm {
				completedAt = pgtype.Timestamptz{Time: evTime, Valid: true}
				delivLat = clampDeliveryLatencyMs(evTime, ledger.CreatedAt, 0)
			}
			_, _ = s.store.Q.UpsertLedgerRecipientTelemetry(r.Context(), db.UpsertLedgerRecipientTelemetryParams{
				LedgerID:          ledger.ID,
				RecipientEmail:    strings.ToLower(strings.TrimSpace(rcptAddr)),
				Status:            ev.Canonical,
				MxHost:            "",
				RemoteIp:          "",
				SmtpCode:          0,
				EnhancedCode:      telemetry.ParseEnhancedSMTPCode(ev.Reason),
				Diagnostic:        ev.Reason,
				PlainHint:         hint,
				AttemptDelta:      0,
				MinAttempts:       1,
				LatencyMs:         0,
				AttemptAt:         pgtype.Timestamptz{Time: evTime, Valid: true},
				CompletedAt:       completedAt,
				DeliveryLatencyMs: delivLat,
			})
			_ = s.store.Q.TouchLedgerTimingAndTenant(r.Context(), db.TouchLedgerTimingAndTenantParams{
				IsTerminal:  isTerm,
				CompletedAt: completedAt,
				ID:          ledger.ID,
			})
		}

		overall := ev.Canonical
		if rcpts, rErr := s.store.Q.ListLedgerRecipients(r.Context(), ledger.ID); rErr == nil && len(rcpts) > 0 {
			if st := telemetry.ComputeOverallStatus(rcpts, ledger.RouteUsed); st != "" {
				overall = st
			}
		}
		finalStatus := ledger.FinalStatus
		if shouldAdvanceRelayStatus(ledger.FinalStatus, overall) {
			finalStatus = overall
			_, _ = s.store.Q.UpdateLedgerStatus(r.Context(), db.UpdateLedgerStatusParams{
				ID:          ledger.ID,
				FinalStatus: overall,
				Reason:      ev.Reason,
			})
		}
		s.broadcastLedgerEvent(map[string]any{
			"type":       "relay_webhook_event",
			"provider":   provider,
			"ledger_id":  ledger.ID,
			"message_id": ev.MessageID,
			"status":     finalStatus,
		})
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *server) ingestStalwartTelemetryEvent(ctx context.Context, ev telemetry.RawEvent) bool {
	return s.ingestStalwartTelemetryEnhanced(ctx, ev)
}

func mapTelemetryEvent(ev telemetry.RawEvent, routeUsed string, isRelay bool) (stage, stageStatus, rcptStatus, reasonOverride string) {
	switch ev.Type {
	case "delivery.mx-lookup":
		return "mx_lookup", "info", "", ""
	case "delivery.ip-lookup":
		return "mx_lookup", "info", "", ""
	case "delivery.ip-lookup-failed":
		return "mx_lookup", "error", "deferred", "MX/IP DNS lookup failed"
	case "mta-sts.policy-fetch", "mta-sts.authorized", "tls-rpt.record-fetch":
		return "mta_sts", "info", "", ""
	case "delivery.connect":
		return "network_connect", "ok", "delivering", ""
	case "delivery.connect-error":
		return "network_connect", "error", "deferred", "TCP connection error"
	case "delivery.attempt-start":
		return "smtp_transaction", "delivering", "delivering", ""
	case "delivery.attempt-end":
		return "smtp_transaction", "info", "", ""
	case "delivery.start-tls":
		return "smtp_transaction", "tls_ok", "", ""
	case "delivery.start-tls-unavailable":
		return "smtp_transaction", "info", "", "STARTTLS unavailable on remote MX"
	case "delivery.start-tls-error", "delivery.implicit-tls-error":
		return "smtp_transaction", "error", "deferred", "TLS negotiation error with remote server"
	case "delivery.mx-lookup-failed":
		return "mx_lookup", "error", "deferred", "MX DNS lookup failed"
	case "delivery.null-mx":
		return "mx_lookup", "bounced", "bounced", "Destination domain advertises Null MX (RFC 7505)"
	case "delivery.greeting-failed":
		return "network_connect", "error", "deferred", "Remote SMTP banner/greeting failed"
	case "delivery.auth-failed":
		return "smtp_transaction", "error", "deferred", "Remote SMTP authentication failed"
	case "delivery.rate-limit-exceeded", "delivery.concurrency-limit-exceeded":
		return "delivery_verdict", "deferred", "deferred", "Rate-limited or concurrency-limited by destination server"
	case "delivery.rcpt-to-failed":
		return "smtp_transaction", "deferred", "deferred", "Temporary recipient failure during SMTP transaction"
	case "delivery.double-bounce":
		return "dsn_bounce", "bounced", "bounced", "Undeliverable bounce notice (double bounce)"
	case "queue.message-queued":
		return "queued", "info", "queued", "Queued for delivery"
	case "queue.rate-limit-exceeded", "queue.concurrency-limit-exceeded":
		return "delivery_verdict", "deferred", "deferred", "Queue delivery rate/concurrency limit exceeded; retrying"
	case "delivery.mail-from", "delivery.rcpt-to":
		if ev.Code >= 500 {
			return "smtp_transaction", "bounced", "bounced", ""
		}
		if ev.Code >= 400 {
			return "smtp_transaction", "deferred", "deferred", ""
		}
		return "smtp_transaction", "ok", "", ""
	case "delivery.delivered":
		if isRelay {
			return "delivery_verdict", "relayed", "relayed", "Handed off to " + routeUsed + "; awaiting provider confirmation"
		}
		return "delivery_verdict", "delivered", "delivered", "250 OK — Delivered"
	case "delivery.failed":
		return "delivery_verdict", "deferred", "deferred", "Temporary deferral; retry scheduled"
	case "delivery.message-rejected", "delivery.mail-from-rejected", "delivery.rcpt-to-rejected":
		return "delivery_verdict", "bounced", "bounced", "Rejected by remote mail server"
	case "queue.report-queued":
		return "queued", "info", "queued", "Scheduled compliance report"
	case "queue.dsn-queued":
		return "queued", "info", "queued", "Bounce notice queued for delivery"
	case "queue.rescheduled":
		return "delivery_verdict", "deferred", "deferred", "Rescheduled for next retry"
	case "delivery.dsn-perm-fail":
		return "dsn_bounce", "bounced", "bounced", "Permanent failure bounce (DSN) sent to sender"
	case "message-ingest.ham":
		return "local_ingest", "delivered", "delivered", "Delivered to local mailbox"
	case "message-ingest.spam":
		return "local_ingest", "delivered", "delivered", "Delivered to mailbox (Spam / Junk folder)"
	case "message-ingest.duplicate":
		return "local_ingest", "delivered", "delivered", "Duplicate message skipped (already in mailbox)"
	case "message-ingest.error":
		return "local_ingest", "bounced", "bounced", "Local mailbox ingestion failed"
	case "delivery.completed", "queue.authenticated-message-queued":
		return "", "", "", ""
	default:
		return "", "", "", ""
	}
}

func (s *server) systemMailRoute(ctx context.Context) (string, pgtype.UUID) {
	if s.store == nil || s.store.Q == nil {
		return "direct", pgtype.UUID{}
	}
	if sys, err := s.store.Q.GetSystemSettings(ctx); err == nil {
		if sid := db.FromPgUUID(sys.SystemMailRelayProfileID); sid != nil {
			if rp, rErr := s.store.Q.GetRelayProfile(ctx, *sid); rErr == nil && rp.IsActive && strings.TrimSpace(rp.Host) != "" {
				return fmt.Sprintf("%s:%s", rp.Provider, rp.Name), sys.SystemMailRelayProfileID
			}
		}
	}
	if sh, err := s.store.Q.GetDefaultSmarthost(ctx); err == nil && sh.IsActive && strings.TrimSpace(sh.Host) != "" {
		return fmt.Sprintf("smarthost:%s", sh.Name), db.ToPgUUID(&sh.ID)
	}
	return "direct", pgtype.UUID{}
}

func isSystemTelemetryEvent(ev telemetry.RawEvent) bool {
	if ev.Type == "queue.report-queued" || ev.Type == "queue.dsn-queued" || strings.EqualFold(strings.TrimSpace(ev.QueueName), "report") {
		return true
	}
	from := strings.ToLower(strings.TrimSpace(ev.From))
	for _, prefix := range []string{"noreply-dmarc@", "noreply-tls@", "mailer-daemon@", "postmaster@", "root@"} {
		if strings.HasPrefix(from, prefix) {
			return true
		}
	}
	return false
}

func systemTelemetrySubject(ev telemetry.RawEvent, fromAddr string) string {
	low := strings.ToLower(fromAddr)
	switch {
	case strings.Contains(low, "dmarc"):
		return "DMARC Aggregate Report"
	case strings.Contains(low, "tls"):
		return "TLS-RPT Compliance Report"
	case ev.Type == "queue.dsn-queued" || strings.HasPrefix(low, "mailer-daemon@"):
		return "Delivery Status Notice (Bounce)"
	default:
		return "Server Mail"
	}
}

func isRelayDeliveryOutcome(status string) bool {
	switch status {
	case "delivered", "deferred", "bounced", "spam_complaint", "relayed":
		return true
	default:
		return false
	}
}

func existingRcptStatus(rcpts []db.MailLedgerRecipient, addr string) string {
	target := strings.ToLower(strings.TrimSpace(addr))
	for _, r := range rcpts {
		if strings.ToLower(strings.TrimSpace(r.RecipientEmail)) == target {
			return r.Status
		}
	}
	return ""
}

func relayStatusRank(status string) int {
	switch status {
	case "accepted", "queued", "delivering":
		return 1
	case "relayed":
		return 2
	case "deferred":
		return 3
	case "partial":
		return 4
	case "delivered", "bounced", "blocked", "spam_complaint", "discarded":
		return 5
	default:
		return 0
	}
}

// shouldAdvanceRelayStatus prevents late/out-of-order "Sent" (relayed) or "deferred"
// webhooks from overwriting a final delivered/bounced/spam_complaint verdict.
func shouldAdvanceRelayStatus(current, next string) bool {
	curRank := relayStatusRank(current)
	nextRank := relayStatusRank(next)
	if curRank >= 5 && nextRank < 5 {
		return false
	}
	return nextRank >= curRank
}
