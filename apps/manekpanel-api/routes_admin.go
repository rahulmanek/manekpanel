package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/relay"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/netguard"
	"github.com/rahulmanek/manekpanel/internal/version"
)

type RelayProfileDTO struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Provider           string `json:"provider"`
	Host               string `json:"host"`
	Port               int32  `json:"port"`
	Username           string `json:"username"`
	TLSMode            string `json:"tls_mode"`
	IsDefaultSmarthost bool   `json:"is_default_smarthost"`
	IsActive           bool   `json:"is_active"`
	HasSecret          bool   `json:"has_secret"`
	HasWebhookSecret   bool   `json:"has_webhook_secret"`
}

type RelayProfileCreateBody struct {
	Name               string `json:"name" minLength:"1"`
	Provider           string `json:"provider" enum:"direct,brevo,mailjet,ses,postmark,sendgrid,mailgun,smarthost"`
	Host               string `json:"host"`
	Port               int32  `json:"port" default:"587"`
	Username           string `json:"username"`
	Secret             string `json:"secret,omitempty"`
	WebhookSecret      string `json:"webhook_secret,omitempty"`
	TLSMode            string `json:"tls_mode" enum:"starttls,tls,none" default:"starttls"`
	IsDefaultSmarthost bool   `json:"is_default_smarthost"`
	IsActive           bool   `json:"is_active" default:"true"`
}

type RelayWebhookURLDTO struct {
	Configured  bool   `json:"configured"`
	Provider    string `json:"provider"`
	HeaderName  string `json:"header_name"`
	WebhookPath string `json:"webhook_path"`
	WebhookURL  string `json:"webhook_url"`
	Secret      string `json:"secret,omitempty"`
}

func (s *server) buildRelayWebhookURL(ctx context.Context, hostHeader, providerPath, secret string) (string, string) {
	fullPath := providerPath
	if secret != "" {
		fullPath = providerPath + "?secret=" + url.QueryEscape(secret)
	}
	host := strings.TrimSpace(hostHeader)
	if host == "" {
		host = strings.TrimSpace(s.effectiveHostname(ctx))
	}
	if host == "" {
		host = "localhost"
	}
	scheme := "https"
	if strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost") {
		scheme = "http"
	}
	return fullPath, scheme + "://" + host + fullPath
}

func toRelayDTO(rp db.RelayProfile) RelayProfileDTO {
	return RelayProfileDTO{
		ID:                 rp.ID.String(),
		Name:               rp.Name,
		Provider:           rp.Provider,
		Host:               rp.Host,
		Port:               rp.Port,
		Username:           rp.Username,
		TLSMode:            rp.TlsMode,
		IsDefaultSmarthost: rp.IsDefaultSmarthost,
		IsActive:           rp.IsActive,
		HasSecret:          len(rp.SecretEnc) > 0,
		HasWebhookSecret:   len(rp.WebhookSecretEnc) > 0,
	}
}

func (s *server) registerAdminRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-overview",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/overview",
		Summary:     "Get 24h mail statistics, delivery telemetry, and alert counts for the admin overview",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			PanelHostname       string                                  `json:"panel_hostname"`
			SpamEnabled         bool                                    `json:"spam_enabled"`
			Counts              db.GetFlightDeckCountsRow               `json:"counts"`
			Mail24h             db.GetMailStats24hRow                   `json:"mail_24h"`
			Deliverability      float64                                 `json:"deliverability_pct"`
			ConfirmedDeliverPct float64                                   `json:"confirmed_delivery_pct"`
			HasConfirmedData    bool                                      `json:"has_confirmed_data"`
			RelayHandoffCount   int64                                     `json:"relay_handoff_count"`
			DeferredCount24h    int64                                     `json:"deferred_count_24h"`
			BouncedCount24h     int64                                     `json:"bounced_count_24h"`
			InternalCount24h    int64                                     `json:"internal_count_24h"`
			Sparkline           []db.ListMailSparkline24hRow            `json:"sparkline"`
			SparklineAccurate   []db.ListFlightDeckSparklineAccurate24hRow `json:"sparkline_accurate"`
			OpenAlertsCount     int64                                   `json:"open_alerts_count"`
			CriticalAlertsCount int64                                   `json:"critical_alerts_count"`
			ActiveAlerts        []db.AnalyticsAlert                     `json:"active_alerts"`
			FailingDNS          []db.ListFailingDNSChecksRow            `json:"failing_dns"`
			QueueCount          int                                     `json:"queue_count"`
			QueueSample         []stalwart.QueuedMessageItem            `json:"queue_sample"`
			Fail2banBanned      int                                     `json:"fail2ban_banned"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		counts, err := s.store.Q.GetFlightDeckCounts(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		stats, err := s.store.Q.GetMailStats24h(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		spark, _ := s.store.Q.ListMailSparkline24h(ctx)
		if spark == nil {
			spark = []db.ListMailSparkline24hRow{}
		}
		sparkAcc, _ := s.store.Q.ListFlightDeckSparklineAccurate24h(ctx)
		if sparkAcc == nil {
			sparkAcc = []db.ListFlightDeckSparklineAccurate24hRow{}
		}
		direct24h, directErr := s.store.Q.QueryHourlyTotalsDirectFromLedger24h(ctx)
		alertCounts, _ := s.store.Q.ListOpenAnalyticsAlertsCount(ctx, pgtype.UUID{Valid: false})
		topAlerts, _ := s.store.Q.ListAnalyticsAlerts(ctx, db.ListAnalyticsAlertsParams{
			TenantID: pgtype.UUID{Valid: false},
			Status:   "open",
			RowLimit: 5,
		})
		if topAlerts == nil {
			topAlerts = []db.AnalyticsAlert{}
		}
		rawFailDNS, _ := s.store.Q.ListFailingDNSChecks(ctx, 32)
		failDNS := make([]db.ListFailingDNSChecksRow, 0, len(rawFailDNS))
		for _, item := range rawFailDNS {
			if cloudflare.IsOptionalRecord(item.RecordType, item.RecordName) {
				continue
			}
			failDNS = append(failDNS, item)
			if len(failDNS) >= 8 {
				break
			}
		}
		sysCfg, _ := s.store.Q.GetSystemSettings(ctx)

		var qItems []stalwart.QueuedMessageItem
		if s.stalwart != nil {
			if qi, qErr := s.stalwart.ListQueue(ctx); qErr == nil {
				qItems = qi
			}
		}
		qSample := []stalwart.QueuedMessageItem{}
		if len(qItems) > 0 {
			limit := len(qItems)
			if limit > 5 {
				limit = 5
			}
			qSample = qItems[:limit]
		}

		bannedTotal := 0
		if s.agent != nil {
			if f2b, fErr := s.agent.Fail2banStatus(ctx); fErr == nil && f2b != nil {
				for _, j := range f2b.Jails {
					bannedTotal += len(j.BannedIPs)
				}
			}
		}

		// Deliverability measures allowed mail that actually delivered (or handed off to relay)
		// vs non-filtered delivery attempts, so intentional rule/spam blocks never drag down Deliverability %.
		deliverySuccess := stats.Delivered24h + stats.Relayed24h
		deliveryAttempted := deliverySuccess + stats.Bounced24h + stats.Deferred24h
		delivPct := 100.0
		if deliveryAttempted > 0 {
			delivPct = float64(deliverySuccess) * 100.0 / float64(deliveryAttempted)
		}

		confirmedDeliveredCount := int64(stats.Delivered24h)
		relayHandoffCount := int64(stats.Relayed24h)
		deferredCount := int64(stats.Deferred24h)
		bouncedCount := int64(stats.Bounced24h)
		var internalCount int64
		if directErr == nil {
			confirmedDeliveredCount = direct24h.ConfirmedDelivered24h
			relayHandoffCount = direct24h.RelayedHandoff24h
			deferredCount = direct24h.Deferred24h
			bouncedCount = direct24h.Bounced24h
			internalCount = direct24h.Internal24h
		}
		// Confirmed delivery rate compares resolved confirmed deliveries vs terminal hard failures;
		// active deferrals are transient retrying messages, not final failures.
		confirmedDenom := confirmedDeliveredCount + bouncedCount
		hasConfirmedData := confirmedDenom > 0
		confirmedPct := 0.0
		if hasConfirmedData {
			confirmedPct = float64(confirmedDeliveredCount) * 100.0 / float64(confirmedDenom)
		}

		out := &struct {
			Body struct {
				PanelHostname       string                                    `json:"panel_hostname"`
				SpamEnabled         bool                                      `json:"spam_enabled"`
				Counts              db.GetFlightDeckCountsRow                 `json:"counts"`
				Mail24h             db.GetMailStats24hRow                     `json:"mail_24h"`
				Deliverability      float64                                   `json:"deliverability_pct"`
				ConfirmedDeliverPct float64                                   `json:"confirmed_delivery_pct"`
				HasConfirmedData    bool                                      `json:"has_confirmed_data"`
				RelayHandoffCount   int64                                     `json:"relay_handoff_count"`
				DeferredCount24h    int64                                     `json:"deferred_count_24h"`
				BouncedCount24h     int64                                     `json:"bounced_count_24h"`
				InternalCount24h    int64                                     `json:"internal_count_24h"`
				Sparkline           []db.ListMailSparkline24hRow            `json:"sparkline"`
				SparklineAccurate   []db.ListFlightDeckSparklineAccurate24hRow `json:"sparkline_accurate"`
				OpenAlertsCount     int64                                   `json:"open_alerts_count"`
				CriticalAlertsCount int64                                   `json:"critical_alerts_count"`
				ActiveAlerts        []db.AnalyticsAlert                     `json:"active_alerts"`
				FailingDNS          []db.ListFailingDNSChecksRow            `json:"failing_dns"`
				QueueCount          int                                     `json:"queue_count"`
				QueueSample         []stalwart.QueuedMessageItem            `json:"queue_sample"`
				Fail2banBanned      int                                     `json:"fail2ban_banned"`
			}
		}{}
		out.Body.PanelHostname = s.effectiveHostname(ctx)
		out.Body.SpamEnabled = sysCfg.SpamEnabled
		out.Body.Counts = counts
		out.Body.Mail24h = stats
		out.Body.Deliverability = delivPct
		out.Body.ConfirmedDeliverPct = confirmedPct
		out.Body.HasConfirmedData = hasConfirmedData
		out.Body.RelayHandoffCount = relayHandoffCount
		out.Body.DeferredCount24h = deferredCount
		out.Body.BouncedCount24h = bouncedCount
		out.Body.InternalCount24h = internalCount
		out.Body.Sparkline = spark
		out.Body.SparklineAccurate = sparkAcc
		out.Body.OpenAlertsCount = alertCounts.OpenCount
		out.Body.CriticalAlertsCount = alertCounts.CriticalCount
		out.Body.ActiveAlerts = topAlerts
		out.Body.FailingDNS = failDNS
		out.Body.QueueCount = len(qItems)
		out.Body.QueueSample = qSample
		out.Body.Fail2banBanned = bannedTotal
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-system-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/system",
		Summary:     "Fetch server resource telemetry and service health",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Host           *rpc.SystemStatusResult `json:"host,omitempty"`
			AgentConnected bool                    `json:"agent_connected"`
			StalwartUp     bool                    `json:"stalwart_up"`
			StalwartError  string                  `json:"stalwart_error,omitempty"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		out := &struct {
			Body struct {
				Host           *rpc.SystemStatusResult `json:"host,omitempty"`
				AgentConnected bool                    `json:"agent_connected"`
				StalwartUp     bool                    `json:"stalwart_up"`
				StalwartError  string                  `json:"stalwart_error,omitempty"`
			}
		}{}
		if s.agent != nil {
			if st, err := s.agent.SystemStatus(ctx); err == nil {
				out.Body.Host = st
				out.Body.AgentConnected = true
			}
		}
		if s.stalwart != nil {
			if err := s.stalwart.Health(ctx); err == nil {
				out.Body.StalwartUp = true
			} else {
				out.Body.StalwartError = err.Error()
			}
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-service-reload",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/services/{service}/reload",
		Summary:     "Reload an allowed system service via manekpanel-agent",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie  string `header:"Cookie"`
		Service string `path:"service"`
	}) (*struct {
		Body struct {
			Reloaded bool `json:"reloaded"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.ReloadService(ctx, in.Service); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.service_reload", "service", in.Service, nil)
		out := &struct {
			Body struct {
				Reloaded bool `json:"reloaded"`
			}
		}{}
		out.Body.Reloaded = true
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-service-logs",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/logs",
		Summary:     "Fetch recent journalctl log lines for an allowed service",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie  string `header:"Cookie"`
		Service string `query:"service" default:"stalwart"`
		Lines   int    `query:"lines" default:"100"`
	}) (*struct {
		Body struct {
			Lines []string `json:"lines"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		lines, err := s.agent.TailLogs(ctx, in.Service, in.Lines)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		out := &struct {
			Body struct {
				Lines []string `json:"lines"`
			}
		}{}
		out.Body.Lines = lines
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-audit-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/audit",
		Summary:     "List control panel audit events",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Limit  int32  `query:"limit" default:"25"`
		Offset int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items  []db.AuditLog `json:"items"`
			Total  int64         `json:"total"`
			Limit  int32         `json:"limit"`
			Offset int32         `json:"offset"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		limit, offset := clampPagination(in.Limit, in.Offset, 25, 200)
		rows, err := s.store.Q.ListAuditLogs(ctx, db.ListAuditLogsParams{Limit: limit, Offset: offset})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.AuditLog{}
		}
		total, _ := s.store.Q.CountAuditLogs(ctx)
		if int64(offset)+int64(len(rows)) > total {
			total = int64(offset) + int64(len(rows))
		}
		out := &struct {
			Body struct {
				Items  []db.AuditLog `json:"items"`
				Total  int64         `json:"total"`
				Limit  int32         `json:"limit"`
				Offset int32         `json:"offset"`
			}
		}{}
		out.Body.Items = rows
		out.Body.Total = total
		out.Body.Limit = limit
		out.Body.Offset = offset
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/relays",
		Summary:     "List outbound SMTP relay profiles (Direct, Brevo, Smarthost)",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items                    []RelayProfileDTO `json:"items"`
			SystemMailRelayProfileID string            `json:"system_mail_relay_profile_id,omitempty"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListRelayProfiles(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]RelayProfileDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toRelayDTO(r))
		}
		var sysRelayID string
		if sys, sErr := s.store.Q.GetSystemSettings(ctx); sErr == nil {
			if sid := db.FromPgUUID(sys.SystemMailRelayProfileID); sid != nil {
				sysRelayID = sid.String()
			}
		}
		out := &struct {
			Body struct {
				Items                    []RelayProfileDTO `json:"items"`
				SystemMailRelayProfileID string            `json:"system_mail_relay_profile_id,omitempty"`
			}
		}{}
		out.Body.Items = items
		out.Body.SystemMailRelayProfileID = sysRelayID
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-system-mail-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/relays/system-mail",
		Summary:     "Assign or clear the outbound relay profile used for server/system mail (bounces, DMARC/TLS reports)",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			RelayProfileID string `json:"relay_profile_id,omitempty"`
		}
	}) (*struct {
		Body struct {
			SystemMailRelayProfileID string `json:"system_mail_relay_profile_id"`
			Hostname                 string `json:"hostname"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		rawID := strings.TrimSpace(in.Body.RelayProfileID)
		var targetID *uuid.UUID
		if rawID != "" {
			parsed, pErr := uuid.Parse(rawID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid relay_profile_id")
			}
			rp, rErr := s.store.Q.GetRelayProfile(ctx, parsed)
			if rErr != nil {
				return nil, huma.Error404NotFound("relay profile not found")
			}
			if !rp.IsActive || strings.TrimSpace(rp.Host) == "" {
				return nil, huma.Error400BadRequest("selected relay profile must be active with a valid SMTP host")
			}
			targetID = &parsed
		}
		if _, err := s.store.Q.UpsertSystemMailRelay(ctx, db.ToPgUUID(targetID)); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.syncStalwartOutboundRouting(ctx)
		s.audit(ctx, &u.ID, "admin.system_mail_relay_update", "system_settings", "1", map[string]any{
			"system_mail_relay_profile_id": rawID,
		})
		return &struct {
			Body struct {
				SystemMailRelayProfileID string `json:"system_mail_relay_profile_id"`
				Hostname                 string `json:"hostname"`
			}
		}{Body: struct {
			SystemMailRelayProfileID string `json:"system_mail_relay_profile_id"`
			Hostname                 string `json:"hostname"`
		}{
			SystemMailRelayProfileID: rawID,
			Hostname:                 s.effectiveHostname(ctx),
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/relays",
		Summary:     "Create an outbound SMTP relay profile (Brevo, SES, or custom smarthost)",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   RelayProfileCreateBody
	}) (*struct {
		Body RelayProfileDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		var secEnc, whEnc []byte
		if in.Body.Secret != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.Secret))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.WebhookSecret != "" {
			whEnc, err = s.box.Encrypt([]byte(in.Body.WebhookSecret))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.IsDefaultSmarthost {
			_ = s.store.Q.ClearDefaultSmarthost(ctx)
		}
		rp, err := s.store.Q.CreateRelayProfile(ctx, db.CreateRelayProfileParams{
			TenantID:           db.ToPgUUID(&u.TenantID),
			Name:               in.Body.Name,
			Provider:           in.Body.Provider,
			Host:               in.Body.Host,
			Port:               in.Body.Port,
			Username:           in.Body.Username,
			SecretEnc:          secEnc,
			WebhookSecretEnc:   whEnc,
			TlsMode:            in.Body.TLSMode,
			IsDefaultSmarthost: in.Body.IsDefaultSmarthost,
			IsActive:           in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.stalwart != nil && in.Body.Host != "" {
			_ = s.stalwart.SyncRelayRoute(ctx, stalwart.RelayRouteConfig{
				Name:        rp.Name,
				Host:        rp.Host,
				Port:        int(rp.Port),
				Username:    rp.Username,
				Password:    in.Body.Secret,
				ImplicitTLS: rp.TlsMode == "tls",
			})
			s.syncStalwartOutboundRouting(ctx)
		}
		s.audit(ctx, &u.ID, "admin.relay_create", "relay_profile", rp.ID.String(), map[string]any{"name": rp.Name, "provider": rp.Provider})
		return &struct{ Body RelayProfileDTO }{Body: toRelayDTO(rp)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/relays/{id}",
		Summary:     "Update an outbound SMTP relay profile and sync assigned mailboxes",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   RelayProfileCreateBody
	}) (*struct {
		Body RelayProfileDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		old, err := s.store.Q.GetRelayProfile(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("relay profile not found")
		}

		var secEnc, whEnc []byte
		if in.Body.Secret != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.Secret))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.WebhookSecret != "" {
			whEnc, err = s.box.Encrypt([]byte(in.Body.WebhookSecret))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.IsDefaultSmarthost && !old.IsDefaultSmarthost {
			_ = s.store.Q.ClearDefaultSmarthost(ctx)
		}

		rp, err := s.store.Q.UpdateRelayProfile(ctx, db.UpdateRelayProfileParams{
			ID:                 id,
			Name:               in.Body.Name,
			Provider:           in.Body.Provider,
			Host:               in.Body.Host,
			Port:               in.Body.Port,
			Username:           in.Body.Username,
			SecretEnc:          secEnc,
			WebhookSecretEnc:   whEnc,
			TlsMode:            in.Body.TLSMode,
			IsDefaultSmarthost: in.Body.IsDefaultSmarthost,
			IsActive:           in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}

		if s.stalwart != nil {
			if old.Name != rp.Name || !rp.IsActive || rp.Host == "" {
				_ = s.stalwart.DestroyRelayRoute(ctx, old.Name)
			}
			if rp.IsActive && rp.Host != "" {
				plainPass := in.Body.Secret
				if plainPass == "" && len(rp.SecretEnc) > 0 && s.box != nil {
					if dec, dErr := s.box.Decrypt(rp.SecretEnc); dErr == nil {
						plainPass = string(dec)
					}
				}
				if sErr := s.stalwart.SyncRelayRoute(ctx, stalwart.RelayRouteConfig{
					Name:        rp.Name,
					Host:        rp.Host,
					Port:        int(rp.Port),
					Username:    rp.Username,
					Password:    plainPass,
					ImplicitTLS: rp.TlsMode == "tls",
				}); sErr != nil {
					return nil, huma.Error502BadGateway("saved to DB, but Stalwart route sync failed: " + sErr.Error())
				}
			}
			s.syncStalwartOutboundRouting(ctx)
		}

		s.audit(ctx, &u.ID, "admin.relay_update", "relay_profile", rp.ID.String(), map[string]any{
			"name": rp.Name, "provider": rp.Provider, "is_active": rp.IsActive,
		})
		return &struct{ Body RelayProfileDTO }{Body: toRelayDTO(rp)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-test",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/relays/{id}/test",
		Summary:     "Test TCP/TLS/SMTP authentication against a configured relay profile",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			OK        bool   `json:"ok"`
			LatencyMs int64  `json:"latency_ms"`
			AuthOK    bool   `json:"auth_ok"`
			Message   string `json:"message"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		rp, err := s.store.Q.GetRelayProfile(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("relay profile not found")
		}
		var pass string
		if len(rp.SecretEnc) > 0 && s.box != nil {
			if dec, dErr := s.box.Decrypt(rp.SecretEnc); dErr == nil {
				pass = string(dec)
			}
		}
		ok, authOK, latMs, msg := testRelaySMTP(ctx, rp.Host, int(rp.Port), rp.TlsMode, rp.Username, pass, s.cfg.AllowPrivateRelays)
		return &struct {
			Body struct {
				OK        bool   `json:"ok"`
				LatencyMs int64  `json:"latency_ms"`
				AuthOK    bool   `json:"auth_ok"`
				Message   string `json:"message"`
			}
		}{Body: struct {
			OK        bool   `json:"ok"`
			LatencyMs int64  `json:"latency_ms"`
			AuthOK    bool   `json:"auth_ok"`
			Message   string `json:"message"`
		}{
			OK:        ok,
			LatencyMs: latMs,
			AuthOK:    authOK,
			Message:   msg,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/relays/{id}",
		Summary:     "Delete a relay profile",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteRelayProfile(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.syncStalwartOutboundRouting(ctx)
		s.audit(ctx, &u.ID, "admin.relay_delete", "relay_profile", id.String(), nil)
		out := &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{}
		out.Body.Deleted = true
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-webhook-url",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/relays/{id}/webhook-url",
		Summary:     "Get ready-to-paste webhook callback URL for an existing relay profile",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Host   string `header:"Host"`
		ID     string `path:"id"`
	}) (*struct {
		CacheControl string `header:"Cache-Control"`
		Body         RelayWebhookURLDTO
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		rp, err := s.store.Q.GetRelayProfile(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("relay profile not found")
		}
		ad, ok := relay.Adapter(rp.Provider)
		if !ok || !ad.Info().WebhookReady {
			return nil, huma.Error400BadRequest("this relay provider does not accept inbound webhooks")
		}
		var plainSecret string
		if len(rp.WebhookSecretEnc) > 0 && s.box != nil {
			if dec, dErr := s.box.Decrypt(rp.WebhookSecretEnc); dErr == nil {
				plainSecret = string(dec)
			}
		}
		pathWithSecret, fullURL := s.buildRelayWebhookURL(ctx, in.Host, ad.Info().WebhookPath, plainSecret)
		return &struct {
			CacheControl string `header:"Cache-Control"`
			Body         RelayWebhookURLDTO
		}{
			CacheControl: "no-store",
			Body: RelayWebhookURLDTO{
				Configured:  plainSecret != "",
				Provider:    rp.Provider,
				HeaderName:  ad.Info().SecretHeader,
				WebhookPath: pathWithSecret,
				WebhookURL:  fullURL,
				Secret:      plainSecret,
			},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-rotate-webhook-secret",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/relays/{id}/webhook-secret",
		Summary:     "Generate or rotate a relay webhook secret and return the ready callback URL",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Host   string `header:"Host"`
		ID     string `path:"id"`
	}) (*struct {
		CacheControl string `header:"Cache-Control"`
		Body         RelayWebhookURLDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		rp, err := s.store.Q.GetRelayProfile(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("relay profile not found")
		}
		ad, ok := relay.Adapter(rp.Provider)
		if !ok || !ad.Info().WebhookReady {
			return nil, huma.Error400BadRequest("this relay provider does not accept inbound webhooks")
		}
		var rawBytes [16]byte
		if _, err := rand.Read(rawBytes[:]); err != nil {
			return nil, huma.Error500InternalServerError("failed to generate secret")
		}
		plainSecret := hex.EncodeToString(rawBytes[:])
		whEnc, err := s.box.Encrypt([]byte(plainSecret))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if _, err := s.store.Q.UpdateRelayProfile(ctx, db.UpdateRelayProfileParams{
			ID:                 rp.ID,
			Name:               rp.Name,
			Provider:           rp.Provider,
			Host:               rp.Host,
			Port:               rp.Port,
			Username:           rp.Username,
			SecretEnc:          nil,
			WebhookSecretEnc:   whEnc,
			TlsMode:            rp.TlsMode,
			IsDefaultSmarthost: rp.IsDefaultSmarthost,
			IsActive:           rp.IsActive,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.relay_webhook_secret_rotate", "relay_profile", rp.ID.String(), map[string]any{
			"name": rp.Name, "provider": rp.Provider,
		})
		pathWithSecret, fullURL := s.buildRelayWebhookURL(ctx, in.Host, ad.Info().WebhookPath, plainSecret)
		return &struct {
			CacheControl string `header:"Cache-Control"`
			Body         RelayWebhookURLDTO
		}{
			CacheControl: "no-store",
			Body: RelayWebhookURLDTO{
				Configured:  true,
				Provider:    rp.Provider,
				HeaderName:  ad.Info().SecretHeader,
				WebhookPath: pathWithSecret,
				WebhookURL:  fullURL,
				Secret:      plainSecret,
			},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-providers",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/relays/providers",
		Summary:     "List supported outbound relay providers and webhook adapter readiness",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []relay.ProviderInfo `json:"items"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		return &struct {
			Body struct {
				Items []relay.ProviderInfo `json:"items"`
			}
		}{Body: struct {
			Items []relay.ProviderInfo `json:"items"`
		}{Items: relay.Catalog()}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-relays-webhook-events",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/relays/webhook-events",
		Summary:     "List recent webhook events from configured relay providers",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Limit  int32  `query:"limit" default:"25"`
		Offset int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items  []db.ListRecentRelayWebhookEventsRow `json:"items"`
			Total  int64                              `json:"total"`
			Limit  int32                              `json:"limit"`
			Offset int32                              `json:"offset"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		limit, offset := clampPagination(in.Limit, in.Offset, 25, 200)
		rows, err := s.store.Q.ListRecentRelayWebhookEvents(ctx, db.ListRecentRelayWebhookEventsParams{
			Limit:  limit,
			Offset: offset,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.ListRecentRelayWebhookEventsRow{}
		}
		total, _ := s.store.Q.CountRecentRelayWebhookEvents(ctx)
		if int64(offset)+int64(len(rows)) > total {
			total = int64(offset) + int64(len(rows))
		}
		return &struct {
			Body struct {
				Items  []db.ListRecentRelayWebhookEventsRow `json:"items"`
				Total  int64                              `json:"total"`
				Limit  int32                              `json:"limit"`
				Offset int32                              `json:"offset"`
			}
		}{Body: struct {
			Items  []db.ListRecentRelayWebhookEventsRow `json:"items"`
			Total  int64                              `json:"total"`
			Limit  int32                              `json:"limit"`
			Offset int32                              `json:"offset"`
		}{Items: rows, Total: total, Limit: limit, Offset: offset}}, nil
	})

	type OutboundNetworkStatusDTO struct {
		OutboundIPMode     string                          `json:"outbound_ip_mode"`
		IPv4OnlyActive     bool                            `json:"ipv4_only_active"`
		StalwartMXStrategy string                          `json:"stalwart_mx_strategy"`
		TelemetryWebhook   stalwart.TelemetryWebhookStatus `json:"telemetry_webhook"`
		ServerIdentity     cloudflare.ServerMailIdentity   `json:"server_identity"`
		Port25OutboundOpen bool                            `json:"port25_outbound_open"`
		Port25CheckDetail  string                          `json:"port25_check_detail"`
	}

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-outbound-network-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/outbound-network",
		Summary:     "Inspect outbound IPv4/IPv6 PTR status, port 25 connectivity, and Stalwart telemetry webhook",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body OutboundNetworkStatusDTO
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		sysCfg, _ := s.store.Q.GetSystemSettings(ctx)
		mode := sysCfg.OutboundIpMode
		if mode == "" {
			mode = "auto"
		}
		mailHost := s.effectiveHostname(ctx)
		idCtx, cancelID := context.WithTimeout(ctx, 3*time.Second)
		serverID := cloudflare.CheckServerMailIdentity(idCtx, mailHost)
		cancelID()

		var mxStrat string
		var whStat stalwart.TelemetryWebhookStatus
		if s.stalwart != nil {
			mxStrat, _ = s.stalwart.GetMXLookupStrategy(ctx)
			whStat, _ = s.stalwart.GetTelemetryWebhook(ctx)
		}

		p25Open, p25Detail := checkPort25Outbound(ctx)
		return &struct {
			Body OutboundNetworkStatusDTO
		}{Body: OutboundNetworkStatusDTO{
			OutboundIPMode:     mode,
			IPv4OnlyActive:     sysCfg.Ipv4OnlyActive || mxStrat == "v4Only",
			StalwartMXStrategy: mxStrat,
			TelemetryWebhook:   whStat,
			ServerIdentity:     serverID,
			Port25OutboundOpen: p25Open,
			Port25CheckDetail:  p25Detail,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-outbound-network-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/outbound-network",
		Summary:     "Update outbound IPv4 policy and resync Stalwart MX and telemetry settings",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			OutboundIPMode string `json:"outbound_ip_mode" enum:"auto,ipv4_only,dual_stack"`
			ResyncWebhook  bool   `json:"resync_webhook,omitempty"`
		}
	}) (*struct {
		Body struct {
			OutboundIPMode     string `json:"outbound_ip_mode"`
			IPv4OnlyActive     bool   `json:"ipv4_only_active"`
			StalwartMXStrategy string `json:"stalwart_mx_strategy"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if in.Body.ResyncWebhook {
			s.ensureStalwartTelemetryWebhook(ctx)
		}
		v4Only, mxStrat, err := s.applyOutboundIPMode(ctx, in.Body.OutboundIPMode)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.outbound_ip_update", "system_settings", "1", map[string]any{
			"outbound_ip_mode": in.Body.OutboundIPMode,
			"ipv4_only_active": v4Only,
		})
		return &struct {
			Body struct {
				OutboundIPMode     string `json:"outbound_ip_mode"`
				IPv4OnlyActive     bool   `json:"ipv4_only_active"`
				StalwartMXStrategy string `json:"stalwart_mx_strategy"`
			}
		}{Body: struct {
			OutboundIPMode     string `json:"outbound_ip_mode"`
			IPv4OnlyActive     bool   `json:"ipv4_only_active"`
			StalwartMXStrategy string `json:"stalwart_mx_strategy"`
		}{
			OutboundIPMode:     in.Body.OutboundIPMode,
			IPv4OnlyActive:     v4Only,
			StalwartMXStrategy: mxStrat,
		}}, nil
	})

	registerSpamRoutes(s)
}

func testRelaySMTP(ctx context.Context, host string, port int, tlsMode, user, pass string, allowPrivate bool) (ok bool, authOK bool, latencyMs int64, msg string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return false, false, 0, "Direct profile has no SMTP relay host configured"
	}
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	d := netguard.NewSafeDialer(5*time.Second, allowPrivate)
	var conn net.Conn
	var err error
	if tlsMode == "tls" {
		td := &tls.Dialer{
			NetDialer: d,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return false, false, time.Since(start).Milliseconds(), "TCP/TLS connect failed: " + err.Error()
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return false, false, time.Since(start).Milliseconds(), "SMTP handshake failed: " + err.Error()
	}
	defer func() { _ = c.Quit() }()

	if tlsMode == "starttls" {
		if hasTLS, _ := c.Extension("STARTTLS"); hasTLS {
			if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return false, false, time.Since(start).Milliseconds(), "STARTTLS failed: " + err.Error()
			}
		}
	}
	if user != "" && pass != "" {
		if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
			return false, false, time.Since(start).Milliseconds(), "SMTP Auth failed: " + err.Error()
		}
		return true, true, time.Since(start).Milliseconds(), "Connected, TLS negotiated & SMTP AUTH passed"
	}
	return true, false, time.Since(start).Milliseconds(), "Connected & SMTP greeting OK (no credentials tested)"
}

func checkPort25Outbound(ctx context.Context) (bool, string) {
	d := net.Dialer{Timeout: 1800 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp4", "gmail-smtp-in.l.google.com:25")
	if err != nil {
		return false, "Blocked or unreachable (" + err.Error() + ")"
	}
	_ = conn.Close()
	return true, "Connected to gmail-smtp-in.l.google.com:25 over IPv4"
}

func (s *server) ensureStalwartTelemetryWebhook(ctx context.Context) {
	if s.stalwart == nil {
		return
	}
	addr := strings.TrimSpace(s.cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:8080"
	} else if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	hookURL := "http://" + addr + "/internal/hooks/stalwart-telemetry"
	if err := s.stalwart.EnsureTelemetryWebhook(ctx, hookURL, s.cfg.HookBearerSecret); err != nil {
		log.Printf("stalwart telemetry webhook sync failed: %v", err)
	}
}

func (s *server) applyOutboundIPMode(ctx context.Context, mode string) (bool, string, error) {
	if mode == "" {
		mode = "auto"
	}
	v4Only := mode == "ipv4_only"
	if mode == "auto" {
		mailHost := s.effectiveHostname(ctx)
		idCtx, cancelID := context.WithTimeout(ctx, 3*time.Second)
		id := cloudflare.CheckServerMailIdentity(idCtx, mailHost)
		cancelID()
		if id.IPv6 != "" && id.IPv6PTR == "" {
			v4Only = true
		}
	}
	if _, err := s.store.Q.UpsertOutboundIPSettings(ctx, db.UpsertOutboundIPSettingsParams{
		OutboundIpMode: mode,
		Ipv4OnlyActive: v4Only,
	}); err != nil {
		return v4Only, "", err
	}
	if s.stalwart != nil {
		if err := s.stalwart.SyncMXLookupStrategy(ctx, v4Only); err != nil {
			return v4Only, "", err
		}
	}
	strat := "v4ThenV6"
	if v4Only {
		strat = "v4Only"
	}
	return v4Only, strat, nil
}

func (s *server) syncTelemetryAndOutboundIP(ctx context.Context) {
	if s.store == nil || s.stalwart == nil || ctx.Err() != nil {
		return
	}
	// ReloadSettings inside Stalwart recompiles spam rules + lookup tables and can take
	// 15-30s+; isolate each step with a generous 90s sub-context so ReloadSettings's
	// 60s HTTP timeout is never preempted and one slow step never expires later steps.
	const stepTimeout = 90 * time.Second

	whCtx, cancelWH := context.WithTimeout(ctx, stepTimeout)
	s.ensureStalwartTelemetryWebhook(whCtx)
	cancelWH()
	if ctx.Err() != nil {
		return
	}

	idCtx, cancelID := context.WithTimeout(ctx, stepTimeout)
	if host := s.effectiveHostname(idCtx); host != "" {
		_, _ = s.stalwart.EnsureServerMailIdentityWithSelector(idCtx, host, s.effectiveDKIMSelector(idCtx), cloudflare.GenerateDKIMKeypair)
	}
	cancelID()
	if ctx.Err() != nil {
		return
	}

	netCtx, cancelNet := context.WithTimeout(ctx, stepTimeout)
	mode := "auto"
	if sys, err := s.store.Q.GetSystemSettings(netCtx); err == nil && sys.OutboundIpMode != "" {
		mode = sys.OutboundIpMode
	}
	_, _, _ = s.applyOutboundIPMode(netCtx, mode)
	s.syncStalwartOutboundRouting(netCtx)
	cancelNet()
}

type SpamSettingsDTO struct {
	ID               int32   `json:"id"`
	Enabled          bool    `json:"enabled"`
	SpamThreshold    float64 `json:"spam_threshold"`
	RejectThreshold  float64 `json:"reject_threshold"`
	DiscardThreshold float64 `json:"discard_threshold"`
	TrustContacts    bool    `json:"trust_contacts"`
	TrustReplies     bool    `json:"trust_replies"`
}

func toSpamSettingsDTO(st db.SystemSetting) SpamSettingsDTO {
	return SpamSettingsDTO{
		ID:               st.ID,
		Enabled:          st.SpamEnabled,
		SpamThreshold:    st.SpamThreshold,
		RejectThreshold:  st.RejectThreshold,
		DiscardThreshold: st.DiscardThreshold,
		TrustContacts:    st.SpamTrustContacts,
		TrustReplies:     st.SpamTrustReplies,
	}
}

func registerSpamRoutes(s *server) {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-spam-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/spam",
		Summary:     "Get built-in Stalwart spam filter settings",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body SpamSettingsDTO
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		row, err := s.store.Q.GetSystemSettings(ctx)
		if err != nil {
			return &struct{ Body SpamSettingsDTO }{Body: SpamSettingsDTO{
				ID:               1,
				Enabled:          false,
				SpamThreshold:    5.0,
				RejectThreshold:  15.0,
				DiscardThreshold: 0.0,
				TrustContacts:    true,
				TrustReplies:     true,
			}}, nil
		}
		return &struct{ Body SpamSettingsDTO }{Body: toSpamSettingsDTO(row)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-spam-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/spam",
		Summary:     "Update and sync Stalwart built-in spam filter settings",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Enabled          bool    `json:"enabled"`
			SpamThreshold    float64 `json:"spam_threshold"`
			RejectThreshold  float64 `json:"reject_threshold"`
			DiscardThreshold float64 `json:"discard_threshold"`
			TrustContacts    bool    `json:"trust_contacts"`
			TrustReplies     bool    `json:"trust_replies"`
		}
	}) (*struct {
		Body SpamSettingsDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		row, err := s.store.Q.UpsertSpamSettings(ctx, db.UpsertSpamSettingsParams{
			SpamEnabled:       in.Body.Enabled,
			SpamThreshold:     in.Body.SpamThreshold,
			RejectThreshold:   in.Body.RejectThreshold,
			DiscardThreshold:  in.Body.DiscardThreshold,
			SpamTrustContacts: in.Body.TrustContacts,
			SpamTrustReplies:  in.Body.TrustReplies,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.SyncSpamSettings(
				ctx,
				row.SpamEnabled,
				row.SpamThreshold,
				row.RejectThreshold,
				row.DiscardThreshold,
				row.SpamTrustContacts,
				row.SpamTrustReplies,
			); sErr != nil {
				return nil, huma.Error502BadGateway("saved to DB, but Stalwart sync failed: " + sErr.Error())
			}
		}
		s.audit(ctx, &u.ID, "admin.spam_update", "system_settings", "1", map[string]any{"enabled": row.SpamEnabled, "spam_threshold": row.SpamThreshold})
		return &struct{ Body SpamSettingsDTO }{Body: toSpamSettingsDTO(row)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-system-update-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/system/update-status",
		Summary:     "Fetch running panel version, update check status, and upgrade logs",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie  string `header:"Cookie"`
		Channel string `query:"channel" default:""`
		Check   bool   `query:"check" default:"false"`
	}) (*struct {
		Body struct {
			CurrentVersion       string   `json:"current_version"`
			CurrentCommit        string   `json:"current_commit"`
			BuildDate            string   `json:"build_date"`
			Channel              string   `json:"channel"`
			LatestVersion        string   `json:"latest_version,omitempty"`
			LatestCommit         string   `json:"latest_commit,omitempty"`
			UpdateAvailable      bool     `json:"update_available"`
			ReleaseNotes         string   `json:"release_notes,omitempty"`
			PublishedAt          string   `json:"published_at,omitempty"`
			CheckError           string   `json:"check_error,omitempty"`
			CheckedAt            string   `json:"checked_at,omitempty"`
			ActiveMigrationCount int      `json:"active_migration_count"`
			Running              bool     `json:"running"`
			LogLines             []string `json:"log_lines"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		cur := version.Current()
		ch := strings.ToLower(strings.TrimSpace(in.Channel))
		if ch == "" {
			ch = cur.Channel
			if ch != "edge" {
				ch = "stable"
			}
		}
		if ch != "stable" && ch != "edge" {
			return nil, huma.Error400BadRequest("channel must be stable or edge")
		}

		out := &struct {
			Body struct {
				CurrentVersion       string   `json:"current_version"`
				CurrentCommit        string   `json:"current_commit"`
				BuildDate            string   `json:"build_date"`
				Channel              string   `json:"channel"`
				LatestVersion        string   `json:"latest_version,omitempty"`
				LatestCommit         string   `json:"latest_commit,omitempty"`
				UpdateAvailable      bool     `json:"update_available"`
				ReleaseNotes         string   `json:"release_notes,omitempty"`
				PublishedAt          string   `json:"published_at,omitempty"`
				CheckError           string   `json:"check_error,omitempty"`
				CheckedAt            string   `json:"checked_at,omitempty"`
				ActiveMigrationCount int      `json:"active_migration_count"`
				Running              bool     `json:"running"`
				LogLines             []string `json:"log_lines"`
			}
		}{}
		out.Body.CurrentVersion = cur.Version
		out.Body.CurrentCommit = cur.Commit
		out.Body.BuildDate = cur.BuildDate
		out.Body.Channel = ch
		out.Body.ActiveMigrationCount = s.countActiveMigrations(ctx)
		out.Body.LogLines = []string{}

		if s.agent != nil {
			if st, err := s.agent.PanelUpdateStatus(ctx); err == nil {
				out.Body.Running = st.Running
				if len(st.LogLines) > 0 {
					out.Body.LogLines = st.LogLines
				}
			}
		}

		rel := s.lookupReleaseInfo(ctx, ch, in.Check)
		if rel != nil {
			out.Body.LatestVersion = rel.Version
			out.Body.LatestCommit = rel.Commit
			out.Body.ReleaseNotes = rel.Notes
			out.Body.PublishedAt = rel.PublishedAt
			out.Body.CheckError = rel.Error
			if !rel.CheckedAt.IsZero() {
				out.Body.CheckedAt = rel.CheckedAt.UTC().Format(time.RFC3339)
			}
			if rel.Commit != "" && cur.Commit != "" && rel.Commit != cur.Commit {
				out.Body.UpdateAvailable = true
			}
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-system-update-start",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/system/update",
		Summary:     "Start a detached ManekPanel update via manekpanel-agent (Owner only)",
		Tags:        []string{"Admin"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Channel string `json:"channel,omitempty"`
			Force   bool   `json:"force,omitempty"`
		}
	}) (*struct {
		Body struct {
			Started bool   `json:"started"`
			Channel string `json:"channel"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		ch := strings.ToLower(strings.TrimSpace(in.Body.Channel))
		if ch == "" {
			ch = "stable"
		}
		if ch != "stable" && ch != "edge" {
			return nil, huma.Error400BadRequest("channel must be stable or edge")
		}
		if !in.Body.Force {
			if active := s.countActiveMigrations(ctx); active > 0 {
				return nil, huma.Error409Conflict(fmt.Sprintf("%d cPanel mail migration(s) are currently running; wait until finished or enable force update", active))
			}
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.StartPanelUpdate(ctx, rpc.StartPanelUpdateParams{
			Channel: ch,
			Force:   in.Body.Force,
		}); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.panel_update", "system", ch, map[string]any{"force": in.Body.Force})
		out := &struct {
			Body struct {
				Started bool   `json:"started"`
				Channel string `json:"channel"`
			}
		}{}
		out.Body.Started = true
		out.Body.Channel = ch
		return out, nil
	})
}

type panelReleaseCache struct {
	Version     string
	Commit      string
	Notes       string
	PublishedAt string
	Error       string
	CheckedAt   time.Time
}

func (s *server) countActiveMigrations(ctx context.Context) int {
	s.migMu.Lock()
	active := len(s.migActive)
	s.migMu.Unlock()
	if s.store == nil {
		return active
	}
	runs, err := s.store.Q.ListMigrationRuns(ctx, 25)
	if err != nil {
		return active
	}
	dbActive := 0
	for _, r := range runs {
		switch r.Status {
		case "discovering", "queued", "running", "delta_queued", "delta_running":
			dbActive++
		}
	}
	if dbActive > active {
		return dbActive
	}
	return active
}

func (s *server) lookupReleaseInfo(ctx context.Context, channel string, refresh bool) *panelReleaseCache {
	s.updCacheMu.Lock()
	if s.updCache == nil {
		s.updCache = make(map[string]panelReleaseCache)
	}
	cached, ok := s.updCache[channel]
	s.updCacheMu.Unlock()

	if ok && !refresh {
		c := cached
		return &c
	}
	if ok && refresh && cached.Error == "" && time.Since(cached.CheckedAt) < 30*time.Second {
		c := cached
		return &c
	}
	if !refresh {
		return nil
	}

	entry := fetchGitHubRelease(ctx, version.Repo, channel)
	s.updCacheMu.Lock()
	s.updCache[channel] = entry
	s.updCacheMu.Unlock()
	return &entry
}

func fetchGitHubRelease(ctx context.Context, repo, channel string) panelReleaseCache {
	res := panelReleaseCache{CheckedAt: time.Now()}
	if strings.TrimSpace(repo) == "" {
		repo = "rahulmanek/manekpanel"
	}
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	if channel == "edge" {
		url = fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/edge", repo)
	}

	cCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, url, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ManekPanel-Updater/1.0")

	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		res.Error = "Could not reach GitHub releases: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		res.Error = fmt.Sprintf("No %s release published yet on GitHub", channel)
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("GitHub API returned HTTP %d", resp.StatusCode)
		return res
	}

	var rel struct {
		TagName         string `json:"tag_name"`
		TargetCommitish string `json:"target_commitish"`
		Body            string `json:"body"`
		PublishedAt     string `json:"published_at"`
		Assets          []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&rel); err != nil {
		res.Error = err.Error()
		return res
	}

	res.Version = strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	if len(rel.TargetCommitish) >= 7 {
		res.Commit = rel.TargetCommitish[:7]
	}
	res.Notes = strings.TrimSpace(rel.Body)
	if len(res.Notes) > 1200 {
		res.Notes = res.Notes[:1200] + "..."
	}
	res.PublishedAt = rel.PublishedAt

	for _, a := range rel.Assets {
		if a.Name == "metadata.json" && a.BrowserDownloadURL != "" {
			mReq, mErr := http.NewRequestWithContext(cCtx, http.MethodGet, a.BrowserDownloadURL, nil)
			if mErr == nil {
				mReq.Header.Set("User-Agent", "ManekPanel-Updater/1.0")
				if mResp, dErr := (&http.Client{Timeout: 6 * time.Second}).Do(mReq); dErr == nil {
					if mResp.StatusCode == http.StatusOK {
						var meta struct {
							Version string `json:"version"`
							Commit  string `json:"commit"`
						}
						if json.NewDecoder(io.LimitReader(mResp.Body, 32*1024)).Decode(&meta) == nil {
							if meta.Version != "" {
								res.Version = meta.Version
							}
							if meta.Commit != "" {
								res.Commit = meta.Commit
							}
						}
					}
					_ = mResp.Body.Close()
				}
			}
			break
		}
	}
	return res
}
