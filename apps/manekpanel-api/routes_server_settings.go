package main

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
)

type ServerDNSRecordDTO struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	HostFQDN string `json:"host_fqdn"`
	Priority int    `json:"priority,omitempty"`
	Value    string `json:"value"`
	OK       bool   `json:"ok"`
	Observed string `json:"observed,omitempty"`
	Note     string `json:"note"`
}

type MailServerSettingsStateDTO struct {
	Hostname       string                        `json:"hostname"`
	StalwartOnline bool                          `json:"stalwart_online"`
	Identity       cloudflare.ServerMailIdentity `json:"identity"`
	RecommendedDNS []ServerDNSRecordDTO          `json:"recommended_dns"`
	Mail           stalwart.MailServerSettings   `json:"mail"`
}

func (s *server) registerServerSettingsRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-mail-server-settings-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/mail-server-settings",
		Summary:     "Get server mail identity, DNS status, system sender addresses, and Stalwart MTA limits",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body MailServerSettingsStateDTO
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		return &struct{ Body MailServerSettingsStateDTO }{Body: s.buildMailServerSettingsState(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-mail-server-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/mail-server-settings",
		Summary:     "Update server bounce and report senders, SMTP banner, message limits, queue expiry, and TLS policy in Stalwart",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			DsnFromLocal           string `json:"dsn_from_local"`
			DsnFromName            string `json:"dsn_from_name"`
			DmarcFromLocal         string `json:"dmarc_from_local"`
			DmarcFromName          string `json:"dmarc_from_name"`
			TlsRptFromLocal        string `json:"tlsrpt_from_local"`
			RoleCatchAllEmail      string `json:"role_catchall_email"`
			SmtpGreetingSuffix     string `json:"smtp_greeting_suffix"`
			RejectNonFqdnHelo      bool   `json:"reject_non_fqdn_helo"`
			MaxConnections         int64  `json:"max_connections" minimum:"32" maximum:"100000"`
			AuthMaxFailures        int64  `json:"auth_max_failures" minimum:"1" maximum:"20"`
			MustMatchSender        bool   `json:"must_match_sender"`
			MaxRecipients          int64  `json:"max_recipients" minimum:"1" maximum:"10000"`
			MaxMessagesPerConn     int64  `json:"max_messages_per_conn" minimum:"1" maximum:"1000"`
			MaxMessageSizeMB       int64  `json:"max_message_size_mb" minimum:"1" maximum:"500"`
			RemoteQueueExpiryHours int64  `json:"remote_queue_expiry_hours" minimum:"1" maximum:"336"`
			DsnMaxAttempts         int64  `json:"dsn_max_attempts" minimum:"1" maximum:"50"`
			OutboundStartTLS       string `json:"outbound_starttls" enum:"optional,require"`
			OutboundMtaSts         string `json:"outbound_mta_sts" enum:"optional,disable"`
			OutboundDane           string `json:"outbound_dane" enum:"optional,disable"`
			QueueQuotaMaxMessages  int64  `json:"queue_quota_max_messages" minimum:"100" maximum:"5000000"`
			QueueQuotaMaxGB        int64  `json:"queue_quota_max_gb" minimum:"1" maximum:"500"`
		}
	}) (*struct {
		Body MailServerSettingsStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if s.stalwart == nil {
			return nil, huma.Error503ServiceUnavailable("stalwart engine unavailable")
		}
		roleEmail := strings.ToLower(strings.TrimSpace(in.Body.RoleCatchAllEmail))
		if roleEmail != "" && (!strings.Contains(roleEmail, "@") || strings.ContainsAny(roleEmail, " \t\r\n")) {
			return nil, huma.Error400BadRequest("invalid postmaster/abuse forwarding email address")
		}
		host := s.effectiveHostname(ctx)
		if host != "" && !strings.Contains(host, "localhost") {
			_, _ = s.stalwart.EnsureServerMailIdentityWithSelector(ctx, host, s.effectiveDKIMSelector(ctx), cloudflare.GenerateDKIMKeypair)
		}
		patch := stalwart.MailServerSettingsPatch{
			DsnFromLocal:           in.Body.DsnFromLocal,
			DsnFromName:            in.Body.DsnFromName,
			DmarcFromLocal:         in.Body.DmarcFromLocal,
			DmarcFromName:          in.Body.DmarcFromName,
			TlsRptFromLocal:        in.Body.TlsRptFromLocal,
			RoleCatchAllEmail:      roleEmail,
			SmtpGreetingSuffix:     in.Body.SmtpGreetingSuffix,
			RejectNonFqdnHelo:      in.Body.RejectNonFqdnHelo,
			MaxConnections:         in.Body.MaxConnections,
			AuthMaxFailures:        in.Body.AuthMaxFailures,
			MustMatchSender:        in.Body.MustMatchSender,
			MaxRecipients:          in.Body.MaxRecipients,
			MaxMessagesPerConn:     in.Body.MaxMessagesPerConn,
			MaxMessageSizeMB:       in.Body.MaxMessageSizeMB,
			RemoteQueueExpiryHours: in.Body.RemoteQueueExpiryHours,
			DsnMaxAttempts:         in.Body.DsnMaxAttempts,
			OutboundStartTLS:       in.Body.OutboundStartTLS,
			OutboundMtaSts:         in.Body.OutboundMtaSts,
			OutboundDane:           in.Body.OutboundDane,
			QueueQuotaMaxMessages:  in.Body.QueueQuotaMaxMessages,
			QueueQuotaMaxGB:        in.Body.QueueQuotaMaxGB,
		}
		if err := s.stalwart.UpdateMailServerSettings(ctx, patch); err != nil {
			return nil, huma.Error502BadGateway("failed updating Stalwart server settings: " + err.Error())
		}
		s.syncStalwartOutboundRouting(ctx)
		s.audit(ctx, &u.ID, "admin.mail_server_settings_update", "stalwart", host, in.Body)
		return &struct{ Body MailServerSettingsStateDTO }{Body: s.buildMailServerSettingsState(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-mail-server-settings-sync",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/mail-server-settings/sync-identity",
		Summary:     "Sync the server mail hostname, default domain, bounce address, DKIM key, and webhook in Stalwart",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body MailServerSettingsStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if s.stalwart == nil {
			return nil, huma.Error503ServiceUnavailable("stalwart engine unavailable")
		}
		host := s.effectiveHostname(ctx)
		if _, err := s.stalwart.EnsureServerMailIdentityWithSelector(ctx, host, s.effectiveDKIMSelector(ctx), cloudflare.GenerateDKIMKeypair); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.syncTelemetryAndOutboundIP(ctx)
		s.audit(ctx, &u.ID, "admin.server_mail_identity_sync", "stalwart", host, map[string]any{"hostname": host})
		return &struct{ Body MailServerSettingsStateDTO }{Body: s.buildMailServerSettingsState(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-mail-server-settings-rotate-dkim",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/mail-server-settings/rotate-dkim",
		Summary:     "Generate and activate a new 2048-bit RSA DKIM keypair for the server mail hostname",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		Selector string `query:"selector"`
	}) (*struct {
		Body MailServerSettingsStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if s.stalwart == nil {
			return nil, huma.Error503ServiceUnavailable("stalwart engine unavailable")
		}
		host := s.effectiveHostname(ctx)
		baseSel := s.effectiveDKIMSelector(ctx)
		if _, err := s.stalwart.EnsureServerMailIdentityWithSelector(ctx, host, baseSel, cloudflare.GenerateDKIMKeypair); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		targetSel := strings.ToLower(strings.TrimSpace(in.Selector))
		if targetSel != "" {
			if !validDKIMSelectorRe.MatchString(targetSel) {
				return nil, huma.Error400BadRequest("invalid DKIM selector: use lowercase letters, digits, or hyphens")
			}
		} else {
			curSel := baseSel
			if live, lErr := s.stalwart.GetMailServerSettings(ctx); lErr == nil && live != nil && live.DKIMSelector != "" {
				curSel = live.DKIMSelector
			}
			targetSel = nextDKIMSelector(baseSel, curSel)
		}
		if _, err := s.stalwart.RotateServerDKIMKey(ctx, host, targetSel, cloudflare.GenerateDKIMKeypair); err != nil {
			return nil, huma.Error502BadGateway("failed rotating server DKIM key: " + err.Error())
		}
		if s.store != nil {
			_, _ = s.store.Q.UpdatePlatformIdentitySettings(ctx, db.UpdatePlatformIdentitySettingsParams{
				DefaultDkimSelector: targetSel,
			})
		}
		s.audit(ctx, &u.ID, "admin.server_dkim_rotate", "stalwart", host, map[string]any{"selector": targetSel})
		return &struct{ Body MailServerSettingsStateDTO }{Body: s.buildMailServerSettingsState(ctx)}, nil
	})
}

func (s *server) buildMailServerSettingsState(ctx context.Context) MailServerSettingsStateDTO {
	host := s.effectiveHostname(ctx)
	defaultSel := s.effectiveDKIMSelector(ctx)
	mailCfg := stalwart.MailServerSettings{
		DefaultHostname:        host,
		DKIMSelector:           defaultSel,
		OutboundReportDomain:   host,
		DsnFromLocal:           "mailer-daemon",
		DsnFromName:            "Mail Delivery Subsystem",
		DmarcFromLocal:         "noreply-dmarc",
		DmarcFromName:          "Report Subsystem",
		TlsRptFromLocal:        "noreply-tls",
		SmtpGreetingSuffix:     "Stalwart ESMTP",
		RejectNonFqdnHelo:      true,
		MaxConnections:         8192,
		AuthMaxFailures:        3,
		MustMatchSender:        true,
		MaxRecipients:          100,
		MaxMessagesPerConn:     10,
		MaxMessageSizeMB:       100,
		RemoteQueueExpiryHours: 72,
		DsnMaxAttempts:         10,
		OutboundStartTLS:       "optional",
		OutboundMtaSts:         "optional",
		OutboundDane:           "optional",
		QueueQuotaMaxMessages:  100000,
		QueueQuotaMaxGB:        10,
	}
	swOnline := false
	if s.stalwart != nil {
		swCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if live, err := s.stalwart.GetMailServerSettings(swCtx); err == nil && live != nil {
			mailCfg = *live
			swOnline = true
		}
		cancel()
	}

	idCtx, cancelID := context.WithTimeout(ctx, 4*time.Second)
	id := cloudflare.CheckServerMailIdentityWithDKIM(idCtx, host, mailCfg.DKIMSelector, mailCfg.DKIMPublicTXT)
	cancelID()

	return MailServerSettingsStateDTO{
		Hostname:       host,
		StalwartOnline: swOnline,
		Identity:       id,
		RecommendedDNS: buildServerDNSChecklist(host, id, mailCfg.DKIMSelector, mailCfg.DKIMPublicTXT),
		Mail:           mailCfg,
	}
}

func buildServerDNSChecklist(host string, id cloudflare.ServerMailIdentity, sel, dkimTXT string) []ServerDNSRecordDTO {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return nil
	}
	rel := "@"
	parts := strings.Split(h, ".")
	if len(parts) > 2 {
		rel = strings.Join(parts[:len(parts)-2], ".")
	}
	subName := func(prefix string) string {
		if rel == "@" {
			return prefix
		}
		return prefix + "." + rel
	}
	if sel == "" {
		sel = "manekpanel"
	}

	var recs []ServerDNSRecordDTO
	if id.IPv4 != "" {
		recs = append(recs, ServerDNSRecordDTO{
			Type:     "A",
			Name:     rel,
			HostFQDN: h,
			Value:    id.IPv4,
			OK:       id.ARecordOK,
			Observed: id.HostIPv4,
			Note:     "Must be DNS Only (grey cloud in Cloudflare) so mail ports reach your server directly.",
		})
		recs = append(recs, ServerDNSRecordDTO{
			Type:     "PTR",
			Name:     id.IPv4,
			HostFQDN: h,
			Value:    h,
			OK:       id.IPv4FCrDNSOK,
			Observed: id.IPv4PTR,
			Note:     "Required by Gmail & Yahoo: set Reverse DNS in your VPS provider panel.",
		})
	}
	if id.IPv6 != "" {
		recs = append(recs, ServerDNSRecordDTO{
			Type:     "AAAA",
			Name:     rel,
			HostFQDN: h,
			Value:    id.IPv6,
			OK:       id.IPv6AAAAOK && id.IPv6FCrDNSOK,
			Observed: id.IPv6PTR,
			Note:     "Optional if IPv4-Only mode is enabled in Network tab; required if sending over IPv6.",
		})
	}
	recs = append(recs,
		ServerDNSRecordDTO{
			Type:     "MX",
			Name:     rel,
			HostFQDN: h,
			Priority: 10,
			Value:    h,
			OK:       id.MXOK,
			Observed: strings.Join(id.ObservedMX, ", "),
			Note:     "Required by Rediffmail and strict corporate MTAs performing sender MX callback verification.",
		},
		ServerDNSRecordDTO{
			Type:     "TXT",
			Name:     rel,
			HostFQDN: h,
			Value:    "v=spf1 mx a:" + h + " -all",
			OK:       id.SPFOK,
			Observed: id.ObservedSPF,
			Note:     "Authorizes server-generated bounces and DMARC/TLS alerts to pass SPF.",
		},
		ServerDNSRecordDTO{
			Type:     "TXT",
			Name:     subName(sel + "._domainkey"),
			HostFQDN: sel + "._domainkey." + h,
			Value:    dkimTXT,
			OK:       id.DKIMOK,
			Observed: id.ObservedDKIM,
			Note:     "Cryptographically signs every server bounce, DMARC report, and TLS-RPT notification.",
		},
		ServerDNSRecordDTO{
			Type:     "TXT",
			Name:     subName("_dmarc"),
			HostFQDN: "_dmarc." + h,
			Value:    "v=DMARC1; p=quarantine; adkim=r; aspf=r",
			OK:       id.DMARCOK,
			Observed: id.ObservedDMARC,
			Note:     "Explicit DMARC alignment policy for the mail server host itself (mandatory for Gmail & Yahoo).",
		},
	)
	return recs
}
