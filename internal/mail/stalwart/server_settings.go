package stalwart

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// NetworkListenerSummary describes a live Stalwart listener endpoint and TLS state.
type NetworkListenerSummary struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	Binds    []string `json:"binds"`
	TLS      string   `json:"tls"`
}

// MailServerSettings represents live server-level configuration read directly from Stalwart JMAP.
type MailServerSettings struct {
	DefaultHostname        string                   `json:"default_hostname"`
	DefaultDomainID        string                   `json:"default_domain_id"`
	DKIMSelector           string                   `json:"dkim_selector"`
	DKIMPublicTXT          string                   `json:"dkim_public_txt"`
	DKIMCreatedAt          string                   `json:"dkim_created_at,omitempty"`
	OutboundReportDomain   string                   `json:"outbound_report_domain"`
	DsnFromLocal           string                   `json:"dsn_from_local"`
	DsnFromName            string                   `json:"dsn_from_name"`
	DmarcFromLocal         string                   `json:"dmarc_from_local"`
	DmarcFromName          string                   `json:"dmarc_from_name"`
	TlsRptFromLocal        string                   `json:"tlsrpt_from_local"`
	RoleCatchAllEmail      string                   `json:"role_catchall_email"`
	SmtpGreetingSuffix     string                   `json:"smtp_greeting_suffix"`
	RejectNonFqdnHelo      bool                     `json:"reject_non_fqdn_helo"`
	MaxConnections         int64                    `json:"max_connections"`
	AuthMaxFailures        int64                    `json:"auth_max_failures"`
	MustMatchSender        bool                     `json:"must_match_sender"`
	MaxRecipients          int64                    `json:"max_recipients"`
	MaxMessagesPerConn     int64                    `json:"max_messages_per_conn"`
	MaxMessageSizeMB       int64                    `json:"max_message_size_mb"`
	RemoteQueueExpiryHours int64                    `json:"remote_queue_expiry_hours"`
	DsnMaxAttempts         int64                    `json:"dsn_max_attempts"`
	OutboundStartTLS       string                   `json:"outbound_starttls"`
	OutboundMtaSts         string                   `json:"outbound_mta_sts"`
	OutboundDane           string                   `json:"outbound_dane"`
	QueueQuotaMaxMessages  int64                    `json:"queue_quota_max_messages"`
	QueueQuotaMaxGB        int64                    `json:"queue_quota_max_gb"`
	Listeners              []NetworkListenerSummary `json:"listeners"`
}

// MailServerSettingsPatch holds server-level MTA/identity updates to push atomically to Stalwart.
type MailServerSettingsPatch struct {
	DsnFromLocal           string
	DsnFromName            string
	DmarcFromLocal         string
	DmarcFromName          string
	TlsRptFromLocal        string
	RoleCatchAllEmail      string
	SmtpGreetingSuffix     string
	RejectNonFqdnHelo      bool
	MaxConnections         int64
	AuthMaxFailures        int64
	MustMatchSender        bool
	MaxRecipients          int64
	MaxMessagesPerConn     int64
	MaxMessageSizeMB       int64
	RemoteQueueExpiryHours int64
	DsnMaxAttempts         int64
	OutboundStartTLS       string
	OutboundMtaSts         string
	OutboundDane           string
	QueueQuotaMaxMessages  int64
	QueueQuotaMaxGB        int64
}

type jmapExpr struct {
	Match map[string]any `json:"match"`
	Else  string         `json:"else"`
}

func exprSingle(elseExpr string) map[string]any {
	return map[string]any{
		"match": map[string]any{},
		"else":  elseExpr,
	}
}

func unquoteStalwartString(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") {
		val := strings.TrimSpace(s[1 : len(s)-1])
		if val != "" {
			return val
		}
	}
	return fallback
}

func extractReportLocalPart(expr, fallback string) string {
	s := strings.TrimSpace(expr)
	if idx := strings.Index(s, "@'"); idx > 1 && strings.HasPrefix(s, "'") {
		part := strings.TrimSpace(s[1:idx])
		if part != "" {
			return part
		}
	}
	return fallback
}

func sanitizeLocalPart(s, fallback string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if at := strings.IndexByte(s, '@'); at > 0 {
		s = s[:at]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '+' {
			b.WriteRune(r)
		}
	}
	clean := strings.Trim(b.String(), ".-")
	if clean == "" {
		return fallback
	}
	return clean
}

func sanitizeQuotedText(s, fallback string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "'", ""))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return fallback
	}
	return s
}

func parseExprInt(raw string, def int64) int64 {
	var n int64
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n); err == nil && n > 0 {
		return n
	}
	return def
}

// GetMailServerSettings reads the live server identity, DSN/DMARC/TLS report senders,
// SMTP stage limits, queue schedules, TLS policy, DKIM key, and active listeners from Stalwart.
func (c *Client) GetMailServerSettings(ctx context.Context) (*MailServerSettings, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{"x:SystemSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "sys"},
			{"x:ReportSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "rep"},
			{"x:DsnReportSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "dsn"},
			{"x:DmarcReportSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "dmarc"},
			{"x:TlsReportSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "tlsr"},
			{"x:MtaStageConnect/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "conn"},
			{"x:MtaStageEhlo/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "ehlo"},
			{"x:MtaStageAuth/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "auth"},
			{"x:MtaStageRcpt/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "rcpt"},
			{"x:MtaStageData/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "data"},
			{"x:MtaDeliverySchedule/get", map[string]any{"accountId": acctID}, "sched"},
			{"x:MtaTlsStrategy/get", map[string]any{"accountId": acctID}, "tls"},
			{"x:MtaQueueQuota/get", map[string]any{"accountId": acctID}, "quota"},
			{"x:NetworkListener/get", map[string]any{"accountId": acctID}, "net"},
			{"x:DkimSignature/get", map[string]any{"accountId": acctID}, "dkim"},
			{"x:Domain/get", map[string]any{"accountId": acctID}, "dom"},
		},
	})
	if err != nil {
		return nil, err
	}

	out := &MailServerSettings{
		DKIMSelector:           "manekpanel",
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

	byTag := map[string]json.RawMessage{}
	for _, r := range resp.MethodResponses {
		if len(r) < 3 {
			continue
		}
		var tag, name string
		_ = json.Unmarshal(r[0], &name)
		_ = json.Unmarshal(r[2], &tag)
		if name != "error" {
			byTag[tag] = r[1]
		}
	}

	if raw, ok := byTag["sys"]; ok {
		var res struct {
			List []struct {
				DefaultHostname string `json:"defaultHostname"`
				DefaultDomainID string `json:"defaultDomainId"`
				MaxConnections  int64  `json:"maxConnections"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.DefaultHostname = res.List[0].DefaultHostname
			out.DefaultDomainID = res.List[0].DefaultDomainID
			if res.List[0].MaxConnections > 0 {
				out.MaxConnections = res.List[0].MaxConnections
			}
		}
	}

	if raw, ok := byTag["rep"]; ok {
		var res struct {
			List []struct {
				OutboundReportDomain string `json:"outboundReportDomain"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.OutboundReportDomain = res.List[0].OutboundReportDomain
		}
	}

	if raw, ok := byTag["dsn"]; ok {
		var res struct {
			List []struct {
				FromAddress jmapExpr `json:"fromAddress"`
				FromName    jmapExpr `json:"fromName"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.DsnFromLocal = extractReportLocalPart(res.List[0].FromAddress.Else, out.DsnFromLocal)
			out.DsnFromName = unquoteStalwartString(res.List[0].FromName.Else, out.DsnFromName)
		}
	}

	if raw, ok := byTag["dmarc"]; ok {
		var res struct {
			List []struct {
				AggregateFromAddress jmapExpr `json:"aggregateFromAddress"`
				AggregateFromName    jmapExpr `json:"aggregateFromName"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.DmarcFromLocal = extractReportLocalPart(res.List[0].AggregateFromAddress.Else, out.DmarcFromLocal)
			out.DmarcFromName = unquoteStalwartString(res.List[0].AggregateFromName.Else, out.DmarcFromName)
		}
	}

	if raw, ok := byTag["tlsr"]; ok {
		var res struct {
			List []struct {
				FromAddress jmapExpr `json:"fromAddress"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.TlsRptFromLocal = extractReportLocalPart(res.List[0].FromAddress.Else, out.TlsRptFromLocal)
		}
	}

	if raw, ok := byTag["conn"]; ok {
		var res struct {
			List []struct {
				SmtpGreeting jmapExpr `json:"smtpGreeting"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			expr := strings.TrimSpace(res.List[0].SmtpGreeting.Else)
			if strings.HasPrefix(expr, "system('hostname') + '") {
				suffix := strings.TrimPrefix(expr, "system('hostname') + '")
				suffix = strings.TrimSuffix(suffix, "'")
				if strings.TrimSpace(suffix) != "" {
					out.SmtpGreetingSuffix = strings.TrimSpace(suffix)
				}
			}
		}
	}

	if raw, ok := byTag["ehlo"]; ok {
		var res struct {
			List []struct {
				RejectNonFqdn jmapExpr `json:"rejectNonFqdn"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			r := res.List[0].RejectNonFqdn
			out.RejectNonFqdnHelo = strings.EqualFold(strings.TrimSpace(r.Else), "true") || len(r.Match) > 0
		}
	}

	if raw, ok := byTag["auth"]; ok {
		var res struct {
			List []struct {
				MaxFailures     jmapExpr `json:"maxFailures"`
				MustMatchSender jmapExpr `json:"mustMatchSender"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.AuthMaxFailures = parseExprInt(res.List[0].MaxFailures.Else, out.AuthMaxFailures)
			out.MustMatchSender = strings.EqualFold(strings.TrimSpace(res.List[0].MustMatchSender.Else), "true")
		}
	}

	if raw, ok := byTag["rcpt"]; ok {
		var res struct {
			List []struct {
				MaxRecipients jmapExpr `json:"maxRecipients"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.MaxRecipients = parseExprInt(res.List[0].MaxRecipients.Else, out.MaxRecipients)
		}
	}

	if raw, ok := byTag["data"]; ok {
		var res struct {
			List []struct {
				MaxMessages    jmapExpr `json:"maxMessages"`
				MaxMessageSize jmapExpr `json:"maxMessageSize"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			out.MaxMessagesPerConn = parseExprInt(res.List[0].MaxMessages.Else, out.MaxMessagesPerConn)
			bytesVal := parseExprInt(res.List[0].MaxMessageSize.Else, 104857600)
			mb := bytesVal / (1024 * 1024)
			if mb > 0 {
				out.MaxMessageSizeMB = mb
			}
		}
	}

	if raw, ok := byTag["sched"]; ok {
		var res struct {
			List []struct {
				Name   string `json:"name"`
				Expiry struct {
					Expire      int64 `json:"expire"`
					MaxAttempts int64 `json:"maxAttempts"`
				} `json:"expiry"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, item := range res.List {
				if item.Name == "remote" && item.Expiry.Expire > 0 {
					hrs := item.Expiry.Expire / 3600000
					if hrs > 0 {
						out.RemoteQueueExpiryHours = hrs
					}
				}
				if item.Name == "dsn" && item.Expiry.MaxAttempts > 0 {
					out.DsnMaxAttempts = item.Expiry.MaxAttempts
				}
			}
		}
	}

	if raw, ok := byTag["tls"]; ok {
		var res struct {
			List []struct {
				Name     string `json:"name"`
				StartTLS string `json:"startTls"`
				MtaSts   string `json:"mtaSts"`
				Dane     string `json:"dane"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, item := range res.List {
				if item.Name == "default" {
					if item.StartTLS != "" {
						out.OutboundStartTLS = item.StartTLS
					}
					if item.MtaSts != "" {
						out.OutboundMtaSts = item.MtaSts
					}
					if item.Dane != "" {
						out.OutboundDane = item.Dane
					}
					break
				}
			}
		}
	}

	if raw, ok := byTag["quota"]; ok {
		var res struct {
			List []struct {
				Messages int64 `json:"messages"`
				Size     int64 `json:"size"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.List) > 0 {
			if res.List[0].Messages > 0 {
				out.QueueQuotaMaxMessages = res.List[0].Messages
			}
			gb := res.List[0].Size / (1024 * 1024 * 1024)
			if gb > 0 {
				out.QueueQuotaMaxGB = gb
			}
		}
	}

	if raw, ok := byTag["net"]; ok {
		var res struct {
			List []struct {
				Name     string          `json:"name"`
				Protocol string          `json:"protocol"`
				Bind     map[string]bool `json:"bind"`
				TLS      struct {
					Implicit bool `json:"implicit"`
				} `json:"tls"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, item := range res.List {
				var binds []string
				for b, on := range item.Bind {
					if on {
						binds = append(binds, b)
					}
				}
				tlsMode := "starttls"
				if item.TLS.Implicit {
					tlsMode = "implicit-tls"
				}
				out.Listeners = append(out.Listeners, NetworkListenerSummary{
					Name:     item.Name,
					Protocol: item.Protocol,
					Binds:    binds,
					TLS:      tlsMode,
				})
			}
		}
	}

	if raw, ok := byTag["dom"]; ok && out.DefaultDomainID != "" {
		var res struct {
			List []struct {
				ID              string  `json:"id"`
				CatchAllAddress *string `json:"catchAllAddress"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, d := range res.List {
				if d.ID == out.DefaultDomainID && d.CatchAllAddress != nil {
					out.RoleCatchAllEmail = strings.TrimSpace(*d.CatchAllAddress)
					break
				}
			}
		}
	}

	if raw, ok := byTag["dkim"]; ok && out.DefaultDomainID != "" {
		var res struct {
			List []struct {
				DomainID  string `json:"domainId"`
				Selector  string `json:"selector"`
				PublicKey string `json:"publicKey"`
				CreatedAt string `json:"createdAt"`
			} `json:"list"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, k := range res.List {
				if k.DomainID == out.DefaultDomainID && k.PublicKey != "" {
					out.DKIMSelector = k.Selector
					out.DKIMPublicTXT = "v=DKIM1; k=rsa; h=sha256; p=" + k.PublicKey
					out.DKIMCreatedAt = k.CreatedAt
					break
				}
			}
		}
	}

	return out, nil
}

// UpdateMailServerSettings pushes identity, report senders, SMTP stage limits, queue schedules,
// and outbound TLS rules directly into Stalwart via JMAP.
func (c *Client) UpdateMailServerSettings(ctx context.Context, p MailServerSettingsPatch) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}

	// Look up dynamic IDs for default domain, TLS strategy, schedules, and queue quota.
	lookupResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{"x:SystemSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "sys"},
			{"x:MtaDeliverySchedule/get", map[string]any{"accountId": acctID}, "sched"},
			{"x:MtaTlsStrategy/get", map[string]any{"accountId": acctID}, "tls"},
			{"x:MtaQueueQuota/get", map[string]any{"accountId": acctID}, "quota"},
		},
	})
	if err != nil {
		return err
	}

	var defaultDomID, remoteSchedID, dsnSchedID, defaultTlsID, quotaID string
	for _, r := range lookupResp.MethodResponses {
		if len(r) < 3 {
			continue
		}
		var tag string
		_ = json.Unmarshal(r[2], &tag)
		switch tag {
		case "sys":
			var res struct {
				List []struct {
					DefaultDomainID string `json:"defaultDomainId"`
				} `json:"list"`
			}
			if json.Unmarshal(r[1], &res) == nil && len(res.List) > 0 {
				defaultDomID = res.List[0].DefaultDomainID
			}
		case "sched":
			var res struct {
				List []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"list"`
			}
			if json.Unmarshal(r[1], &res) == nil {
				for _, it := range res.List {
					if it.Name == "remote" {
						remoteSchedID = it.ID
					} else if it.Name == "dsn" {
						dsnSchedID = it.ID
					}
				}
			}
		case "tls":
			var res struct {
				List []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"list"`
			}
			if json.Unmarshal(r[1], &res) == nil {
				for _, it := range res.List {
					if it.Name == "default" {
						defaultTlsID = it.ID
						break
					}
				}
			}
		case "quota":
			var res struct {
				List []struct {
					ID string `json:"id"`
				} `json:"list"`
			}
			if json.Unmarshal(r[1], &res) == nil && len(res.List) > 0 {
				quotaID = res.List[0].ID
			}
		}
	}

	dsnLocal := sanitizeLocalPart(p.DsnFromLocal, "mailer-daemon")
	dsnName := sanitizeQuotedText(p.DsnFromName, "Mail Delivery Subsystem")
	dmarcLocal := sanitizeLocalPart(p.DmarcFromLocal, "noreply-dmarc")
	dmarcName := sanitizeQuotedText(p.DmarcFromName, "Report Subsystem")
	tlsLocal := sanitizeLocalPart(p.TlsRptFromLocal, "noreply-tls")
	greetSuffix := sanitizeQuotedText(p.SmtpGreetingSuffix, "Stalwart ESMTP")

	maxConn := clampInt64(p.MaxConnections, 32, 100000, 8192)
	authFail := clampInt64(p.AuthMaxFailures, 1, 20, 3)
	maxRcpt := clampInt64(p.MaxRecipients, 1, 10000, 100)
	maxMsgs := clampInt64(p.MaxMessagesPerConn, 1, 1000, 10)
	maxSizeMB := clampInt64(p.MaxMessageSizeMB, 1, 500, 100)
	remoteHrs := clampInt64(p.RemoteQueueExpiryHours, 1, 336, 72)
	dsnAttempts := clampInt64(p.DsnMaxAttempts, 1, 50, 10)
	quotaMsgs := clampInt64(p.QueueQuotaMaxMessages, 100, 5000000, 100000)
	quotaGB := clampInt64(p.QueueQuotaMaxGB, 1, 500, 10)

	ehloRule := exprSingle("false")
	if p.RejectNonFqdnHelo {
		ehloRule = map[string]any{
			"match": map[string]any{"0": map[string]any{"if": "local_port == 25", "then": "true"}},
			"else":  "false",
		}
	}

	mustMatchExpr := "false"
	if p.MustMatchSender {
		mustMatchExpr = "true"
	}

	calls := [][]interface{}{
		{"x:SystemSettings/set", map[string]any{
			"accountId": acctID,
			"update":    map[string]any{"singleton": map[string]any{"maxConnections": maxConn}},
		}, "sys"},
		{"x:DsnReportSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"fromAddress": exprSingle(fmt.Sprintf("'%s@' + system('report_domain')", dsnLocal)),
				"fromName":    exprSingle(fmt.Sprintf("'%s'", dsnName)),
			}},
		}, "dsn"},
		{"x:DmarcReportSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"aggregateFromAddress": exprSingle(fmt.Sprintf("'%s@' + system('report_domain')", dmarcLocal)),
				"failureFromAddress":   exprSingle(fmt.Sprintf("'%s@' + system('report_domain')", dmarcLocal)),
				"aggregateFromName":    exprSingle(fmt.Sprintf("'%s'", dmarcName)),
				"failureFromName":      exprSingle(fmt.Sprintf("'%s'", dmarcName)),
			}},
		}, "dmarc"},
		{"x:TlsReportSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"fromAddress": exprSingle(fmt.Sprintf("'%s@' + system('report_domain')", tlsLocal)),
				"fromName":    exprSingle(fmt.Sprintf("'%s'", dmarcName)),
			}},
		}, "tlsr"},
		{"x:MtaStageConnect/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"smtpGreeting": exprSingle(fmt.Sprintf("system('hostname') + ' %s'", greetSuffix)),
			}},
		}, "conn"},
		{"x:MtaStageEhlo/set", map[string]any{
			"accountId": acctID,
			"update":    map[string]any{"singleton": map[string]any{"rejectNonFqdn": ehloRule}},
		}, "ehlo"},
		{"x:MtaStageAuth/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"maxFailures":     exprSingle(fmt.Sprintf("%d", authFail)),
				"mustMatchSender": exprSingle(mustMatchExpr),
			}},
		}, "auth"},
		{"x:MtaStageRcpt/set", map[string]any{
			"accountId": acctID,
			"update":    map[string]any{"singleton": map[string]any{"maxRecipients": exprSingle(fmt.Sprintf("%d", maxRcpt))}},
		}, "rcpt"},
		{"x:MtaStageData/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{"singleton": map[string]any{
				"maxMessages":    exprSingle(fmt.Sprintf("%d", maxMsgs)),
				"maxMessageSize": exprSingle(fmt.Sprintf("%d", maxSizeMB*1024*1024)),
			}},
		}, "data"},
	}

	if defaultDomID != "" {
		var catchVal any
		if trimmed := strings.ToLower(strings.TrimSpace(p.RoleCatchAllEmail)); trimmed != "" {
			catchVal = trimmed
		}
		calls = append(calls, []interface{}{"x:Domain/set", map[string]any{
			"accountId": acctID,
			"update":    map[string]any{defaultDomID: map[string]any{"catchAllAddress": catchVal}},
		}, "dom"})
	}

	schedUpdate := map[string]any{}
	if remoteSchedID != "" {
		schedUpdate[remoteSchedID] = map[string]any{
			"expiry": map[string]any{"@type": "Ttl", "expire": remoteHrs * 3600000},
		}
	}
	if dsnSchedID != "" {
		schedUpdate[dsnSchedID] = map[string]any{
			"expiry": map[string]any{"@type": "Attempts", "maxAttempts": dsnAttempts},
		}
	}
	if len(schedUpdate) > 0 {
		calls = append(calls, []interface{}{"x:MtaDeliverySchedule/set", map[string]any{
			"accountId": acctID,
			"update":    schedUpdate,
		}, "sched"})
	}

	if defaultTlsID != "" {
		calls = append(calls, []interface{}{"x:MtaTlsStrategy/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				defaultTlsID: map[string]any{
					"startTls": validTlsPolicy(p.OutboundStartTLS, "optional", true),
					"mtaSts":   validTlsPolicy(p.OutboundMtaSts, "optional", false),
					"dane":     validTlsPolicy(p.OutboundDane, "optional", false),
				},
			},
		}, "tls"})
	}

	if quotaID != "" {
		calls = append(calls, []interface{}{"x:MtaQueueQuota/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				quotaID: map[string]any{
					"messages": quotaMsgs,
					"size":     quotaGB * 1024 * 1024 * 1024,
				},
			},
		}, "quota"})
	}

	setResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: calls,
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(setResp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// RotateServerDKIMKey generates and activates a new 2048-bit RSA DKIM key for the server mail host.
func (c *Client) RotateServerDKIMKey(ctx context.Context, mailHost, selector string, generateDKIM func() (privPEM, pubTXT string, err error)) (string, error) {
	if generateDKIM == nil {
		return "", fmt.Errorf("dkim key generator required")
	}
	sel := sanitizeLocalPart(selector, "manekpanel")
	privPEM, pubTXT, err := generateDKIM()
	if err != nil {
		return "", err
	}
	if err := c.SyncDKIMSignature(ctx, mailHost, sel, privPEM); err != nil {
		return "", err
	}
	return pubTXT, nil
}

func clampInt64(v, minV, maxV, def int64) int64 {
	if v <= 0 {
		return def
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func validTlsPolicy(v, def string, allowRequire bool) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "optional":
		return "optional"
	case "disable":
		return "disable"
	case "require":
		if allowRequire {
			return "require"
		}
		return "optional"
	default:
		return def
	}
}
