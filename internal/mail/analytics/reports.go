package analytics

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// SafeCSVCell prevents CSV spreadsheet formula injection (=, +, -, @, tab, CR) in exported reports.
func SafeCSVCell(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	default:
		return v
	}
}

// ReportPayload unifies data exported to CSV, JSON, or printable HTML/PDF reports.
type ReportPayload struct {
	Title           string                `json:"title"`
	ReportType      string                `json:"report_type"`
	GeneratedAt     time.Time             `json:"generated_at"`
	From            time.Time             `json:"from"`
	To              time.Time             `json:"to"`
	Timezone        string                `json:"timezone"`
	ScopeLabel      string                `json:"scope_label"`
	Summary         RollupCounters        `json:"summary"`
	Rates           DerivedRates          `json:"rates"`
	Latency         PercentileLatency     `json:"latency"`
	CoverageNote    string                `json:"coverage_note"`
	Domains         []DomainReportRow     `json:"domains,omitempty"`
	Mailboxes       []MailboxReportRow    `json:"mailboxes,omitempty"`
	Providers       []ProviderReportRow   `json:"providers,omitempty"`
	SmtpErrors      []SmtpErrorReportRow  `json:"smtp_errors,omitempty"`
	SecuritySummary *SecurityReportBlock  `json:"security_summary,omitempty"`
	ActiveAlerts    []DetectedAlertBrief  `json:"active_alerts,omitempty"`
}

type DomainReportRow struct {
	DomainName         string  `json:"domain_name"`
	MessagesTotal      int64   `json:"messages_total"`
	InboundMessages    int64   `json:"inbound_messages"`
	OutboundMessages   int64   `json:"outbound_messages"`
	ConfirmedDelivered int64   `json:"confirmed_delivered"`
	RelayedHandoff     int64   `json:"relayed_handoff"`
	DeferredActive     int64   `json:"deferred_active"`
	BouncedHard        int64   `json:"bounced_hard"`
	BlockedTotal       int64   `json:"blocked_total"`
	ConfirmedRatePct   float64 `json:"confirmed_rate_pct"`
}

type MailboxReportRow struct {
	MailboxEmail       string  `json:"mailbox_email"`
	DomainName         string  `json:"domain_name"`
	MessagesTotal      int64   `json:"messages_total"`
	InboundMessages    int64   `json:"inbound_messages"`
	OutboundMessages   int64   `json:"outbound_messages"`
	ConfirmedDelivered int64   `json:"confirmed_delivered"`
	BouncedHard        int64   `json:"bounced_hard"`
	BlockedTotal       int64   `json:"blocked_total"`
	TotalSizeBytes     int64   `json:"total_size_bytes"`
}

type ProviderReportRow struct {
	RecipientDomain    string  `json:"recipient_domain"`
	PrimaryMxHost      string  `json:"primary_mx_host"`
	RouteUsed          string  `json:"route_used"`
	RecipientsTotal    int64   `json:"recipients_total"`
	ConfirmedDelivered int64   `json:"confirmed_delivered"`
	RelayedHandoff     int64   `json:"relayed_handoff"`
	DeferredCount      int64   `json:"deferred_count"`
	BouncedCount       int64   `json:"bounced_count"`
	Smtp4xxCount       int64   `json:"smtp_4xx_count"`
	Smtp5xxCount       int64   `json:"smtp_5xx_count"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
}

type SmtpErrorReportRow struct {
	Direction             string `json:"direction"`
	SmtpCode              int32  `json:"smtp_code"`
	EnhancedCode          string `json:"enhanced_code"`
	OutcomeStatus         string `json:"outcome_status"`
	SampleRecipientDomain string `json:"sample_recipient_domain"`
	SampleDiagnostic      string `json:"sample_diagnostic"`
	EventCount            int64  `json:"event_count"`
}

type SecurityReportBlock struct {
	AuthFailed          int64 `json:"auth_failed"`
	AuthSuccess         int64 `json:"auth_success"`
	AuthBans            int64 `json:"auth_bans"`
	Fail2banBans        int64 `json:"fail2ban_bans"`
	UniqueAttackingIPs  int64 `json:"unique_attacking_ips"`
	UniqueTargetedUsers int64 `json:"unique_targeted_users"`
}

type DetectedAlertBrief struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Summary  string `json:"summary"`
}

// RenderReportCSV formats the report payload as injection-safe RFC 4180 CSV.
func RenderReportCSV(p ReportPayload) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	writeRow := func(cols ...string) {
		safe := make([]string, len(cols))
		for i, c := range cols {
			safe[i] = SafeCSVCell(c)
		}
		_ = w.Write(safe)
	}

	writeRow("Report", p.Title, "Type", p.ReportType)
	writeRow("Scope", p.ScopeLabel, "Timezone", p.Timezone)
	writeRow("Window Start", p.From.Format(time.RFC3339), "Window End", p.To.Format(time.RFC3339))
	writeRow("Generated At", p.GeneratedAt.UTC().Format(time.RFC3339), "Coverage", p.CoverageNote)
	writeRow()

	writeRow("EXECUTIVE SUMMARY")
	writeRow("Messages Total", fmt.Sprintf("%d", p.Summary.MessagesTotal), "Inbound", fmt.Sprintf("%d", p.Summary.InboundMessages), "Outbound", fmt.Sprintf("%d", p.Summary.OutboundMessages), "Internal", fmt.Sprintf("%d", p.Summary.InternalMessages))
	writeRow("Unique Recipients", fmt.Sprintf("%d", p.Summary.UniqueRecipients), "Confirmed Delivered", fmt.Sprintf("%d", p.Summary.ConfirmedDelivered), "Relayed (Unconfirmed)", fmt.Sprintf("%d", p.Summary.RelayedHandoff), "Deferred", fmt.Sprintf("%d", p.Summary.DeferredActive))
	writeRow("Hard Bounced", fmt.Sprintf("%d", p.Summary.BouncedHard), "Blocked (Policy)", fmt.Sprintf("%d", p.Summary.BlockedPolicy), "Blocked (Spam)", fmt.Sprintf("%d", p.Summary.BlockedSpam), "Spam Complaints", fmt.Sprintf("%d", p.Summary.SpamComplaints))
	writeRow("Confirmed Delivery Rate %", fmt.Sprintf("%.2f", p.Rates.ConfirmedDeliveryPct), "Accepted+Relayed %", fmt.Sprintf("%.2f", p.Rates.AcceptedOrRelayedPct), "First Attempt Success %", fmt.Sprintf("%.2f", p.Rates.FirstAttemptSuccessPct), "Hard Bounce Rate %", fmt.Sprintf("%.2f", p.Rates.HardBounceRatePct))
	fmtLatencyVal := func(ms float64, bounded bool) string {
		if p.Latency.Source == "none" {
			return "N/A"
		}
		if !bounded {
			return ">= 300000.0 (open-ended >5m)"
		}
		return fmt.Sprintf("%.1f", ms)
	}
	writeRow("Latency Source", p.Latency.Source, "Latency p50 ms", fmtLatencyVal(p.Latency.P50Ms, p.Latency.P50Bounded), "Latency p95 ms", fmtLatencyVal(p.Latency.P95Ms, p.Latency.P95Bounded), "Latency p99 ms", fmtLatencyVal(p.Latency.P99Ms, p.Latency.P99Bounded))
	if p.Latency.CensoredNote != "" {
		writeRow("Latency Uncertainty Note", p.Latency.CensoredNote)
	}
	writeRow()

	if len(p.Domains) > 0 {
		writeRow("DOMAINS")
		writeRow("Domain", "Messages Total", "Inbound", "Outbound", "Confirmed Delivered", "Relayed Handoff", "Deferred", "Hard Bounced", "Blocked", "Confirmed Rate %")
		for _, d := range p.Domains {
			writeRow(
				d.DomainName,
				fmt.Sprintf("%d", d.MessagesTotal),
				fmt.Sprintf("%d", d.InboundMessages),
				fmt.Sprintf("%d", d.OutboundMessages),
				fmt.Sprintf("%d", d.ConfirmedDelivered),
				fmt.Sprintf("%d", d.RelayedHandoff),
				fmt.Sprintf("%d", d.DeferredActive),
				fmt.Sprintf("%d", d.BouncedHard),
				fmt.Sprintf("%d", d.BlockedTotal),
				fmt.Sprintf("%.2f", d.ConfirmedRatePct),
			)
		}
		writeRow()
	}

	if len(p.Mailboxes) > 0 {
		writeRow("MAILBOXES")
		writeRow("Mailbox", "Domain", "Messages Total", "Inbound", "Outbound", "Confirmed Delivered", "Hard Bounced", "Blocked", "Volume Bytes")
		for _, m := range p.Mailboxes {
			writeRow(
				m.MailboxEmail,
				m.DomainName,
				fmt.Sprintf("%d", m.MessagesTotal),
				fmt.Sprintf("%d", m.InboundMessages),
				fmt.Sprintf("%d", m.OutboundMessages),
				fmt.Sprintf("%d", m.ConfirmedDelivered),
				fmt.Sprintf("%d", m.BouncedHard),
				fmt.Sprintf("%d", m.BlockedTotal),
				fmt.Sprintf("%d", m.TotalSizeBytes),
			)
		}
		writeRow()
	}

	if len(p.Providers) > 0 {
		writeRow("DESTINATION PROVIDERS")
		writeRow("Recipient Domain", "Primary MX", "Route", "Recipients", "Confirmed Delivered", "Relayed Handoff", "Deferred", "Bounced", "4xx", "5xx", "Avg Latency ms")
		for _, pr := range p.Providers {
			writeRow(
				pr.RecipientDomain,
				pr.PrimaryMxHost,
				pr.RouteUsed,
				fmt.Sprintf("%d", pr.RecipientsTotal),
				fmt.Sprintf("%d", pr.ConfirmedDelivered),
				fmt.Sprintf("%d", pr.RelayedHandoff),
				fmt.Sprintf("%d", pr.DeferredCount),
				fmt.Sprintf("%d", pr.BouncedCount),
				fmt.Sprintf("%d", pr.Smtp4xxCount),
				fmt.Sprintf("%d", pr.Smtp5xxCount),
				fmt.Sprintf("%.1f", pr.AvgLatencyMs),
			)
		}
		writeRow()
	}

	if len(p.SmtpErrors) > 0 {
		writeRow("SMTP ERRORS")
		writeRow("Direction", "SMTP Code", "Enhanced", "Outcome", "Sample Domain", "Count", "Sample Diagnostic")
		for _, se := range p.SmtpErrors {
			writeRow(
				se.Direction,
				fmt.Sprintf("%d", se.SmtpCode),
				se.EnhancedCode,
				se.OutcomeStatus,
				se.SampleRecipientDomain,
				fmt.Sprintf("%d", se.EventCount),
				se.SampleDiagnostic,
			)
		}
		writeRow()
	}

	if p.SecuritySummary != nil {
		writeRow("SECURITY & AUTH")
		writeRow("Auth Failures", fmt.Sprintf("%d", p.SecuritySummary.AuthFailed), "Auth Successes", fmt.Sprintf("%d", p.SecuritySummary.AuthSuccess), "Auth Bans", fmt.Sprintf("%d", p.SecuritySummary.AuthBans), "Fail2ban Bans", fmt.Sprintf("%d", p.SecuritySummary.Fail2banBans))
		writeRow("Unique Attacking IPs", fmt.Sprintf("%d", p.SecuritySummary.UniqueAttackingIPs), "Unique Targeted Accounts", fmt.Sprintf("%d", p.SecuritySummary.UniqueTargetedUsers))
	}

	w.Flush()
	return buf.Bytes(), w.Error()
}

var reportHTMLTemplate = template.Must(template.New("analytics_report").Funcs(template.FuncMap{
	"fmtTime": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"fmtPct":  func(v float64) string { return fmt.Sprintf("%.1f%%", v) },
	"fmtMs":   func(v float64) string { return fmt.Sprintf("%.0f ms", v) },
	"lower":   strings.ToLower,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{{.Title}} — ManekPanel Mail Analytics</title>
<style>
  :root { --bg: #ffffff; --fg: #111827; --muted: #6b7280; --border: #e5e7eb; --accent: #d97706; --card: #f9fafb; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--fg); background: var(--bg); margin: 0; padding: 32px; line-height: 1.5; }
  .wrap { max-width: 1020px; margin: 0 auto; }
  header { border-bottom: 2px solid var(--fg); padding-bottom: 14px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { margin: 0; font-size: 22px; }
  .meta { font-size: 12px; color: var(--muted); }
  .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; }
  .card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .card .val { font-size: 20px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .card .sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
  h2 { font-size: 15px; margin: 24px 0 10px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 18px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }
  th { font-weight: 600; color: var(--muted); background: var(--card); }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .note { background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 10px 14px; font-size: 12px; color: #92400e; margin-top: 20px; }
  @media print { body { padding: 12px; } .no-print { display: none; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>{{.Title}}</h1>
      <div class="meta">Scope: <strong>{{.ScopeLabel}}</strong> · Window: {{fmtTime .From}} → {{fmtTime .To}} ({{.Timezone}})</div>
    </div>
    <div style="text-align:right">
      <div class="meta">Generated {{fmtTime .GeneratedAt}}</div>
      <button class="no-print" onclick="window.print()" style="margin-top:6px;padding:6px 12px;cursor:pointer;">Print / Save PDF</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Total Messages</div><div class="val">{{.Summary.MessagesTotal}}</div><div class="sub">{{.Summary.InboundMessages}} in · {{.Summary.OutboundMessages}} out · {{.Summary.InternalMessages}} internal</div></div>
    <div class="card"><div class="label">Confirmed Delivered (Resolved)</div><div class="val">{{if .Rates.HasDeliveryData}}{{fmtPct .Rates.ConfirmedDeliveryPct}}{{else}}N/A{{end}}</div><div class="sub">{{.Summary.ConfirmedDelivered}} confirmed · {{.Summary.BouncedHard}} hard bounced · {{.Summary.RelayedHandoff}} relayed</div></div>
    <div class="card"><div class="label">Hard Bounces / Active Deferrals</div><div class="val">{{.Summary.BouncedHard}} / {{.Summary.DeferredActive}}</div><div class="sub">{{if .Rates.HasAcceptedHandoffData}}Hard Bounce {{fmtPct .Rates.HardBounceRatePct}} · Defer {{fmtPct .Rates.DeferralRatePct}}{{else}}No attempts{{end}}</div></div>
    <div class="card"><div class="label">Delivery Latency</div><div class="val">{{if ne .Latency.Source "none"}}{{if not .Latency.P50Bounded}}&ge; {{end}}{{fmtMs .Latency.P50Ms}}{{else}}N/A{{end}}</div><div class="sub">{{if ne .Latency.Source "none"}}p95 {{if not .Latency.P95Bounded}}&ge; {{end}}{{fmtMs .Latency.P95Ms}} · p99 {{if not .Latency.P99Bounded}}&ge; {{end}}{{fmtMs .Latency.P99Ms}} ({{.Latency.Source}}){{else}}No timing samples{{end}}</div></div>
  </div>

  {{if .ActiveAlerts}}
  <h2>Operational Alerts &amp; Anomalies</h2>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Alert</th><th>Summary</th></tr></thead>
    <tbody>
      {{range .ActiveAlerts}}<tr><td><strong>{{.Severity}}</strong></td><td>{{.Category}}</td><td>{{.Title}}</td><td>{{.Summary}}</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  {{if .Domains}}
  <h2>Domain Breakdown</h2>
  <table>
    <thead><tr><th>Domain</th><th class="num">Messages</th><th class="num">Inbound</th><th class="num">Outbound</th><th class="num">Confirmed</th><th class="num">Relayed</th><th class="num">Bounced</th><th class="num">Blocked</th></tr></thead>
    <tbody>
      {{range .Domains}}<tr><td>{{.DomainName}}</td><td class="num">{{.MessagesTotal}}</td><td class="num">{{.InboundMessages}}</td><td class="num">{{.OutboundMessages}}</td><td class="num">{{.ConfirmedDelivered}}</td><td class="num">{{.RelayedHandoff}}</td><td class="num">{{.BouncedHard}}</td><td class="num">{{.BlockedTotal}}</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  {{if .Providers}}
  <h2>Destination Providers &amp; Routes</h2>
  <table>
    <thead><tr><th>Destination Domain</th><th>Primary MX</th><th>Route</th><th class="num">Recipients</th><th class="num">Confirmed</th><th class="num">Relayed</th><th class="num">Deferred</th><th class="num">Bounced</th><th class="num">Avg Latency</th></tr></thead>
    <tbody>
      {{range .Providers}}<tr><td>{{.RecipientDomain}}</td><td>{{.PrimaryMxHost}}</td><td>{{.RouteUsed}}</td><td class="num">{{.RecipientsTotal}}</td><td class="num">{{.ConfirmedDelivered}}</td><td class="num">{{.RelayedHandoff}}</td><td class="num">{{.DeferredCount}}</td><td class="num">{{.BouncedCount}}</td><td class="num">{{fmtMs .AvgLatencyMs}}</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  {{if .Mailboxes}}
  <h2>Mailbox Activity</h2>
  <table>
    <thead><tr><th>Mailbox</th><th class="num">Messages</th><th class="num">Inbound</th><th class="num">Outbound</th><th class="num">Confirmed</th><th class="num">Bounced</th><th class="num">Blocked</th></tr></thead>
    <tbody>
      {{range .Mailboxes}}<tr><td>{{.MailboxEmail}}</td><td class="num">{{.MessagesTotal}}</td><td class="num">{{.InboundMessages}}</td><td class="num">{{.OutboundMessages}}</td><td class="num">{{.ConfirmedDelivered}}</td><td class="num">{{.BouncedHard}}</td><td class="num">{{.BlockedTotal}}</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  {{if .SmtpErrors}}
  <h2>SMTP Error Codes</h2>
  <table>
    <thead><tr><th>Direction</th><th>Code</th><th>Enhanced</th><th>Outcome</th><th class="num">Count</th><th>Sample Diagnostic</th></tr></thead>
    <tbody>
      {{range .SmtpErrors}}<tr><td>{{.Direction}}</td><td>{{.SmtpCode}}</td><td>{{.EnhancedCode}}</td><td>{{.OutcomeStatus}}</td><td class="num">{{.EventCount}}</td><td>{{.SampleDiagnostic}}</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  <div class="note">
    <strong>Methodology &amp; Telemetry Coverage:</strong> Confirmed Delivery Rate measures verified final deliveries excluding unconfirmed SMTP relay handoffs and intentional rule/spam blocks. {{.CoverageNote}}
  </div>
</div>
</body>
</html>`))

// RenderReportHTML builds an XSS-safe, print-ready HTML report document.
func RenderReportHTML(p ReportPayload) ([]byte, error) {
	var buf bytes.Buffer
	if err := reportHTMLTemplate.Execute(&buf, p); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
