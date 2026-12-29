package analytics

import (
	"strings"
	"testing"
	"time"
)

func TestComputeDerivedRatesSeparatesConfirmedFromRelayHandoff(t *testing.T) {
	c := RollupCounters{
		MessagesTotal:         100,
		UniqueRecipients:      120,
		ConfirmedDelivered:    60,
		FirstAttemptDelivered: 45,
		RetriedDelivered:      15,
		RelayedHandoff:        30,
		DeferredActive:        5,
		BouncedHard:           5,
		BlockedPolicy:         10,
		BlockedSpam:           10,
		DeliveryAttemptsTotal: 115,
		TLSMessages:           90,
		SPFPass:               80,
		SPFFail:               20,
	}

	rates := ComputeDerivedRates(c)
	if !rates.HasDeliveryData {
		t.Fatalf("expected HasDeliveryData=true")
	}
	// Confirmed delivery denominator = 60 + 5 = 65 (excl. active deferrals & unconfirmed relay handoffs) -> 60/65 = 92.31%
	if rates.ConfirmedDenominator != 65 || rates.ConfirmedDeliveryPct < 92.3 || rates.ConfirmedDeliveryPct > 92.32 {
		t.Fatalf("expected confirmed=92.31%% (denom=65 excl. active deferrals), got %.2f%% (denom=%d)", rates.ConfirmedDeliveryPct, rates.ConfirmedDenominator)
	}
	// Active deferrals MUST remain transient pending, separate from terminal hard bounces:
	if rates.DeferredCount != 5 || rates.TerminalFailureCount != 5 || rates.DeferralRatePct != 5.0 || rates.HardBounceRatePct != 5.0 {
		t.Fatalf("expected active deferrals distinct from terminal bounces: %+v", rates)
	}
	// Accepted/Relayed denominator = 60 + 30 + 5 + 5 = 100 -> (60+30)/100 = 90.00%
	if rates.DeliveryAttemptedCount != 100 || rates.AcceptedOrRelayedPct != 90.0 {
		t.Fatalf("expected accepted+relayed=90.0%% (denom=100), got %.2f%% (denom=%d)", rates.AcceptedOrRelayedPct, rates.DeliveryAttemptedCount)
	}
	// First attempt success = 45/65 = 69.23%
	if rates.FirstAttemptSuccessPct < 69.22 || rates.FirstAttemptSuccessPct > 69.24 {
		t.Fatalf("expected first_attempt=69.23%%, got %.2f%%", rates.FirstAttemptSuccessPct)
	}
	if rates.RelayUnconfirmedSharePct != 30.0 {
		t.Fatalf("expected relay unconfirmed share 30%%, got %.2f%%", rates.RelayUnconfirmedSharePct)
	}
	if rates.SPFPassPct != 80.0 || rates.TLSEncryptionPct != 90.0 {
		t.Fatalf("expected SPF=80%% TLS=90%%, got %.2f / %.2f", rates.SPFPassPct, rates.TLSEncryptionPct)
	}

	emptyRates := ComputeDerivedRates(RollupCounters{})
	if emptyRates.HasDeliveryData || emptyRates.ConfirmedDeliveryPct != 0 {
		t.Fatalf("empty counters must report HasDeliveryData=false and 0 rate, never 100%%")
	}
}

func TestHistogramPercentileEstimation(t *testing.T) {
	// Bounded case: 100 samples all <= 5 minutes
	c := RollupCounters{
		LatencySamples: 100,
		LatencySumMs:   500000,
		HistLt500:      50,
		Hist500To2s:    30,
		Hist2sTo10s:    10,
		Hist10sTo60s:   8,
		Hist60sTo5m:    2,
	}
	est := EstimateHistogramPercentiles(c)
	if est.Source != "histogram_estimated" || est.SampleCount != 100 {
		t.Fatalf("unexpected source/count: %+v", est)
	}
	if !est.P50Bounded || !est.P95Bounded || !est.P99Bounded || est.CensoredNote != "" {
		t.Fatalf("expected bounded P50/P95/P99 when HistGt5m == 0, got %+v", est)
	}
	if est.P50Ms != 500 || est.P95Ms <= 10000 || est.P99Ms <= 60000 {
		t.Fatalf("unexpected percentile progression: p50=%.1f p95=%.1f p99=%.1f", est.P50Ms, est.P95Ms, est.P99Ms)
	}

	// Open-ended (>5m) bucket case: P95 & P99 fall inside >=300s open tail -> MUST NOT invent finite upper ms!
	tail := RollupCounters{
		LatencySamples: 100,
		LatencySumMs:   90000000,
		HistLt500:      50,
		Hist500To2s:    30,
		Hist2sTo10s:    10,
		Hist10sTo60s:   3,
		Hist60sTo5m:    1,
		HistGt5m:       6,
	}
	estTail := EstimateHistogramPercentiles(tail)
	if !estTail.P50Bounded || estTail.P95Bounded || estTail.P99Bounded {
		t.Fatalf("expected P50 bounded=true and P95/P99 bounded=false for 6%% >=5m tail, got %+v", estTail)
	}
	if estTail.P95Ms != HistogramCensorThresholdMs || estTail.P99Ms != HistogramCensorThresholdMs || estTail.CensoredNote == "" {
		t.Fatalf("expected lower bound 300000ms and explicit CensoredNote, got %+v", estTail)
	}
}

func TestEvaluateAnomaliesExplainableSignals(t *testing.T) {
	var base []DailyBaselinePoint
	for i := 0; i < 7; i++ {
		base = append(base, DailyBaselinePoint{
			DateLabel:        "day",
			MessagesTotal:    100,
			OutboundMessages: 50,
			Attempted:        90,
			BouncedHard:      1,
			DeferredActive:   2,
		})
	}
	alerts := EvaluateAnomalies(AnomalyInput{
		DomainName:           "acme.test",
		RecentWindowHours:    24,
		MinVolume:            20,
		BouncePctThreshold:   5.0,
		DeferralPctThreshold: 15.0,
		AuthFailHourThreshold: 25,
		QueueDepth:           40,
		AuthFailedRecent:     60,
		AuthUniqueIPsRecent:  5,
		AuthTargetedAccounts: 3,
		BaselineDays:         base,
		RecentCounters: RollupCounters{
			MessagesTotal:      300,
			OutboundMessages:   220,
			ConfirmedDelivered: 120,
			BouncedHard:        30,
			DeferredActive:     50,
		},
		Providers: []ProviderHealthPoint{
			{RecipientDomain: "gmail.com", RouteUsed: "direct", RecipientsTotal: 40, DeferredCount: 25, BouncedCount: 5, AvgLatencyMs: 22000},
		},
	})

	cats := map[string]bool{}
	for _, a := range alerts {
		cats[a.Category] = true
		if a.Summary == "" || a.Recommendation == "" {
			t.Fatalf("alert %s missing summary/recommendation", a.Category)
		}
	}
	for _, want := range []string{"bounce_spike", "deferral_spike", "provider_degradation", "outbound_surge", "auth_attack"} {
		if !cats[want] {
			t.Fatalf("expected %s alert to trigger, got %v", want, cats)
		}
	}
}

func TestSafeCSVAndHTMLReportEscaping(t *testing.T) {
	payload := ReportPayload{
		Title:       "Monthly Mail Audit",
		ReportType:  "executive",
		GeneratedAt: time.Now().UTC(),
		From:        time.Now().Add(-30 * 24 * time.Hour),
		To:          time.Now(),
		Timezone:    "UTC",
		ScopeLabel:  "global",
		Summary:     RollupCounters{MessagesTotal: 10, ConfirmedDelivered: 8, RelayedHandoff: 2},
		Rates:       ComputeDerivedRates(RollupCounters{MessagesTotal: 10, ConfirmedDelivered: 8, RelayedHandoff: 2}),
		Latency:     PercentileLatency{Source: "none"},
		Domains: []DomainReportRow{
			{DomainName: "=HYPERLINK(\"http://evil\")", MessagesTotal: 10},
		},
		SmtpErrors: []SmtpErrorReportRow{
			{Direction: "outbound", SmtpCode: 550, SampleDiagnostic: "<script>alert(1)</script>"},
		},
	}

	csvBytes, err := RenderReportCSV(payload)
	if err != nil {
		t.Fatalf("RenderReportCSV: %v", err)
	}
	if !strings.Contains(string(csvBytes), "'=HYPERLINK") {
		t.Fatalf("expected formula injection cell to be prefixed with quote, got:\n%s", string(csvBytes))
	}

	htmlBytes, err := RenderReportHTML(payload)
	if err != nil {
		t.Fatalf("RenderReportHTML: %v", err)
	}
	if strings.Contains(string(htmlBytes), "<script>alert(1)</script>") {
		t.Fatalf("expected HTML template to escape script tag")
	}
}
