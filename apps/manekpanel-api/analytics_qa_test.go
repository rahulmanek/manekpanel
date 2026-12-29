package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/mail/telemetry"
)

type analyticsMockDB struct {
	mu       sync.Mutex
	settings db.SystemSetting
	aCfg     db.AnalyticsSetting
	sessions map[string]db.GetSessionByTokenHashRow
	domains  map[string]db.Domain
	alerts   map[uuid.UUID]db.AnalyticsAlert
	reports  map[uuid.UUID]db.AnalyticsReportSchedule
	ledger   map[uuid.UUID]db.MailLedger
	events   map[string]struct{} // source|extID dedup simulator
	secEvents []db.InsertMailSecurityEventParams
	secRollup *[6]int64
	infraLatest *db.ServerMetricsSample
	infraHourly []db.ListServerMetricsHourlySeriesRow
	infraDaily  []db.ServerMetricsDailyRollup
	rcpts    map[string]db.MailLedgerRecipient // ledger_id|email
	sqlLog   []string
}

func (m *analyticsMockDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	m.mu.Lock()
	m.sqlLog = append(m.sqlLog, sql)
	defer m.mu.Unlock()

	if strings.Contains(sql, "name: InsertMailEventIdempotent") && len(args) >= 6 {
		ext, src := args[4].(string), args[5].(string)
		if ext != "" && src != "" {
			key := src + "|" + ext
			if _, exists := m.events[key]; exists {
				return pgconn.NewCommandTag("INSERT 0 0"), nil
			}
			m.events[key] = struct{}{}
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	if strings.Contains(sql, "name: InsertMailSecurityEvent") && len(args) >= 2 {
		ext, src := args[0].(string), args[1].(string)
		if ext != "" && src != "" {
			key := "sec:" + src + "|" + ext
			if _, exists := m.events[key]; exists {
				return pgconn.NewCommandTag("INSERT 0 0"), nil
			}
			m.events[key] = struct{}{}
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func (m *analyticsMockDB) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	m.mu.Lock()
	m.sqlLog = append(m.sqlLog, sql)
	m.mu.Unlock()

	switch {
	case strings.Contains(sql, "name: ListServerMetricsHourlySeries"):
		var out [][]any
		m.mu.Lock()
		for _, hr := range m.infraHourly {
			out = append(out, []any{
				hr.SampledAt, hr.CpuPercent, hr.Load1m, hr.Load5m,
				hr.MemUsedMb, hr.MemTotalMb, hr.DiskUsedGb, hr.DiskTotalGb,
				hr.NetRxBps, hr.NetTxBps, hr.MailQueueDepth, hr.Fail2banBannedCount,
			})
		}
		m.mu.Unlock()
		return &analyticsSliceRows{rows: out}, nil
	case strings.Contains(sql, "name: ListServerMetricsDailyRollups"):
		var out [][]any
		m.mu.Lock()
		for _, rr := range m.infraDaily {
			out = append(out, []any{
				rr.BucketDate, rr.SampleCount, rr.CpuAvg, rr.CpuMax,
				rr.Load1mAvg, rr.Load1mMax, rr.MemUsedPctAvg, rr.MemUsedPctMax,
				rr.DiskUsedGbMax, rr.NetRxBpsAvg, rr.NetTxBpsAvg,
				rr.QueueDepthAvg, rr.QueueDepthMax, rr.Fail2banBannedMax, rr.UpdatedAt,
			})
		}
		m.mu.Unlock()
		return &analyticsSliceRows{rows: out}, nil
	case strings.Contains(sql, "name: ListTopAttackingIPs"):
		return &analyticsSliceRows{rows: [][]any{
			{"203.0.113.44", int64(38), int64(2), int64(4), time.Now().UTC()},
		}}, nil
	case strings.Contains(sql, "name: ListAnalyticsTimeSeriesZeroFilled"):
		return &analyticsSliceRows{rows: [][]any{
			{
				time.Now().UTC().Truncate(time.Hour),
				int64(10), int64(4), int64(5), int64(1),
				int64(12), int64(7), int64(6), int64(1),
				int64(3), int64(1), int64(1),
				int64(0), int64(0), int64(0),
				int64(40960), int64(7), int64(3500),
			},
		}}, nil
	case strings.Contains(sql, "name: ListLedgerRecipients"):
		if len(args) > 0 {
			lid := args[0].(uuid.UUID)
			var out [][]any
			m.mu.Lock()
			for _, r := range m.rcpts {
				if r.LedgerID == lid {
					out = append(out, []any{
						r.ID, r.LedgerID, r.RecipientEmail, r.Status, r.MxHost, r.RemoteIp,
						r.SmtpCode, r.EnhancedCode, r.Diagnostic, r.PlainHint,
						r.AttemptCount, r.LatencyMs, r.NextRetryAt, r.UpdatedAt,
						r.RecipientDomain, r.FirstAttemptAt, r.LastAttemptAt, r.CompletedAt, r.DeliveryLatencyMs,
					})
				}
			}
			m.mu.Unlock()
			return &analyticsSliceRows{rows: out}, nil
		}
		return qaEmptyRows{}, nil
	default:
		return qaEmptyRows{}, nil
	}
}

func (m *analyticsMockDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	m.mu.Lock()
	m.sqlLog = append(m.sqlLog, sql)
	defer m.mu.Unlock()

	switch {
	case strings.Contains(sql, "FROM sessions s"):
		tokHash := args[0].(string)
		sess, ok := m.sessions[tokHash]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = sess.ID
			*(dest[1].(*uuid.UUID)) = sess.UserID
			*(dest[2].(*string)) = sess.TokenHash
			*(dest[3].(*string)) = sess.IpAddr
			*(dest[4].(*string)) = sess.UserAgent
			*(dest[5].(*time.Time)) = sess.ExpiresAt
			*(dest[6].(*time.Time)) = sess.CreatedAt
			*(dest[7].(*string)) = sess.UserEmail
			*(dest[8].(*string)) = sess.UserRole
			*(dest[9].(*bool)) = sess.TotpEnabled
			*(dest[10].(*pgtype.UUID)) = sess.UserTenantID
			*(dest[11].(*string)) = sess.UserDisplayName
			*(dest[12].(*string)) = sess.UserDefaultLandingTab
			*(dest[13].(*string)) = sess.UserUiDensity
			return nil
		})

	case strings.Contains(sql, "name: GetSystemSettings"):
		st := m.settings
		return qaFnRow(func(dest ...any) error {
			return (&qaDynamicDB{settings: st}).scanSettings(dest...)
		})

	case strings.Contains(sql, "name: UpsertOutboundIPSettings"):
		st := m.settings
		return qaFnRow(func(dest ...any) error {
			return (&qaDynamicDB{settings: st}).scanSettings(dest...)
		})

	case strings.Contains(sql, "name: GetDomainByName"):
		name := strings.ToLower(args[0].(string))
		d, ok := m.domains[name]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = d.ID
			*(dest[1].(*uuid.UUID)) = d.TenantID
			*(dest[2].(*string)) = d.Name
			*(dest[3].(*string)) = d.Status
			*(dest[4].(*pgtype.Timestamptz)) = d.DeletedAt
			*(dest[5].(*string)) = d.DeleteError
			*(dest[6].(*time.Time)) = d.CreatedAt
			*(dest[7].(*time.Time)) = d.UpdatedAt
			return nil
		})

	case strings.Contains(sql, "name: QueryAnalyticsSummary"):
		// Notice return separates 7 confirmed, 3 relayed, 1 bounced, 1 deferred -> confirmed pct = 7/9 = 77.78%, accepted+relayed = 10/12 = 83.33%
		return qaFnRow(func(dest ...any) error {
			vals := []int64{
				10, 4, 5, 1, 0, 12,
				7, 6, 1, 3, 1, 1,
				0, 0, 0, 0, 0, 13, 40960, 9,
				8, 1, 9, 0, 8, 1,
				7, 3500, 3, 2, 1, 1, 0, 0,
			}
			for i, v := range vals {
				*(dest[i].(*int64)) = v
			}
			return nil
		})

	case strings.Contains(sql, "name: QueryExactLatencyPercentiles"):
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 7
			*(dest[1].(*float64)) = 420.0
			*(dest[2].(*float64)) = 1850.0
			*(dest[3].(*float64)) = 3200.0
			return nil
		})

	case strings.Contains(sql, "name: QueryDataCoverageStats"):
		return qaFnRow(func(dest ...any) error {
			now := time.Now().UTC()
			*(dest[0].(*int64)) = 10
			*(dest[1].(*time.Time)) = now.Add(-6 * time.Hour)
			*(dest[2].(*time.Time)) = now.Add(-5 * time.Minute)
			*(dest[3].(*time.Time)) = now.Add(-1 * time.Minute)
			*(dest[4].(*int64)) = 9
			*(dest[5].(*int64)) = 3
			*(dest[6].(*int64)) = 0
			return nil
		})

	case strings.Contains(sql, "name: GetLatestServerMetricsSample"):
		if m.infraLatest == nil {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		s := *m.infraLatest
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = s.ID
			*(dest[1].(*time.Time)) = s.SampledAt
			*(dest[2].(*float64)) = s.CpuPercent
			*(dest[3].(*float64)) = s.Load1m
			*(dest[4].(*float64)) = s.Load5m
			*(dest[5].(*int64)) = s.MemUsedMb
			*(dest[6].(*int64)) = s.MemTotalMb
			*(dest[7].(*float64)) = s.DiskUsedGb
			*(dest[8].(*float64)) = s.DiskTotalGb
			*(dest[9].(*int64)) = s.NetRxBps
			*(dest[10].(*int64)) = s.NetTxBps
			*(dest[11].(*int32)) = s.MailQueueDepth
			*(dest[12].(*int32)) = s.Fail2banBannedCount
			*(dest[13].(*json.RawMessage)) = s.ServicesStatus
			return nil
		})

	case strings.Contains(sql, "name: QuerySecuritySummaryFromRollups"):
		if m.secRollup == nil {
			return qaFnRow(func(dest ...any) error {
				for i := 0; i < 6; i++ {
					*(dest[i].(*int64)) = 0
				}
				return nil
			})
		}
		vals := *m.secRollup
		return qaFnRow(func(dest ...any) error {
			for i, v := range vals {
				*(dest[i].(*int64)) = v
			}
			return nil
		})

	case strings.Contains(sql, "name: QuerySecuritySummary"):
		return qaFnRow(func(dest ...any) error {
			for i, v := range []int64{38, 120, 2, 1, 200, 0, 5, 4} {
				*(dest[i].(*int64)) = v
			}
			return nil
		})

	case strings.Contains(sql, "name: GetAnalyticsSettings"):
		c := m.aCfg
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int32)) = c.ID
			*(dest[1].(*int32)) = c.AnalyticsRetentionDays
			*(dest[2].(*int32)) = c.InfraRetentionDays
			*(dest[3].(*int32)) = c.SecurityEventsRetentionDays
			*(dest[4].(*bool)) = c.AnomalyAlertsEnabled
			*(dest[5].(*int32)) = c.AnomalyMinVolume
			*(dest[6].(*float64)) = c.AnomalyBouncePctThreshold
			*(dest[7].(*float64)) = c.AnomalyDeferralPctThreshold
			*(dest[8].(*int32)) = c.AnomalyAuthFailPerHourThreshold
			*(dest[9].(*time.Time)) = c.UpdatedAt
			return nil
		})

	case strings.Contains(sql, "name: UpdateAnalyticsSettings"):
		m.aCfg.AnalyticsRetentionDays = args[0].(int32)
		m.aCfg.InfraRetentionDays = args[1].(int32)
		m.aCfg.SecurityEventsRetentionDays = args[2].(int32)
		m.aCfg.AnomalyAlertsEnabled = args[3].(bool)
		m.aCfg.AnomalyMinVolume = args[4].(int32)
		m.aCfg.AnomalyBouncePctThreshold = args[5].(float64)
		m.aCfg.AnomalyDeferralPctThreshold = args[6].(float64)
		m.aCfg.AnomalyAuthFailPerHourThreshold = args[7].(int32)
		c := m.aCfg
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int32)) = c.ID
			*(dest[1].(*int32)) = c.AnalyticsRetentionDays
			*(dest[2].(*int32)) = c.InfraRetentionDays
			*(dest[3].(*int32)) = c.SecurityEventsRetentionDays
			*(dest[4].(*bool)) = c.AnomalyAlertsEnabled
			*(dest[5].(*int32)) = c.AnomalyMinVolume
			*(dest[6].(*float64)) = c.AnomalyBouncePctThreshold
			*(dest[7].(*float64)) = c.AnomalyDeferralPctThreshold
			*(dest[8].(*int32)) = c.AnomalyAuthFailPerHourThreshold
			*(dest[9].(*time.Time)) = c.UpdatedAt
			return nil
		})

	case strings.Contains(sql, "name: GetAnalyticsAlert"):
		id := args[0].(uuid.UUID)
		al, ok := m.alerts[id]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = al.ID
			*(dest[1].(*string)) = al.DedupKey
			*(dest[2].(*pgtype.UUID)) = al.TenantID
			*(dest[3].(*string)) = al.DomainName
			*(dest[4].(*string)) = al.MailboxEmail
			*(dest[5].(*string)) = al.Severity
			*(dest[6].(*string)) = al.Category
			*(dest[7].(*string)) = al.Title
			*(dest[8].(*string)) = al.Summary
			*(dest[9].(*json.RawMessage)) = al.EvidenceJson
			*(dest[10].(*string)) = al.Recommendation
			*(dest[11].(*string)) = al.RecommendedRoute
			*(dest[12].(*string)) = al.Status
			*(dest[13].(*pgtype.UUID)) = al.AcknowledgedBy
			*(dest[14].(*pgtype.Timestamptz)) = al.AcknowledgedAt
			*(dest[15].(*pgtype.Timestamptz)) = al.ResolvedAt
			*(dest[16].(*time.Time)) = al.FirstDetectedAt
			*(dest[17].(*time.Time)) = al.LastSeenAt
			*(dest[18].(*int32)) = al.OccurrenceCount
			return nil
		})

	case strings.Contains(sql, "name: GetAnalyticsReportSchedule"):
		id := args[0].(uuid.UUID)
		rp, ok := m.reports[id]
		if !ok {
			return qaFnRow(func(...any) error { return pgx.ErrNoRows })
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*uuid.UUID)) = rp.ID
			*(dest[1].(*pgtype.UUID)) = rp.TenantID
			*(dest[2].(*pgtype.UUID)) = rp.CreatedBy
			*(dest[3].(*string)) = rp.Name
			*(dest[4].(*string)) = rp.ReportType
			*(dest[5].(*string)) = rp.Cadence
			*(dest[6].(*string)) = rp.Format
			*(dest[7].(*string)) = rp.Timezone
			*(dest[8].(*string)) = rp.DomainFilter
			*(dest[9].(*[]string)) = rp.Recipients
			*(dest[10].(*bool)) = rp.Enabled
			*(dest[11].(*pgtype.Timestamptz)) = rp.LastRunAt
			*(dest[12].(*string)) = rp.LastStatus
			*(dest[13].(*string)) = rp.LastError
			*(dest[14].(*time.Time)) = rp.NextRunAt
			*(dest[15].(*time.Time)) = rp.CreatedAt
			*(dest[16].(*time.Time)) = rp.UpdatedAt
			return nil
		})

	case strings.Contains(sql, "name: GetLedgerByQueueID"):
		q1, q2 := args[0].(string), args[1].(string)
		for _, l := range m.ledger {
			if l.StalwartQueueID == q1 || l.StalwartQueueID == q2 {
				lc := l
				return qaFnRow(scanLedgerFunc(lc))
			}
		}
		return qaFnRow(func(...any) error { return pgx.ErrNoRows })

	case strings.Contains(sql, "name: InsertMailEventIdempotent"):
		src, ext := args[5].(string), args[4].(string)
		key := src + "|" + ext
		if ext != "" && src != "" {
			if _, exists := m.events[key]; exists {
				return qaFnRow(func(dest ...any) error {
					*(dest[0].(*int64)) = 0
					return nil
				})
			}
			m.events[key] = struct{}{}
		}
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = 1
			return nil
		})

	case strings.Contains(sql, "name: UpsertLedgerRecipientTelemetry"):
		lid := args[0].(uuid.UUID)
		email := strings.ToLower(args[1].(string))
		status := args[2].(string)
		mx := args[3].(string)
		ip := args[4].(string)
		code := args[5].(int32)
		enh := args[6].(string)
		diagStr := args[7].(string)
		hint := args[8].(string)
		delta := args[9].(int32)
		minAtt := args[10].(int32)
		lat := args[11].(int32)
		delivLat := args[15].(int32)

		rKey := lid.String() + "|" + email
		cur := m.rcpts[rKey]
		rank := func(s string) int {
			switch s {
			case "spam_complaint":
				return 110
			case "delivered", "bounced", "blocked", "discarded":
				return 100
			case "quarantined":
				return 80
			case "relayed":
				return 50
			case "deferred":
				return 40
			case "delivering":
				return 20
			default:
				return 10
			}
		}
		if cur.LedgerID == uuid.Nil {
			cur = db.MailLedgerRecipient{
				ID:             1,
				LedgerID:       lid,
				RecipientEmail: email,
				Status:         status,
				AttemptCount:   delta,
			}
		} else {
			isPostTerminalNoise := (cur.Status == "delivered" || cur.Status == "bounced" || cur.Status == "blocked" || cur.Status == "discarded" || cur.Status == "spam_complaint") && (status == "queued" || status == "delivering")
			if rank(status) >= rank(cur.Status) {
				cur.Status = status
			}
			if !isPostTerminalNoise {
				cur.AttemptCount += delta
			}
		}
		if cur.AttemptCount < minAtt {
			cur.AttemptCount = minAtt
		}
		if mx != "" {
			cur.MxHost = mx
		}
		if ip != "" {
			cur.RemoteIp = ip
		}
		if code > 0 {
			cur.SmtpCode = code
		}
		if enh != "" {
			cur.EnhancedCode = enh
		}
		if diagStr != "" {
			cur.Diagnostic = diagStr
		}
		if hint != "" {
			cur.PlainHint = hint
		}
		if lat > 0 {
			cur.LatencyMs = lat
		}
		if delivLat > 0 && cur.DeliveryLatencyMs == 0 {
			cur.DeliveryLatencyMs = delivLat
		}
		cur.UpdatedAt = time.Now().UTC()
		m.rcpts[rKey] = cur
		return qaFnRow(func(dest ...any) error {
			*(dest[0].(*int64)) = cur.ID
			*(dest[1].(*uuid.UUID)) = cur.LedgerID
			*(dest[2].(*string)) = cur.RecipientEmail
			*(dest[3].(*string)) = cur.Status
			*(dest[4].(*string)) = cur.MxHost
			*(dest[5].(*string)) = cur.RemoteIp
			*(dest[6].(*int32)) = cur.SmtpCode
			*(dest[7].(*string)) = cur.EnhancedCode
			*(dest[8].(*string)) = cur.Diagnostic
			*(dest[9].(*string)) = cur.PlainHint
			*(dest[10].(*int32)) = cur.AttemptCount
			*(dest[11].(*int32)) = cur.LatencyMs
			*(dest[12].(*pgtype.Timestamptz)) = cur.NextRetryAt
			*(dest[13].(*time.Time)) = cur.UpdatedAt
			*(dest[14].(*string)) = cur.RecipientDomain
			*(dest[15].(*pgtype.Timestamptz)) = cur.FirstAttemptAt
			*(dest[16].(*pgtype.Timestamptz)) = cur.LastAttemptAt
			*(dest[17].(*pgtype.Timestamptz)) = cur.CompletedAt
			*(dest[18].(*int32)) = cur.DeliveryLatencyMs
			return nil
		})

	default:
		return qaFnRow(func(...any) error { return pgx.ErrNoRows })
	}
}

func scanLedgerFunc(l db.MailLedger) func(dest ...any) error {
	return func(dest ...any) error {
		*(dest[0].(*uuid.UUID)) = l.ID
		*(dest[1].(*string)) = l.MessageID
		*(dest[2].(*string)) = l.StalwartQueueID
		*(dest[3].(*pgtype.UUID)) = l.DomainID
		*(dest[4].(*string)) = l.DomainName
		*(dest[5].(*pgtype.UUID)) = l.MailboxID
		*(dest[6].(*string)) = l.MailboxEmail
		*(dest[7].(*string)) = l.Direction
		*(dest[8].(*string)) = l.FromAddr
		*(dest[9].(*[]string)) = l.ToAddrs
		*(dest[10].(*string)) = l.Subject
		*(dest[11].(*string)) = l.SearchText
		*(dest[12].(*string)) = l.RouteUsed
		*(dest[13].(*pgtype.UUID)) = l.RelayProfileID
		*(dest[14].(*float64)) = l.SpamScore
		*(dest[15].(*string)) = l.FinalStatus
		*(dest[16].(*pgtype.UUID)) = l.RuleID
		*(dest[17].(*string)) = l.Reason
		*(dest[18].(*time.Time)) = l.CreatedAt
		*(dest[19].(*time.Time)) = l.UpdatedAt
		*(dest[20].(*pgtype.UUID)) = l.TenantID
		*(dest[21].(*string)) = l.ClientIp
		*(dest[22].(*string)) = l.ClientHelo
		*(dest[23].(*string)) = l.ClientPtr
		*(dest[24].(*string)) = l.SaslLogin
		*(dest[25].(*bool)) = l.TlsUsed
		*(dest[26].(*string)) = l.TlsVersion
		*(dest[27].(*int64)) = l.SizeBytes
		*(dest[28].(*bool)) = l.IsInternal
		*(dest[29].(*string)) = l.SpfResult
		*(dest[30].(*string)) = l.DkimResult
		*(dest[31].(*string)) = l.DmarcResult
		*(dest[32].(*int32)) = l.RecipientCount
		*(dest[33].(*pgtype.Timestamptz)) = l.FirstAttemptAt
		*(dest[34].(*pgtype.Timestamptz)) = l.CompletedAt
		return nil
	}
}

func TestAnalyticsSecurityBoundsExportsAndContracts(t *testing.T) {
	box, err := crypto.NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	tenantA := uuid.New()
	tenantB := uuid.New()
	adminSess := "admin-analytics-sess"
	tenantASess := "tenanta-analytics-sess"
	readonlySess := "readonly-analytics-sess"
	alertB := uuid.New()
	schedB := uuid.New()

	mock := &analyticsMockDB{
		settings: db.SystemSetting{
			ID:                  1,
			PanelHostname:       "analytics.example.net",
			PanelBrandName:      "ManekPanel",
			DefaultDkimSelector: "manekpanel",
		},
		aCfg: db.AnalyticsSetting{
			ID:                            1,
			AnalyticsRetentionDays:        400,
			InfraRetentionDays:            90,
			SecurityEventsRetentionDays:   90,
			AnomalyAlertsEnabled:          true,
			AnomalyMinVolume:              20,
			AnomalyBouncePctThreshold:     5.0,
			AnomalyDeferralPctThreshold:   15.0,
			AnomalyAuthFailPerHourThreshold: 25,
		},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(adminSess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "admin@example.net",
				UserRole: "admin", UserTenantID: pgtype.UUID{Bytes: tenantA, Valid: true},
			},
			crypto.HashSHA256Hex(tenantASess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "user@tenanta.test",
				UserRole: "tenant", UserTenantID: pgtype.UUID{Bytes: tenantA, Valid: true},
			},
			crypto.HashSHA256Hex(readonlySess): {
				ID: uuid.New(), UserID: uuid.New(), UserEmail: "ro@tenanta.test",
				UserRole: "readonly", UserTenantID: pgtype.UUID{Bytes: tenantA, Valid: true},
			},
		},
		domains: map[string]db.Domain{
			"tenanta.test": {ID: uuid.New(), TenantID: tenantA, Name: "tenanta.test", Status: "active"},
			"tenantb.test": {ID: uuid.New(), TenantID: tenantB, Name: "tenantb.test", Status: "active"},
		},
		alerts: map[uuid.UUID]db.AnalyticsAlert{
			alertB: {
				ID: alertB, DedupKey: "bounce_spike:domain:tenantb.test",
				TenantID: pgtype.UUID{Bytes: tenantB, Valid: true},
				DomainName: "tenantb.test", Severity: "warning", Category: "bounce_spike",
				Title: "Tenant B Bounce Spike", Status: "open",
			},
		},
		reports: map[uuid.UUID]db.AnalyticsReportSchedule{
			schedB: {
				ID: schedB, TenantID: pgtype.UUID{Bytes: tenantB, Valid: true},
				Name: "Tenant B Weekly", ReportType: "executive", Cadence: "weekly", Format: "html",
			},
		},
	}

	cfg := config.Load()
	cfg.Hostname = "analytics.example.net"
	srv := newServer(cfg, &db.Store{Q: db.New(mock)}, box, nil, nil, nil)

	doReq := func(method, path, body, sess string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = cfg.Hostname
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		csrf := "csrf-" + sess
		req.Header.Set("Cookie", fmt.Sprintf("panel_session=%s; panel_csrf=%s", sess, csrf))
		if method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Overview accurately separates Confirmed Delivery (7/(7+1) = 87.50% excl. deferred) vs Accepted+Relayed ((7+3)/12 = 83.33%).
	ovRec := doReq(http.MethodGet, "/api/v1/analytics/overview", "", adminSess)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("expected 200 overview, got %d: %s", ovRec.Code, ovRec.Body.String())
	}
	var ovPayload map[string]any
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ovPayload); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	ratesMap := ovPayload["rates"].(map[string]any)
	if pct := ratesMap["confirmed_delivery_pct"].(float64); pct < 87.49 || pct > 87.51 {
		t.Fatalf("expected confirmed_delivery_pct = 87.50 (7/(7+1) excl. active deferrals), got %v", pct)
	}
	if accPct := ratesMap["accepted_or_relayed_pct"].(float64); accPct < 83.3 || accPct > 83.4 {
		t.Fatalf("expected accepted_or_relayed_pct ~83.33, got %v", accPct)
	}

	// 2. Cross-tenant isolation enforcement across overview, domain filter, alerts, reports, and infra.
	for _, tc := range []struct {
		method string
		path   string
		body   string
		sess   string
		want   int
	}{
		{http.MethodGet, "/api/v1/analytics/overview?tenant_id=" + tenantB.String(), "", tenantASess, http.StatusForbidden},
		{http.MethodGet, "/api/v1/analytics/overview?domain=tenantb.test", "", tenantASess, http.StatusForbidden},
		{http.MethodGet, "/api/v1/analytics/export?domain=tenantb.test&format=csv", "", tenantASess, http.StatusForbidden},
		{http.MethodGet, "/api/v1/analytics/infrastructure", "", tenantASess, http.StatusForbidden},
		{http.MethodPut, "/api/v1/analytics/settings", `{"analytics_retention_days":0,"infra_retention_days":0,"security_events_retention_days":0,"anomaly_alerts_enabled":true,"anomaly_min_volume":20,"anomaly_bounce_pct_threshold":5,"anomaly_deferral_pct_threshold":15,"anomaly_auth_fail_per_hour_threshold":25}`, tenantASess, http.StatusForbidden},
		{http.MethodPost, "/api/v1/analytics/alerts/" + alertB.String() + "/acknowledge", `{}`, tenantASess, http.StatusForbidden},
		{http.MethodDelete, "/api/v1/analytics/reports/" + schedB.String(), "", tenantASess, http.StatusForbidden},
		{http.MethodPost, "/api/v1/analytics/reports", `{"name":"ro","report_type":"executive","cadence":"weekly","format":"csv","timezone":"UTC","domain_filter":"tenanta.test","recipients":["a@b.c"],"enabled":true}`, readonlySess, http.StatusForbidden},
		{http.MethodGet, "/api/v1/analytics/overview?domain=tenanta.test", "", tenantASess, http.StatusOK},
		{http.MethodGet, "/api/v1/analytics/overview?domain=tenanta.test", "", readonlySess, http.StatusOK},
	} {
		rec := doReq(tc.method, tc.path, tc.body, tc.sess)
		if rec.Code != tc.want {
			t.Fatalf("%s %s (sess=%s): expected %d, got %d: %s", tc.method, tc.path, tc.sess, tc.want, rec.Code, rec.Body.String())
		}
	}

	// 3. Date range / direction / timezone bounds checking -> 400 Bad Request.
	for _, bad := range []string{
		"/api/v1/analytics/overview?from=2024-01-01T00:00:00Z&to=2026-12-28T00:00:00Z",
		"/api/v1/analytics/overview?from=2026-12-28T00:00:00Z&to=2026-12-27T00:00:00Z",
		"/api/v1/analytics/overview?tz=Invalid/Zone",
		"/api/v1/analytics/overview?direction=bogus",
		"/api/v1/analytics/export?format=xlsx",
	} {
		rec := doReq(http.MethodGet, bad, "", adminSess)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request on %s, got %d: %s", bad, rec.Code, rec.Body.String())
		}
	}

	// 4. Privacy masking: global admin sees raw IP, tenant sees masked /24 IP.
	secAdmin := doReq(http.MethodGet, "/api/v1/analytics/security", "", adminSess)
	if !strings.Contains(secAdmin.Body.String(), `"remote_ip":"203.0.113.44"`) {
		t.Fatalf("expected unmasked IP for admin, got: %s", secAdmin.Body.String())
	}
	secTenant := doReq(http.MethodGet, "/api/v1/analytics/security?domain=tenanta.test", "", tenantASess)
	if !strings.Contains(secTenant.Body.String(), `"remote_ip":"203.0.113.0/24"`) {
		t.Fatalf("expected masked /24 IP for tenant, got: %s", secTenant.Body.String())
	}

	// 5. Analytics settings validation & CSV/HTML export security headers.
	badSet := doReq(http.MethodPut, "/api/v1/analytics/settings", `{"analytics_retention_days":180,"infra_retention_days":90,"security_events_retention_days":90,"anomaly_alerts_enabled":true,"anomaly_min_volume":20,"anomaly_bounce_pct_threshold":5,"anomaly_deferral_pct_threshold":15,"anomaly_auth_fail_per_hour_threshold":25}`, adminSess)
	if badSet.Code != http.StatusBadRequest {
		t.Fatalf("expected analytics_retention_days=180 (<365, violating 12m floor) to fail validation, got %d", badSet.Code)
	}
	zeroSet := doReq(http.MethodPut, "/api/v1/analytics/settings", `{"analytics_retention_days":0,"infra_retention_days":0,"security_events_retention_days":0,"anomaly_alerts_enabled":true,"anomaly_min_volume":20,"anomaly_bounce_pct_threshold":5,"anomaly_deferral_pct_threshold":15,"anomaly_auth_fail_per_hour_threshold":25}`, adminSess)
	if zeroSet.Code != http.StatusOK {
		t.Fatalf("expected analytics_retention_days=0 (unlimited) to succeed, got %d: %s", zeroSet.Code, zeroSet.Body.String())
	}

	expCSV := doReq(http.MethodGet, "/api/v1/analytics/export?format=csv", "", adminSess)
	if expCSV.Code != http.StatusOK || !strings.Contains(expCSV.Header().Get("Content-Disposition"), ".csv") || expCSV.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected CSV export headers/code: %d %v", expCSV.Code, expCSV.Header())
	}
	expHTML := doReq(http.MethodGet, "/api/v1/analytics/export?format=html", "", adminSess)
	if expHTML.Code != http.StatusOK || !strings.Contains(expHTML.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("expected HTML export with strict CSP, got %d %q", expHTML.Code, expHTML.Header().Get("Content-Security-Policy"))
	}
}

func TestTelemetryIdempotencyOutOfOrderAndRetries(t *testing.T) {
	lid := uuid.New()
	mock := &analyticsMockDB{
		events: map[string]struct{}{},
		rcpts:  map[string]db.MailLedgerRecipient{},
		ledger: map[uuid.UUID]db.MailLedger{
			lid: {
				ID:              lid,
				StalwartQueueID: "q-retry-1",
				DomainName:      "acme.test",
				Direction:       "outbound",
				FromAddr:        "sales@acme.test",
				ToAddrs:         []string{"buyer@gmail.com"},
				RouteUsed:       "direct",
				FinalStatus:     "accepted",
				CreatedAt:       time.Now().UTC().Add(-15 * time.Second),
			},
		},
	}
	cfg := config.Load()
	srv := newServer(cfg, &db.Store{Q: db.New(mock)}, nil, nil, nil, nil)
	ctx := context.Background()

	// 1. Out-of-order / normal retry sequence + duplicate replay
	steps := []telemetry.RawEvent{
		{ID: "ev-1", Type: "delivery.attempt-start", CreatedAt: time.Now().UTC().Add(-12 * time.Second).Format(time.RFC3339), QueueIDHex: "q-retry-1", To: []string{"buyer@gmail.com"}},
		// Duplicate ev-1 replay MUST be ignored (attempt_count stays 1!)
		{ID: "ev-1", Type: "delivery.attempt-start", CreatedAt: time.Now().UTC().Add(-12 * time.Second).Format(time.RFC3339), QueueIDHex: "q-retry-1", To: []string{"buyer@gmail.com"}},
		// MX lookup populates mx_host
		{ID: "ev-2", Type: "delivery.mx-lookup", QueueIDHex: "q-retry-1", Hostname: "gmail-smtp-in.l.google.com", To: []string{"buyer@gmail.com"}},
		// Temporary deferral (attempt stays 1)
		{ID: "ev-3", Type: "delivery.connect-error", QueueIDHex: "q-retry-1", IPs: []string{"142.250.10.26"}, Code: 421, EnhancedCode: "4.2.1", Details: "421 4.2.1 Try again later", To: []string{"buyer@gmail.com"}},
		// Second retry attempt -> attempt_count = 2
		{ID: "ev-4", Type: "delivery.attempt-start", QueueIDHex: "q-retry-1", To: []string{"buyer@gmail.com"}},
		// Delivery succeeds!
		{ID: "ev-5", Type: "delivery.delivered", CreatedAt: time.Now().UTC().Format(time.RFC3339), QueueIDHex: "q-retry-1", Code: 250, ElapsedMs: 410, To: []string{"buyer@gmail.com"}},
		// Late out-of-order attempt-start MUST NOT downgrade delivered -> delivering, and duplicate ev-5 is ignored!
		{ID: "ev-6", Type: "delivery.attempt-start", CreatedAt: time.Now().UTC().Add(-10 * time.Second).Format(time.RFC3339), QueueIDHex: "q-retry-1", To: []string{"buyer@gmail.com"}},
		{ID: "ev-5", Type: "delivery.delivered", QueueIDHex: "q-retry-1", Code: 250, To: []string{"buyer@gmail.com"}},
	}

	for _, ev := range steps {
		srv.ingestStalwartTelemetryEnhanced(ctx, ev)
	}

	rcpt := mock.rcpts[lid.String()+"|buyer@gmail.com"]
	if rcpt.Status != "delivered" {
		t.Fatalf("expected final status 'delivered' unaffected by out-of-order event, got %q", rcpt.Status)
	}
	if rcpt.AttemptCount != 2 {
		// ev-1 (1), duplicate ev-1 skipped (1), ev-4 (2), ev-5 delivered (2), late out-of-order ev-6 ignored after terminal (2)
		t.Fatalf("expected AttemptCount=2 (dedup skipped duplicate ev-1 & terminal guard ignored late ev-6), got %d", rcpt.AttemptCount)
	}
	if rcpt.MxHost != "gmail-smtp-in.l.google.com" || rcpt.RemoteIp != "142.250.10.26" {
		t.Fatalf("expected mx_host & remote_ip preserved cleanly, got mx=%q ip=%q", rcpt.MxHost, rcpt.RemoteIp)
	}
	if rcpt.DeliveryLatencyMs <= 0 {
		t.Fatalf("expected delivery_latency_ms populated from queue creation -> terminal delivery, got %d", rcpt.DeliveryLatencyMs)
	}

	// 2. Security events never pollute mail_ledger and dedup cleanly (authentic nested Stalwart format)
	secBatch := `{"events":[{"id":"sec-99","type":"auth.failed","data":{"remoteIp":"198.51.100.77","accountName":"ceo@acme.test","listenerId":"imap"}}]}`
	if n := srv.ingestSecurityTelemetryBatch(ctx, []byte(secBatch)); n != 1 {
		t.Fatalf("expected 1 security event ingested, got %d", n)
	}
	if n := srv.ingestSecurityTelemetryBatch(ctx, []byte(secBatch)); n != 0 {
		t.Fatalf("expected duplicate security event to be deduped to 0, got %d", n)
	}
	if isNonMailSecurityEventType("auth.failed") != true {
		t.Fatalf("expected auth.failed to classify as non-mail security event")
	}
	if srv.ingestStalwartTelemetryEnhanced(ctx, telemetry.RawEvent{Type: "auth.failed", QueueIDHex: "q-retry-1"}) {
		t.Fatalf("expected auth.failed to skip mail_ledger delivery pipeline")
	}

	// 3. Relay handoff must mark recipient 'relayed' (NOT 'delivered') until relay webhook confirms final delivery.
	relayLid := uuid.New()
	mock.ledger[relayLid] = db.MailLedger{
		ID:              relayLid,
		StalwartQueueID: "q-relay-1",
		DomainName:      "acme.test",
		Direction:       "outbound",
		FromAddr:        "billing@acme.test",
		ToAddrs:         []string{"client@partner.com"},
		RouteUsed:       "relay:brevo",
		FinalStatus:     "accepted",
		CreatedAt:       time.Now().UTC().Add(-10 * time.Second),
	}
	srv.ingestStalwartTelemetryEnhanced(ctx, telemetry.RawEvent{
		ID: "ev-rel-1", Type: "delivery.delivered", QueueIDHex: "q-relay-1",
		Code: 250, To: []string{"client@partner.com"},
	})
	relayRcpt := mock.rcpts[relayLid.String()+"|client@partner.com"]
	if relayRcpt.Status != "relayed" {
		t.Fatalf("relay delivery handoff MUST record status 'relayed' (not 'delivered'), got %q", relayRcpt.Status)
	}
}

type analyticsSliceRows struct {
	qaEmptyRows
	rows [][]any
	idx  int
}

func (r *analyticsSliceRows) Values() ([]any, error) { return r.rows[r.idx-1], nil }
func (r *analyticsSliceRows) Next() bool {
	if r.idx < len(r.rows) {
		r.idx++
		return true
	}
	return false
}
func (r *analyticsSliceRows) Scan(dest ...any) error {
	row := r.rows[r.idx-1]
	for i := range dest {
		if i >= len(row) {
			break
		}
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *int32:
			*d = row[i].(int32)
		case *int64:
			*d = row[i].(int64)
		case *uuid.UUID:
			*d = row[i].(uuid.UUID)
		case *time.Time:
			*d = row[i].(time.Time)
		case *pgtype.UUID:
			*d = row[i].(pgtype.UUID)
		case *pgtype.Timestamptz:
			*d = row[i].(pgtype.Timestamptz)
		}
	}
	return nil
}

func TestMigration0008AnalyticsSchemaPresent(t *testing.T) {
	path := filepath.Join("..", "..", "internal", "db", "migrations", "0008_advanced_mail_analytics.sql")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read migration 0008: %v", err)
	}
	sqlText := string(raw)
	for _, needle := range []string{
		"CREATE TABLE IF NOT EXISTS mail_hourly_rollups",
		"CREATE TABLE IF NOT EXISTS mail_daily_mailbox_rollups",
		"CREATE TABLE IF NOT EXISTS mail_daily_provider_rollups",
		"CREATE TABLE IF NOT EXISTS mail_daily_smtp_error_rollups",
		"CREATE TABLE IF NOT EXISTS mail_security_events",
		"CREATE TABLE IF NOT EXISTS mail_security_daily_rollups",
		"CREATE TABLE IF NOT EXISTS server_metrics_samples",
		"CREATE TABLE IF NOT EXISTS analytics_alerts",
		"CREATE TABLE IF NOT EXISTS analytics_report_schedules",
		"CREATE TABLE IF NOT EXISTS analytics_settings",
		"idx_mail_events_source_ext_id",
		"idx_analytics_alerts_active_dedup",
		"trg_analytics_dirty_ledger",
		"trg_analytics_dirty_rcpt",
		"trg_mail_ledger_rcpt_domain",
	} {
		if !strings.Contains(sqlText, needle) {
			t.Fatalf("migration 0008 missing expected artifact %q", needle)
		}
	}
}

func TestSyncTelemetryAndOutboundIPSurvivesSlowReload(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	var sawSigKey bool
	var reloadDur time.Duration

	swSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req stalwart.JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode jmap: %v", err)
			}
			var methodNames []string
			for _, mc := range req.MethodCalls {
				if len(mc) > 0 {
					if m, ok := mc[0].(string); ok {
						methodNames = append(methodNames, m)
					}
				}
			}
			mu.Lock()
			calls = append(calls, methodNames...)
			mu.Unlock()

			var resps [][]any
			for _, mc := range req.MethodCalls {
				mName := mc[0].(string)
				tag := "0"
				if len(mc) > 2 {
					tag = fmt.Sprint(mc[2])
				}
				switch mName {
				case "x:WebHook/get":
					resps = append(resps, []any{"x:WebHook/get", map[string]any{"accountId": "d333333", "list": []any{}}, tag})
				case "x:WebHook/set":
					args := mc[1].(map[string]any)
					if createMap, ok := args["create"].(map[string]any); ok {
						if wh, ok := createMap["panel_telemetry"].(map[string]any); ok {
							if _, hasSig := wh["signatureKey"]; hasSig {
								mu.Lock()
								sawSigKey = true
								mu.Unlock()
							}
						}
					}
					resps = append(resps, []any{"x:WebHook/set", map[string]any{"accountId": "d333333", "created": map[string]any{"panel_telemetry": map[string]any{"id": "wh1"}}}, tag})
				case "x:Action/set":
					mu.Lock()
					isFirstReload := reloadDur == 0
					mu.Unlock()
					if isFirstReload {
						t0 := time.Now()
						select {
						case <-r.Context().Done():
							t.Errorf("ReloadSettings request aborted prematurely at %v: %v", time.Since(t0), r.Context().Err())
							http.Error(w, "client canceled", http.StatusRequestTimeout)
							return
						case <-time.After(10300 * time.Millisecond):
						}
						mu.Lock()
						reloadDur = time.Since(t0)
						mu.Unlock()
					}
					resps = append(resps, []any{"x:Action/set", map[string]any{"accountId": "d333333", "created": map[string]any{"reload": map[string]any{"id": "r1"}}}, tag})
				case "x:Domain/get":
					resps = append(resps, []any{"x:Domain/get", map[string]any{"accountId": "d333333", "list": []any{map[string]any{"id": "dom1", "name": "panel.slow.test"}}}, tag})
				case "x:DkimSignature/get":
					resps = append(resps, []any{"x:DkimSignature/get", map[string]any{"accountId": "d333333", "list": []any{map[string]any{"id": "dk1", "domainId": "dom1", "selector": "manekpanel", "publicKey": "v=DKIM1; p=ABC"}}}, tag})
				case "x:DsnReportSettings/get":
					resps = append(resps, []any{"x:DsnReportSettings/get", map[string]any{"accountId": "d333333", "list": []any{map[string]any{"id": "singleton", "fromAddress": map[string]any{"else": "'mailer-daemon@' + system('report_domain')"}}}}, tag})
				case "x:SystemSettings/set":
					resps = append(resps, []any{"x:SystemSettings/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, tag})
				case "x:ReportSettings/set":
					resps = append(resps, []any{"x:ReportSettings/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, tag})
				case "x:MtaRoute/get":
					resps = append(resps, []any{"x:MtaRoute/get", map[string]any{"accountId": "d333333", "list": []any{map[string]any{"id": "mx1", "name": "mx", "@type": "Mx", "ipLookupStrategy": "v4ThenV6"}}}, tag})
				case "x:MtaRoute/set":
					resps = append(resps, []any{"x:MtaRoute/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"mx1": nil}}, tag})
				default:
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []any{}}, tag})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer swSrv.Close()

	cfg := config.Load()
	cfg.Hostname = "panel.slow.test"
	cfg.ListenAddr = "127.0.0.1:8080"
	cfg.HookBearerSecret = "slow-reload-hook-secret"

	mock := &analyticsMockDB{
		settings: db.SystemSetting{ID: 1, PanelHostname: "panel.slow.test", OutboundIpMode: "ipv4_only"},
	}
	swClient := stalwart.NewClient(swSrv.URL, "admin:secret", "", "")
	srv := newServer(cfg, &db.Store{Q: db.New(mock)}, nil, nil, swClient, nil)

	start := time.Now()
	srv.syncTelemetryAndOutboundIP(context.Background())
	totalElapsed := time.Since(start)

	if !sawSigKey {
		t.Fatalf("expected syncTelemetryAndOutboundIP to register signed telemetry webhook")
	}
	if reloadDur < 10*time.Second {
		t.Fatalf("expected ReloadSettings test delay > 10s, got %v", reloadDur)
	}
	joined := strings.Join(calls, ",")
	if !strings.Contains(joined, "x:WebHook/set") || !strings.Contains(joined, "x:Action/set") ||
		!strings.Contains(joined, "x:SystemSettings/set") || !strings.Contains(joined, "x:MtaRoute/get") {
		t.Fatalf("expected subsequent sync steps after slow ReloadSettings (%v) to succeed without expired context; calls=%v", totalElapsed, calls)
	}
}

func TestAnalyticsSecurityAndInfraRollupQueries(t *testing.T) {
	now := time.Now().UTC()
	ownerID := uuid.New()
	ownerTok := "sec-infra-owner-tok"

	mock := &analyticsMockDB{
		aCfg: db.AnalyticsSetting{
			ID:                          1,
			AnalyticsRetentionDays:      400,
			InfraRetentionDays:          90,
			SecurityEventsRetentionDays: 90,
			AnomalyAlertsEnabled:        true,
		},
		secRollup: &[6]int64{12, 95, 9, 4, 250, 3},
		infraLatest: &db.ServerMetricsSample{
			ID:             77,
			SampledAt:      now,
			CpuPercent:     14.5,
			Load1m:         0.42,
			Load5m:         0.38,
			MemUsedMb:      2048,
			MemTotalMb:     8192,
			DiskUsedGb:     24.0,
			DiskTotalGb:    120.0,
			NetRxBps:       1024,
			NetTxBps:       2048,
			MailQueueDepth: 3,
			ServicesStatus: []byte(`{"stalwart":"active"}`),
		},
		infraHourly: []db.ListServerMetricsHourlySeriesRow{
			{SampledAt: now.Add(-48 * time.Hour), CpuPercent: 10.0, Load1m: 0.2, Load5m: 0.15, MemUsedMb: 2000, MemTotalMb: 8192},
			{SampledAt: now.Add(-1 * time.Hour), CpuPercent: 14.5, Load1m: 0.42, Load5m: 0.38, MemUsedMb: 2048, MemTotalMb: 8192},
		},
		infraDaily: []db.ServerMetricsDailyRollup{
			{
				BucketDate:    pgtype.Date{Time: now.AddDate(0, 0, -20), Valid: true},
				SampleCount:   1440,
				CpuAvg:        11.2,
				Load1mAvg:     0.31,
				Load1mMax:     2.95,
				MemUsedPctAvg: 25.0,
				DiskUsedGbMax: 23.0,
				UpdatedAt:     now,
			},
		},
		sessions: map[string]db.GetSessionByTokenHashRow{
			crypto.HashSHA256Hex(ownerTok): {
				ID: uuid.New(), UserID: ownerID, TokenHash: crypto.HashSHA256Hex(ownerTok),
				ExpiresAt: now.Add(time.Hour), UserEmail: "owner@example.com", UserRole: "owner",
			},
		},
	}

	cfg := config.Load()
	srv := newServer(cfg, &db.Store{Q: db.New(mock)}, nil, nil, nil, nil)

	// 1. Security 30d window should surface rollup bans/tls counts even when rollup auth_failed <= liveSum auth_failed (38).
	secReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics/security?from=%s&to=%s",
		now.AddDate(0, 0, -30).Format(time.RFC3339), now.Format(time.RFC3339)), nil)
	secReq.AddCookie(&http.Cookie{Name: "panel_session", Value: ownerTok})
	secW := httptest.NewRecorder()
	srv.handler().ServeHTTP(secW, secReq)
	if secW.Code != http.StatusOK {
		t.Fatalf("security endpoint status=%d body=%s", secW.Code, secW.Body.String())
	}
	var secBody struct {
		Summary struct {
			AuthFailed   int64 `json:"auth_failed"`
			AuthBans     int64 `json:"auth_bans"`
			Fail2banBans int64 `json:"fail2ban_bans"`
			SmtpTlsErrs  int64 `json:"smtp_tls_errors"`
			UsingRollups bool  `json:"using_rollups"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(secW.Body.Bytes(), &secBody); err != nil {
		t.Fatal(err)
	}
	if secBody.Summary.AuthFailed != 38 || secBody.Summary.AuthBans != 9 || secBody.Summary.Fail2banBans != 4 || secBody.Summary.SmtpTlsErrs != 3 || !secBody.Summary.UsingRollups {
		t.Fatalf("unexpected merged security summary: %+v", secBody.Summary)
	}

	// 2. Infrastructure 7d window uses hourly_samples and returns true latest sample.
	infReq7 := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics/infrastructure?from=%s&to=%s",
		now.AddDate(0, 0, -7).Format(time.RFC3339), now.Format(time.RFC3339)), nil)
	infReq7.AddCookie(&http.Cookie{Name: "panel_session", Value: ownerTok})
	infW7 := httptest.NewRecorder()
	srv.handler().ServeHTTP(infW7, infReq7)
	if infW7.Code != http.StatusOK {
		t.Fatalf("infra 7d status=%d body=%s", infW7.Code, infW7.Body.String())
	}
	var inf7 struct {
		Resolution string `json:"resolution"`
		Points     []any  `json:"points"`
		Latest     struct {
			Load5m float64 `json:"load_5m"`
		} `json:"latest"`
	}
	_ = json.Unmarshal(infW7.Body.Bytes(), &inf7)
	if inf7.Resolution != "hourly_samples" || len(inf7.Points) != 2 || inf7.Latest.Load5m != 0.38 {
		t.Fatalf("unexpected 7d infra response: %+v", inf7)
	}

	// 3. Infrastructure 30d window uses daily_rollups without falsely assigning load_1m_max into load_5m.
	infReq30 := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics/infrastructure?from=%s&to=%s",
		now.AddDate(0, 0, -30).Format(time.RFC3339), now.Format(time.RFC3339)), nil)
	infReq30.AddCookie(&http.Cookie{Name: "panel_session", Value: ownerTok})
	infW30 := httptest.NewRecorder()
	srv.handler().ServeHTTP(infW30, infReq30)
	if infW30.Code != http.StatusOK {
		t.Fatalf("infra 30d status=%d body=%s", infW30.Code, infW30.Body.String())
	}
	var inf30 struct {
		Resolution string `json:"resolution"`
		Points     []struct {
			Load1m float64 `json:"load_1m"`
			Load5m float64 `json:"load_5m"`
		} `json:"points"`
		Latest struct {
			Load5m float64 `json:"load_5m"`
		} `json:"latest"`
	}
	_ = json.Unmarshal(infW30.Body.Bytes(), &inf30)
	if inf30.Resolution != "daily_rollups" || len(inf30.Points) != 1 || inf30.Points[0].Load5m != 0 || inf30.Latest.Load5m != 0.38 {
		t.Fatalf("unexpected 30d infra response: %+v", inf30)
	}
}
