package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
)

// DefaultTenantID identifies the built-in default workspace created on V2 migration.
var DefaultTenantID = uuid.MustParse("00000000-0000-0000-0000-000000000001")

// Store combines pgxpool, sqlc Queries, and the privileged agent client.
type Store struct {
	Pool  *pgxpool.Pool
	Q     *Queries
	Agent *rpc.Client
	QDir  string
}

func Open(ctx context.Context, dsn string, agent *rpc.Client, quarantineDir string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{
		Pool:  pool,
		Q:     New(pool),
		Agent: agent,
		QDir:  quarantineDir,
	}, nil
}

func (s *Store) Close() {
	if s.Pool != nil {
		s.Pool.Close()
	}
}

// EscapeLike escapes SQL LIKE/ILIKE wildcard characters ('\', '%', '_') when used with ESCAPE '\'.
func EscapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func ToPgUUID(u *uuid.UUID) pgtype.UUID {
	if u == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *u, Valid: true}
}

func FromPgUUID(p pgtype.UUID) *uuid.UUID {
	if !p.Valid {
		return nil
	}
	u := uuid.UUID(p.Bytes)
	return &u
}

// LookupMailboxRules satisfies hooks.Store for real-time MTA Hook evaluation.
func (s *Store) LookupMailboxRules(ctx context.Context, email string, dir rules.Direction) (uuid.UUID, string, *uuid.UUID, []rules.Rule, bool, error) {
	if email == "" {
		return uuid.Nil, "direct", nil, nil, false, nil
	}
	mb, err := s.Q.GetMailboxByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, "direct", nil, nil, false, nil
		}
		return uuid.Nil, "", nil, nil, false, err
	}

	routeUsed := mb.OutboundMode
	relayPtr := FromPgUUID(mb.RelayProfileID)
	if mb.OutboundMode == "relay" && relayPtr != nil {
		if rp, rErr := s.Q.GetRelayProfile(ctx, *relayPtr); rErr == nil {
			routeUsed = fmt.Sprintf("%s:%s", rp.Provider, rp.Name)
		}
	} else if mb.OutboundMode == "direct" {
		// If a default dev smarthost is active (e.g. while Port 25 is blocked), reflect that in route telemetry.
		if smarthost, sErr := s.Q.GetDefaultSmarthost(ctx); sErr == nil {
			routeUsed = fmt.Sprintf("smarthost:%s", smarthost.Name)
			relayPtr = &smarthost.ID
		}
	}

	dbRules, err := s.Q.ListActiveRulesForEvaluation(ctx, ListActiveRulesForEvaluationParams{
		MailboxID: ToPgUUID(&mb.ID),
		Direction: string(dir),
	})
	if err != nil {
		return mb.ID, routeUsed, relayPtr, nil, true, err
	}

	out := make([]rules.Rule, 0, len(dbRules))
	for _, r := range dbRules {
		var conds []rules.Condition
		var acts []rules.Action
		_ = json.Unmarshal(r.ConditionsJson, &conds)
		_ = json.Unmarshal(r.ActionsJson, &acts)
		out = append(out, rules.Rule{
			ID:         r.ID.String(),
			MailboxID:  mb.ID.String(),
			PolicyName: "Account Rule",
			Direction:  rules.Direction(r.Direction),
			Name:       r.Name,
			Priority:   int(r.Priority),
			MatchMode:  r.MatchMode,
			Conditions: conds,
			Actions:    acts,
			IsActive:   r.IsActive,
		})
	}

	policyRules, err := s.Q.ListActivePolicyRulesForMailbox(ctx, ListActivePolicyRulesForMailboxParams{
		MailboxID: mb.ID,
		Direction: string(dir),
	})
	if err == nil {
		for _, r := range policyRules {
			var conds []rules.Condition
			var acts []rules.Action
			_ = json.Unmarshal(r.ConditionsJson, &conds)
			_ = json.Unmarshal(r.ActionsJson, &acts)
			pid := ""
			if p := FromPgUUID(r.PolicyID); p != nil {
				pid = p.String()
			}
			out = append(out, rules.Rule{
				ID:         r.ID.String(),
				PolicyID:   pid,
				PolicyName: r.PolicyName,
				Direction:  rules.Direction(r.Direction),
				Name:       r.Name,
				Priority:   int(r.Priority),
				MatchMode:  r.MatchMode,
				Conditions: conds,
				Actions:    acts,
				IsActive:   r.IsActive,
			})
		}
	}
	return mb.ID, routeUsed, relayPtr, out, true, nil
}

// RecordHookOutcome persists a mail_ledger row + corresponding mail_events audit row.
func (s *Store) RecordHookOutcome(ctx context.Context, rec hooks.LedgerOutcome) (uuid.UUID, error) {
	domID, domName, mbEmail := s.resolveOutcomeMeta(ctx, rec.MailboxID, rec.Direction, rec.FromAddr, rec.ToAddrs)
	toAddrs := rec.ToAddrs
	if toAddrs == nil {
		toAddrs = []string{}
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback(ctx)
	q := s.Q.WithTx(tx)

	entry, err := q.CreateLedgerEntry(ctx, CreateLedgerEntryParams{
		MessageID:       rec.MessageID,
		StalwartQueueID: rec.SessionID,
		MailboxID:       ToPgUUID(rec.MailboxID),
		MailboxEmail:    strings.ToLower(strings.TrimSpace(mbEmail)),
		DomainID:        ToPgUUID(domID),
		DomainName:      strings.ToLower(strings.TrimSpace(domName)),
		Direction:       string(rec.Direction),
		FromAddr:        rec.FromAddr,
		ToAddrs:         toAddrs,
		Subject:         rec.Subject,
		RouteUsed:       rec.RouteUsed,
		RelayProfileID:  ToPgUUID(rec.RelayProfileID),
		SpamScore:       rec.SpamScore,
		FinalStatus:     rec.FinalStatus,
		RuleID:          ToPgUUID(rec.RuleID),
		Reason:          rec.Reason,
	})
	if err != nil {
		return uuid.Nil, err
	}

	detailBytes, _ := json.Marshal(rec.Detail)
	if len(detailBytes) == 0 || string(detailBytes) == "null" {
		detailBytes = []byte("{}")
	}
	if _, err := q.InsertMailEvent(ctx, InsertMailEventParams{
		LedgerID:   entry.ID,
		Stage:      rec.Stage,
		Status:     rec.FinalStatus,
		DetailJson: detailBytes,
	}); err != nil {
		return uuid.Nil, err
	}

	rcptInitStatus := "queued"
	initDiag := ""
	switch rec.FinalStatus {
	case "blocked", "quarantined", "discarded", "bounced", "delivered":
		rcptInitStatus = rec.FinalStatus
		initDiag = rec.Reason
	}
	seenRcpt := make(map[string]struct{}, len(toAddrs))
	for _, r := range toAddrs {
		addr := strings.ToLower(strings.TrimSpace(r))
		if addr == "" {
			continue
		}
		if _, dup := seenRcpt[addr]; dup {
			continue
		}
		seenRcpt[addr] = struct{}{}
		_, _ = q.UpsertLedgerRecipient(ctx, UpsertLedgerRecipientParams{
			LedgerID:     entry.ID,
			Lower:        addr,
			Status:       rcptInitStatus,
			MxHost:       "",
			RemoteIp:     "",
			SmtpCode:     0,
			EnhancedCode: "",
			Diagnostic:   initDiag,
			PlainHint:    "",
			AttemptCount: 0,
			LatencyMs:    0,
		})
	}

	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	return entry.ID, nil
}

// SaveQuarantine stores the raw .eml safely via manekpanel-agent RPC and records normalized quarantine_items.
func (s *Store) SaveQuarantine(ctx context.Context, item hooks.QuarantineInput) error {
	if s.Agent != nil {
		if err := s.Agent.WriteQuarantineBlob(ctx, item.RawEMLName, item.RawEML); err != nil {
			// Fallback to local dir only if configured in non-privileged dev mode.
			if s.QDir == "" {
				return err
			}
			if mkErr := os.MkdirAll(s.QDir, 0o750); mkErr != nil {
				return err
			}
			if wErr := os.WriteFile(filepath.Join(s.QDir, filepath.Base(item.RawEMLName)), item.RawEML, 0o640); wErr != nil {
				return err
			}
		}
	} else if s.QDir != "" {
		if err := os.MkdirAll(s.QDir, 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(s.QDir, filepath.Base(item.RawEMLName)), item.RawEML, 0o640); err != nil {
			return err
		}
	}

	_, err := s.Q.CreateQuarantineItem(ctx, CreateQuarantineItemParams{
		LedgerID:   item.LedgerID,
		RawEmlPath: item.RawEMLName,
		SizeBytes:  int64(len(item.RawEML)),
	})
	return err
}

func (s *Store) resolveOutcomeMeta(ctx context.Context, mailboxID *uuid.UUID, dir rules.Direction, from string, to []string) (*uuid.UUID, string, string) {
	mbEmail := ""
	if mailboxID != nil && *mailboxID != uuid.Nil {
		if mb, err := s.Q.GetMailbox(ctx, *mailboxID); err == nil {
			mbEmail = mb.Email
			if dom, dErr := s.Q.GetDomain(ctx, mb.DomainID); dErr == nil {
				id := dom.ID
				return &id, dom.Name, mbEmail
			}
		}
	}
	extractDom := func(addr string) string {
		addr = strings.ToLower(strings.TrimSpace(addr))
		if at := strings.LastIndex(addr, "@"); at > 0 && at+1 < len(addr) {
			return addr[at+1:]
		}
		return ""
	}
	var candidates []string
	if dir == rules.DirectionOutbound {
		candidates = append(candidates, extractDom(from))
		for _, r := range to {
			candidates = append(candidates, extractDom(r))
		}
	} else {
		for _, r := range to {
			candidates = append(candidates, extractDom(r))
		}
		candidates = append(candidates, extractDom(from))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if dom, err := s.Q.GetDomainByName(ctx, c); err == nil {
			id := dom.ID
			return &id, dom.Name, mbEmail
		}
	}
	for _, c := range candidates {
		if c != "" {
			return nil, c, mbEmail
		}
	}
	return nil, "", mbEmail
}

// LookupMailboxRuntime resolves suspension state, hourly limit, typed autoresponder config, and alias forwarders.
func (s *Store) LookupMailboxRuntime(ctx context.Context, email string, rcpts []string, dir rules.Direction) (hooks.MailboxRuntime, error) {
	rt := hooks.MailboxRuntime{IsActive: true, MaxSendsPerHour: 100}
	if email != "" {
		if mb, err := s.Q.GetMailboxByEmail(ctx, email); err == nil {
			domainActive := !mb.DomainDeletedAt.Valid && (mb.DomainStatus == "" || mb.DomainStatus == "active") && mb.MailEnabled
			rt.IsActive = mb.IsActive && domainActive
			rt.MaxSendsPerHour = int(mb.MaxSendsPerHour)
			rt.Autoresponder = hooks.AutoresponderConfig{
				Enabled: mb.AutoresponderEnabled,
				Subject: mb.AutoresponderSubject,
				Body:    mb.AutoresponderBody,
			}
		}
	}
	if dir == rules.DirectionInbound && len(rcpts) > 0 {
		seenDom := map[string]bool{}
		seenFwd := map[string]bool{}
		for _, r := range rcpts {
			rLow := strings.ToLower(strings.TrimSpace(r))
			if at := strings.LastIndex(rLow, "@"); at > 0 && at+1 < len(rLow) {
				dName := rLow[at+1:]
				if !seenDom[dName] {
					seenDom[dName] = true
					if dom, dErr := s.Q.GetDomainByName(ctx, dName); dErr == nil && !dom.DeletedAt.Valid && dom.Status == "active" {
						if aliases, aErr := s.Q.ListAliasesByDomain(ctx, dom.ID); aErr == nil {
							for _, al := range aliases {
								if !al.IsActive || !strings.EqualFold(al.SourceEmail, rLow) {
									continue
								}
								for _, dst := range al.DestinationEmails {
									d := strings.ToLower(strings.TrimSpace(dst))
									if d != "" && d != rLow && !seenFwd[d] {
										seenFwd[d] = true
										rt.ForwardTargets = append(rt.ForwardTargets, d)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return rt, nil
}

// IncrementHourlySend atomically increments the current hour's outbound count and checks against maxPerHour.
func (s *Store) IncrementHourlySend(ctx context.Context, mailboxID uuid.UUID, maxPerHour int) (bool, int, error) {
	cnt, err := s.Q.IncrementMailboxHourlySends(ctx, mailboxID)
	if err != nil {
		return true, 0, err
	}
	return int(cnt) <= maxPerHour, int(cnt), nil
}

// ReserveAutoReply enforces a 7-day per-sender cooldown before sending an auto-reply.
func (s *Store) ReserveAutoReply(ctx context.Context, mailboxID uuid.UUID, senderEmail string) (bool, error) {
	row, err := s.Q.GetAutoresponderLog(ctx, GetAutoresponderLogParams{
		MailboxID: mailboxID,
		Lower:     senderEmail,
	})
	if err == nil && time.Since(row.RepliedAt) < 7*24*time.Hour {
		return false, nil
	}
	if err := s.Q.UpsertAutoresponderLog(ctx, UpsertAutoresponderLogParams{
		MailboxID: mailboxID,
		Lower:     senderEmail,
	}); err != nil {
		return false, err
	}
	return true, nil
}

// ApplyMigrations applies any unrecorded SQL files embedded under migrations/*.sql in lexical order.
func (s *Store) ApplyMigrations(ctx context.Context) ([]string, error) {
	if _, err := s.Pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.Glob(EmbeddedMigrations, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(entries)

	var appliedNow []string
	for _, entry := range entries {
		name := filepath.Base(entry)
		var exists string
		err := s.Pool.QueryRow(ctx, `SELECT filename FROM schema_migrations WHERE filename = $1`, name).Scan(&exists)
		if err == nil {
			continue
		}

		rawSQL, err := fs.ReadFile(EmbeddedMigrations, entry)
		if err != nil {
			return appliedNow, err
		}
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return appliedNow, err
		}
		if _, err := tx.Exec(ctx, string(rawSQL)); err != nil {
			_ = tx.Rollback(ctx)
			return appliedNow, fmt.Errorf("migration %s failed: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (filename) VALUES ($1) ON CONFLICT DO NOTHING`, name); err != nil {
			_ = tx.Rollback(ctx)
			return appliedNow, err
		}
		if err := tx.Commit(ctx); err != nil {
			return appliedNow, err
		}
		appliedNow = append(appliedNow, name)
	}
	return appliedNow, nil
}
