package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/mail/telemetry"
)

type QuarantineItemDTO struct {
	ID         string     `json:"id"`
	LedgerID   string     `json:"ledger_id"`
	MailboxID  string     `json:"mailbox_id,omitempty"`
	DomainID   string     `json:"domain_id,omitempty"`
	DomainName string     `json:"domain_name"`
	Direction  string     `json:"direction"`
	RuleID     string     `json:"rule_id,omitempty"`
	FromAddr   string     `json:"from_addr"`
	ToAddrs    []string   `json:"to_addrs"`
	Subject    string     `json:"subject"`
	RawEMLPath string     `json:"raw_eml_path"`
	SizeBytes  int64      `json:"size_bytes"`
	Status     string     `json:"status"`
	ReviewedBy string     `json:"reviewed_by,omitempty"`
	ReviewedAt *time.Time `json:"reviewed_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

func mapQuarantineDTO(
	id, ledgerID uuid.UUID,
	mailboxID, domainID, ruleID, reviewedBy pgtype.UUID,
	domainName, direction, fromAddr string,
	toAddrs []string,
	subject, rawPath string,
	sizeBytes int64,
	status string,
	reviewedAt pgtype.Timestamptz,
	createdAt time.Time,
) QuarantineItemDTO {
	dto := QuarantineItemDTO{
		ID:         id.String(),
		LedgerID:   ledgerID.String(),
		DomainName: domainName,
		Direction:  direction,
		FromAddr:   fromAddr,
		ToAddrs:    toAddrs,
		Subject:    subject,
		RawEMLPath: rawPath,
		SizeBytes:  sizeBytes,
		Status:     status,
		CreatedAt:  createdAt,
	}
	if p := db.FromPgUUID(mailboxID); p != nil {
		dto.MailboxID = p.String()
	}
	if p := db.FromPgUUID(domainID); p != nil {
		dto.DomainID = p.String()
	}
	if p := db.FromPgUUID(ruleID); p != nil {
		dto.RuleID = p.String()
	}
	if p := db.FromPgUUID(reviewedBy); p != nil {
		dto.ReviewedBy = p.String()
	}
	if reviewedAt.Valid {
		t := reviewedAt.Time
		dto.ReviewedAt = &t
	}
	return dto
}

func (s *server) requireQuarantineAccess(ctx context.Context, u *authUser, item db.GetQuarantineItemRow) error {
	if u.isGlobalAdmin() {
		return nil
	}
	if item.DomainID.Valid {
		dom, err := s.store.Q.GetDomain(ctx, item.DomainID.Bytes)
		if err != nil {
			return huma.Error403Forbidden("quarantine item outside tenant scope")
		}
		return s.requireTenantAccess(u, dom.TenantID)
	}
	if item.MailboxID.Valid {
		_, dom, err := s.requireMailboxAccess(ctx, u, item.MailboxID.Bytes)
		if err != nil {
			return err
		}
		return s.requireTenantAccess(u, dom.TenantID)
	}
	if strings.TrimSpace(item.DomainName) != "" {
		dom, err := s.store.Q.GetDomainByName(ctx, strings.ToLower(strings.TrimSpace(item.DomainName)))
		if err != nil {
			return huma.Error403Forbidden("quarantine item outside tenant scope")
		}
		return s.requireTenantAccess(u, dom.TenantID)
	}
	return huma.Error403Forbidden("quarantine item outside tenant scope")
}

func (s *server) requireLedgerAccess(ctx context.Context, u *authUser, entry db.MailLedger) error {
	if u.isGlobalAdmin() {
		return nil
	}
	if entry.DomainID.Valid {
		dom, err := s.store.Q.GetDomain(ctx, entry.DomainID.Bytes)
		if err != nil {
			return huma.Error403Forbidden("ledger entry outside tenant scope")
		}
		return s.requireTenantAccess(u, dom.TenantID)
	}
	if entry.MailboxID.Valid {
		_, dom, err := s.requireMailboxAccess(ctx, u, entry.MailboxID.Bytes)
		if err != nil {
			return err
		}
		return s.requireTenantAccess(u, dom.TenantID)
	}
	return huma.Error403Forbidden("ledger entry outside tenant scope")
}

func (s *server) registerMailQueueLedgerRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-quarantine-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/quarantine",
		Summary:     "List quarantined emails awaiting approval or review",
		Tags:        []string{"Quarantine"},
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		Status    string `query:"status" default:"pending"`
		Direction string `query:"direction,omitempty"`
		Query     string `query:"q,omitempty"`
		Limit     int32  `query:"limit" default:"25"`
		Offset    int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items  []QuarantineItemDTO `json:"items"`
			Total  int64               `json:"total"`
			Limit  int32               `json:"limit"`
			Offset int32               `json:"offset"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		limit := in.Limit
		if limit < 1 {
			limit = 25
		} else if limit > 200 {
			limit = 200
		}
		offset := in.Offset
		if offset < 0 {
			offset = 0
		}
		q := db.EscapeLike(in.Query)
		dir := strings.TrimSpace(strings.ToLower(in.Direction))
		items := []QuarantineItemDTO{}
		var total int64
		if u.isGlobalAdmin() {
			rows, lErr := s.store.Q.ListQuarantineItems(ctx, db.ListQuarantineItemsParams{
				Column1:   in.Status,
				Direction: dir,
				Q:         q,
				Limit:     limit,
				Offset:    offset,
			})
			if lErr != nil {
				return nil, huma.Error500InternalServerError(lErr.Error())
			}
			total, _ = s.store.Q.CountQuarantineItems(ctx, db.CountQuarantineItemsParams{
				Column1:   in.Status,
				Direction: dir,
				Q:         q,
			})
			items = make([]QuarantineItemDTO, 0, len(rows))
			for _, r := range rows {
				items = append(items, mapQuarantineDTO(
					r.ID, r.LedgerID, r.MailboxID, r.DomainID, r.RuleID, r.ReviewedBy,
					r.DomainName, r.Direction, r.FromAddr, r.ToAddrs, r.Subject,
					r.RawEmlPath, r.SizeBytes, r.Status, r.ReviewedAt, r.CreatedAt,
				))
			}
		} else {
			rows, lErr := s.store.Q.ListQuarantineItemsByTenant(ctx, db.ListQuarantineItemsByTenantParams{
				TenantID:  u.TenantID,
				Column2:   in.Status,
				Direction: dir,
				Q:         q,
				Limit:     limit,
				Offset:    offset,
			})
			if lErr != nil {
				return nil, huma.Error500InternalServerError(lErr.Error())
			}
			total, _ = s.store.Q.CountQuarantineItemsByTenant(ctx, db.CountQuarantineItemsByTenantParams{
				TenantID:  u.TenantID,
				Column2:   in.Status,
				Direction: dir,
				Q:         q,
			})
			items = make([]QuarantineItemDTO, 0, len(rows))
			for _, r := range rows {
				items = append(items, mapQuarantineDTO(
					r.ID, r.LedgerID, r.MailboxID, r.DomainID, r.RuleID, r.ReviewedBy,
					r.DomainName, r.Direction, r.FromAddr, r.ToAddrs, r.Subject,
					r.RawEmlPath, r.SizeBytes, r.Status, r.ReviewedAt, r.CreatedAt,
				))
			}
		}
		return &struct {
			Body struct {
				Items  []QuarantineItemDTO `json:"items"`
				Total  int64               `json:"total"`
				Limit  int32               `json:"limit"`
				Offset int32               `json:"offset"`
			}
		}{Body: struct {
			Items  []QuarantineItemDTO `json:"items"`
			Total  int64               `json:"total"`
			Limit  int32               `json:"limit"`
			Offset int32               `json:"offset"`
		}{Items: items, Total: total, Limit: limit, Offset: offset}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-quarantine-preview",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/quarantine/{id}/preview",
		Summary:     "Read raw headers/body preview of a quarantined message",
		Tags:        []string{"Quarantine"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Item   QuarantineItemDTO `json:"item"`
			RawEML string            `json:"raw_eml"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		item, err := s.store.Q.GetQuarantineItem(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("quarantine item not found")
		}
		if err := s.requireQuarantineAccess(ctx, u, item); err != nil {
			return nil, err
		}
		raw, err := s.readQuarantineBlob(ctx, item.RawEmlPath)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		out := &struct {
			Body struct {
				Item   QuarantineItemDTO `json:"item"`
				RawEML string            `json:"raw_eml"`
			}
		}{}
		out.Body.Item = mapQuarantineDTO(
			item.ID, item.LedgerID, item.MailboxID, item.DomainID, item.RuleID, item.ReviewedBy,
			item.DomainName, item.Direction, item.FromAddr, item.ToAddrs, item.Subject,
			item.RawEmlPath, item.SizeBytes, item.Status, item.ReviewedAt, item.CreatedAt,
		)
		out.Body.RawEML = string(raw)
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-quarantine-approve",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/quarantine/{id}/approve",
		Summary:     "Approve and release a quarantined email for delivery",
		Tags:        []string{"Quarantine"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Released bool `json:"released"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		item, err := s.store.Q.GetQuarantineItem(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("quarantine item not found")
		}
		if err := s.requireQuarantineAccess(ctx, u, item); err != nil {
			return nil, err
		}
		raw, err := s.readQuarantineBlob(ctx, item.RawEmlPath)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		sig := hooks.ReleaseToken(s.box, item.FromAddr, item.ToAddrs)
		if s.stalwart != nil {
			if err := s.stalwart.InjectApprovedMessage(item.FromAddr, item.ToAddrs, raw, sig); err != nil {
				return nil, huma.Error502BadGateway("stalwart re-inject failed: " + err.Error())
			}
		}
		_, _ = s.store.Q.MarkQuarantineReviewed(ctx, db.MarkQuarantineReviewedParams{
			ID:         item.ID,
			Status:     "approved",
			ReviewedBy: pgtype.UUID{Bytes: u.ID, Valid: true},
		})
		_, _ = s.store.Q.UpdateLedgerStatus(ctx, db.UpdateLedgerStatusParams{
			ID:          item.LedgerID,
			FinalStatus: "released",
			Reason:      "Approved by owner",
		})
		_, _ = s.store.Q.InsertMailEvent(ctx, db.InsertMailEventParams{
			LedgerID:   item.LedgerID,
			Stage:      "quarantine_review",
			Status:     "released",
			DetailJson: []byte(`{"decision":"approved"}`),
		})
		s.audit(ctx, &u.ID, "mail.quarantine_approve", "quarantine", item.ID.String(), nil)
		return &struct {
			Body struct {
				Released bool `json:"released"`
			}
		}{Body: struct {
			Released bool `json:"released"`
		}{Released: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-quarantine-reject",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/quarantine/{id}/reject",
		Summary:     "Permanently reject and purge a quarantined message",
		Tags:        []string{"Quarantine"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Rejected bool `json:"rejected"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		item, err := s.store.Q.GetQuarantineItem(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("quarantine item not found")
		}
		if err := s.requireQuarantineAccess(ctx, u, item); err != nil {
			return nil, err
		}
		_ = s.deleteQuarantineBlobSafe(ctx, item.RawEmlPath)
		_, _ = s.store.Q.MarkQuarantineReviewed(ctx, db.MarkQuarantineReviewedParams{
			ID:         item.ID,
			Status:     "rejected",
			ReviewedBy: pgtype.UUID{Bytes: u.ID, Valid: true},
		})
		_, _ = s.store.Q.UpdateLedgerStatus(ctx, db.UpdateLedgerStatusParams{
			ID:          item.LedgerID,
			FinalStatus: "rejected_quarantine",
			Reason:      "Rejected from quarantine",
		})
		_, _ = s.store.Q.InsertMailEvent(ctx, db.InsertMailEventParams{
			LedgerID:   item.LedgerID,
			Stage:      "quarantine_review",
			Status:     "rejected",
			DetailJson: []byte(`{"decision":"rejected"}`),
		})
		s.audit(ctx, &u.ID, "mail.quarantine_reject", "quarantine", item.ID.String(), nil)
		return &struct {
			Body struct {
				Rejected bool `json:"rejected"`
			}
		}{Body: struct {
			Rejected bool `json:"rejected"`
		}{Rejected: true}}, nil
	})

	type LedgerSummaryDTO struct {
		All       int64 `json:"all"`
		Delivered int64 `json:"delivered"`
		Relayed   int64 `json:"relayed"`
		Queued    int64 `json:"queued"`
		Bounced   int64 `json:"bounced"`
		Blocked   int64 `json:"blocked"`
	}

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-ledger-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/ledger",
		Summary:     "Searchable mail delivery & rule decision ledger",
		Tags:        []string{"Delivery Ledger"},
	}, func(ctx context.Context, in *struct {
		Cookie     string `header:"Cookie"`
		Direction  string `query:"direction,omitempty"`
		Status     string `query:"status,omitempty"`
		Query      string `query:"q,omitempty"`
		Domain     string `query:"domain,omitempty"`
		Route      string `query:"route,omitempty"`
		SinceHours int32  `query:"since_hours,omitempty"`
		From       string `query:"from,omitempty"`
		To         string `query:"to,omitempty"`
		Limit      int32  `query:"limit" default:"25"`
		Offset     int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items   []db.MailLedger  `json:"items"`
			Total   int64            `json:"total"`
			Limit   int32            `json:"limit"`
			Offset  int32            `json:"offset"`
			Summary LedgerSummaryDTO `json:"summary"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		limit := in.Limit
		if limit < 1 {
			limit = 25
		} else if limit > 200 {
			limit = 200
		}
		offset := in.Offset
		if offset < 0 {
			offset = 0
		}
		q := db.EscapeLike(in.Query)
		dom := strings.TrimSpace(strings.ToLower(in.Domain))
		route := strings.TrimSpace(strings.ToLower(in.Route))
		var since, until pgtype.Timestamptz
		if rawFrom := strings.TrimSpace(in.From); rawFrom != "" {
			t, pErr := parseLedgerBoundTime(rawFrom, false)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid 'from' timestamp (use RFC3339 or YYYY-MM-DD)")
			}
			since = pgtype.Timestamptz{Time: t, Valid: true}
		} else if in.SinceHours > 0 {
			since = pgtype.Timestamptz{
				Time:  time.Now().Add(-time.Duration(in.SinceHours) * time.Hour),
				Valid: true,
			}
		}
		if rawTo := strings.TrimSpace(in.To); rawTo != "" {
			t, pErr := parseLedgerBoundTime(rawTo, true)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid 'to' timestamp (use RFC3339 or YYYY-MM-DD)")
			}
			until = pgtype.Timestamptz{Time: t, Valid: true}
		}

		var rows []db.MailLedger
		var total int64
		var summary LedgerSummaryDTO
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListLedgerEntries(ctx, db.ListLedgerEntriesParams{
				Column1:    in.Direction,
				Column2:    in.Status,
				Column3:    q,
				Limit:      limit,
				Offset:     offset,
				DomainName: dom,
				RouteUsed:  route,
				Since:      since,
				Until:      until,
			})
			if err == nil {
				total, err = s.store.Q.CountLedgerEntries(ctx, db.CountLedgerEntriesParams{
					Column1:    in.Direction,
					Column2:    in.Status,
					Column3:    q,
					DomainName: dom,
					RouteUsed:  route,
					Since:      since,
					Until:      until,
				})
			}
			if err == nil {
				if sumRow, sErr := s.store.Q.GetLedgerSummaryCounts(ctx, db.GetLedgerSummaryCountsParams{
					Column1:    in.Direction,
					Column2:    q,
					DomainName: dom,
					RouteUsed:  route,
					Since:      since,
					Until:      until,
				}); sErr == nil {
					summary = LedgerSummaryDTO{
						All:       sumRow.TotalCount,
						Delivered: sumRow.DeliveredCount,
						Relayed:   sumRow.RelayedCount,
						Queued:    sumRow.QueuedCount,
						Bounced:   sumRow.BouncedCount,
						Blocked:   sumRow.BlockedCount,
					}
				}
			}
		} else {
			rows, err = s.store.Q.ListLedgerEntriesByTenant(ctx, db.ListLedgerEntriesByTenantParams{
				TenantID:   u.TenantID,
				Column2:    in.Direction,
				Column3:    in.Status,
				Column4:    q,
				Limit:      limit,
				Offset:     offset,
				DomainName: dom,
				RouteUsed:  route,
				Since:      since,
				Until:      until,
			})
			if err == nil {
				total, err = s.store.Q.CountLedgerEntriesByTenant(ctx, db.CountLedgerEntriesByTenantParams{
					TenantID:   u.TenantID,
					Column2:    in.Direction,
					Column3:    in.Status,
					Column4:    q,
					DomainName: dom,
					RouteUsed:  route,
					Since:      since,
					Until:      until,
				})
			}
			if err == nil {
				if sumRow, sErr := s.store.Q.GetLedgerSummaryCountsByTenant(ctx, db.GetLedgerSummaryCountsByTenantParams{
					TenantID:   u.TenantID,
					Column2:    in.Direction,
					Column3:    q,
					DomainName: dom,
					RouteUsed:  route,
					Since:      since,
					Until:      until,
				}); sErr == nil {
					summary = LedgerSummaryDTO{
						All:       sumRow.TotalCount,
						Delivered: sumRow.DeliveredCount,
						Relayed:   sumRow.RelayedCount,
						Queued:    sumRow.QueuedCount,
						Bounced:   sumRow.BouncedCount,
						Blocked:   sumRow.BlockedCount,
					}
				}
			}
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.MailLedger{}
		}
		return &struct {
			Body struct {
				Items   []db.MailLedger  `json:"items"`
				Total   int64            `json:"total"`
				Limit   int32            `json:"limit"`
				Offset  int32            `json:"offset"`
				Summary LedgerSummaryDTO `json:"summary"`
			}
		}{Body: struct {
			Items   []db.MailLedger  `json:"items"`
			Total   int64            `json:"total"`
			Limit   int32            `json:"limit"`
			Offset  int32            `json:"offset"`
			Summary LedgerSummaryDTO `json:"summary"`
		}{Items: rows, Total: total, Limit: limit, Offset: offset, Summary: summary}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-ledger-events",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/ledger/{id}/events",
		Summary:     "Get delivery timeline, per-recipient status, and flowchart",
		Tags:        []string{"Delivery Ledger"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Entry      db.MailLedger             `json:"entry"`
			Events     []db.MailEvent            `json:"events"`
			Recipients []db.MailLedgerRecipient  `json:"recipients"`
			Flowchart  telemetry.FlightFlowchart `json:"flowchart"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		entry, err := s.store.Q.GetLedgerEntry(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("ledger entry not found")
		}
		if err := s.requireLedgerAccess(ctx, u, entry); err != nil {
			return nil, err
		}
		events, err := s.store.Q.ListMailEventsByLedger(ctx, id)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		rcpts, err := s.store.Q.ListLedgerRecipients(ctx, id)
		if err != nil {
			rcpts = []db.MailLedgerRecipient{}
		}
		if events == nil {
			events = []db.MailEvent{}
		}
		flowchart := telemetry.BuildFlowchart(entry, events, rcpts)
		out := &struct {
			Body struct {
				Entry      db.MailLedger             `json:"entry"`
				Events     []db.MailEvent            `json:"events"`
				Recipients []db.MailLedgerRecipient  `json:"recipients"`
				Flowchart  telemetry.FlightFlowchart `json:"flowchart"`
			}
		}{}
		out.Body.Entry = entry
		out.Body.Events = events
		out.Body.Recipients = rcpts
		out.Body.Flowchart = flowchart
		return out, nil
	})

	type QueueItemDTO struct {
		stalwart.QueuedMessageItem
		LedgerID  string `json:"ledger_id,omitempty"`
		Subject   string `json:"subject,omitempty"`
		LastError string `json:"last_error,omitempty"`
	}

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-queue-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/queue",
		Summary:     "List messages waiting in Stalwart's live SMTP delivery queue",
		Tags:        []string{"Mail Queue"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []QueueItemDTO `json:"items"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		if s.stalwart == nil {
			return &struct {
				Body struct {
					Items []QueueItemDTO `json:"items"`
				}
			}{Body: struct {
				Items []QueueItemDTO `json:"items"`
			}{Items: []QueueItemDTO{}}}, nil
		}
		items, err := s.stalwart.ListQueue(ctx)
		if err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		enriched := make([]QueueItemDTO, 0, len(items))
		for _, it := range items {
			dto := QueueItemDTO{QueuedMessageItem: it}
			hexID, decID := telemetry.NormalizeQueueID(it.ID)
			if hexID != "" || decID != "" {
				if led, lErr := s.store.Q.GetLedgerByQueueID(ctx, db.GetLedgerByQueueIDParams{
					StalwartQueueID:   hexID,
					StalwartQueueID_2: decID,
				}); lErr == nil {
					dto.LedgerID = led.ID.String()
					dto.Subject = led.Subject
					if led.FinalStatus == "deferred" || led.FinalStatus == "bounced" || led.FinalStatus == "failed" {
						dto.LastError = led.Reason
					}
				}
			}
			enriched = append(enriched, dto)
		}
		return &struct {
			Body struct {
				Items []QueueItemDTO `json:"items"`
			}
		}{Body: struct {
			Items []QueueItemDTO `json:"items"`
		}{Items: enriched}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-queue-retry",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/queue/{id}/retry",
		Summary:     "Force immediate retry of a queued message in Stalwart",
		Tags:        []string{"Mail Queue"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Retried bool `json:"retried"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if s.stalwart == nil {
			return nil, huma.Error503ServiceUnavailable("stalwart unavailable")
		}
		if err := s.stalwart.RetryQueuedMessage(ctx, in.ID); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "mail.queue_retry", "queued_message", in.ID, nil)
		return &struct {
			Body struct {
				Retried bool `json:"retried"`
			}
		}{Body: struct {
			Retried bool `json:"retried"`
		}{Retried: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-queue-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/queue/{id}",
		Summary:     "Remove a queued message from Stalwart",
		Tags:        []string{"Mail Queue"},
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
		if s.stalwart == nil {
			return nil, huma.Error503ServiceUnavailable("stalwart unavailable")
		}
		if err := s.stalwart.DeleteQueuedMessage(ctx, in.ID); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "mail.queue_delete", "queued_message", in.ID, nil)
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})
}

func (s *server) buildSystemMailSenders(ctx context.Context) []string {
	locals := []string{"mailer-daemon", "noreply-dmarc", "noreply-tls", "postmaster", "root"}
	if s.stalwart != nil {
		if ms, err := s.stalwart.GetMailServerSettings(ctx); err == nil && ms != nil {
			for _, l := range []string{ms.DsnFromLocal, ms.DmarcFromLocal, ms.TlsRptFromLocal} {
				if clean := strings.ToLower(strings.TrimSpace(l)); clean != "" {
					locals = append(locals, clean)
				}
			}
		}
	}
	host := strings.ToLower(strings.TrimSpace(s.effectiveHostname(ctx)))
	seen := map[string]struct{}{"": {}}
	out := []string{""} // Empty return-path (<>) used by RFC 5321 bounces/DSNs
	if host != "" {
		for _, local := range locals {
			addr := strings.ToLower(strings.TrimSpace(local)) + "@" + host
			if strings.HasPrefix(addr, "@") || strings.ContainsAny(addr, "'\"\\\r\n\t ;()") {
				continue
			}
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	return out
}

func (s *server) syncStalwartOutboundRouting(ctx context.Context) {
	if s.stalwart == nil || s.store == nil {
		return
	}
	relays, err := s.store.Q.ListRelayProfiles(ctx)
	if err != nil {
		return
	}
	relayNameByID := make(map[uuid.UUID]string, len(relays))
	activeRelayNameByID := make(map[uuid.UUID]string, len(relays))
	var fallback string
	for _, rp := range relays {
		relayNameByID[rp.ID] = rp.Name
		if rp.IsActive && strings.TrimSpace(rp.Host) != "" {
			activeRelayNameByID[rp.ID] = rp.Name
		}
		if rp.IsDefaultSmarthost && rp.IsActive {
			fallback = rp.Name
		}
	}
	var systemRoute string
	var systemSenders []string
	if sys, sErr := s.store.Q.GetSystemSettings(ctx); sErr == nil {
		if sid := db.FromPgUUID(sys.SystemMailRelayProfileID); sid != nil {
			if name, ok := activeRelayNameByID[*sid]; ok {
				systemRoute = name
				systemSenders = s.buildSystemMailSenders(ctx)
			}
		}
	}
	mbs, err := s.store.Q.ListMailboxes(ctx)
	if err != nil {
		return
	}
	senderRoutes := make(map[string]string)
	for _, mb := range mbs {
		if mb.OutboundMode == "relay" {
			if rid := db.FromPgUUID(mb.RelayProfileID); rid != nil {
				if name, ok := activeRelayNameByID[*rid]; ok {
					senderRoutes[mb.Email] = name
				} else if name, ok := relayNameByID[*rid]; ok && name != "" {
					// Disabled relay intentionally falls back cleanly instead of pointing to a removed route.
					continue
				}
			}
		}
	}
	_ = s.stalwart.SyncOutboundStrategyWithSystem(ctx, senderRoutes, systemRoute, systemSenders, fallback)
}

func (s *server) domainUsesBrevo(ctx context.Context, domainID uuid.UUID) bool {
	mbs, err := s.store.Q.ListMailboxesByDomain(ctx, domainID)
	if err != nil {
		return false
	}
	for _, m := range mbs {
		if m.OutboundMode == "relay" {
			if rid := db.FromPgUUID(m.RelayProfileID); rid != nil {
				if rp, rErr := s.store.Q.GetRelayProfile(ctx, *rid); rErr == nil && rp.Provider == "brevo" {
					return true
				}
			}
		}
	}
	return false
}

func (s *server) readQuarantineBlob(ctx context.Context, name string) ([]byte, error) {
	if s.agent != nil {
		if b, err := s.agent.ReadQuarantineBlob(ctx, name); err == nil {
			return b, nil
		}
	}
	return os.ReadFile(filepath.Join(s.cfg.QuarantineDir, filepath.Base(name)))
}

func parseLedgerBoundTime(raw string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.Add(24*time.Hour - time.Nanosecond), nil
		}
		return t, nil
	}
	return time.Time{}, errors.New("invalid timestamp")
}
