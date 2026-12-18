package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/mail"
	"regexp"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/db"
)

var validMailLocalRe = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}$`)

type MailboxDTO struct {
	ID              string          `json:"id"`
	DomainID        string          `json:"domain_id"`
	Email           string          `json:"email"`
	QuotaBytes      int64           `json:"quota_bytes"`
	UsedBytes       int64           `json:"used_bytes"`
	OutboundMode    string          `json:"outbound_mode"`
	RelayProfileID  string          `json:"relay_profile_id,omitempty"`
	Autoresponder   json.RawMessage `json:"autoresponder_json"`
	IsActive        bool            `json:"is_active"`
	MaxSendsPerHour int32           `json:"max_sends_per_hour"`
}

func toMailboxDTO(m db.Mailbox, usedBytes int64) MailboxDTO {
	var relayID string
	if p := db.FromPgUUID(m.RelayProfileID); p != nil {
		relayID = p.String()
	}
	arBytes, _ := json.Marshal(struct {
		Enabled bool   `json:"enabled"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}{
		Enabled: m.AutoresponderEnabled,
		Subject: m.AutoresponderSubject,
		Body:    m.AutoresponderBody,
	})
	return MailboxDTO{
		ID:              m.ID.String(),
		DomainID:        m.DomainID.String(),
		Email:           m.Email,
		QuotaBytes:      m.QuotaBytes,
		UsedBytes:       usedBytes,
		OutboundMode:    m.OutboundMode,
		RelayProfileID:  relayID,
		Autoresponder:   arBytes,
		IsActive:        m.IsActive,
		MaxSendsPerHour: m.MaxSendsPerHour,
	}
}

func (s *server) registerMailAccountRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailboxes-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/mailboxes",
		Summary:     "List active mailboxes",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		DomainID string `query:"domain_id,omitempty"`
	}) (*struct {
		Body struct {
			Items []MailboxDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.Mailbox
		if in.DomainID != "" {
			did, pErr := uuid.Parse(in.DomainID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid domain_id")
			}
			dom, dErr := s.store.Q.GetDomain(ctx, did)
			if dErr != nil {
				return nil, huma.Error404NotFound("domain not found")
			}
			if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
				return nil, err
			}
			rows, err = s.store.Q.ListMailboxesByDomain(ctx, did)
		} else if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListMailboxes(ctx)
		} else {
			rows, err = s.store.Q.ListMailboxesByTenant(ctx, u.TenantID)
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		usageByEmail := map[string]int64{}
		if s.stalwart != nil {
			if uMap, uErr := s.stalwart.GetAccountsDiskUsage(ctx); uErr == nil {
				usageByEmail = uMap
			}
		}
		items := make([]MailboxDTO, 0, len(rows))
		for _, m := range rows {
			items = append(items, toMailboxDTO(m, usageByEmail[strings.ToLower(m.Email)]))
		}
		return &struct {
			Body struct {
				Items []MailboxDTO `json:"items"`
			}
		}{Body: struct {
			Items []MailboxDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailboxes-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/mailboxes",
		Summary:     "Create a mailbox with direct or relay outbound routing",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			DomainID        string   `json:"domain_id"`
			LocalPart       string   `json:"local_part" minLength:"1"`
			Password        string   `json:"password" minLength:"8"`
			QuotaBytes      int64    `json:"quota_bytes" default:"5368709120"`
			OutboundMode    string   `json:"outbound_mode" enum:"direct,relay" default:"direct"`
			RelayProfileID  string   `json:"relay_profile_id,omitempty"`
			PolicyIDs       []string `json:"policy_ids,omitempty"`
			MaxSendsPerHour int32    `json:"max_sends_per_hour,omitempty" default:"100"`
		}
	}) (*struct {
		Body MailboxDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		did, err := uuid.Parse(in.Body.DomainID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid domain_id")
		}
		dom, err := s.store.Q.GetDomain(ctx, did)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		if dom.DeletedAt.Valid || dom.Status != "active" {
			return nil, huma.Error400BadRequest("cannot create mailbox on a trashed or inactive domain")
		}
		local := strings.ToLower(strings.TrimSpace(in.Body.LocalPart))
		if !validMailLocalRe.MatchString(local) {
			return nil, huma.Error400BadRequest("invalid mailbox local_part (allowed: a-z, 0-9, ._%+-)")
		}
		if err := auth.ValidatePasswordLength(in.Body.Password); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		var relayPg pgtype.UUID
		if in.Body.OutboundMode == "relay" {
			rid, rErr := uuid.Parse(in.Body.RelayProfileID)
			if rErr != nil {
				return nil, huma.Error400BadRequest("relay_profile_id required when outbound_mode=relay")
			}
			relayPg = pgtype.UUID{Bytes: rid, Valid: true}
		}
		hashStr, err := auth.HashPassword(in.Body.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		email := local + "@" + dom.Name
		maxSends := in.Body.MaxSendsPerHour
		if maxSends <= 0 {
			maxSends = 100
		}
		mb, err := s.store.Q.CreateMailbox(ctx, db.CreateMailboxParams{
			DomainID:             dom.ID,
			LocalPart:            local,
			Email:                email,
			PasswordHash:         hashStr,
			QuotaBytes:           in.Body.QuotaBytes,
			OutboundMode:         in.Body.OutboundMode,
			RelayProfileID:       relayPg,
			AutoresponderEnabled: false,
			AutoresponderSubject: "",
			AutoresponderBody:    "",
			IsActive:             true,
			MaxSendsPerHour:      maxSends,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		for idx, rawPID := range in.Body.PolicyIDs {
			if pid, pErr := uuid.Parse(rawPID); pErr == nil {
				_ = s.store.Q.AttachMailboxPolicy(ctx, db.AttachMailboxPolicyParams{
					MailboxID: mb.ID,
					PolicyID:  pid,
					SortOrder: int32((idx + 1) * 10),
				})
			}
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.UpsertAccount(ctx, mb.Email, in.Body.Password, mb.QuotaBytes); sErr != nil {
				return nil, huma.Error502BadGateway("mailbox saved to DB, but Stalwart account creation failed: " + sErr.Error())
			}
			s.syncStalwartOutboundRouting(ctx)
		}
		s.audit(ctx, &u.ID, "mail.mailbox_create", "mailbox", mb.ID.String(), map[string]any{"email": mb.Email, "outbound_mode": mb.OutboundMode})
		if mb.OutboundMode == "relay" {
			s.triggerDomainDNSVerifyAsync(mb.DomainID)
		}
		return &struct{ Body MailboxDTO }{Body: toMailboxDTO(mb, 0)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailboxes-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/mailboxes/{id}",
		Summary:     "Update mailbox outbound routing, quota, or autoresponder settings",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			QuotaBytes      *int64          `json:"quota_bytes,omitempty"`
			OutboundMode    string          `json:"outbound_mode" enum:"direct,relay"`
			RelayProfileID  string          `json:"relay_profile_id,omitempty"`
			Autoresponder   json.RawMessage `json:"autoresponder_json,omitempty"`
			IsActive        *bool           `json:"is_active,omitempty"`
			MaxSendsPerHour *int32          `json:"max_sends_per_hour,omitempty"`
		}
	}) (*struct {
		Body MailboxDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetMailbox(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("mailbox not found")
		}
		dom, err := s.store.Q.GetDomain(ctx, existing.DomainID)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		var relayPg pgtype.UUID
		if in.Body.OutboundMode == "relay" {
			rid, rErr := uuid.Parse(in.Body.RelayProfileID)
			if rErr != nil {
				return nil, huma.Error400BadRequest("relay_profile_id required when outbound_mode=relay")
			}
			relayPg = pgtype.UUID{Bytes: rid, Valid: true}
		}
		quotaBytes := existing.QuotaBytes
		if in.Body.QuotaBytes != nil && *in.Body.QuotaBytes >= 0 {
			quotaBytes = *in.Body.QuotaBytes
		}
		isActive := existing.IsActive
		if in.Body.IsActive != nil {
			isActive = *in.Body.IsActive
		}
		maxSends := existing.MaxSendsPerHour
		if in.Body.MaxSendsPerHour != nil && *in.Body.MaxSendsPerHour >= 0 {
			maxSends = *in.Body.MaxSendsPerHour
		}
		arEnabled := existing.AutoresponderEnabled
		arSubject := existing.AutoresponderSubject
		arBody := existing.AutoresponderBody
		if len(in.Body.Autoresponder) > 0 {
			var parsed struct {
				Enabled bool   `json:"enabled"`
				Subject string `json:"subject"`
				Body    string `json:"body"`
			}
			if jErr := json.Unmarshal(in.Body.Autoresponder, &parsed); jErr == nil {
				arEnabled = parsed.Enabled
				arSubject = parsed.Subject
				arBody = parsed.Body
			}
		}
		mb, err := s.store.Q.UpdateMailbox(ctx, db.UpdateMailboxParams{
			ID:                   id,
			QuotaBytes:           quotaBytes,
			OutboundMode:         in.Body.OutboundMode,
			RelayProfileID:       relayPg,
			AutoresponderEnabled: arEnabled,
			AutoresponderSubject: arSubject,
			AutoresponderBody:    arBody,
			IsActive:             isActive,
			MaxSendsPerHour:      maxSends,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.UpdateAccount(ctx, mb.Email, "", mb.QuotaBytes, mb.IsActive); sErr != nil {
				return nil, huma.Error502BadGateway("mailbox saved to DB, but Stalwart update failed: " + sErr.Error())
			}
		}
		s.syncStalwartOutboundRouting(ctx)
		if existing.OutboundMode != mb.OutboundMode || existing.RelayProfileID != mb.RelayProfileID {
			s.triggerDomainDNSVerifyAsync(mb.DomainID)
		}
		s.audit(ctx, &u.ID, "mail.mailbox_update", "mailbox", mb.ID.String(), map[string]any{"outbound_mode": mb.OutboundMode, "is_active": mb.IsActive})
		return &struct{ Body MailboxDTO }{Body: toMailboxDTO(mb, 0)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailboxes-password",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/mailboxes/{id}/password",
		Summary:     "Reset mailbox password in PostgreSQL and Stalwart",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Password string `json:"password" minLength:"8"`
		}
	}) (*struct {
		Body struct {
			Updated bool `json:"updated"`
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
		mb, err := s.store.Q.GetMailbox(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("mailbox not found")
		}
		dom, err := s.store.Q.GetDomain(ctx, mb.DomainID)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		if err := auth.ValidatePasswordLength(in.Body.Password); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		hashStr, err := auth.HashPassword(in.Body.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if err := s.store.Q.UpdateMailboxPassword(ctx, db.UpdateMailboxPasswordParams{
			ID:           id,
			PasswordHash: hashStr,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.UpdateAccount(ctx, mb.Email, in.Body.Password, mb.QuotaBytes, mb.IsActive); sErr != nil {
				return nil, huma.Error502BadGateway("DB updated, but Stalwart password sync failed: " + sErr.Error())
			}
		}
		s.audit(ctx, &u.ID, "mail.mailbox_password_reset", "mailbox", id.String(), map[string]any{"email": mb.Email})
		return &struct {
			Body struct {
				Updated bool `json:"updated"`
			}
		}{Body: struct {
			Updated bool `json:"updated"`
		}{Updated: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailboxes-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/mailboxes/{id}",
		Summary:     "Delete a mailbox from Stalwart, quarantine disk blobs, and PostgreSQL",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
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
		mb, err := s.store.Q.GetMailbox(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("mailbox not found")
		}
		dom, err := s.store.Q.GetDomain(ctx, mb.DomainID)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.DeleteAccount(ctx, mb.Email); sErr != nil {
				return nil, huma.Error502BadGateway("failed removing account from Stalwart: " + sErr.Error())
			}
		}
		qRows, _ := s.store.Q.ListQuarantineByMailbox(ctx, db.ToPgUUID(&mb.ID))
		for _, qr := range qRows {
			_ = s.deleteQuarantineBlobSafe(ctx, qr.RawEmlPath)
		}
		_ = s.store.Q.DeleteQuarantineByMailbox(ctx, db.ToPgUUID(&mb.ID))
		if err := s.store.Q.DeleteMailbox(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.syncStalwartOutboundRouting(ctx)
		s.audit(ctx, &u.ID, "mail.mailbox_delete", "mailbox", id.String(), map[string]any{"email": mb.Email})
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	// --- Aliases & Forwarders ---
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/aliases",
		Summary:     "List aliases for a domain",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		DomainID string `query:"domain_id"`
	}) (*struct {
		Body struct {
			Items []db.Alias `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		did, err := uuid.Parse(in.DomainID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid domain_id")
		}
		dom, err := s.store.Q.GetDomain(ctx, did)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListAliasesByDomain(ctx, did)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct {
			Body struct {
				Items []db.Alias `json:"items"`
			}
		}{Body: struct {
			Items []db.Alias `json:"items"`
		}{Items: rows}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/aliases",
		Summary:     "Create an alias or forwarder",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			DomainID          string   `json:"domain_id"`
			SourceEmail       string   `json:"source_email"`
			DestinationEmails []string `json:"destination_emails"`
		}
	}) (*struct {
		Body db.Alias
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		did, err := uuid.Parse(in.Body.DomainID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid domain_id")
		}
		dom, err := s.store.Q.GetDomain(ctx, did)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		src := strings.ToLower(strings.TrimSpace(in.Body.SourceEmail))
		parts := strings.Split(src, "@")
		if len(parts) != 2 || !validMailLocalRe.MatchString(parts[0]) || parts[1] != strings.ToLower(dom.Name) {
			return nil, huma.Error400BadRequest("source_email must belong to the target domain with a valid local part")
		}
		for _, dst := range in.Body.DestinationEmails {
			d := strings.TrimSpace(dst)
			if strings.ContainsAny(d, "\r\n\x00") {
				return nil, huma.Error400BadRequest("invalid destination email")
			}
			if _, pErr := mail.ParseAddress(d); pErr != nil {
				return nil, huma.Error400BadRequest("invalid destination email: " + pErr.Error())
			}
		}
		al, err := s.store.Q.CreateAlias(ctx, db.CreateAliasParams{
			DomainID:          did,
			SourceEmail:       src,
			DestinationEmails: in.Body.DestinationEmails,
			IsActive:          true,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.SyncForwarderAccount(ctx, al.SourceEmail, al.IsActive); sErr != nil {
				return nil, huma.Error502BadGateway("alias saved to DB, but Stalwart sync failed: " + sErr.Error())
			}
		}
		return &struct{ Body db.Alias }{Body: al}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/aliases/{id}",
		Summary:     "Update an alias/forwarder and sync to Stalwart",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			DestinationEmails []string `json:"destination_emails"`
			IsActive          bool     `json:"is_active"`
		}
	}) (*struct {
		Body db.Alias
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetAlias(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("alias not found")
		}
		dom, err := s.store.Q.GetDomain(ctx, existing.DomainID)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		for _, dst := range in.Body.DestinationEmails {
			d := strings.TrimSpace(dst)
			if strings.ContainsAny(d, "\r\n\x00") {
				return nil, huma.Error400BadRequest("invalid destination email")
			}
			if _, pErr := mail.ParseAddress(d); pErr != nil {
				return nil, huma.Error400BadRequest("invalid destination email: " + pErr.Error())
			}
		}
		al, err := s.store.Q.UpdateAlias(ctx, db.UpdateAliasParams{
			ID:                id,
			DestinationEmails: in.Body.DestinationEmails,
			IsActive:          in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.SyncForwarderAccount(ctx, al.SourceEmail, al.IsActive); sErr != nil {
				return nil, huma.Error502BadGateway("alias saved to DB, but Stalwart sync failed: " + sErr.Error())
			}
		}
		return &struct{ Body db.Alias }{Body: al}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/aliases/{id}",
		Summary:     "Delete an alias from Stalwart and PostgreSQL",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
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
		al, err := s.store.Q.GetAlias(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("alias not found")
		}
		dom, err := s.store.Q.GetDomain(ctx, al.DomainID)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.DeleteAccount(ctx, al.SourceEmail); sErr != nil {
				return nil, huma.Error502BadGateway("failed removing alias from Stalwart: " + sErr.Error())
			}
		}
		if err := s.store.Q.DeleteAlias(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})
}
