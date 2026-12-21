package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
)

type MailRuleDTO struct {
	ID         string            `json:"id"`
	MailboxID  string            `json:"mailbox_id,omitempty"`
	PolicyID   string            `json:"policy_id,omitempty"`
	Direction  string            `json:"direction"`
	Name       string            `json:"name"`
	Priority   int32             `json:"priority"`
	MatchMode  string            `json:"match_mode"`
	Conditions []rules.Condition `json:"conditions"`
	Actions    []rules.Action    `json:"actions"`
	IsActive   bool              `json:"is_active"`
}

type PolicyDTO struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	RuleCount    int      `json:"rule_count"`
	MailboxCount int      `json:"mailbox_count"`
	Mailboxes    []string `json:"mailboxes,omitempty"`
}

func toMailRuleDTO(r db.MailRule) MailRuleDTO {
	var conds []rules.Condition
	var acts []rules.Action
	_ = json.Unmarshal(r.ConditionsJson, &conds)
	_ = json.Unmarshal(r.ActionsJson, &acts)
	var mbID, polID string
	if p := db.FromPgUUID(r.MailboxID); p != nil {
		mbID = p.String()
	}
	if p := db.FromPgUUID(r.PolicyID); p != nil {
		polID = p.String()
	}
	mm := r.MatchMode
	if mm == "" {
		mm = "all"
	}
	return MailRuleDTO{
		ID:         r.ID.String(),
		MailboxID:  mbID,
		PolicyID:   polID,
		Direction:  r.Direction,
		Name:       r.Name,
		Priority:   r.Priority,
		MatchMode:  mm,
		Conditions: conds,
		Actions:    acts,
		IsActive:   r.IsActive,
	}
}

func (s *server) requireMailboxAccess(ctx context.Context, u *authUser, mbID uuid.UUID) (db.Mailbox, db.GetDomainRow, error) {
	mb, err := s.store.Q.GetMailbox(ctx, mbID)
	if err != nil {
		return db.Mailbox{}, db.GetDomainRow{}, huma.Error404NotFound("mailbox not found")
	}
	dom, err := s.store.Q.GetDomain(ctx, mb.DomainID)
	if err != nil {
		return db.Mailbox{}, db.GetDomainRow{}, huma.Error404NotFound("domain not found")
	}
	if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
		return db.Mailbox{}, db.GetDomainRow{}, err
	}
	return mb, dom, nil
}

func (s *server) requirePolicyAccess(ctx context.Context, u *authUser, polID uuid.UUID) (db.MailPolicy, error) {
	pol, err := s.store.Q.GetMailPolicy(ctx, polID)
	if err != nil {
		return db.MailPolicy{}, huma.Error404NotFound("policy not found")
	}
	if u.isGlobalAdmin() {
		return pol, nil
	}
	if !pol.TenantID.Valid {
		return db.MailPolicy{}, huma.Error403Forbidden("policy outside tenant scope")
	}
	if err := s.requireTenantAccess(u, pol.TenantID.Bytes); err != nil {
		return db.MailPolicy{}, err
	}
	return pol, nil
}

func (s *server) requireMailRuleAccess(ctx context.Context, u *authUser, ruleID uuid.UUID) (db.MailRule, error) {
	rule, err := s.store.Q.GetMailRule(ctx, ruleID)
	if err != nil {
		return db.MailRule{}, huma.Error404NotFound("rule not found")
	}
	if rule.PolicyID.Valid {
		if _, pErr := s.requirePolicyAccess(ctx, u, rule.PolicyID.Bytes); pErr != nil {
			return db.MailRule{}, pErr
		}
		return rule, nil
	}
	if rule.MailboxID.Valid {
		if _, _, mErr := s.requireMailboxAccess(ctx, u, rule.MailboxID.Bytes); mErr != nil {
			return db.MailRule{}, mErr
		}
		return rule, nil
	}
	if !u.isGlobalAdmin() {
		return db.MailRule{}, huma.Error403Forbidden("rule outside tenant scope")
	}
	return rule, nil
}

func (s *server) registerMailRuleRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-policies-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/policies",
		Summary:     "List reusable filter policies with rule & mailbox counts",
		Tags:        []string{"Mail Filters"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []PolicyDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.MailPolicy
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListMailPolicies(ctx)
		} else {
			rows, err = s.store.Q.ListMailPoliciesByTenant(ctx, db.ToPgUUID(&u.TenantID))
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		ruleCounts := map[uuid.UUID]int{}
		if rcs, rcErr := s.store.Q.CountRulesByPolicy(ctx); rcErr == nil {
			for _, rc := range rcs {
				if p := db.FromPgUUID(rc.PolicyID); p != nil {
					ruleCounts[*p] = int(rc.RuleCount)
				}
			}
		}
		mbCounts := map[uuid.UUID]int{}
		if mcs, mcErr := s.store.Q.CountMailboxesByPolicy(ctx); mcErr == nil {
			for _, mc := range mcs {
				mbCounts[mc.PolicyID] = int(mc.MailboxCount)
			}
		}
		items := make([]PolicyDTO, 0, len(rows))
		for _, p := range rows {
			var emails []string
			if mbs, mErr := s.store.Q.ListMailboxesByPolicy(ctx, p.ID); mErr == nil {
				for _, m := range mbs {
					emails = append(emails, m.Email)
				}
			}
			items = append(items, PolicyDTO{
				ID:           p.ID.String(),
				Name:         p.Name,
				Description:  p.Description,
				RuleCount:    ruleCounts[p.ID],
				MailboxCount: mbCounts[p.ID],
				Mailboxes:    emails,
			})
		}
		return &struct {
			Body struct {
				Items []PolicyDTO `json:"items"`
			}
		}{Body: struct {
			Items []PolicyDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-policies-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/policies",
		Summary:     "Create a reusable filter policy",
		Tags:        []string{"Mail Filters"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name        string `json:"name" minLength:"1"`
			Description string `json:"description,omitempty"`
		}
	}) (*struct {
		Body PolicyDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		p, err := s.store.Q.CreateMailPolicy(ctx, db.CreateMailPolicyParams{
			TenantID:    db.ToPgUUID(&u.TenantID),
			Name:        strings.TrimSpace(in.Body.Name),
			Description: strings.TrimSpace(in.Body.Description),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct{ Body PolicyDTO }{Body: PolicyDTO{ID: p.ID.String(), Name: p.Name, Description: p.Description}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-policies-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/policies/{id}",
		Summary:     "Update a reusable filter policy name and description",
		Tags:        []string{"Mail Filters"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name        string `json:"name" minLength:"1"`
			Description string `json:"description,omitempty"`
		}
	}) (*struct {
		Body PolicyDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if _, err := s.requirePolicyAccess(ctx, u, id); err != nil {
			return nil, err
		}
		p, err := s.store.Q.UpdateMailPolicy(ctx, db.UpdateMailPolicyParams{
			ID:          id,
			Name:        strings.TrimSpace(in.Body.Name),
			Description: strings.TrimSpace(in.Body.Description),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct{ Body PolicyDTO }{Body: PolicyDTO{ID: p.ID.String(), Name: p.Name, Description: p.Description}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-policies-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/policies/{id}",
		Summary:     "Delete a reusable filter policy",
		Tags:        []string{"Mail Filters"},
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
		if _, err := s.requirePolicyAccess(ctx, u, id); err != nil {
			return nil, err
		}
		if err := s.store.Q.DeleteMailPolicy(ctx, id); err != nil {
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

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailbox-policies-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/mailboxes/{id}/policies",
		Summary:     "Get ordered filter policies attached to a mailbox",
		Tags:        []string{"Mail Filters"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Items []PolicyDTO `json:"items"`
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
		if _, _, err := s.requireMailboxAccess(ctx, u, id); err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListPoliciesByMailbox(ctx, id)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		ruleCounts := map[uuid.UUID]int{}
		if rcs, rcErr := s.store.Q.CountRulesByPolicy(ctx); rcErr == nil {
			for _, rc := range rcs {
				if p := db.FromPgUUID(rc.PolicyID); p != nil {
					ruleCounts[*p] = int(rc.RuleCount)
				}
			}
		}
		items := make([]PolicyDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, PolicyDTO{
				ID:          r.ID.String(),
				Name:        r.Name,
				Description: r.Description,
				RuleCount:   ruleCounts[r.ID],
			})
		}
		return &struct {
			Body struct {
				Items []PolicyDTO `json:"items"`
			}
		}{Body: struct {
			Items []PolicyDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailbox-policies-set",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/mailboxes/{id}/policies",
		Summary:     "Set ordered filter policies attached to a mailbox",
		Tags:        []string{"Mail Filters"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			PolicyIDs []string `json:"policy_ids"`
		}
	}) (*struct {
		Body struct {
			PolicyIDs []string `json:"policy_ids"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		mbID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if _, _, err := s.requireMailboxAccess(ctx, u, mbID); err != nil {
			return nil, err
		}
		for _, rawPID := range in.Body.PolicyIDs {
			pid, pErr := uuid.Parse(rawPID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid policy_id: " + rawPID)
			}
			if _, pErr := s.requirePolicyAccess(ctx, u, pid); pErr != nil {
				return nil, pErr
			}
		}
		if err := s.store.Q.ClearMailboxPolicies(ctx, mbID); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		attached := make([]string, 0, len(in.Body.PolicyIDs))
		for idx, rawPID := range in.Body.PolicyIDs {
			pid, pErr := uuid.Parse(rawPID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid policy_id: " + rawPID)
			}
			if err := s.store.Q.AttachMailboxPolicy(ctx, db.AttachMailboxPolicyParams{
				MailboxID: mbID,
				PolicyID:  pid,
				SortOrder: int32((idx + 1) * 10),
			}); err != nil {
				return nil, huma.Error400BadRequest(err.Error())
			}
			attached = append(attached, pid.String())
		}
		return &struct {
			Body struct {
				PolicyIDs []string `json:"policy_ids"`
			}
		}{Body: struct {
			PolicyIDs []string `json:"policy_ids"`
		}{PolicyIDs: attached}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/rules",
		Summary:     "List inbound/outbound filtering rules for a mailbox or policy",
		Tags:        []string{"Mail Rules"},
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		MailboxID string `query:"mailbox_id,omitempty"`
		PolicyID  string `query:"policy_id,omitempty"`
		Direction string `query:"direction,omitempty"`
	}) (*struct {
		Body struct {
			Items []MailRuleDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.MailRule
		if in.PolicyID != "" {
			pid, pErr := uuid.Parse(in.PolicyID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid policy_id")
			}
			if _, pErr := s.requirePolicyAccess(ctx, u, pid); pErr != nil {
				return nil, pErr
			}
			rows, err = s.store.Q.ListMailRulesByPolicy(ctx, db.ListMailRulesByPolicyParams{
				PolicyID: db.ToPgUUID(&pid),
				Column2:  in.Direction,
			})
		} else {
			mbID, mErr := uuid.Parse(in.MailboxID)
			if mErr != nil {
				return nil, huma.Error400BadRequest("mailbox_id or policy_id is required")
			}
			if _, _, mErr := s.requireMailboxAccess(ctx, u, mbID); mErr != nil {
				return nil, mErr
			}
			rows, err = s.store.Q.ListMailRulesByMailbox(ctx, db.ListMailRulesByMailboxParams{
				MailboxID: db.ToPgUUID(&mbID),
				Column2:   in.Direction,
			})
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]MailRuleDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toMailRuleDTO(r))
		}
		return &struct {
			Body struct {
				Items []MailRuleDTO `json:"items"`
			}
		}{Body: struct {
			Items []MailRuleDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/rules",
		Summary:     "Create an inbound or outbound rule for a mailbox or policy",
		Tags:        []string{"Mail Rules"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			MailboxID  string            `json:"mailbox_id,omitempty"`
			PolicyID   string            `json:"policy_id,omitempty"`
			Direction  string            `json:"direction" enum:"inbound,outbound"`
			Name       string            `json:"name" minLength:"1"`
			Priority   int32             `json:"priority" default:"100"`
			MatchMode  string            `json:"match_mode" enum:"all,any" default:"all"`
			Conditions []rules.Condition `json:"conditions"`
			Actions    []rules.Action    `json:"actions"`
			IsActive   bool              `json:"is_active" default:"true"`
		}
	}) (*struct {
		Body MailRuleDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		var mbPg, polPg pgtype.UUID
		if in.Body.PolicyID != "" {
			pid, pErr := uuid.Parse(in.Body.PolicyID)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid policy_id")
			}
			if _, pErr := s.requirePolicyAccess(ctx, u, pid); pErr != nil {
				return nil, pErr
			}
			polPg = db.ToPgUUID(&pid)
		} else {
			mbID, mErr := uuid.Parse(in.Body.MailboxID)
			if mErr != nil {
				return nil, huma.Error400BadRequest("mailbox_id or policy_id is required")
			}
			if _, _, mErr := s.requireMailboxAccess(ctx, u, mbID); mErr != nil {
				return nil, mErr
			}
			mbPg = db.ToPgUUID(&mbID)
		}
		matchMode := in.Body.MatchMode
		if matchMode != "any" {
			matchMode = "all"
		}
		condBytes, _ := json.Marshal(in.Body.Conditions)
		actBytes, _ := json.Marshal(in.Body.Actions)
		r, err := s.store.Q.CreateMailRule(ctx, db.CreateMailRuleParams{
			MailboxID:      mbPg,
			PolicyID:       polPg,
			Direction:      in.Body.Direction,
			Name:           in.Body.Name,
			Priority:       in.Body.Priority,
			MatchMode:      matchMode,
			ConditionsJson: condBytes,
			ActionsJson:    actBytes,
			IsActive:       in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "mail.rule_create", "mail_rule", r.ID.String(), map[string]any{"direction": r.Direction, "name": r.Name})
		return &struct{ Body MailRuleDTO }{Body: toMailRuleDTO(r)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-reorder",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/rules/reorder",
		Summary:     "Save the evaluation order of mail rules",
		Tags:        []string{"Mail Rules"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			IDs []string `json:"ids"`
		}
	}) (*struct {
		Body struct {
			Updated int `json:"updated"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		parsedIDs := make([]uuid.UUID, 0, len(in.Body.IDs))
		for _, rawID := range in.Body.IDs {
			id, err := uuid.Parse(rawID)
			if err != nil {
				return nil, huma.Error400BadRequest("invalid uuid: " + rawID)
			}
			if _, err := s.requireMailRuleAccess(ctx, u, id); err != nil {
				return nil, err
			}
			parsedIDs = append(parsedIDs, id)
		}
		for idx, id := range parsedIDs {
			if err := s.store.Q.UpdateMailRulePriority(ctx, db.UpdateMailRulePriorityParams{
				ID:       id,
				Priority: int32((idx + 1) * 10),
			}); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		return &struct {
			Body struct {
				Updated int `json:"updated"`
			}
		}{Body: struct {
			Updated int `json:"updated"`
		}{Updated: len(in.Body.IDs)}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/rules/{id}",
		Summary:     "Update an existing inbound or outbound rule",
		Tags:        []string{"Mail Rules"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name       string            `json:"name" minLength:"1"`
			Priority   int32             `json:"priority" default:"100"`
			MatchMode  string            `json:"match_mode" enum:"all,any" default:"all"`
			Conditions []rules.Condition `json:"conditions"`
			Actions    []rules.Action    `json:"actions"`
			IsActive   bool              `json:"is_active" default:"true"`
		}
	}) (*struct {
		Body MailRuleDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if _, err := s.requireMailRuleAccess(ctx, u, id); err != nil {
			return nil, err
		}
		matchMode := in.Body.MatchMode
		if matchMode != "any" {
			matchMode = "all"
		}
		condBytes, _ := json.Marshal(in.Body.Conditions)
		actBytes, _ := json.Marshal(in.Body.Actions)
		r, err := s.store.Q.UpdateMailRule(ctx, db.UpdateMailRuleParams{
			ID:             id,
			Name:           in.Body.Name,
			Priority:       in.Body.Priority,
			MatchMode:      matchMode,
			ConditionsJson: condBytes,
			ActionsJson:    actBytes,
			IsActive:       in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "mail.rule_update", "mail_rule", r.ID.String(), map[string]any{"direction": r.Direction, "name": r.Name})
		return &struct{ Body MailRuleDTO }{Body: toMailRuleDTO(r)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/rules/{id}",
		Summary:     "Delete a mail rule",
		Tags:        []string{"Mail Rules"},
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
		if _, err := s.requireMailRuleAccess(ctx, u, id); err != nil {
			return nil, err
		}
		if err := s.store.Q.DeleteMailRule(ctx, id); err != nil {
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

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-rules-simulate",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/rules/simulate",
		Summary:     "Simulate how a mailbox's inbound or outbound rules handle a sample email",
		Tags:        []string{"Mail Rules"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			MailboxEmail   string   `json:"mailbox_email"`
			Direction      string   `json:"direction" enum:"inbound,outbound"`
			Sender         string   `json:"sender"`
			Recipients     []string `json:"recipients"`
			Subject        string   `json:"subject"`
			Body           string   `json:"body,omitempty"`
			ReplyTo        string   `json:"reply_to,omitempty"`
			AttachmentExts []string `json:"attachment_exts,omitempty"`
			SizeBytes      int64    `json:"size_bytes,omitempty"`
			SpamScore      float64  `json:"spam_score,omitempty"`
			ClientIP       string   `json:"client_ip,omitempty"`
		}
	}) (*struct {
		Body rules.EvalResult
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		mbID, _, _, ruleList, found, err := s.store.LookupMailboxRules(ctx, in.Body.MailboxEmail, rules.Direction(in.Body.Direction))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if !found {
			return nil, huma.Error404NotFound("mailbox not found")
		}
		if _, _, err := s.requireMailboxAccess(ctx, u, mbID); err != nil {
			return nil, err
		}
		hdrs := map[string][]string{}
		if strings.TrimSpace(in.Body.ReplyTo) != "" {
			hdrs["Reply-To"] = []string{strings.TrimSpace(in.Body.ReplyTo)}
		}
		res := rules.Evaluate(ruleList, rules.MessageContext{
			Direction:      rules.Direction(in.Body.Direction),
			Sender:         in.Body.Sender,
			Recipients:     in.Body.Recipients,
			Subject:        in.Body.Subject,
			Body:           in.Body.Body,
			Headers:        hdrs,
			AttachmentExts: in.Body.AttachmentExts,
			SizeBytes:      in.Body.SizeBytes,
			SpamScore:      in.Body.SpamScore,
			ClientIP:       in.Body.ClientIP,
		})
		return &struct{ Body rules.EvalResult }{Body: res}, nil
	})
}
