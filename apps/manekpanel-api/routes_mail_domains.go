package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

type DomainDTO struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DKIMSelector  string `json:"dkim_selector"`
	DKIMPublic    string `json:"dkim_public"`
	CatchAllEmail string `json:"catch_all_email"`
	MailRouting   string `json:"mail_routing"`
	MTASTSEnabled bool   `json:"mta_sts_enabled"`
	Status        string `json:"status"`
	DeleteError   string `json:"delete_error,omitempty"`
	DeletedAt     string `json:"deleted_at,omitempty"`
}

func buildDomainDTO(
	id uuid.UUID,
	name string,
	dkimSel, dkimPub, catchAll, routing string,
	mtaSts bool,
	status, delErr string,
	deletedAt pgtype.Timestamptz,
) DomainDTO {
	if routing == "" {
		routing = "local"
	}
	delAt := ""
	if deletedAt.Valid {
		delAt = deletedAt.Time.UTC().Format(time.RFC3339)
	}
	return DomainDTO{
		ID:            id.String(),
		Name:          name,
		DKIMSelector:  dkimSel,
		DKIMPublic:    dkimPub,
		CatchAllEmail: catchAll,
		MailRouting:   routing,
		MTASTSEnabled: mtaSts,
		Status:        status,
		DeleteError:   delErr,
		DeletedAt:     delAt,
	}
}

func (s *server) registerMailDomainRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/domains",
		Summary:     "List active mail domains",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []DomainDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var items []DomainDTO
		if u.isGlobalAdmin() {
			rows, rErr := s.store.Q.ListDomains(ctx)
			if rErr != nil {
				return nil, huma.Error500InternalServerError(rErr.Error())
			}
			items = make([]DomainDTO, 0, len(rows))
			for _, d := range rows {
				items = append(items, buildDomainDTO(
					d.ID, d.Name,
					d.DkimSelector, d.DkimPublic, d.CatchAllEmail, d.MailRouting,
					d.MtaStsEnabled, d.Status, d.DeleteError, d.DeletedAt,
				))
			}
		} else {
			rows, rErr := s.store.Q.ListDomainsByTenant(ctx, u.TenantID)
			if rErr != nil {
				return nil, huma.Error500InternalServerError(rErr.Error())
			}
			items = make([]DomainDTO, 0, len(rows))
			for _, d := range rows {
				items = append(items, buildDomainDTO(
					d.ID, d.Name,
					d.DkimSelector, d.DkimPublic, d.CatchAllEmail, d.MailRouting,
					d.MtaStsEnabled, d.Status, d.DeleteError, d.DeletedAt,
				))
			}
		}
		return &struct {
			Body struct {
				Items []DomainDTO `json:"items"`
			}
		}{Body: struct {
			Items []DomainDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-trashed",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/domains/trashed",
		Summary:     "List soft-deleted mail domains awaiting restore or permanent purge",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []DomainDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var items []DomainDTO
		if u.isGlobalAdmin() {
			rows, rErr := s.store.Q.ListTrashedDomains(ctx)
			if rErr != nil {
				return nil, huma.Error500InternalServerError(rErr.Error())
			}
			items = make([]DomainDTO, 0, len(rows))
			for _, d := range rows {
				items = append(items, buildDomainDTO(
					d.ID, d.Name,
					d.DkimSelector, d.DkimPublic, d.CatchAllEmail, d.MailRouting,
					d.MtaStsEnabled, d.Status, d.DeleteError, d.DeletedAt,
				))
			}
		} else {
			rows, rErr := s.store.Q.ListTrashedDomainsByTenant(ctx, u.TenantID)
			if rErr != nil {
				return nil, huma.Error500InternalServerError(rErr.Error())
			}
			items = make([]DomainDTO, 0, len(rows))
			for _, d := range rows {
				items = append(items, buildDomainDTO(
					d.ID, d.Name,
					d.DkimSelector, d.DkimPublic, d.CatchAllEmail, d.MailRouting,
					d.MtaStsEnabled, d.Status, d.DeleteError, d.DeletedAt,
				))
			}
		}
		return &struct {
			Body struct {
				Items []DomainDTO `json:"items"`
			}
		}{Body: struct {
			Items []DomainDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/domains",
		Summary:     "Add a mail domain, generate RSA-2048 DKIM keys, and provision in Stalwart",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name          string `json:"name" minLength:"3"`
			CatchAllEmail string `json:"catch_all_email,omitempty"`
			MailRouting   string `json:"mail_routing,omitempty" enum:"local,remote" default:"local"`
		}
	}) (*struct {
		Body DomainDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		domName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Body.Name), "."))
		if !nginx.IsValidDomain(domName) {
			return nil, huma.Error400BadRequest("invalid domain name")
		}
		if s.isReservedPanelHostname(ctx, domName) {
			return nil, huma.Error400BadRequest(domName + " is reserved as the server's primary hostname (configured in Server Settings -> Mail Identity & DNS); add its parent domain or another subdomain instead")
		}
		if existing, gErr := s.store.Q.GetDomainByName(ctx, domName); gErr == nil {
			if existing.DeletedAt.Valid {
				return nil, huma.Error409Conflict("domain is currently in Trash — restore it from the Trash tab or purge it permanently first")
			}
			return nil, huma.Error409Conflict("domain already exists")
		}

		privPEM, pubTXT, err := cloudflare.GenerateDKIMKeypair()
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		dkimPrivEnc, err := s.box.Encrypt([]byte(privPEM))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		routing := in.Body.MailRouting
		if routing != "remote" {
			routing = "local"
		}
		dom, err := s.store.Q.CreateDomain(ctx, db.CreateDomainParams{
			TenantID:       u.TenantID,
			Name:           domName,
			Status:         "active",
			MailRouting:    routing,
			DkimSelector:   s.effectiveDKIMSelector(ctx),
			DkimPrivateEnc: dkimPrivEnc,
			DkimPublic:     pubTXT,
			CatchAllEmail:  strings.ToLower(strings.TrimSpace(in.Body.CatchAllEmail)),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		_ = s.store.Q.LinkWebsitesToDomain(ctx, db.LinkWebsitesToDomainParams{
			DomainID: db.ToPgUUID(&dom.ID),
			Lower:    dom.Name,
		})
		_ = s.store.Q.LinkSFTPToDomain(ctx, db.LinkSFTPToDomainParams{
			DomainID: db.ToPgUUID(&dom.ID),
			Lower:    dom.Name,
		})
		if s.stalwart != nil {
			if cErr := s.stalwart.ConfigureDomain(ctx, dom.Name, dom.CatchAllEmail, dom.MailRouting == "remote"); cErr != nil {
				return nil, huma.Error502BadGateway("domain saved to DB, but Stalwart configure failed: " + cErr.Error())
			}
			if dErr := s.stalwart.SyncDKIMSignature(ctx, dom.Name, dom.DkimSelector, privPEM); dErr != nil {
				return nil, huma.Error502BadGateway("domain saved to DB, but Stalwart DKIM sync failed: " + dErr.Error())
			}
		}
		s.audit(ctx, &u.ID, "mail.domain_create", "domain", dom.ID.String(), map[string]any{"name": dom.Name, "dkim_selector": dom.DkimSelector})
		s.triggerDomainDNSVerifyAsync(dom.ID)
		return &struct{ Body DomainDTO }{Body: buildDomainDTO(
			dom.ID, dom.Name,
			dom.DkimSelector, dom.DkimPublic, dom.CatchAllEmail, dom.MailRouting,
			dom.MtaStsEnabled, dom.Status, dom.DeleteError, dom.DeletedAt,
		)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/mail/domains/{id}/settings",
		Summary:     "Update catch-all address, local vs remote MX routing, and opt-in MTA-STS for a domain",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			CatchAllEmail string `json:"catch_all_email"`
			MailRouting   string `json:"mail_routing" enum:"local,remote"`
			MTASTSEnabled bool   `json:"mta_sts_enabled"`
		}
	}) (*struct {
		Body DomainDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		if _, err := s.store.Q.UpdateDomainSettings(ctx, db.UpdateDomainSettingsParams{
			DomainID:      id,
			CatchAllEmail: strings.ToLower(strings.TrimSpace(in.Body.CatchAllEmail)),
			MailRouting:   in.Body.MailRouting,
			MtaStsEnabled: in.Body.MTASTSEnabled,
		}); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		dom, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.ConfigureDomain(ctx, dom.Name, dom.CatchAllEmail, dom.MailRouting == "remote"); sErr != nil {
				return nil, huma.Error502BadGateway("saved to DB, but Stalwart sync failed: " + sErr.Error())
			}
		}
		if s.agent != nil {
			panelHost := s.effectiveHostname(ctx)
			for _, prefix := range []string{"mta-sts", "autoconfig"} {
				sub := prefix + "." + dom.Name
				if dom.MtaStsEnabled {
					if httpConf, rErr := nginx.RenderMailSubdomainProxy(sub, false); rErr == nil {
						_ = s.agent.WriteWebsiteConfig(ctx, rpc.WebsiteConfigParams{Domain: sub, Content: httpConf})
					}
					if sslConf, rErr := nginx.RenderMailSubdomainProxy(sub, true); rErr == nil {
						sslCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
						if sslRes, sslErr := s.agent.IssueSSL(sslCtx, rpc.IssueSSLParams{
							Domain:       sub,
							Email:        u.Email,
							NginxContent: sslConf,
						}); sslErr == nil && sslRes != nil {
							_, _ = s.store.Q.UpsertSSLCertificate(ctx, db.UpsertSSLCertificateParams{
								Scope:     "mail_subdomain",
								DomainID:  db.ToPgUUID(&dom.ID),
								Domain:    sub,
								CertPath:  sslRes.CertPath,
								KeyPath:   sslRes.KeyPath,
								Issuer:    "letsencrypt",
								ExpiresAt: sslRes.ExpiresAt,
								AutoRenew: true,
							})
						}
						cancel()
					}
				} else {
					_ = s.agent.CleanupWebsite(ctx, rpc.DomainCleanupParams{
						Domain:      sub,
						DeleteCerts: true,
						ProtectHost: panelHost,
					})
					_ = s.store.Q.DeleteSSLCertificateByDomain(ctx, sub)
				}
			}
		}
		s.audit(ctx, &u.ID, "mail.domain_settings", "domain", dom.ID.String(), map[string]any{"catch_all": dom.CatchAllEmail, "mail_routing": dom.MailRouting, "mta_sts_enabled": dom.MtaStsEnabled})
		s.triggerDomainDNSVerifyAsync(dom.ID)
		return &struct{ Body DomainDTO }{Body: buildDomainDTO(
			dom.ID, dom.Name,
			dom.DkimSelector, dom.DkimPublic, dom.CatchAllEmail, dom.MailRouting,
			dom.MtaStsEnabled, dom.Status, dom.DeleteError, dom.DeletedAt,
		)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-dkim-rotate",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/domains/{id}/dkim/rotate",
		Summary:     "Rotate the domain RSA-2048 DKIM key and increment the selector in PostgreSQL and Stalwart",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body DomainDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		nextSel := nextDKIMSelector(s.effectiveDKIMSelector(ctx), existing.DkimSelector)
		privPEM, pubTXT, err := cloudflare.GenerateDKIMKeypair()
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		dkimPrivEnc, err := s.box.Encrypt([]byte(privPEM))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if _, err := s.store.Q.RotateDomainDKIM(ctx, db.RotateDomainDKIMParams{
			DomainID:       id,
			DkimSelector:   nextSel,
			DkimPrivateEnc: dkimPrivEnc,
			DkimPublic:     pubTXT,
		}); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		dom, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if s.stalwart != nil {
			if sErr := s.stalwart.SyncDKIMSignature(ctx, dom.Name, dom.DkimSelector, privPEM); sErr != nil {
				return nil, huma.Error502BadGateway("DB rotated, but Stalwart DKIM sync failed: " + sErr.Error())
			}
		}
		s.audit(ctx, &u.ID, "mail.domain_dkim_rotate", "domain", dom.ID.String(), map[string]any{"dkim_selector": dom.DkimSelector})
		s.triggerDomainDNSVerifyAsync(dom.ID)
		return &struct{ Body DomainDTO }{Body: buildDomainDTO(
			dom.ID, dom.Name,
			dom.DkimSelector, dom.DkimPublic, dom.CatchAllEmail, dom.MailRouting,
			dom.MtaStsEnabled, dom.Status, dom.DeleteError, dom.DeletedAt,
		)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-impact",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/domains/{id}/impact",
		Summary:     "Inspect every mail, file, cert, database, and website item linked to a domain before deletion",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body DomainImpactDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		domRow, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, domRow.TenantID); err != nil {
			return nil, err
		}
		impact, err := s.scanDomainImpact(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		return &struct{ Body DomainImpactDTO }{Body: *impact}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-restore",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/domains/{id}/restore",
		Summary:     "Restore a soft-deleted domain from Trash",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body DomainDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		dom, err := s.restoreDomain(ctx, u.ID, id)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct{ Body DomainDTO }{Body: buildDomainDTO(
			dom.ID, dom.Name,
			dom.DkimSelector, dom.DkimPublic, dom.CatchAllEmail, dom.MailRouting,
			dom.MtaStsEnabled, dom.Status, dom.DeleteError, dom.DeletedAt,
		)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/mail/domains/{id}",
		Summary:     "Move a domain to Trash or permanently delete all associated records and files",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie          string `header:"Cookie"`
		ID              string `path:"id"`
		Permanent       bool   `query:"permanent" default:"false"`
		DeleteWebsites  bool   `query:"delete_websites" default:"false"`
		DeleteDatabases bool   `query:"delete_databases" default:"false"`
		DeleteLedger    bool   `query:"delete_ledger" default:"true"`
		Force           bool   `query:"force" default:"false"`
	}) (*struct {
		Body struct {
			Action    string `json:"action"`
			Deleted   bool   `json:"deleted"`
			Trashed   bool   `json:"trashed"`
			JobID     string `json:"job_id,omitempty"`
			JobStatus string `json:"job_status,omitempty"`
			Error     string `json:"error,omitempty"`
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
		existing, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		out := &struct {
			Body struct {
				Action    string `json:"action"`
				Deleted   bool   `json:"deleted"`
				Trashed   bool   `json:"trashed"`
				JobID     string `json:"job_id,omitempty"`
				JobStatus string `json:"job_status,omitempty"`
				Error     string `json:"error,omitempty"`
			}
		}{}
		if !in.Permanent {
			if _, err := s.trashDomain(ctx, u.ID, id); err != nil {
				return nil, huma.Error400BadRequest(err.Error())
			}
			out.Body.Action = "trashed"
			out.Body.Trashed = true
			return out, nil
		}

		opts := DomainPurgeOptions{
			DeleteWebsites:  in.DeleteWebsites,
			DeleteDatabases: in.DeleteDatabases,
			DeleteLedger:    in.DeleteLedger,
			ForceDBOnly:     in.Force,
		}
		job, err := s.enqueueDomainPurge(ctx, u.ID, id, opts)
		if err != nil {
			return nil, huma.Error409Conflict(err.Error())
		}
		latest := s.waitJobBriefly(ctx, job.ID, 3*time.Second)
		out.Body.Action = "purge"
		out.Body.JobID = job.ID.String()
		out.Body.JobStatus = latest.Status
		out.Body.Error = latest.ErrorText
		out.Body.Deleted = latest.Status == "completed"
		if latest.Status == "failed" {
			return nil, huma.Error502BadGateway("domain purge stopped before removing the database record: " + latest.ErrorText)
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domain-dns-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/mail/domains/{id}/dns",
		Summary:     "Get recommended MX/SPF/DKIM/DMARC/SRV records and verification results",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie   string `header:"Cookie"`
		ID       string `path:"id"`
		ServerIP string `query:"server_ip,omitempty"`
	}) (*struct {
		Body struct {
			Recommended    []cloudflare.DesiredRecord    `json:"recommended"`
			Checks         []db.DnsCheck                 `json:"checks"`
			ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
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
		dom, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		includeBrevo := s.domainUsesBrevo(ctx, dom.ID)
		mailHost := s.effectiveHostname(ctx)
		idCtx, cancelID := context.WithTimeout(ctx, 3*time.Second)
		serverID := cloudflare.CheckServerMailIdentity(idCtx, mailHost)
		cancelID()
		serverIP := strings.TrimSpace(in.ServerIP)
		if serverIP == "" {
			serverIP = firstNonEmptyStr(serverID.IPv4, s.effectiveServerIP(ctx, mailHost))
		}
		recs := cloudflare.BuildRequiredRecords(dom.Name, mailHost, serverIP, dom.DkimSelector, dom.DkimPublic, includeBrevo, dom.MtaStsEnabled)
		checks, _ := s.store.Q.ListDNSChecksByDomain(ctx, dom.ID)
		out := &struct {
			Body struct {
				Recommended    []cloudflare.DesiredRecord    `json:"recommended"`
				Checks         []db.DnsCheck                 `json:"checks"`
				ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
			}
		}{}
		out.Body.Recommended = recs
		out.Body.Checks = checks
		out.Body.ServerIdentity = serverID
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domain-dns-sync",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/domains/{id}/dns/sync",
		Summary:     "Verify live MX/SPF/DKIM/DMARC/TLS-RPT/SRV propagation",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			ServerIP string `json:"server_ip,omitempty"`
			Verify   bool   `json:"verify" default:"true"`
		}
	}) (*struct {
		Body struct {
			Synced bool          `json:"synced"`
			Checks []db.DnsCheck `json:"checks"`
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
		dom, err := s.store.Q.GetDomain(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("domain not found")
		}
		if err := s.requireTenantAccess(u, dom.TenantID); err != nil {
			return nil, err
		}
		saved := s.verifyAndSaveDomainDNS(ctx, dom, in.Body.ServerIP)
		synced := len(saved) > 0
		s.audit(ctx, &u.ID, "mail.dns_sync", "domain", dom.ID.String(), map[string]any{"synced": synced})
		out := &struct {
			Body struct {
				Synced bool          `json:"synced"`
				Checks []db.DnsCheck `json:"checks"`
			}
		}{}
		out.Body.Synced = synced
		out.Body.Checks = saved
		return out, nil
	})
}

func (s *server) verifyAndSaveDomainDNS(ctx context.Context, dom db.GetDomainRow, explicitServerIP string) []db.DnsCheck {
	if s.store == nil || dom.DeletedAt.Valid {
		return nil
	}
	includeBrevo := s.domainUsesBrevo(ctx, dom.ID)
	mailHost := s.effectiveHostname(ctx)
	serverIP := strings.TrimSpace(explicitServerIP)
	if serverIP == "" {
		serverIP = s.effectiveServerIP(ctx, mailHost)
	}
	recs := cloudflare.BuildRequiredRecords(dom.Name, mailHost, serverIP, dom.DkimSelector, dom.DkimPublic, includeBrevo, dom.MtaStsEnabled)
	var saved []db.DnsCheck
	for _, res := range cloudflare.VerifyLive(ctx, recs) {
		row, err := s.store.Q.UpsertDNSCheck(ctx, db.UpsertDNSCheckParams{
			DomainID:   dom.ID,
			RecordType: res.Type,
			RecordName: res.Name,
			Expected:   res.Expected,
			Actual:     res.Actual,
			IsValid:    res.IsValid,
		})
		if err == nil {
			saved = append(saved, row)
		}
	}
	return saved
}

func (s *server) triggerDomainDNSVerifyAsync(domainID uuid.UUID) {
	if s.store == nil || domainID == uuid.Nil {
		return
	}
	baseCtx := s.appCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		vCtx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
		defer cancel()
		dom, err := s.store.Q.GetDomain(vCtx, domainID)
		if err != nil || dom.DeletedAt.Valid {
			return
		}
		_ = s.verifyAndSaveDomainDNS(vCtx, dom, "")
	}()
}

func nextDKIMSelector(base, current string) string {
	b := strings.ToLower(strings.TrimSpace(base))
	if b == "" {
		b = "manekpanel"
	}
	cur := strings.ToLower(strings.TrimSpace(current))
	if cur == "" {
		return b
	}
	if cur == b {
		return b + "2"
	}
	if strings.HasPrefix(cur, b) {
		if n, err := strconv.Atoi(strings.TrimPrefix(cur, b)); err == nil && n >= 2 {
			return b + strconv.Itoa(n+1)
		}
	}
	curRoot := strings.TrimRight(cur, "0123456789")
	if curRoot != "" {
		if n, err := strconv.Atoi(strings.TrimPrefix(cur, curRoot)); err == nil && n >= 2 {
			return curRoot + strconv.Itoa(n+1)
		}
		if cur == curRoot {
			return curRoot + "2"
		}
	}
	return b + "2"
}
