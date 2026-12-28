package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

var (
	safeHostingDBIdentRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`)
	reservedHostingDBIDs = map[string]bool{
		"postgres": true, "template0": true, "template1": true,
		"mysql": true, "information_schema": true, "performance_schema": true,
		"sys": true, "mariadb": true, "root": true, "panel": true,
		"manekpanel": true, "admin": true, "pg_catalog": true, "pg_toast": true,
	}
)

func validateHostingDBIdentifier(id string) error {
	if !safeHostingDBIdentRe.MatchString(id) {
		return fmt.Errorf("invalid db_name or db_user identifier")
	}
	low := strings.ToLower(id)
	if reservedHostingDBIDs[low] || strings.HasPrefix(low, "pg_") {
		return fmt.Errorf("reserved database identifier %q", id)
	}
	return nil
}

func canonicalWebTarget(target string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(target))
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return "/var/www", nil
	}
	var cand string
	if cleaned == "/var/www" || strings.HasPrefix(cleaned, "/var/www/") {
		cand = cleaned
	} else {
		rel := strings.TrimPrefix(cleaned, "/")
		cand = filepath.Join("/var/www", rel)
	}
	relCheck, err := filepath.Rel("/var/www", cand)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes /var/www")
	}
	return cand, nil
}

func (s *server) tenantAllowedWebRoots(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	seen := map[string]bool{}
	var roots []string
	addRoot := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c != "/var/www" && strings.HasPrefix(c, "/var/www/") && !seen[c] {
			seen[c] = true
			roots = append(roots, c)
		}
	}
	doms, err := s.store.Q.ListDomainsByTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, d := range doms {
		addRoot(filepath.Join("/var/www", strings.ToLower(strings.TrimSpace(d.Name))))
	}
	sites, err := s.store.Q.ListWebsitesByTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, w := range sites {
		addRoot(filepath.Join("/var/www", strings.ToLower(strings.TrimSpace(w.Domain))))
		addRoot(w.DocRoot)
	}
	return roots, nil
}

func pathWithinRoots(cand string, roots []string) bool {
	for _, r := range roots {
		if cand == r || strings.HasPrefix(cand, r+"/") {
			return true
		}
	}
	return false
}

func (s *server) ensureTenantFileScope(ctx context.Context, u *authUser, extraAllowedRoots []string, targets ...string) error {
	if u.isGlobalAdmin() {
		return nil
	}
	roots, err := s.tenantAllowedWebRoots(ctx, u.TenantID)
	if err != nil {
		return huma.Error500InternalServerError(err.Error())
	}
	for _, er := range extraAllowedRoots {
		c := filepath.Clean(strings.TrimSpace(er))
		if c != "/var/www" && strings.HasPrefix(c, "/var/www/") {
			roots = append(roots, c)
		}
	}
	for _, t := range targets {
		cand, err := canonicalWebTarget(t)
		if err != nil || cand == "/var/www" || !pathWithinRoots(cand, roots) {
			return huma.Error403Forbidden("path outside tenant scope")
		}
	}
	return nil
}

func (s *server) resolveWebsitePHPVersion(ctx context.Context, requested string) (string, error) {
	req := strings.TrimSpace(requested)
	if s.agent == nil {
		if req == "" {
			return "8.3", nil
		}
		return req, nil
	}
	runtimes, err := s.agent.ListPHPRuntimes(ctx)
	if err != nil {
		if req == "" {
			return "8.3", nil
		}
		return req, nil
	}
	if len(runtimes) == 0 {
		return "", huma.Error400BadRequest("PHP runtime selected, but no PHP-FPM version is installed on this server")
	}
	if req == "" {
		for _, rt := range runtimes {
			if rt.Active {
				return rt.Version, nil
			}
		}
		return runtimes[0].Version, nil
	}
	avail := make([]string, 0, len(runtimes))
	for _, rt := range runtimes {
		avail = append(avail, rt.Version)
		if rt.Version == req {
			return req, nil
		}
	}
	return "", huma.Error400BadRequest(fmt.Sprintf("PHP %s FPM is not installed on this server (available: %s)", req, strings.Join(avail, ", ")))
}

func (s *server) registerHostingRoutes() {
	// --- Runtimes & Websites ---
	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-runtimes-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/runtimes",
		Summary:     "List installed PHP-FPM versions and socket status",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			PHP []rpc.PHPRuntimeInfo `json:"php"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly"); err != nil {
			return nil, err
		}
		out := []rpc.PHPRuntimeInfo{}
		if s.agent != nil {
			if list, err := s.agent.ListPHPRuntimes(ctx); err == nil && len(list) > 0 {
				out = list
			}
		}
		return &struct {
			Body struct {
				PHP []rpc.PHPRuntimeInfo `json:"php"`
			}
		}{
			Body: struct {
				PHP []rpc.PHPRuntimeInfo `json:"php"`
			}{PHP: out},
		}, nil
	})

	// --- Websites & AutoSSL ---
	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-websites-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/websites",
		Summary:     "List hosted websites",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []db.Website `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.Website
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListWebsites(ctx)
		} else {
			rows, err = s.store.Q.ListWebsitesByTenant(ctx, u.TenantID)
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct {
			Body struct {
				Items []db.Website `json:"items"`
			}
		}{Body: struct {
			Items []db.Website `json:"items"`
		}{Items: rows}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-websites-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/websites",
		Summary:     "Create a website and configure its Nginx virtual host",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Domain       string   `json:"domain" minLength:"3"`
			Aliases      []string `json:"aliases,omitempty"`
			DocRoot      string   `json:"doc_root,omitempty"`
			RuntimeType  string   `json:"runtime_type" enum:"static,php,proxy" default:"static"`
			PHPVersion   string   `json:"php_version,omitempty"`
			UpstreamPort int32    `json:"upstream_port,omitempty"`
			IssueSSL     bool     `json:"issue_ssl,omitempty" default:"false"`
		}
	}) (*struct {
		Body db.Website
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Body.Domain), "."))
		if !nginx.IsValidDomain(dom) {
			return nil, huma.Error400BadRequest("invalid domain name")
		}
		if s.isReservedPanelHostname(ctx, dom) {
			return nil, huma.Error400BadRequest(dom + " is reserved for the ManekPanel Control Panel and Webmail")
		}
		for _, a := range in.Body.Aliases {
			if s.isReservedPanelHostname(ctx, a) {
				return nil, huma.Error400BadRequest("alias " + strings.ToLower(strings.TrimSpace(a)) + " is reserved for the ManekPanel Control Panel and Webmail")
			}
		}
		if domRow, dErr := s.store.Q.GetDomainByName(ctx, dom); dErr == nil {
			if err := s.requireTenantAccess(u, domRow.TenantID); err != nil {
				return nil, err
			}
		}
		docRoot := strings.TrimSpace(in.Body.DocRoot)
		if docRoot == "" {
			docRoot = filepath.Join("/var/www", dom, "public")
		}
		if !u.isGlobalAdmin() {
			if err := s.ensureTenantFileScope(ctx, u, []string{filepath.Join("/var/www", dom)}, docRoot); err != nil {
				return nil, err
			}
		}
		phpVer := strings.TrimSpace(in.Body.PHPVersion)
		if in.Body.RuntimeType == "php" {
			resolved, rErr := s.resolveWebsitePHPVersion(ctx, phpVer)
			if rErr != nil {
				return nil, rErr
			}
			phpVer = resolved
		}
		conf, err := nginx.RenderSite(nginx.SiteSpec{
			Domain:       dom,
			Aliases:      in.Body.Aliases,
			DocRoot:      docRoot,
			RuntimeType:  in.Body.RuntimeType,
			PHPVersion:   phpVer,
			UpstreamPort: int(in.Body.UpstreamPort),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.agent != nil {
			if err := s.agent.WriteWebsiteConfig(ctx, rpc.WebsiteConfigParams{
				Domain:      dom,
				DocRoot:     docRoot,
				Content:     conf,
				RuntimeType: in.Body.RuntimeType,
				PHPVersion:  phpVer,
			}); err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
		}
		domID := s.matchActiveDomainID(ctx, dom)
		aliases := in.Body.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		for _, a := range aliases {
			if s.isReservedPanelHostname(ctx, a) {
				return nil, huma.Error400BadRequest("alias " + strings.ToLower(strings.TrimSpace(a)) + " is reserved for the ManekPanel Control Panel and Webmail")
			}
		}
		site, err := s.store.Q.CreateWebsite(ctx, db.CreateWebsiteParams{
			TenantID:     u.TenantID,
			Domain:       dom,
			DomainID:     domID,
			Aliases:      aliases,
			DocRoot:      docRoot,
			RuntimeType:  in.Body.RuntimeType,
			PhpVersion:   phpVer,
			UpstreamPort: in.Body.UpstreamPort,
			SslEnabled:   false,
			Status:       "active",
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "hosting.website_create", "website", site.ID.String(), map[string]any{"domain": dom, "runtime": in.Body.RuntimeType})
		if in.Body.IssueSSL {
			updated, sslErr := s.issueWebsiteSSL(ctx, u, site)
			if sslErr != nil {
				return nil, huma.Error502BadGateway("website created, but AutoSSL failed: " + sslErr.Error())
			}
			site = updated
		}
		return &struct{ Body db.Website }{Body: site}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-websites-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/hosting/websites/{id}",
		Summary:     "Update website runtime, aliases, or upstream port and regenerate Nginx config",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Aliases      []string `json:"aliases,omitempty"`
			DocRoot      string   `json:"doc_root,omitempty"`
			RuntimeType  string   `json:"runtime_type" enum:"static,php,proxy" default:"static"`
			PHPVersion   string   `json:"php_version,omitempty"`
			UpstreamPort int32    `json:"upstream_port,omitempty"`
			Status       string   `json:"status" enum:"active,suspended" default:"active"`
		}
	}) (*struct {
		Body db.Website
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetWebsite(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("website not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		docRoot := strings.TrimSpace(in.Body.DocRoot)
		if docRoot == "" {
			docRoot = existing.DocRoot
		}
		if !u.isGlobalAdmin() {
			if err := s.ensureTenantFileScope(ctx, u, []string{filepath.Join("/var/www", existing.Domain)}, docRoot); err != nil {
				return nil, err
			}
		}
		aliases := in.Body.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		for _, a := range aliases {
			if s.isReservedPanelHostname(ctx, a) {
				return nil, huma.Error400BadRequest("alias " + strings.ToLower(strings.TrimSpace(a)) + " is reserved for the ManekPanel Control Panel and Webmail")
			}
		}
		phpVer := strings.TrimSpace(in.Body.PHPVersion)
		if in.Body.RuntimeType == "php" {
			if phpVer == "" {
				phpVer = strings.TrimSpace(existing.PhpVersion)
			}
			resolved, rErr := s.resolveWebsitePHPVersion(ctx, phpVer)
			if rErr != nil {
				return nil, rErr
			}
			phpVer = resolved
		}
		conf, err := nginx.RenderSite(nginx.SiteSpec{
			Domain:       existing.Domain,
			Aliases:      aliases,
			DocRoot:      docRoot,
			RuntimeType:  in.Body.RuntimeType,
			PHPVersion:   phpVer,
			UpstreamPort: int(in.Body.UpstreamPort),
			SSLEnabled:   existing.SslEnabled,
			Suspended:    in.Body.Status == "suspended",
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.agent != nil {
			if err := s.agent.WriteWebsiteConfig(ctx, rpc.WebsiteConfigParams{
				Domain:      existing.Domain,
				DocRoot:     docRoot,
				Content:     conf,
				RuntimeType: in.Body.RuntimeType,
				PHPVersion:  phpVer,
			}); err != nil {
				return nil, huma.Error502BadGateway(err.Error())
			}
		}
		updated, err := s.store.Q.UpdateWebsite(ctx, db.UpdateWebsiteParams{
			ID:           id,
			Aliases:      aliases,
			DocRoot:      docRoot,
			RuntimeType:  in.Body.RuntimeType,
			PhpVersion:   phpVer,
			UpstreamPort: in.Body.UpstreamPort,
			Status:       in.Body.Status,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "hosting.website_update", "website", updated.ID.String(), map[string]any{"domain": updated.Domain, "runtime": updated.RuntimeType})
		return &struct{ Body db.Website }{Body: updated}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-websites-ssl",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/websites/{id}/ssl",
		Summary:     "Issue a Let's Encrypt SSL certificate via ACME HTTP-01",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body db.Website
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		site, err := s.store.Q.GetWebsite(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("website not found")
		}
		if err := s.requireTenantAccess(u, site.TenantID); err != nil {
			return nil, err
		}
		updated, err := s.issueWebsiteSSL(ctx, u, site)
		if err != nil {
			return nil, err
		}
		return &struct{ Body db.Website }{Body: updated}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-websites-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/hosting/websites/{id}",
		Summary:     "Delete website, Nginx vhost, SSL certs, and optionally /var/www files",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie      string `header:"Cookie"`
		ID          string `path:"id"`
		DeleteFiles bool   `query:"delete_files" default:"false"`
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
		site, err := s.store.Q.GetWebsite(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("website not found")
		}
		if err := s.requireTenantAccess(u, site.TenantID); err != nil {
			return nil, err
		}
		shared, _ := s.store.Q.CountWebsitesSharingDocRoot(ctx, db.CountWebsitesSharingDocRootParams{
			DocRoot: site.DocRoot,
			ID:      site.ID,
		})
		if s.agent != nil {
			if err := s.agent.CleanupWebsite(ctx, rpc.DomainCleanupParams{
				Domain:        site.Domain,
				DeleteCerts:   true,
				DeleteDocRoot: in.DeleteFiles && shared == 0,
				DocRoot:       site.DocRoot,
				ProtectHost:   s.effectiveHostname(ctx),
			}); err != nil {
				return nil, huma.Error502BadGateway("website cleanup failed: " + err.Error())
			}
		}
		_ = s.store.Q.DeleteSSLCertificateByDomain(ctx, site.Domain)
		if err := s.store.Q.DeleteWebsite(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "hosting.website_delete", "website", id.String(), map[string]any{"domain": site.Domain, "delete_files": in.DeleteFiles && shared == 0})
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	// --- Managed Databases (PostgreSQL & MariaDB) ---
	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-databases-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/databases",
		Summary:     "List managed PostgreSQL and MariaDB databases",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []db.ManagedDatabase `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.ManagedDatabase
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListManagedDatabases(ctx)
		} else {
			rows, err = s.store.Q.ListManagedDatabasesByTenant(ctx, u.TenantID)
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct {
			Body struct {
				Items []db.ManagedDatabase `json:"items"`
			}
		}{Body: struct {
			Items []db.ManagedDatabase `json:"items"`
		}{Items: rows}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-databases-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/databases",
		Summary:     "Provision a PostgreSQL or MariaDB database and user",
		Tags:        []string{"Hosting"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Engine   string `json:"engine" enum:"postgresql,mariadb"`
			DomainID string `json:"domain_id,omitempty"`
			DBName   string `json:"db_name" minLength:"1"`
			DBUser   string `json:"db_user" minLength:"1"`
			Password string `json:"password" minLength:"8"`
		}
	}) (*struct {
		Body db.ManagedDatabase
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := validateHostingDBIdentifier(in.Body.DBName); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := validateHostingDBIdentifier(in.Body.DBUser); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := auth.ValidatePasswordLength(in.Body.Password); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		var domUUID pgtype.UUID
		if rawDom := strings.TrimSpace(in.Body.DomainID); rawDom != "" {
			parsed, pErr := uuid.Parse(rawDom)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid domain_id uuid")
			}
			domRow, dErr := s.store.Q.GetDomain(ctx, parsed)
			if dErr != nil {
				return nil, huma.Error404NotFound("domain not found")
			}
			if err := s.requireTenantAccess(u, domRow.TenantID); err != nil {
				return nil, err
			}
			domUUID = db.ToPgUUID(&parsed)
		}
		if s.agent != nil {
			if err := s.agent.ProvisionDB(ctx, rpc.DBProvisionParams{
				Engine: in.Body.Engine,
				DBName: in.Body.DBName,
				DBUser: in.Body.DBUser,
				DBPass: in.Body.Password,
			}); err != nil {
				return nil, huma.Error400BadRequest(err.Error())
			}
		}
		row, err := s.store.Q.CreateManagedDatabase(ctx, db.CreateManagedDatabaseParams{
			TenantID:   u.TenantID,
			Engine:     in.Body.Engine,
			DomainID:   domUUID,
			DbName:     in.Body.DBName,
			DbUsername: in.Body.DBUser,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "hosting.db_create", "database", row.ID.String(), map[string]any{"engine": row.Engine, "db": row.DbName})
		return &struct{ Body db.ManagedDatabase }{Body: row}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-databases-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/hosting/databases/{id}",
		Summary:     "Drop a managed database and user",
		Tags:        []string{"Hosting"},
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
		row, err := s.store.Q.GetManagedDatabase(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("database not found")
		}
		if err := s.requireTenantAccess(u, row.TenantID); err != nil {
			return nil, err
		}
		if s.agent != nil {
			if dErr := s.agent.DropDB(ctx, rpc.DBProvisionParams{
				Engine: row.Engine,
				DBName: row.DbName,
				DBUser: row.DbUsername,
			}); dErr != nil {
				return nil, huma.Error502BadGateway("database drop failed on host: " + dErr.Error())
			}
		}
		if err := s.store.Q.DeleteManagedDatabase(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "hosting.db_delete", "database", id.String(), map[string]any{"db": row.DbName})
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	// --- File Manager (Jailed to /var/www via manekpanel-agent) ---
	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/files",
		Summary:     "List directory entries inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Path   string `query:"path" default:"/"`
	}) (*struct {
		Body struct {
			Entries []rpc.FsEntry `json:"entries"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		cand, err := canonicalWebTarget(in.Path)
		if err != nil {
			return nil, huma.Error403Forbidden("path outside /var/www")
		}
		var allowedRoots []string
		isRootListing := !u.isGlobalAdmin() && cand == "/var/www"
		if !u.isGlobalAdmin() {
			if isRootListing {
				allowedRoots, err = s.tenantAllowedWebRoots(ctx, u.TenantID)
				if err != nil {
					return nil, huma.Error500InternalServerError(err.Error())
				}
			} else if err := s.ensureTenantFileScope(ctx, u, nil, cand); err != nil {
				return nil, err
			}
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		entries, err := s.agent.FsList(ctx, in.Path)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if isRootListing {
			filtered := make([]rpc.FsEntry, 0, len(entries))
			for _, e := range entries {
				entryCand := filepath.Join("/var/www", filepath.Base(e.Name))
				if pathWithinRoots(entryCand, allowedRoots) {
					filtered = append(filtered, e)
				} else {
					for _, ar := range allowedRoots {
						if strings.HasPrefix(ar, entryCand+"/") {
							filtered = append(filtered, e)
							break
						}
					}
				}
			}
			entries = filtered
		}
		return &struct {
			Body struct {
				Entries []rpc.FsEntry `json:"entries"`
			}
		}{Body: struct {
			Entries []rpc.FsEntry `json:"entries"`
		}{Entries: entries}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-read",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/files/content",
		Summary:     "Read file contents from /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Path   string `query:"path"`
	}) (*struct {
		Body struct {
			ContentBase64 string `json:"content_base64"`
			Text          string `json:"text"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Path); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		data, err := s.agent.FsRead(ctx, in.Path)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		out := &struct {
			Body struct {
				ContentBase64 string `json:"content_base64"`
				Text          string `json:"text"`
			}
		}{}
		out.Body.ContentBase64 = base64.StdEncoding.EncodeToString(data)
		out.Body.Text = string(data)
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-write",
		Method:      http.MethodPut,
		Path:        "/api/v1/hosting/files/content",
		Summary:     "Write or upload file contents inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Path          string `json:"path"`
			Text          string `json:"text,omitempty"`
			ContentBase64 string `json:"content_base64,omitempty"`
		}
	}) (*struct {
		Body struct {
			Saved bool `json:"saved"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Body.Path); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		var data []byte
		if in.Body.ContentBase64 != "" {
			var decErr error
			data, decErr = base64.StdEncoding.DecodeString(in.Body.ContentBase64)
			if decErr != nil {
				return nil, huma.Error400BadRequest("invalid base64")
			}
		} else {
			data = []byte(in.Body.Text)
		}
		if err := s.agent.FsWrite(ctx, in.Body.Path, data); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Saved bool `json:"saved"`
			}
		}{Body: struct {
			Saved bool `json:"saved"`
		}{Saved: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-mkdir",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/files/mkdir",
		Summary:     "Create a folder inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Path string `json:"path"`
		}
	}) (*struct {
		Body struct {
			Created bool `json:"created"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Body.Path); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.FsMkdir(ctx, in.Body.Path); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Created bool `json:"created"`
			}
		}{Body: struct {
			Created bool `json:"created"`
		}{Created: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/hosting/files",
		Summary:     "Delete a file or directory inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Path   string `query:"path"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Path); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.FsDelete(ctx, in.Path); err != nil {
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
		OperationID: "hosting-files-zip",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/files/zip",
		Summary:     "Compress a file or folder inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Src string `json:"src"`
			Dst string `json:"dst"`
		}
	}) (*struct {
		Body struct {
			Ok bool `json:"ok"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Body.Src, in.Body.Dst); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.FsZip(ctx, in.Body.Src, in.Body.Dst); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Ok bool `json:"ok"`
			}
		}{Body: struct {
			Ok bool `json:"ok"`
		}{Ok: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-files-unzip",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/files/unzip",
		Summary:     "Extract a zip archive inside /var/www",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Src string `json:"src"`
			Dst string `json:"dst"`
		}
	}) (*struct {
		Body struct {
			Ok bool `json:"ok"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.ensureTenantFileScope(ctx, u, nil, in.Body.Src, in.Body.Dst); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.FsUnzip(ctx, in.Body.Src, in.Body.Dst); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Ok bool `json:"ok"`
			}
		}{Body: struct {
			Ok bool `json:"ok"`
		}{Ok: true}}, nil
	})

	// --- SFTP Accounts ---
	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-sftp-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosting/sftp",
		Summary:     "List SFTP accounts",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []db.SftpAccount `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		var rows []db.SftpAccount
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListSFTPAccounts(ctx)
		} else {
			rows, err = s.store.Q.ListSFTPAccountsByTenant(ctx, u.TenantID)
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		for i := range rows {
			rows[i].PasswordHash = ""
		}
		return &struct {
			Body struct {
				Items []db.SftpAccount `json:"items"`
			}
		}{Body: struct {
			Items []db.SftpAccount `json:"items"`
		}{Items: rows}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-sftp-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/hosting/sftp",
		Summary:     "Create an isolated SFTP account (port 2022)",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Username string `json:"username" minLength:"2"`
			DomainID string `json:"domain_id,omitempty"`
			HomeDir  string `json:"home_dir" default:"/var/www"`
			Password string `json:"password" minLength:"8"`
			ReadOnly bool   `json:"read_only"`
		}
	}) (*struct {
		Body db.SftpAccount
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := auth.ValidatePasswordLength(in.Body.Password); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		home := filepath.Clean(in.Body.HomeDir)
		if home != "/var/www" && !strings.HasPrefix(home, "/var/www/") {
			return nil, huma.Error400BadRequest("home_dir must be inside /var/www")
		}
		if !u.isGlobalAdmin() {
			if err := s.ensureTenantFileScope(ctx, u, nil, home); err != nil {
				return nil, err
			}
		}
		domUUID := s.matchDomainFromPath(ctx, home)
		if rawDom := strings.TrimSpace(in.Body.DomainID); rawDom != "" {
			parsed, pErr := uuid.Parse(rawDom)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid domain_id uuid")
			}
			domRow, dErr := s.store.Q.GetDomain(ctx, parsed)
			if dErr != nil {
				return nil, huma.Error404NotFound("domain not found")
			}
			if err := s.requireTenantAccess(u, domRow.TenantID); err != nil {
				return nil, err
			}
			domUUID = db.ToPgUUID(&parsed)
		}
		hash, err := auth.HashPassword(in.Body.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		acct, err := s.store.Q.CreateSFTPAccount(ctx, db.CreateSFTPAccountParams{
			TenantID:     u.TenantID,
			DomainID:     domUUID,
			Username:     strings.ToLower(strings.TrimSpace(in.Body.Username)),
			HomeDir:      home,
			PasswordHash: hash,
			ReadOnly:     in.Body.ReadOnly,
			IsActive:     true,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		acct.PasswordHash = ""
		s.audit(ctx, &u.ID, "hosting.sftp_create", "sftp", acct.ID.String(), map[string]any{"username": acct.Username})
		return &struct{ Body db.SftpAccount }{Body: acct}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-sftp-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/hosting/sftp/{id}",
		Summary:     "Update an SFTP account home directory, permissions, status, or password",
		Tags:        []string{"File Manager"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			DomainID string `json:"domain_id,omitempty"`
			HomeDir  string `json:"home_dir" default:"/var/www"`
			Password string `json:"password,omitempty"`
			ReadOnly bool   `json:"read_only"`
			IsActive bool   `json:"is_active" default:"true"`
		}
	}) (*struct {
		Body db.SftpAccount
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		existing, err := s.store.Q.GetSFTPAccount(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("sftp account not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		home := filepath.Clean(in.Body.HomeDir)
		if home != "/var/www" && !strings.HasPrefix(home, "/var/www/") {
			return nil, huma.Error400BadRequest("home_dir must be inside /var/www")
		}
		if !u.isGlobalAdmin() {
			if err := s.ensureTenantFileScope(ctx, u, nil, home); err != nil {
				return nil, err
			}
		}
		domUUID := s.matchDomainFromPath(ctx, home)
		if rawDom := strings.TrimSpace(in.Body.DomainID); rawDom != "" {
			parsed, pErr := uuid.Parse(rawDom)
			if pErr != nil {
				return nil, huma.Error400BadRequest("invalid domain_id uuid")
			}
			domRow, dErr := s.store.Q.GetDomain(ctx, parsed)
			if dErr != nil {
				return nil, huma.Error404NotFound("domain not found")
			}
			if err := s.requireTenantAccess(u, domRow.TenantID); err != nil {
				return nil, err
			}
			domUUID = db.ToPgUUID(&parsed)
		}
		var hash string
		if in.Body.Password != "" {
			if err := auth.ValidatePasswordLength(in.Body.Password); err != nil {
				return nil, huma.Error400BadRequest(err.Error())
			}
			hash, err = auth.HashPassword(in.Body.Password)
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		acct, err := s.store.Q.UpdateSFTPAccount(ctx, db.UpdateSFTPAccountParams{
			ID:       id,
			DomainID: domUUID,
			HomeDir:  home,
			Column4:  hash,
			ReadOnly: in.Body.ReadOnly,
			IsActive: in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		acct.PasswordHash = ""
		s.audit(ctx, &u.ID, "hosting.sftp_update", "sftp", acct.ID.String(), map[string]any{"username": acct.Username, "read_only": acct.ReadOnly, "is_active": acct.IsActive})
		return &struct{ Body db.SftpAccount }{Body: acct}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "hosting-sftp-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/hosting/sftp/{id}",
		Summary:     "Delete an SFTP account",
		Tags:        []string{"File Manager"},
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
		existing, err := s.store.Q.GetSFTPAccount(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("sftp account not found")
		}
		if err := s.requireTenantAccess(u, existing.TenantID); err != nil {
			return nil, err
		}
		if err := s.store.Q.DeleteSFTPAccount(ctx, id); err != nil {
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

func (s *server) issueWebsiteSSL(ctx context.Context, u *authUser, site db.Website) (db.Website, error) {
	if s.agent == nil {
		return site, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
	}
	sslConf, err := nginx.RenderSite(nginx.SiteSpec{
		Domain:       site.Domain,
		Aliases:      site.Aliases,
		DocRoot:      site.DocRoot,
		RuntimeType:  site.RuntimeType,
		PHPVersion:   site.PhpVersion,
		UpstreamPort: int(site.UpstreamPort),
		SSLEnabled:   true,
		Suspended:    site.Status == "suspended",
	})
	if err != nil {
		return site, huma.Error400BadRequest(err.Error())
	}
	res, err := s.agent.IssueSSL(ctx, rpc.IssueSSLParams{
		Domain:       site.Domain,
		Aliases:      site.Aliases,
		Email:        u.Email,
		NginxContent: sslConf,
	})
	if err != nil {
		return site, huma.Error502BadGateway(err.Error())
	}
	_, _ = s.store.Q.UpsertSSLCertificate(ctx, db.UpsertSSLCertificateParams{
		Scope:     "website",
		WebsiteID: db.ToPgUUID(&site.ID),
		DomainID:  site.DomainID,
		Domain:    site.Domain,
		CertPath:  res.CertPath,
		KeyPath:   res.KeyPath,
		Issuer:    "letsencrypt",
		ExpiresAt: res.ExpiresAt,
		AutoRenew: true,
	})
	updated, err := s.store.Q.UpdateWebsiteSSL(ctx, db.UpdateWebsiteSSLParams{
		ID:           site.ID,
		SslEnabled:   true,
		SslExpiresAt: pgtype.Timestamptz{Time: res.ExpiresAt, Valid: true},
	})
	if err != nil {
		return site, huma.Error500InternalServerError(err.Error())
	}
	s.audit(ctx, &u.ID, "hosting.website_ssl", "website", site.ID.String(), map[string]any{"domain": site.Domain})
	return updated, nil
}

func (s *server) isReservedPanelHostname(ctx context.Context, fqdn string) bool {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.effectiveHostname(ctx)), "."))
	if target == "" || host == "" || host == "localhost" || host == "mail.localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	return target == host
}

func matchLongestDomainID(doms []db.ListDomainsRow, host string) pgtype.UUID {
	f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if f == "" {
		return pgtype.UUID{}
	}
	var bestID uuid.UUID
	bestLen := -1
	for _, d := range doms {
		dn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Name), "."))
		if dn == "" {
			continue
		}
		if f == dn || strings.HasSuffix(f, "."+dn) {
			if len(dn) > bestLen {
				bestLen = len(dn)
				bestID = d.ID
			}
		}
	}
	if bestLen < 0 {
		return pgtype.UUID{}
	}
	return db.ToPgUUID(&bestID)
}

func (s *server) matchActiveDomainID(ctx context.Context, fqdn string) pgtype.UUID {
	if s.isReservedPanelHostname(ctx, fqdn) {
		return pgtype.UUID{}
	}
	doms, err := s.store.Q.ListDomains(ctx)
	if err != nil {
		return pgtype.UUID{}
	}
	return matchLongestDomainID(doms, fqdn)
}

func (s *server) matchDomainFromPath(ctx context.Context, home string) pgtype.UUID {
	h := strings.ToLower(strings.TrimSpace(home))
	const prefix = "/var/www/"
	if !strings.HasPrefix(h, prefix) {
		return pgtype.UUID{}
	}
	siteHost := strings.SplitN(strings.TrimPrefix(h, prefix), "/", 2)[0]
	if siteHost == "" || s.isReservedPanelHostname(ctx, siteHost) {
		return pgtype.UUID{}
	}
	doms, err := s.store.Q.ListDomains(ctx)
	if err != nil {
		return pgtype.UUID{}
	}
	return matchLongestDomainID(doms, siteHost)
}
