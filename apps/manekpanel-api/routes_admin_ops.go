package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/security/firewall"
)

type BackupTargetDTO struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Repository    string `json:"repository"`
	AccessKey     string `json:"access_key"`
	ScheduleCron  string `json:"schedule_cron"`
	RetentionDays int32  `json:"retention_days"`
}

type ServerNodeDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	EndpointURL string `json:"endpoint_url"`
	Status      string `json:"status"`
}

var (
	validFail2banJailRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	validCronUserRe       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	validCronSchedFieldRe = regexp.MustCompile(`^[a-zA-Z0-9*/,?-]+$`)
	validDKIMSelectorRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validateCronInput(schedule, runAs, command string) error {
	for _, s := range []string{schedule, runAs, command} {
		if strings.ContainsAny(s, "\x00\r\n") {
			return fmt.Errorf("cron fields must not contain newlines or NUL bytes")
		}
	}
	fields := strings.Fields(schedule)
	if len(fields) != 5 {
		return fmt.Errorf("schedule must be a 5-field cron expression")
	}
	for _, f := range fields {
		if !validCronSchedFieldRe.MatchString(f) {
			return fmt.Errorf("invalid cron schedule field %q", f)
		}
	}
	runAs = strings.TrimSpace(runAs)
	if !validCronUserRe.MatchString(runAs) {
		return fmt.Errorf("invalid run_as UNIX user %q", runAs)
	}
	if strings.TrimSpace(command) == "" {
		return fmt.Errorf("command must not be empty")
	}
	return nil
}

func (s *server) registerAdminOpsRoutes() {
	// --- Firewall (nftables) & Fail2ban ---
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-firewall-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/firewall",
		Summary:     "List firewall rules and Fail2ban status",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Rules    []db.FirewallRule         `json:"rules"`
			Fail2ban *rpc.Fail2banStatusResult `json:"fail2ban,omitempty"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		rules, err := s.store.Q.ListFirewallRules(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		out := &struct {
			Body struct {
				Rules    []db.FirewallRule         `json:"rules"`
				Fail2ban *rpc.Fail2banStatusResult `json:"fail2ban,omitempty"`
			}
		}{}
		out.Body.Rules = rules
		if s.agent != nil {
			if f2b, fErr := s.agent.Fail2banStatus(ctx); fErr == nil {
				out.Body.Fail2ban = f2b
			}
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-firewall-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/firewall",
		Summary:     "Add and apply an nftables firewall rule",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Protocol   string `json:"protocol" enum:"tcp,udp"`
			Port       string `json:"port"`
			SourceCIDR string `json:"source_cidr" default:"0.0.0.0/0"`
			Action     string `json:"action" enum:"accept,drop"`
			Comment    string `json:"comment,omitempty"`
		}
	}) (*struct {
		Body db.FirewallRule
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		if _, err := firewall.RenderNftables([]firewall.Rule{{
			Protocol:   in.Body.Protocol,
			Port:       in.Body.Port,
			SourceCIDR: in.Body.SourceCIDR,
			Action:     in.Body.Action,
			IsActive:   true,
		}}); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		row, err := s.store.Q.CreateFirewallRule(ctx, db.CreateFirewallRuleParams{
			Direction:  "input",
			Protocol:   in.Body.Protocol,
			Port:       in.Body.Port,
			SourceCidr: in.Body.SourceCIDR,
			Action:     in.Body.Action,
			Comment:    in.Body.Comment,
			IsActive:   true,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := s.applyFirewallRuleset(ctx); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.firewall_create", "firewall", row.ID.String(), map[string]any{"port": row.Port, "action": row.Action})
		return &struct{ Body db.FirewallRule }{Body: row}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-firewall-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/firewall/{id}",
		Summary:     "Update a firewall rule and re-apply nftables",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Protocol   string `json:"protocol" enum:"tcp,udp"`
			Port       string `json:"port"`
			SourceCIDR string `json:"source_cidr" default:"0.0.0.0/0"`
			Action     string `json:"action" enum:"accept,drop"`
			Comment    string `json:"comment,omitempty"`
			IsActive   bool   `json:"is_active" default:"true"`
		}
	}) (*struct {
		Body db.FirewallRule
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if _, err := firewall.RenderNftables([]firewall.Rule{{
			Protocol:   in.Body.Protocol,
			Port:       in.Body.Port,
			SourceCIDR: in.Body.SourceCIDR,
			Action:     in.Body.Action,
			IsActive:   in.Body.IsActive,
		}}); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		row, err := s.store.Q.UpdateFirewallRule(ctx, db.UpdateFirewallRuleParams{
			ID:         id,
			Protocol:   in.Body.Protocol,
			Port:       in.Body.Port,
			SourceCidr: in.Body.SourceCIDR,
			Action:     in.Body.Action,
			Comment:    in.Body.Comment,
			IsActive:   in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := s.applyFirewallRuleset(ctx); err != nil {
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.firewall_update", "firewall", row.ID.String(), map[string]any{"port": row.Port, "action": row.Action, "is_active": row.IsActive})
		return &struct{ Body db.FirewallRule }{Body: row}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-firewall-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/firewall/{id}",
		Summary:     "Delete a firewall rule and re-apply nftables",
		Tags:        []string{"Admin Ops"},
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
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteFirewallRule(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		_ = s.applyFirewallRuleset(ctx)
		s.audit(ctx, &u.ID, "admin.firewall_delete", "firewall", id.String(), nil)
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-fail2ban-unban",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/fail2ban/unban",
		Summary:     "Unban an IP from a Fail2ban jail",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Jail string `json:"jail"`
			IP   string `json:"ip"`
		}
	}) (*struct {
		Body struct {
			Unbanned bool `json:"unbanned"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		jail := strings.TrimSpace(in.Body.Jail)
		if !validFail2banJailRe.MatchString(jail) {
			return nil, huma.Error400BadRequest("invalid fail2ban jail name")
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(in.Body.IP))
		if err != nil {
			return nil, huma.Error400BadRequest("invalid IP address")
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if err := s.agent.Fail2banUnban(ctx, jail, addr.String()); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Unbanned bool `json:"unbanned"`
			}
		}{Body: struct {
			Unbanned bool `json:"unbanned"`
		}{Unbanned: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-security-settings-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/security-settings",
		Summary:     "Get configurable HTTP login rate-limit and Fail2ban thresholds",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			LoginMaxAttempts    int32 `json:"login_max_attempts"`
			LoginWindowMinutes  int32 `json:"login_window_minutes"`
			Fail2banMaxRetry    int32 `json:"fail2ban_maxretry"`
			Fail2banFindTimeMin int32 `json:"fail2ban_findtime_minutes"`
			Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		out := &struct {
			Body struct {
				LoginMaxAttempts    int32 `json:"login_max_attempts"`
				LoginWindowMinutes  int32 `json:"login_window_minutes"`
				Fail2banMaxRetry    int32 `json:"fail2ban_maxretry"`
				Fail2banFindTimeMin int32 `json:"fail2ban_findtime_minutes"`
				Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes"`
			}
		}{}
		out.Body.LoginMaxAttempts = 10
		out.Body.LoginWindowMinutes = 5
		out.Body.Fail2banMaxRetry = 5
		out.Body.Fail2banFindTimeMin = 10
		out.Body.Fail2banBanTimeMin = 60
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil {
			out.Body.LoginMaxAttempts = st.LoginMaxAttempts
			out.Body.LoginWindowMinutes = st.LoginWindowMinutes
			out.Body.Fail2banMaxRetry = st.Fail2banMaxretry
			out.Body.Fail2banFindTimeMin = st.Fail2banFindtimeMinutes
			out.Body.Fail2banBanTimeMin = st.Fail2banBantimeMinutes
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-security-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/security-settings",
		Summary:     "Update HTTP login rate-limits and Fail2ban mail jail thresholds",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			LoginMaxAttempts    int32 `json:"login_max_attempts" minimum:"3" maximum:"100"`
			LoginWindowMinutes  int32 `json:"login_window_minutes" minimum:"1" maximum:"120"`
			Fail2banMaxRetry    int32 `json:"fail2ban_maxretry" minimum:"2" maximum:"50"`
			Fail2banFindTimeMin int32 `json:"fail2ban_findtime_minutes" minimum:"1" maximum:"1440"`
			Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes" minimum:"1" maximum:"10080"`
		}
	}) (*struct {
		Body struct {
			Saved               bool  `json:"saved"`
			Fail2banSynced      bool  `json:"fail2ban_synced"`
			LoginMaxAttempts    int32 `json:"login_max_attempts"`
			LoginWindowMinutes  int32 `json:"login_window_minutes"`
			Fail2banMaxRetry    int32 `json:"fail2ban_maxretry"`
			Fail2banFindTimeMin int32 `json:"fail2ban_findtime_minutes"`
			Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		st, err := s.store.Q.UpsertSecuritySettings(ctx, db.UpsertSecuritySettingsParams{
			LoginMaxAttempts:        in.Body.LoginMaxAttempts,
			LoginWindowMinutes:      in.Body.LoginWindowMinutes,
			Fail2banMaxretry:        in.Body.Fail2banMaxRetry,
			Fail2banFindtimeMinutes: in.Body.Fail2banFindTimeMin,
			Fail2banBantimeMinutes:  in.Body.Fail2banBanTimeMin,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.setSecurityLimits(int(st.LoginMaxAttempts), int(st.LoginWindowMinutes))
		f2bSynced := false
		if s.agent != nil {
			if fErr := s.agent.ApplyFail2banConfig(ctx, rpc.Fail2banConfigParams{
				MaxRetry:    int(st.Fail2banMaxretry),
				FindTimeSec: int(st.Fail2banFindtimeMinutes) * 60,
				BanTimeSec:  int(st.Fail2banBantimeMinutes) * 60,
			}); fErr != nil {
				return nil, huma.Error502BadGateway("saved to DB, but Fail2ban apply failed: " + fErr.Error())
			}
			f2bSynced = true
		}
		s.audit(ctx, &u.ID, "admin.security_settings_update", "security", "server_settings", map[string]any{
			"login_max_attempts":   st.LoginMaxAttempts,
			"login_window_minutes": st.LoginWindowMinutes,
			"fail2ban_maxretry":    st.Fail2banMaxretry,
		})
		out := &struct {
			Body struct {
				Saved               bool  `json:"saved"`
				Fail2banSynced      bool  `json:"fail2ban_synced"`
				LoginMaxAttempts    int32 `json:"login_max_attempts"`
				LoginWindowMinutes  int32 `json:"login_window_minutes"`
				Fail2banMaxRetry    int32 `json:"fail2ban_maxretry"`
				Fail2banFindTimeMin int32 `json:"fail2ban_findtime_minutes"`
				Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes"`
			}
		}{}
		out.Body.Saved = true
		out.Body.Fail2banSynced = f2bSynced
		out.Body.LoginMaxAttempts = st.LoginMaxAttempts
		out.Body.LoginWindowMinutes = st.LoginWindowMinutes
		out.Body.Fail2banMaxRetry = st.Fail2banMaxretry
		out.Body.Fail2banFindTimeMin = st.Fail2banFindtimeMinutes
		out.Body.Fail2banBanTimeMin = st.Fail2banBantimeMinutes
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-server-settings-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/server-settings",
		Summary:     "Get active control panel hostname, branding, and default DKIM selector",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			PanelHostname       string `json:"panel_hostname"`
			PanelBrandName      string `json:"panel_brand_name"`
			DefaultDKIMSelector string `json:"default_dkim_selector"`
			HasCustomFavicon    bool   `json:"has_custom_favicon"`
			HasCustomLogoLight  bool   `json:"has_custom_logo_light"`
			HasCustomLogoDark   bool   `json:"has_custom_logo_dark"`
			BrandingVersion     string `json:"branding_version"`
			PanelBasePath       string `json:"panel_base_path"`
			WebmailBasePath     string `json:"webmail_base_path"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		assets := s.resolveBrandingAssets(ctx)
		portal := s.effectivePortalSettings(ctx)
		out := &struct {
			Body struct {
				PanelHostname       string `json:"panel_hostname"`
				PanelBrandName      string `json:"panel_brand_name"`
				DefaultDKIMSelector string `json:"default_dkim_selector"`
				HasCustomFavicon    bool   `json:"has_custom_favicon"`
				HasCustomLogoLight  bool   `json:"has_custom_logo_light"`
				HasCustomLogoDark   bool   `json:"has_custom_logo_dark"`
				BrandingVersion     string `json:"branding_version"`
				PanelBasePath       string `json:"panel_base_path"`
				WebmailBasePath     string `json:"webmail_base_path"`
			}
		}{}
		out.Body.PanelHostname = s.effectiveHostname(ctx)
		out.Body.PanelBrandName = s.effectiveBrandName(ctx)
		out.Body.DefaultDKIMSelector = s.effectiveDKIMSelector(ctx)
		out.Body.HasCustomFavicon = assets.HasCustomFav
		out.Body.HasCustomLogoLight = assets.HasCustomLight
		out.Body.HasCustomLogoDark = assets.HasCustomDark
		out.Body.BrandingVersion = assets.VersionHash
		out.Body.PanelBasePath = portal.PanelBasePath
		out.Body.WebmailBasePath = portal.WebmailBasePath
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-server-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/server-settings",
		Summary:     "Update panel/mail hostname, SSL, branding, and default DKIM selector",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			PanelHostname       string `json:"panel_hostname" minLength:"3"`
			IssueSSL            bool   `json:"issue_ssl" default:"true"`
			PanelBrandName      string `json:"panel_brand_name,omitempty"`
			DefaultDKIMSelector string `json:"default_dkim_selector,omitempty"`
		}
	}) (*struct {
		Body struct {
			PanelHostname       string `json:"panel_hostname"`
			PanelBrandName      string `json:"panel_brand_name"`
			DefaultDKIMSelector string `json:"default_dkim_selector"`
			SSLEnabled          bool   `json:"ssl_enabled"`
			StalwartSync        bool   `json:"stalwart_sync"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		curHost := strings.ToLower(strings.TrimSpace(s.effectiveHostname(ctx)))
		nextHost := strings.ToLower(strings.TrimSpace(in.Body.PanelHostname))
		if nextHost == "" {
			nextHost = curHost
		}
		brand := strings.TrimSpace(in.Body.PanelBrandName)
		if len(brand) > 80 {
			return nil, huma.Error400BadRequest("panel_brand_name must not exceed 80 characters")
		}
		sel := strings.ToLower(strings.TrimSpace(in.Body.DefaultDKIMSelector))
		if sel != "" && !validDKIMSelectorRe.MatchString(sel) {
			return nil, huma.Error400BadRequest("invalid default_dkim_selector: use lowercase alphanumeric and hyphens")
		}

		curSel := s.effectiveDKIMSelector(ctx)
		hostChanged := nextHost != "" && !strings.EqualFold(nextHost, curHost)
		var sslEnabled, swSynced bool
		sslIssuer := "selfsigned"

		if s.agent != nil && (hostChanged || in.Body.IssueSSL) {
			idCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			res, aErr := s.agent.SetServerIdentity(idCtx, rpc.ServerIdentityParams{
				Hostname:   nextHost,
				AdminEmail: u.Email,
				IssueSSL:   in.Body.IssueSSL,
			})
			if aErr != nil {
				return nil, huma.Error400BadRequest(aErr.Error())
			}
			sslEnabled = res.SSLEnabled
			if res.SSLIssuer != "" {
				sslIssuer = res.SSLIssuer
			}
			if s.stalwart != nil && res.CertPEM != "" && res.KeyPEM != "" {
				if sErr := s.stalwart.EnsureSubmissionListener(ctx); sErr == nil {
					if tErr := s.stalwart.SyncTLSCertificate(ctx, res.CertPEM, res.KeyPEM); tErr == nil {
						_ = s.agent.ReloadService(ctx, "stalwart")
						swSynced = true
					}
				}
			}
		}

		targetSel := curSel
		if sel != "" {
			targetSel = sel
		}
		if s.stalwart != nil && nextHost != "" {
			if sel != "" && sel != curSel {
				if _, rErr := s.stalwart.RotateServerDKIMKey(ctx, nextHost, targetSel, cloudflare.GenerateDKIMKeypair); rErr == nil {
					swSynced = true
				}
			}
			if idRes, eErr := s.stalwart.EnsureServerMailIdentityWithSelector(ctx, nextHost, targetSel, cloudflare.GenerateDKIMKeypair); eErr == nil && idRes != nil {
				swSynced = true
			}
		}

		st, err := s.store.Q.UpdateSystemHostname(ctx, db.UpdateSystemHostnameParams{
			PanelHostname:   nextHost,
			PanelAdminEmail: strings.ToLower(strings.TrimSpace(u.Email)),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if brand != "" || sel != "" {
			st, err = s.store.Q.UpdatePlatformIdentitySettings(ctx, db.UpdatePlatformIdentitySettingsParams{
				PanelBrandName:      brand,
				DefaultDkimSelector: sel,
			})
			if err != nil {
				return nil, huma.Error400BadRequest(err.Error())
			}
		}
		if s.agent != nil && st.PanelBrandName != "" {
			s.syncAgentWebmailBranding(ctx, st.PanelBrandName, st.PanelHostname)
		}
		if sslEnabled {
			_, _ = s.store.Q.UpsertSSLCertificate(ctx, db.UpsertSSLCertificateParams{
				Scope:     "panel_host",
				Domain:    st.PanelHostname,
				CertPath:  "/etc/manekpanel/certs/" + st.PanelHostname + "/fullchain.pem",
				KeyPath:   "/etc/manekpanel/certs/" + st.PanelHostname + "/privkey.pem",
				Issuer:    sslIssuer,
				ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
				AutoRenew: sslIssuer == "letsencrypt",
			})
		}
		s.setEffectiveHostname(st.PanelHostname)
		s.audit(ctx, &u.ID, "admin.server_settings_update", "server", st.PanelHostname, map[string]any{
			"brand":         st.PanelBrandName,
			"dkim_selector": st.DefaultDkimSelector,
			"ssl_enabled":   sslEnabled,
			"ssl_issuer":    sslIssuer,
			"stalwart_sync": swSynced,
		})
		out := &struct {
			Body struct {
				PanelHostname       string `json:"panel_hostname"`
				PanelBrandName      string `json:"panel_brand_name"`
				DefaultDKIMSelector string `json:"default_dkim_selector"`
				SSLEnabled          bool   `json:"ssl_enabled"`
				StalwartSync        bool   `json:"stalwart_sync"`
			}
		}{}
		out.Body.PanelHostname = st.PanelHostname
		out.Body.PanelBrandName = st.PanelBrandName
		out.Body.DefaultDKIMSelector = st.DefaultDkimSelector
		out.Body.SSLEnabled = sslEnabled
		out.Body.StalwartSync = swSynced
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-portal-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/portal-settings",
		Summary:     "Configure the admin panel URL path",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			PanelBasePath string `json:"panel_base_path"`
		}
	}) (*struct {
		Body struct {
			PanelBasePath   string `json:"panel_base_path"`
			WebmailBasePath string `json:"webmail_base_path"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		panelPath, pErr := NormalizePortalSlug(in.Body.PanelBasePath, false)
		if pErr != nil {
			return nil, huma.Error400BadRequest(pErr.Error())
		}
		st, dbErr := s.store.Q.UpdatePlatformPortalSettings(ctx, db.UpdatePlatformPortalSettingsParams{
			PanelBasePath:   panelPath,
			WebmailBasePath: s.effectivePortalSettings(ctx).WebmailBasePath,
			ApplyLanding:    false,
		})
		if dbErr != nil {
			return nil, huma.Error400BadRequest(dbErr.Error())
		}
		s.audit(ctx, &u.ID, "admin.portal_settings_update", "system_settings", "1", map[string]any{
			"panel_base_path": st.PanelBasePath,
		})
		out := &struct {
			Body struct {
				PanelBasePath   string `json:"panel_base_path"`
				WebmailBasePath string `json:"webmail_base_path"`
			}
		}{}
		out.Body.PanelBasePath = st.PanelBasePath
		out.Body.WebmailBasePath = st.WebmailBasePath
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-retention-settings-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/retention-settings",
		Summary:     "Get automatic database & trash retention windows",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			LedgerRetentionDays int32 `json:"ledger_retention_days"`
			AuditRetentionDays  int32 `json:"audit_retention_days"`
			JobRetentionDays    int32 `json:"job_retention_days"`
			DomainTrashDays     int32 `json:"domain_trash_days"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		out := &struct {
			Body struct {
				LedgerRetentionDays int32 `json:"ledger_retention_days"`
				AuditRetentionDays  int32 `json:"audit_retention_days"`
				JobRetentionDays    int32 `json:"job_retention_days"`
				DomainTrashDays     int32 `json:"domain_trash_days"`
			}
		}{}
		out.Body.LedgerRetentionDays = 90
		out.Body.AuditRetentionDays = 90
		out.Body.JobRetentionDays = 30
		out.Body.DomainTrashDays = 7
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil {
			out.Body.LedgerRetentionDays = st.LedgerRetentionDays
			out.Body.AuditRetentionDays = st.AuditRetentionDays
			out.Body.JobRetentionDays = st.JobRetentionDays
			out.Body.DomainTrashDays = st.DomainTrashDays
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-retention-settings-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/retention-settings",
		Summary:     "Configure automatic database & trash retention windows",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			LedgerRetentionDays int32 `json:"ledger_retention_days" minimum:"7" maximum:"3650"`
			AuditRetentionDays  int32 `json:"audit_retention_days" minimum:"7" maximum:"3650"`
			JobRetentionDays    int32 `json:"job_retention_days" minimum:"1" maximum:"365"`
			DomainTrashDays     int32 `json:"domain_trash_days" minimum:"1" maximum:"90"`
		}
	}) (*struct {
		Body struct {
			Saved               bool  `json:"saved"`
			LedgerRetentionDays int32 `json:"ledger_retention_days"`
			AuditRetentionDays  int32 `json:"audit_retention_days"`
			JobRetentionDays    int32 `json:"job_retention_days"`
			DomainTrashDays     int32 `json:"domain_trash_days"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		st, err := s.store.Q.UpsertRetentionSettings(ctx, db.UpsertRetentionSettingsParams{
			LedgerRetentionDays: in.Body.LedgerRetentionDays,
			AuditRetentionDays:  in.Body.AuditRetentionDays,
			JobRetentionDays:    in.Body.JobRetentionDays,
			DomainTrashDays:     in.Body.DomainTrashDays,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.retention_settings_update", "system_settings", "1", in.Body)
		out := &struct {
			Body struct {
				Saved               bool  `json:"saved"`
				LedgerRetentionDays int32 `json:"ledger_retention_days"`
				AuditRetentionDays  int32 `json:"audit_retention_days"`
				JobRetentionDays    int32 `json:"job_retention_days"`
				DomainTrashDays     int32 `json:"domain_trash_days"`
			}
		}{}
		out.Body.Saved = true
		out.Body.LedgerRetentionDays = st.LedgerRetentionDays
		out.Body.AuditRetentionDays = st.AuditRetentionDays
		out.Body.JobRetentionDays = st.JobRetentionDays
		out.Body.DomainTrashDays = st.DomainTrashDays
		return out, nil
	})

	// --- Backups (Restic) ---
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/backups",
		Summary:     "List Restic backup targets and recent backup runs",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Targets []BackupTargetDTO `json:"targets"`
			Runs    []db.BackupRun    `json:"runs"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		targets, err := s.store.Q.ListBackupTargets(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		runs, _ := s.store.Q.ListBackupRuns(ctx, 25)
		dtos := make([]BackupTargetDTO, 0, len(targets))
		for _, t := range targets {
			dtos = append(dtos, BackupTargetDTO{
				ID:            t.ID.String(),
				Name:          t.Name,
				Provider:      t.Provider,
				Repository:    t.Repository,
				AccessKey:     t.AccessKey,
				ScheduleCron:  t.ScheduleCron,
				RetentionDays: t.RetentionDays,
			})
		}
		out := &struct {
			Body struct {
				Targets []BackupTargetDTO `json:"targets"`
				Runs    []db.BackupRun    `json:"runs"`
			}
		}{}
		out.Body.Targets = dtos
		out.Body.Runs = runs
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups",
		Summary:     "Create an encrypted Restic backup target (local or S3)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name          string `json:"name" minLength:"1"`
			Provider      string `json:"provider" enum:"local,s3"`
			Repository    string `json:"repository" minLength:"1"`
			AccessKey     string `json:"access_key,omitempty"`
			SecretKey     string `json:"secret_key,omitempty"`
			RepoPassword  string `json:"repo_password" minLength:"8"`
			ScheduleCron  string `json:"schedule_cron" default:"0 2 * * *"`
			RetentionDays int32  `json:"retention_days" default:"14"`
		}
	}) (*struct {
		Body BackupTargetDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(in.Body.Repository, "\x00\r\n") || strings.HasPrefix(strings.TrimSpace(in.Body.Repository), "-") {
			return nil, huma.Error400BadRequest("invalid backup repository")
		}
		var secEnc []byte
		if in.Body.SecretKey != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.SecretKey))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		pwEnc, err := s.box.Encrypt([]byte(in.Body.RepoPassword))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		t, err := s.store.Q.CreateBackupTarget(ctx, db.CreateBackupTargetParams{
			TenantID:        db.ToPgUUID(&u.TenantID),
			Name:            in.Body.Name,
			Provider:        in.Body.Provider,
			Repository:      in.Body.Repository,
			AccessKey:       in.Body.AccessKey,
			SecretEnc:       secEnc,
			RepoPasswordEnc: pwEnc,
			ScheduleCron:    in.Body.ScheduleCron,
			RetentionDays:   in.Body.RetentionDays,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_target_create", "backup_target", t.ID.String(), map[string]any{"name": t.Name})
		return &struct{ Body BackupTargetDTO }{Body: BackupTargetDTO{
			ID: t.ID.String(), Name: t.Name, Provider: t.Provider, Repository: t.Repository,
			AccessKey: t.AccessKey, ScheduleCron: t.ScheduleCron, RetentionDays: t.RetentionDays,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/backups/{id}",
		Summary:     "Update a Restic backup target without losing run history",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name          string `json:"name" minLength:"1"`
			Provider      string `json:"provider" enum:"local,s3"`
			Repository    string `json:"repository" minLength:"1"`
			AccessKey     string `json:"access_key,omitempty"`
			SecretKey     string `json:"secret_key,omitempty"`
			RepoPassword  string `json:"repo_password,omitempty"`
			ScheduleCron  string `json:"schedule_cron" default:"0 2 * * *"`
			RetentionDays int32  `json:"retention_days" default:"14"`
		}
	}) (*struct {
		Body BackupTargetDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(in.Body.Repository, "\x00\r\n") || strings.HasPrefix(strings.TrimSpace(in.Body.Repository), "-") {
			return nil, huma.Error400BadRequest("invalid backup repository")
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		var secEnc, pwEnc []byte
		if in.Body.SecretKey != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.SecretKey))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.RepoPassword != "" {
			if len(in.Body.RepoPassword) < 8 {
				return nil, huma.Error400BadRequest("repo_password must be at least 8 characters")
			}
			pwEnc, err = s.box.Encrypt([]byte(in.Body.RepoPassword))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		t, err := s.store.Q.UpdateBackupTarget(ctx, db.UpdateBackupTargetParams{
			ID:              id,
			Name:            in.Body.Name,
			Provider:        in.Body.Provider,
			Repository:      in.Body.Repository,
			AccessKey:       in.Body.AccessKey,
			SecretEnc:       secEnc,
			RepoPasswordEnc: pwEnc,
			ScheduleCron:    in.Body.ScheduleCron,
			RetentionDays:   in.Body.RetentionDays,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_target_update", "backup_target", t.ID.String(), map[string]any{"name": t.Name})
		return &struct{ Body BackupTargetDTO }{Body: BackupTargetDTO{
			ID: t.ID.String(), Name: t.Name, Provider: t.Provider, Repository: t.Repository,
			AccessKey: t.AccessKey, ScheduleCron: t.ScheduleCron, RetentionDays: t.RetentionDays,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-run",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups/{id}/run",
		Summary:     "Trigger an immediate Restic backup run",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body db.BackupRun
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		tid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		target, err := s.store.Q.GetBackupTarget(ctx, tid)
		if err != nil {
			return nil, huma.Error404NotFound("backup target not found")
		}
		repoPW, err := s.box.Decrypt(target.RepoPasswordEnc)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		envMap := map[string]string{}
		if target.Provider == "s3" {
			envMap["AWS_ACCESS_KEY_ID"] = target.AccessKey
			if len(target.SecretEnc) > 0 {
				if sec, dErr := s.box.Decrypt(target.SecretEnc); dErr == nil {
					envMap["AWS_SECRET_ACCESS_KEY"] = string(sec)
				}
			}
		}
		runRow, err := s.store.Q.CreateBackupRun(ctx, tid)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		res, runErr := s.agent.RunBackup(ctx, rpc.BackupRunParams{
			Repository:    target.Repository,
			RepoPassword:  string(repoPW),
			Env:           envMap,
			IncludePaths:  []string{"/var/www", "/etc/manekpanel"},
			RetentionDays: target.RetentionDays,
		})
		status := "completed"
		var snapID, logOut string
		var size int64
		if runErr != nil {
			status = "failed"
			logOut = runErr.Error()
		} else if res != nil {
			snapID = res.SnapshotID
			size = res.SizeBytes
			logOut = res.Output
		}
		finished, _ := s.store.Q.FinishBackupRun(ctx, db.FinishBackupRunParams{
			ID:         runRow.ID,
			Status:     status,
			SnapshotID: snapID,
			SizeBytes:  size,
			LogOutput:  logOut,
		})
		s.audit(ctx, &u.ID, "admin.backup_run", "backup_run", runRow.ID.String(), map[string]any{"status": status})
		return &struct{ Body db.BackupRun }{Body: finished}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/backups/{id}",
		Summary:     "Delete a backup target",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteBackupTarget(ctx, id); err != nil {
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

	// --- Cron Jobs ---
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-cron-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/cron",
		Summary:     "List scheduled cron jobs",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []db.CronJob `json:"items"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListCronJobs(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct {
			Body struct {
				Items []db.CronJob `json:"items"`
			}
		}{Body: struct {
			Items []db.CronJob `json:"items"`
		}{Items: rows}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-cron-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/cron",
		Summary:     "Create a cron job and sync /etc/cron.d/manekpanel",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name     string `json:"name" minLength:"1"`
			Schedule string `json:"schedule" minLength:"9"`
			Command  string `json:"command" minLength:"1"`
			RunAs    string `json:"run_as" default:"root"`
		}
	}) (*struct {
		Body db.CronJob
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if err := validateCronInput(in.Body.Schedule, in.Body.RunAs, in.Body.Command); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		row, err := s.store.Q.CreateCronJob(ctx, db.CreateCronJobParams{
			TenantID: db.ToPgUUID(&u.TenantID),
			Name:     strings.TrimSpace(in.Body.Name),
			Schedule: strings.Join(strings.Fields(in.Body.Schedule), " "),
			Command:  strings.TrimSpace(in.Body.Command),
			RunAs:    strings.TrimSpace(in.Body.RunAs),
			IsActive: true,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := s.syncCronJobs(ctx); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.cron_create", "cron", row.ID.String(), map[string]any{"name": row.Name})
		return &struct{ Body db.CronJob }{Body: row}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-cron-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/cron/{id}",
		Summary:     "Update a cron job and sync /etc/cron.d/manekpanel",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name     string `json:"name" minLength:"1"`
			Schedule string `json:"schedule" minLength:"9"`
			Command  string `json:"command" minLength:"1"`
			RunAs    string `json:"run_as" default:"root"`
			IsActive bool   `json:"is_active" default:"true"`
		}
	}) (*struct {
		Body db.CronJob
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := validateCronInput(in.Body.Schedule, in.Body.RunAs, in.Body.Command); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		row, err := s.store.Q.UpdateCronJob(ctx, db.UpdateCronJobParams{
			ID:       id,
			Name:     strings.TrimSpace(in.Body.Name),
			Schedule: strings.Join(strings.Fields(in.Body.Schedule), " "),
			Command:  strings.TrimSpace(in.Body.Command),
			RunAs:    strings.TrimSpace(in.Body.RunAs),
			IsActive: in.Body.IsActive,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if err := s.syncCronJobs(ctx); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.cron_update", "cron", row.ID.String(), map[string]any{"name": row.Name, "is_active": row.IsActive})
		return &struct{ Body db.CronJob }{Body: row}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-cron-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/cron/{id}",
		Summary:     "Delete a cron job",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteCronJob(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		_ = s.syncCronJobs(ctx)
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	// --- Multi-Server Agent Nodes ---
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-nodes-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/nodes",
		Summary:     "List enrolled remote manekpanel-agent nodes",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []ServerNodeDTO `json:"items"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListServerNodes(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]ServerNodeDTO, 0, len(rows))
		for _, n := range rows {
			items = append(items, ServerNodeDTO{
				ID: n.ID.String(), Name: n.Name, EndpointURL: n.EndpointUrl, Status: n.Status,
			})
		}
		return &struct {
			Body struct {
				Items []ServerNodeDTO `json:"items"`
			}
		}{Body: struct {
			Items []ServerNodeDTO `json:"items"`
		}{Items: items}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-nodes-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/nodes",
		Summary:     "Enroll a remote Linux server running manekpanel-agent",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name        string `json:"name" minLength:"1"`
			EndpointURL string `json:"endpoint_url" minLength:"5"`
			Token       string `json:"token" minLength:"8"`
		}
	}) (*struct {
		Body ServerNodeDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		tokEnc, err := s.box.Encrypt([]byte(in.Body.Token))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		row, err := s.store.Q.CreateServerNode(ctx, db.CreateServerNodeParams{
			Name:        in.Body.Name,
			EndpointUrl: strings.TrimRight(in.Body.EndpointURL, "/"),
			TokenEnc:    tokEnc,
			Status:      "enrolled",
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.node_enroll", "server_node", row.ID.String(), map[string]any{"name": row.Name})
		return &struct{ Body ServerNodeDTO }{Body: ServerNodeDTO{
			ID: row.ID.String(), Name: row.Name, EndpointURL: row.EndpointUrl, Status: row.Status,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-nodes-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/nodes/{id}",
		Summary:     "Update an enrolled remote server node",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name        string `json:"name" minLength:"1"`
			EndpointURL string `json:"endpoint_url" minLength:"5"`
			Token       string `json:"token,omitempty"`
		}
	}) (*struct {
		Body ServerNodeDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		var tokEnc []byte
		if in.Body.Token != "" {
			if len(in.Body.Token) < 8 {
				return nil, huma.Error400BadRequest("token must be at least 8 characters")
			}
			tokEnc, err = s.box.Encrypt([]byte(in.Body.Token))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		row, err := s.store.Q.UpdateServerNode(ctx, db.UpdateServerNodeParams{
			ID:          id,
			Name:        in.Body.Name,
			EndpointUrl: strings.TrimRight(in.Body.EndpointURL, "/"),
			TokenEnc:    tokEnc,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.node_update", "server_node", row.ID.String(), map[string]any{"name": row.Name})
		return &struct{ Body ServerNodeDTO }{Body: ServerNodeDTO{
			ID: row.ID.String(), Name: row.Name, EndpointURL: row.EndpointUrl, Status: row.Status,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-nodes-ping",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/nodes/{id}/ping",
		Summary:     "Check reachability of an enrolled remote server node",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body ServerNodeDTO
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		nodes, err := s.store.Q.ListServerNodes(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		var target *db.ServerNode
		for i := range nodes {
			if nodes[i].ID == id {
				target = &nodes[i]
				break
			}
		}
		if target == nil {
			return nil, huma.Error404NotFound("node not found")
		}
		status := "unreachable"
		cCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if req, rErr := http.NewRequestWithContext(cCtx, http.MethodGet, strings.TrimRight(target.EndpointUrl, "/")+"/health", nil); rErr == nil {
			if resp, dErr := (&http.Client{Timeout: 4 * time.Second}).Do(req); dErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode < 500 {
					status = "online"
				}
			}
		}
		row, err := s.store.Q.UpdateServerNodeStatus(ctx, db.UpdateServerNodeStatusParams{
			ID:     id,
			Status: status,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body ServerNodeDTO }{Body: ServerNodeDTO{
			ID: row.ID.String(), Name: row.Name, EndpointURL: row.EndpointUrl, Status: row.Status,
		}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-nodes-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/nodes/{id}",
		Summary:     "Remove an enrolled server node",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteServerNode(ctx, id); err != nil {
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

	// --- Interactive Browser Web Terminal (WebSocket -> manekpanel-agent pty.sock) ---
	s.mux.HandleFunc("GET /api/v1/admin/terminal/ws", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner"); err != nil {
			status := http.StatusUnauthorized
			var se huma.StatusError
			if errors.As(err, &se) {
				status = se.GetStatus()
			}
			http.Error(w, "forbidden", status)
			return
		}
		if !s.isAllowedOrigin(r) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if s.agent == nil {
			http.Error(w, "manekpanel-agent unavailable", http.StatusServiceUnavailable)
			return
		}
		ticket, err := s.agent.IssuePTYTicket(r.Context())
		if err != nil {
			http.Error(w, "pty authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		var acceptOpts *websocket.AcceptOptions
		if eff := s.effectiveHostname(r.Context()); eff != "" {
			acceptOpts = &websocket.AcceptOptions{
				OriginPatterns: []string{r.Host, eff, net.JoinHostPort(eff, "*")},
			}
		}
		ws, err := websocket.Accept(w, r, acceptOpts)
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "closed")

		ptySock := filepath.Join(filepath.Dir(s.cfg.AgentSocketPath), "pty.sock")
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(r.Context(), "unix", ptySock)
		if err != nil {
			_ = ws.Write(r.Context(), websocket.MessageText, []byte("\r\n[manekpanel-agent PTY unavailable: "+err.Error()+"]\r\n"))
			return
		}
		defer conn.Close()
		if _, err := fmt.Fprintf(conn, "AUTH %s\n", ticket); err != nil {
			_ = ws.Write(r.Context(), websocket.MessageText, []byte("\r\n[manekpanel-agent PTY auth failed]\r\n"))
			return
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		go func() {
			defer cancel()
			buf := make([]byte, 4096)
			for {
				n, rErr := conn.Read(buf)
				if n > 0 {
					if wErr := ws.Write(ctx, websocket.MessageText, buf[:n]); wErr != nil {
						return
					}
				}
				if rErr != nil {
					return
				}
			}
		}()

		for {
			_, data, rErr := ws.Read(ctx)
			if rErr != nil {
				return
			}
			if _, wErr := conn.Write(data); wErr != nil {
				return
			}
		}
	})
}

func (s *server) applyFirewallRuleset(ctx context.Context) error {
	if s.agent == nil {
		return nil
	}
	rows, err := s.store.Q.ListFirewallRules(ctx)
	if err != nil {
		return err
	}
	rules := make([]firewall.Rule, 0, len(rows))
	for _, r := range rows {
		rules = append(rules, firewall.Rule{
			Protocol:   r.Protocol,
			Port:       r.Port,
			SourceCIDR: r.SourceCidr,
			Action:     r.Action,
			Comment:    r.Comment,
			IsActive:   r.IsActive,
		})
	}
	script, err := firewall.RenderNftables(rules)
	if err != nil {
		return err
	}
	return s.agent.ApplyFirewall(ctx, script)
}

func (s *server) syncCronJobs(ctx context.Context) error {
	if s.agent == nil {
		return nil
	}
	rows, err := s.store.Q.ListCronJobs(ctx)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Managed by ManekPanel — do not edit manually\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n")
	for _, j := range rows {
		if j.IsActive {
			b.WriteString(fmt.Sprintf("%s %s %s\n", j.Schedule, j.RunAs, j.Command))
		}
	}
	return s.agent.SyncCronJobs(ctx, b.String())
}
