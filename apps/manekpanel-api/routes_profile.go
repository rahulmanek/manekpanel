package main

import (
	"context"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/db"
)

type ProfileTenantSummaryDTO struct {
	ID            string `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	MaxDomains    int32  `json:"max_domains"`
	MaxMailboxes  int32  `json:"max_mailboxes"`
	MaxDatabases  int32  `json:"max_databases"`
	QuotaBytes    int64  `json:"quota_bytes"`
	DomainsUsed   int64  `json:"domains_used"`
	MailboxesUsed int64  `json:"mailboxes_used"`
	DatabasesUsed int64  `json:"databases_used"`
	WebsitesUsed  int64  `json:"websites_used"`
}

type ProfileDTO struct {
	ID                     string                   `json:"id"`
	Email                  string                   `json:"email"`
	DisplayName            string                   `json:"display_name"`
	Company                string                   `json:"company"`
	JobTitle               string                   `json:"job_title"`
	RecoveryEmail          string                   `json:"recovery_email"`
	Timezone               string                   `json:"timezone"`
	Role                   string                   `json:"role"`
	DefaultLandingTab      string                   `json:"default_landing_tab"`
	UIDensity              string                   `json:"ui_density"`
	NotifySecurityAlerts   bool                     `json:"notify_security_alerts"`
	NotifyFailedLogins     bool                     `json:"notify_failed_logins"`
	NotifyQuarantineDigest bool                     `json:"notify_quarantine_digest"`
	NotifyBackupReports    bool                     `json:"notify_backup_reports"`
	NotifyCertExpiry       bool                     `json:"notify_cert_expiry"`
	TOTPEnabled            bool                     `json:"totp_enabled"`
	ActiveSessionsCount    int                      `json:"active_sessions_count"`
	CurrentSessionID       string                   `json:"current_session_id,omitempty"`
	CurrentIP              string                   `json:"current_ip,omitempty"`
	MailHost               string                   `json:"mail_host,omitempty"`
	LastLoginAt            *time.Time               `json:"last_login_at,omitempty"`
	PasswordChangedAt      *time.Time               `json:"password_changed_at,omitempty"`
	CreatedAt              time.Time                `json:"created_at"`
	UpdatedAt              time.Time                `json:"updated_at"`
	Tenant                 *ProfileTenantSummaryDTO `json:"tenant,omitempty"`
}

type ProfileSessionDTO struct {
	ID          string    `json:"id"`
	IPAddr      string    `json:"ip_addr"`
	UserAgent   string    `json:"user_agent"`
	DeviceLabel string    `json:"device_label"`
	Browser     string    `json:"browser"`
	OS          string    `json:"os"`
	IsCurrent   bool      `json:"is_current"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func normalizeProfileEmail(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid email address")
	}
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" || len(cleaned) > 254 || strings.ContainsAny(cleaned, " \t") {
		return "", fmt.Errorf("invalid email address")
	}
	parsed, err := mail.ParseAddress(cleaned)
	if err != nil || !strings.EqualFold(parsed.Address, cleaned) {
		return "", fmt.Errorf("invalid email address")
	}
	at := strings.IndexByte(cleaned, '@')
	if at <= 0 || !strings.Contains(cleaned[at+1:], ".") {
		return "", fmt.Errorf("email domain must include a dot")
	}
	return cleaned, nil
}

func clampProfileField(raw string, maxLen int) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("field contains invalid control characters")
	}
	s := strings.TrimSpace(raw)
	if len(s) > maxLen {
		return "", fmt.Errorf("field exceeds maximum length of %d characters", maxLen)
	}
	return s, nil
}

func isAllowedLandingTab(tab, role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	switch tab {
	case "domains", "ledger", "quarantine", "mailboxes", "rules", "websites", "databases", "profile":
		return r == "owner" || r == "admin" || r == "tenant" || r == "readonly"
	case "migration", "files":
		return r == "owner" || r == "admin" || r == "tenant"
	case "overview", "queue", "relays", "spam", "firewall", "system", "settings":
		return r == "owner" || r == "admin"
	case "backups", "ops":
		return r == "owner"
	default:
		return false
	}
}

func parseUserAgentSummary(ua string) (deviceLabel, browser, osName string) {
	low := strings.ToLower(ua)
	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	default:
		osName = "Unknown OS"
	}

	switch {
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "chrome/") && !strings.Contains(low, "edg/"):
		browser = "Chrome"
	case strings.Contains(low, "safari/") && !strings.Contains(low, "chrome/"):
		browser = "Safari"
	case strings.Contains(low, "curl/") || strings.Contains(low, "go-http-client"):
		browser = "API / CLI Client"
	case strings.TrimSpace(ua) == "":
		browser = "Unknown Client"
	default:
		browser = "Web Browser"
	}

	kind := "Desktop"
	if osName == "iOS" || osName == "Android" {
		kind = "Mobile"
	} else if browser == "API / CLI Client" {
		kind = "Automated"
	}
	return fmt.Sprintf("%s · %s on %s", kind, browser, osName), browser, osName
}

func (s *server) buildProfileDTO(ctx context.Context, u *authUser, dbU db.User) ProfileDTO {
	dto := ProfileDTO{
		ID:                     dbU.ID.String(),
		Email:                  dbU.Email,
		DisplayName:            dbU.DisplayName,
		Company:                dbU.Company,
		JobTitle:               dbU.JobTitle,
		RecoveryEmail:          dbU.RecoveryEmail,
		Timezone:               dbU.Timezone,
		Role:                   dbU.Role,
		DefaultLandingTab:      dbU.DefaultLandingTab,
		UIDensity:              dbU.UiDensity,
		NotifySecurityAlerts:   dbU.NotifySecurityAlerts,
		NotifyFailedLogins:     dbU.NotifyFailedLogins,
		NotifyQuarantineDigest: dbU.NotifyQuarantineDigest,
		NotifyBackupReports:    dbU.NotifyBackupReports,
		NotifyCertExpiry:       dbU.NotifyCertExpiry,
		TOTPEnabled:            dbU.TotpEnabled,
		CurrentSessionID:       u.SessionID.String(),
		CurrentIP:              clientIPFromCtx(ctx),
		MailHost:               s.effectiveHostname(ctx),
		CreatedAt:              dbU.CreatedAt,
		UpdatedAt:              dbU.UpdatedAt,
	}
	if dbU.LastLoginAt.Valid {
		t := dbU.LastLoginAt.Time
		dto.LastLoginAt = &t
	}
	if dbU.PasswordChangedAt.Valid {
		t := dbU.PasswordChangedAt.Time
		dto.PasswordChangedAt = &t
	}
	if sessRows, err := s.store.Q.ListUserSessions(ctx, dbU.ID); err == nil {
		dto.ActiveSessionsCount = len(sessRows)
	}
	if ten, err := s.store.Q.GetTenant(ctx, u.TenantID); err == nil {
		tSum := &ProfileTenantSummaryDTO{
			ID:           ten.ID.String(),
			Slug:         ten.Slug,
			Name:         ten.Name,
			Status:       ten.Status,
			MaxDomains:   ten.MaxDomains,
			MaxMailboxes: ten.MaxMailboxes,
			MaxDatabases: ten.MaxDatabases,
			QuotaBytes:   ten.QuotaBytes,
		}
		if usage, uErr := s.store.Q.GetTenantUsageCounts(ctx, ten.ID); uErr == nil {
			tSum.DomainsUsed = usage.DomainsCount
			tSum.MailboxesUsed = usage.MailboxesCount
			tSum.DatabasesUsed = usage.DatabasesCount
			tSum.WebsitesUsed = usage.WebsitesCount
		}
		dto.Tenant = tSum
	}
	return dto
}

func (s *server) registerProfileRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "profile-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/profile",
		Summary:     "Get the signed-in user's profile, preferences, security settings, and tenant quotas",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body ProfileDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		dbU, err := s.store.Q.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, huma.Error401Unauthorized("account not found")
		}
		return &struct{ Body ProfileDTO }{Body: s.buildProfileDTO(ctx, u, dbU)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/profile",
		Summary:     "Update profile details, timezone, UI preferences, and notification settings",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Email                  string `json:"email" minLength:"3"`
			CurrentPassword        string `json:"current_password,omitempty"`
			DisplayName            string `json:"display_name,omitempty"`
			Company                string `json:"company,omitempty"`
			JobTitle               string `json:"job_title,omitempty"`
			RecoveryEmail          string `json:"recovery_email,omitempty"`
			Timezone               string `json:"timezone" default:"UTC"`
			DefaultLandingTab      string `json:"default_landing_tab" default:"overview"`
			UIDensity              string `json:"ui_density" enum:"comfortable,compact" default:"comfortable"`
			NotifySecurityAlerts   bool   `json:"notify_security_alerts"`
			NotifyFailedLogins     bool   `json:"notify_failed_logins"`
			NotifyQuarantineDigest bool   `json:"notify_quarantine_digest"`
			NotifyBackupReports    bool   `json:"notify_backup_reports"`
			NotifyCertExpiry       bool   `json:"notify_cert_expiry"`
		}
	}) (*struct {
		Body ProfileDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		dbU, err := s.store.Q.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, huma.Error401Unauthorized("account not found")
		}

		newEmail, err := normalizeProfileEmail(in.Body.Email)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if newEmail != strings.ToLower(dbU.Email) {
			if !auth.VerifyPassword(dbU.PasswordHash, in.Body.CurrentPassword) {
				return nil, huma.Error401Unauthorized("current password confirmation is required to change your login email")
			}
			if existing, gErr := s.store.Q.GetUserByEmail(ctx, newEmail); gErr == nil && existing.ID != dbU.ID {
				return nil, huma.Error409Conflict("another account already uses that email address")
			}
		}

		recovery := ""
		if strings.TrimSpace(in.Body.RecoveryEmail) != "" {
			recovery, err = normalizeProfileEmail(in.Body.RecoveryEmail)
			if err != nil {
				return nil, huma.Error400BadRequest("recovery_email: " + err.Error())
			}
		}

		displayName, err := clampProfileField(in.Body.DisplayName, 120)
		if err != nil {
			return nil, huma.Error400BadRequest("display_name: " + err.Error())
		}
		company, err := clampProfileField(in.Body.Company, 120)
		if err != nil {
			return nil, huma.Error400BadRequest("company: " + err.Error())
		}
		jobTitle, err := clampProfileField(in.Body.JobTitle, 120)
		if err != nil {
			return nil, huma.Error400BadRequest("job_title: " + err.Error())
		}

		tz := strings.TrimSpace(in.Body.Timezone)
		if tz == "" {
			tz = "UTC"
		}
		if _, err := time.LoadLocation(tz); err != nil {
			return nil, huma.Error400BadRequest("invalid IANA timezone")
		}

		landing := strings.ToLower(strings.TrimSpace(in.Body.DefaultLandingTab))
		if landing == "" {
			if u.isGlobalAdmin() {
				landing = "overview"
			} else {
				landing = "domains"
			}
		}
		if !isAllowedLandingTab(landing, u.Role) {
			return nil, huma.Error400BadRequest("default_landing_tab is not permitted for your account role")
		}

		density := strings.ToLower(strings.TrimSpace(in.Body.UIDensity))
		if density != "compact" {
			density = "comfortable"
		}

		updated, err := s.store.Q.UpdateUserProfile(ctx, db.UpdateUserProfileParams{
			ID:                     u.ID,
			Lower:                  newEmail,
			DisplayName:            displayName,
			Company:                company,
			JobTitle:               jobTitle,
			Lower_2:                recovery,
			Timezone:               tz,
			DefaultLandingTab:      landing,
			UiDensity:              density,
			NotifySecurityAlerts:   in.Body.NotifySecurityAlerts,
			NotifyFailedLogins:     in.Body.NotifyFailedLogins,
			NotifyQuarantineDigest: in.Body.NotifyQuarantineDigest,
			NotifyBackupReports:    in.Body.NotifyBackupReports,
			NotifyCertExpiry:       in.Body.NotifyCertExpiry,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "profile.update", "user", u.ID.String(), map[string]any{
			"email_changed": newEmail != strings.ToLower(dbU.Email),
			"timezone":      tz,
			"landing_tab":   landing,
			"ui_density":    density,
		})
		return &struct{ Body ProfileDTO }{Body: s.buildProfileDTO(ctx, u, updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-password-change",
		Method:      http.MethodPost,
		Path:        "/api/v1/profile/password",
		Summary:     "Verify current password and rotate account login password",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			CurrentPassword     string `json:"current_password" minLength:"1"`
			NewPassword         string `json:"new_password" minLength:"8"`
			RevokeOtherSessions bool   `json:"revoke_other_sessions" default:"true"`
		}
	}) (*struct {
		Body struct {
			Updated             bool `json:"updated"`
			RevokedOtherDevices bool `json:"revoked_other_devices"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		dbU, err := s.store.Q.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, huma.Error401Unauthorized("account not found")
		}
		if !auth.VerifyPassword(dbU.PasswordHash, in.Body.CurrentPassword) {
			return nil, huma.Error401Unauthorized("current password is incorrect")
		}
		if err := auth.ValidatePasswordLength(in.Body.NewPassword); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if in.Body.NewPassword == in.Body.CurrentPassword {
			return nil, huma.Error400BadRequest("new password must be different from current password")
		}
		hashStr, err := auth.HashPassword(in.Body.NewPassword)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if err := s.store.Q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{
			ID:           u.ID,
			PasswordHash: hashStr,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		revokedOthers := false
		if in.Body.RevokeOtherSessions && u.SessionID != uuid.Nil {
			if rErr := s.store.Q.DeleteOtherSessionsForUser(ctx, db.DeleteOtherSessionsForUserParams{
				UserID: u.ID,
				ID:     u.SessionID,
			}); rErr == nil {
				revokedOthers = true
			}
		}
		s.audit(ctx, &u.ID, "profile.password_change", "user", u.ID.String(), map[string]any{
			"revoked_other_sessions": revokedOthers,
		})
		return &struct {
			Body struct {
				Updated             bool `json:"updated"`
				RevokedOtherDevices bool `json:"revoked_other_devices"`
			}
		}{
			Body: struct {
				Updated             bool `json:"updated"`
				RevokedOtherDevices bool `json:"revoked_other_devices"`
			}{Updated: true, RevokedOtherDevices: revokedOthers},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-sessions-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/profile/sessions",
		Summary:     "List active browser and device sessions for the signed-in user",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []ProfileSessionDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		rows, err := s.store.Q.ListUserSessions(ctx, u.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]ProfileSessionDTO, 0, len(rows))
		for _, row := range rows {
			dev, browser, osName := parseUserAgentSummary(row.UserAgent)
			items = append(items, ProfileSessionDTO{
				ID:          row.ID.String(),
				IPAddr:      row.IpAddr,
				UserAgent:   row.UserAgent,
				DeviceLabel: dev,
				Browser:     browser,
				OS:          osName,
				IsCurrent:   row.ID == u.SessionID,
				CreatedAt:   row.CreatedAt,
				ExpiresAt:   row.ExpiresAt,
			})
		}
		return &struct {
			Body struct {
				Items []ProfileSessionDTO `json:"items"`
			}
		}{
			Body: struct {
				Items []ProfileSessionDTO `json:"items"`
			}{Items: items},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-sessions-revoke",
		Method:      http.MethodDelete,
		Path:        "/api/v1/profile/sessions/{id}",
		Summary:     "Revoke a single active session belonging to the signed-in user",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Revoked    bool `json:"revoked"`
			WasCurrent bool `json:"was_current"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		sid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid session uuid")
		}
		n, err := s.store.Q.DeleteUserSessionByID(ctx, db.DeleteUserSessionByIDParams{
			ID:     sid,
			UserID: u.ID,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if n == 0 {
			return nil, huma.Error404NotFound("session not found")
		}
		s.audit(ctx, &u.ID, "profile.session_revoke", "session", sid.String(), nil)
		return &struct {
			Body struct {
				Revoked    bool `json:"revoked"`
				WasCurrent bool `json:"was_current"`
			}
		}{
			Body: struct {
				Revoked    bool `json:"revoked"`
				WasCurrent bool `json:"was_current"`
			}{Revoked: true, WasCurrent: sid == u.SessionID},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-sessions-revoke-others",
		Method:      http.MethodPost,
		Path:        "/api/v1/profile/sessions/revoke-others",
		Summary:     "Sign out all active sessions except the current browser session",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Revoked bool `json:"revoked"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if err := s.store.Q.DeleteOtherSessionsForUser(ctx, db.DeleteOtherSessionsForUserParams{
			UserID: u.ID,
			ID:     u.SessionID,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "profile.sessions_revoke_others", "user", u.ID.String(), nil)
		return &struct {
			Body struct {
				Revoked bool `json:"revoked"`
			}
		}{
			Body: struct {
				Revoked bool `json:"revoked"`
			}{Revoked: true},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "profile-activity-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/profile/activity",
		Summary:     "List recent account and security activity for the signed-in user",
		Tags:        []string{"Profile"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Limit  int32  `query:"limit" default:"25"`
		Offset int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items  []db.AuditLog `json:"items"`
			Total  int64         `json:"total"`
			Limit  int32         `json:"limit"`
			Offset int32         `json:"offset"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant", "readonly")
		if err != nil {
			return nil, err
		}
		limit, offset := clampPagination(in.Limit, in.Offset, 25, 200)
		uid := pgtype.UUID{Bytes: u.ID, Valid: true}
		rows, err := s.store.Q.ListUserAuditLogs(ctx, db.ListUserAuditLogsParams{
			UserID: uid,
			Limit:  limit,
			Offset: offset,
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.AuditLog{}
		}
		total, _ := s.store.Q.CountUserAuditLogs(ctx, uid)
		if int64(offset)+int64(len(rows)) > total {
			total = int64(offset) + int64(len(rows))
		}
		return &struct {
			Body struct {
				Items  []db.AuditLog `json:"items"`
				Total  int64         `json:"total"`
				Limit  int32         `json:"limit"`
				Offset int32         `json:"offset"`
			}
		}{
			Body: struct {
				Items  []db.AuditLog `json:"items"`
				Total  int64         `json:"total"`
				Limit  int32         `json:"limit"`
				Offset int32         `json:"offset"`
			}{Items: rows, Total: total, Limit: limit, Offset: offset},
		}, nil
	})
}
