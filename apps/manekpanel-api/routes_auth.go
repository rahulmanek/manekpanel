package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
)

type AuthStatusOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		Authenticated      bool   `json:"authenticated"`
		Email              string `json:"email,omitempty"`
		DisplayName        string `json:"display_name,omitempty"`
		Role               string `json:"role,omitempty"`
		TOTPEnabled        bool   `json:"totp_enabled"`
		DefaultLandingTab  string `json:"default_landing_tab,omitempty"`
		UIDensity          string `json:"ui_density,omitempty"`
		PanelBrandName     string `json:"panel_brand_name"`
		PanelHostname      string `json:"panel_hostname,omitempty"`
		ServerTimezone     string `json:"server_timezone,omitempty"`
		UserTimezone       string `json:"user_timezone,omitempty"`
		WebmailBasePath    string `json:"webmail_base_path"`
		BrandingVersion    string `json:"branding_version,omitempty"`
		HasCustomFavicon   bool   `json:"has_custom_favicon"`
		HasCustomLogoLight bool   `json:"has_custom_logo_light"`
		HasCustomLogoDark  bool   `json:"has_custom_logo_dark"`
	}
}

type LoginInput struct {
	Body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code,omitempty"`
	}
}

type AuthSessionOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
}

type TOTPSetupOutput struct {
	Body struct {
		Secret     string   `json:"secret"`
		OtpAuthURL string   `json:"otpauth_url"`
		QRMatrix   [][]bool `json:"qr_matrix,omitempty"`
	}
}

type TOTPEnableInput struct {
	Cookie string `header:"Cookie"`
	Body   struct {
		Password        string `json:"password"`
		Code            string `json:"code"`
		CurrentTOTPCode string `json:"current_totp_code,omitempty"`
	}
}

type TOTPDisableInput struct {
	Cookie string `header:"Cookie"`
	Body   struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
}

func (s *server) registerAuthRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "auth-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/status",
		Summary:     "Check current admin authentication state",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*AuthStatusOutput, error) {
		out := &AuthStatusOutput{}
		out.Body.PanelBrandName = s.effectiveBrandName(ctx)
		out.Body.PanelHostname = s.effectiveHostname(ctx)
		out.Body.WebmailBasePath = s.effectivePortalSettings(ctx).WebmailBasePath
		brandAssets := s.resolveBrandingAssets(ctx)
		out.Body.BrandingVersion = brandAssets.VersionHash
		out.Body.HasCustomFavicon = brandAssets.HasCustomFav
		out.Body.HasCustomLogoLight = brandAssets.HasCustomLight
		out.Body.HasCustomLogoDark = brandAssets.HasCustomDark
		if u, err := s.requireAuth(ctx, in.Cookie); err == nil {
			out.Body.Authenticated = true
			out.Body.Email = u.Email
			out.Body.DisplayName = u.DisplayName
			out.Body.Role = u.Role
			out.Body.DefaultLandingTab = u.DefaultLandingTab
			out.Body.UIDensity = u.UIDensity
			out.Body.ServerTimezone = s.effectiveServerTimezone(ctx)
			if dbU, gErr := s.store.Q.GetUserByID(ctx, u.ID); gErr == nil {
				out.Body.TOTPEnabled = dbU.TotpEnabled
				if dbU.Timezone != "" {
					out.Body.UserTimezone = dbU.Timezone
				}
				if dbU.DisplayName != "" {
					out.Body.DisplayName = dbU.DisplayName
				}
				if dbU.DefaultLandingTab != "" {
					out.Body.DefaultLandingTab = dbU.DefaultLandingTab
				}
				if dbU.UiDensity != "" {
					out.Body.UIDensity = dbU.UiDensity
				}
			}
			// Backfill panel_csrf cookie for existing sessions.
			if extractCookie(in.Cookie, "panel_csrf") == "" {
				if csrfTok, tokErr := crypto.RandomToken(32); tokErr == nil {
					secureFlag := "; Secure"
					if s.cfg.DevInsecureCookie {
						secureFlag = ""
					}
					out.SetCookie = []string{
						fmt.Sprintf("panel_csrf=%s; Path=/; Max-Age=604800; SameSite=Lax%s", csrfTok, secureFlag),
					}
				}
			}
		}
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-login",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/login",
		Summary:     "Sign in with email, password, and optional TOTP 2FA",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *LoginInput) (*AuthSessionOutput, error) {
		ip := clientIPFromCtx(ctx)
		email := strings.ToLower(strings.TrimSpace(in.Body.Email))
		ipKey := "ip:" + ip
		acctKey := "acct:" + email
		if s.isLoginRateLimited(ipKey) || s.isLoginRateLimited(acctKey) {
			return nil, huma.NewError(http.StatusTooManyRequests, "too many failed login attempts, try again later")
		}
		if s.store == nil {
			return nil, huma.Error503ServiceUnavailable("database unavailable")
		}
		u, err := s.store.Q.GetUserByEmail(ctx, email)
		if err != nil || !auth.VerifyPassword(u.PasswordHash, in.Body.Password) {
			s.recordLoginFailure(ipKey)
			s.recordLoginFailure(acctKey)
			return nil, huma.Error401Unauthorized("invalid email or password")
		}
		if u.TotpEnabled {
			rawSecret, err := s.box.Decrypt(u.TotpSecretEnc)
			if err != nil {
				s.recordLoginFailure(ipKey)
				s.recordLoginFailure(acctKey)
				return nil, huma.Error401Unauthorized("valid 2FA code required")
			}
			ok, step := auth.VerifyTOTPWithStep(string(rawSecret), in.Body.TOTPCode, time.Now())
			if !ok {
				s.recordLoginFailure(ipKey)
				s.recordLoginFailure(acctKey)
				return nil, huma.Error401Unauthorized("valid 2FA code required")
			}
			if _, cErr := s.store.Q.ClaimUserTOTPStep(ctx, db.ClaimUserTOTPStepParams{
				ID:           u.ID,
				TotpLastStep: step,
			}); cErr != nil {
				s.recordLoginFailure(ipKey)
				s.recordLoginFailure(acctKey)
				return nil, huma.Error401Unauthorized("2FA code already used; wait for the next code")
			}
		}
		s.clearLoginFailures(ipKey)
		s.clearLoginFailures(acctKey)
		_ = s.store.Q.UpdateUserLastLogin(ctx, u.ID)
		s.audit(ctx, &u.ID, "auth.login", "user", u.ID.String(), map[string]any{"email": u.Email})
		return s.issueSessionCookie(ctx, u.ID, u.Email, u.Role)
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-logout",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/logout",
		Summary:     "Invalidate current session (or all sessions) and clear cookies",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *struct {
		Cookie      string `header:"Cookie"`
		AllSessions bool   `query:"all_sessions,omitempty"`
	}) (*struct {
		SetCookie    []string `header:"Set-Cookie"`
		CacheControl string   `header:"Cache-Control"`
		Body         struct {
			LoggedOut bool `json:"logged_out"`
		}
	}, error) {
		tok := extractCookie(in.Cookie, "panel_session")
		if tok != "" && s.store != nil {
			tokHash := crypto.HashSHA256Hex(tok)
			if sess, err := s.store.Q.GetSessionByTokenHash(ctx, tokHash); err == nil {
				if in.AllSessions {
					_ = s.store.Q.DeleteAllSessionsForUser(ctx, sess.UserID)
				} else {
					_ = s.store.Q.DeleteSessionByTokenHash(ctx, tokHash)
				}
				s.audit(ctx, &sess.UserID, "auth.logout", "user", sess.UserID.String(), map[string]any{
					"email":        sess.UserEmail,
					"all_sessions": in.AllSessions,
				})
			} else {
				_ = s.store.Q.DeleteSessionByTokenHash(ctx, tokHash)
			}
			_ = s.store.Q.PruneExpiredSessions(ctx)
		}
		secureFlag := "; Secure"
		if s.cfg.DevInsecureCookie {
			secureFlag = ""
		}
		out := &struct {
			SetCookie    []string `header:"Set-Cookie"`
			CacheControl string   `header:"Cache-Control"`
			Body         struct {
				LoggedOut bool `json:"logged_out"`
			}
		}{
			SetCookie: []string{
				fmt.Sprintf("panel_session=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax%s", secureFlag),
				fmt.Sprintf("panel_csrf=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax%s", secureFlag),
			},
			CacheControl: "no-store, no-cache, must-revalidate",
		}
		out.Body.LoggedOut = true
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-totp-setup",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/totp/setup",
		Summary:     "Generate a TOTP secret and store pending enrollment server-side",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*TOTPSetupOutput, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		sec, urlStr, err := auth.GenerateTOTPSecret(s.effectiveBrandName(ctx), u.Email)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		pendingEnc, err := s.box.Encrypt([]byte(sec))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if err := s.store.Q.SetUserPendingTOTP(ctx, db.SetUserPendingTOTPParams{
			ID:                   u.ID,
			TotpPendingSecretEnc: pendingEnc,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		qrMatrix, _ := auth.EncodeQRMatrix(urlStr)
		out := &TOTPSetupOutput{}
		out.Body.Secret = sec
		out.Body.OtpAuthURL = urlStr
		out.Body.QRMatrix = qrMatrix
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-totp-enable",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/totp/enable",
		Summary:     "Verify current password and pending TOTP code to enable 2FA",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *TOTPEnableInput) (*struct {
		Body struct {
			Enabled bool `json:"enabled"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		dbU, err := s.store.Q.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, huma.Error401Unauthorized("user not found")
		}
		if !auth.VerifyPassword(dbU.PasswordHash, in.Body.Password) {
			return nil, huma.Error401Unauthorized("invalid current password")
		}
		if dbU.TotpEnabled {
			curRaw, decErr := s.box.Decrypt(dbU.TotpSecretEnc)
			okCur, curStep := auth.VerifyTOTPWithStep(string(curRaw), in.Body.CurrentTOTPCode, time.Now())
			if decErr != nil || !okCur || curStep <= dbU.TotpLastStep {
				return nil, huma.Error401Unauthorized("valid current 2FA code required to replace 2FA")
			}
		}
		if len(dbU.TotpPendingSecretEnc) == 0 {
			return nil, huma.Error400BadRequest("no pending 2FA setup found; start TOTP 2FA setup first")
		}
		pendingRaw, err := s.box.Decrypt(dbU.TotpPendingSecretEnc)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to decrypt pending 2FA secret")
		}
		ok, step := auth.VerifyTOTPWithStep(string(pendingRaw), in.Body.Code, time.Now())
		if !ok {
			return nil, huma.Error400BadRequest("invalid verification code")
		}
		if _, err := s.store.Q.EnableUserTOTPFromPending(ctx, db.EnableUserTOTPFromPendingParams{
			ID:           u.ID,
			TotpLastStep: step,
		}); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "auth.totp_enabled", "user", u.ID.String(), nil)
		out := &struct {
			Body struct {
				Enabled bool `json:"enabled"`
			}
		}{}
		out.Body.Enabled = true
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "auth-totp-disable",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/totp/disable",
		Summary:     "Verify current password and current 6-digit TOTP code to disable 2FA",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, in *TOTPDisableInput) (*struct {
		Body struct {
			Disabled bool `json:"disabled"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		dbU, err := s.store.Q.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, huma.Error401Unauthorized("user not found")
		}
		if !dbU.TotpEnabled {
			return nil, huma.Error400BadRequest("2FA is not currently enabled")
		}
		if !auth.VerifyPassword(dbU.PasswordHash, in.Body.Password) {
			return nil, huma.Error401Unauthorized("invalid current password")
		}
		curRaw, decErr := s.box.Decrypt(dbU.TotpSecretEnc)
		if decErr != nil {
			return nil, huma.Error500InternalServerError("failed to decrypt 2FA secret")
		}
		okCur, curStep := auth.VerifyTOTPWithStep(string(curRaw), in.Body.Code, time.Now())
		if !okCur {
			return nil, huma.Error401Unauthorized("invalid 2FA code")
		}
		if _, cErr := s.store.Q.ClaimUserTOTPStep(ctx, db.ClaimUserTOTPStepParams{
			ID:           u.ID,
			TotpLastStep: curStep,
		}); cErr != nil {
			return nil, huma.Error401Unauthorized("2FA code already used; wait for the next code")
		}
		if err := s.store.Q.DisableUserTOTP(ctx, u.ID); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "auth.totp_disabled", "user", u.ID.String(), nil)
		out := &struct {
			Body struct {
				Disabled bool `json:"disabled"`
			}
		}{}
		out.Body.Disabled = true
		return out, nil
	})
}

func (s *server) issueSessionCookie(ctx context.Context, userID [16]byte, email, role string) (*AuthSessionOutput, error) {
	rawTok, err := crypto.RandomToken(32)
	if err != nil {
		return nil, huma.Error500InternalServerError(err.Error())
	}
	csrfTok, err := crypto.RandomToken(32)
	if err != nil {
		return nil, huma.Error500InternalServerError(err.Error())
	}
	if _, err := s.store.Q.CreateSession(ctx, db.CreateSessionParams{
		UserID:    userID,
		TokenHash: crypto.HashSHA256Hex(rawTok),
		IpAddr:    clientIPFromCtx(ctx),
		UserAgent: userAgentFromCtx(ctx),
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	}); err != nil {
		return nil, huma.Error500InternalServerError(err.Error())
	}
	secureFlag := "; Secure"
	if s.cfg.DevInsecureCookie {
		secureFlag = ""
	}
	out := &AuthSessionOutput{
		SetCookie: []string{
			fmt.Sprintf("panel_session=%s; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax%s", rawTok, secureFlag),
			fmt.Sprintf("panel_csrf=%s; Path=/; Max-Age=604800; SameSite=Lax%s", csrfTok, secureFlag),
		},
	}
	out.Body.Email = email
	out.Body.Role = role
	return out, nil
}
