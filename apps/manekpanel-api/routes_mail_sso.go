package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
)

type webmailSSOCode struct {
	Email      string
	MailboxID  uuid.UUID
	IssuedByID uuid.UUID
	ExpiresAt  time.Time
}

type webmailSSOTokenClaims struct {
	Email     string    `json:"email"`
	MailboxID uuid.UUID `json:"mid"`
	Exp       int64     `json:"exp"`
	Nonce     string    `json:"nonce"`
}

func (s *server) registerMailSSORoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-mailbox-webmail-sso",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/mailboxes/{id}/webmail-sso",
		Summary:     "Issue a single-use passwordless SSO launch link for a mailbox",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			LaunchURL        string `json:"launch_url"`
			Email            string `json:"email"`
			ExpiresInSeconds int    `json:"expires_in_seconds"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid mailbox id")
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
		if !mb.IsActive {
			return nil, huma.Error400BadRequest("mailbox is suspended; activate it before opening webmail")
		}
		if _, _, credErr := s.stalwartImpersonatorCreds(); credErr != nil {
			return nil, huma.Error503ServiceUnavailable(credErr.Error())
		}

		code, err := s.issueWebmailSSOCode(mb.Email, mb.ID, u.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to generate SSO ticket")
		}

		webmailBase := strings.TrimSuffix(s.effectivePortalSettings(ctx).WebmailBasePath, "/")
		if webmailBase == "" {
			webmailBase = "/mail"
		}

		s.audit(ctx, &u.ID, "mail.webmail_sso_open", "mailbox", mb.ID.String(), map[string]any{"email": mb.Email})

		out := &struct {
			Body struct {
				LaunchURL        string `json:"launch_url"`
				Email            string `json:"email"`
				ExpiresInSeconds int    `json:"expires_in_seconds"`
			}
		}{}
		out.Body.LaunchURL = webmailBase + "/en/login?sso_code=" + url.QueryEscape(code)
		out.Body.Email = mb.Email
		out.Body.ExpiresInSeconds = 45
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-webmail-sso-exchange",
		Method:      http.MethodPost,
		Path:        "/api/v1/mail/webmail-sso/exchange",
		Summary:     "Exchange a single-use webmail SSO ticket for an ephemeral mailbox-scoped JMAP token",
		Tags:        []string{"Mail"},
	}, func(ctx context.Context, in *struct {
		Body struct {
			Code string `json:"code" minLength:"8"`
		}
	}) (*struct {
		Body struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
			Email       string `json:"email"`
		}
	}, error) {
		entry, ok := s.consumeWebmailSSOCode(in.Body.Code)
		if !ok {
			return nil, huma.Error401Unauthorized("invalid or expired webmail SSO link")
		}
		mb, err := s.store.Q.GetMailbox(ctx, entry.MailboxID)
		if err != nil || !mb.IsActive {
			return nil, huma.Error401Unauthorized("mailbox unavailable or suspended")
		}
		token, ttlSec, err := s.sealWebmailSSOToken(mb.Email, mb.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to seal SSO session")
		}
		out := &struct {
			Body struct {
				AccessToken string `json:"access_token"`
				ExpiresIn   int    `json:"expires_in"`
				Email       string `json:"email"`
			}
		}{}
		out.Body.AccessToken = token
		out.Body.ExpiresIn = ttlSec
		out.Body.Email = mb.Email
		return out, nil
	})

	s.mux.HandleFunc("/.well-known/jmap", s.handleWebmailJMAPProxy)
	s.mux.HandleFunc("/jmap/", s.handleWebmailJMAPProxy)
	s.mux.HandleFunc("/dav/", s.handleWebmailJMAPProxy)
}

func (s *server) stalwartImpersonatorCreds() (string, string, error) {
	raw := strings.TrimSpace(s.cfg.StalwartAdminKey)
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 || idx >= len(raw)-1 {
		return "", "", fmt.Errorf("Stalwart impersonation requires user:password credentials in STALWART_ADMIN_KEY")
	}
	return raw[:idx], raw[idx+1:], nil
}

func (s *server) issueWebmailSSOCode(email string, mailboxID, issuedByID uuid.UUID) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	code := "mp_code_" + hex.EncodeToString(buf)
	now := time.Now()

	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	if s.ssoCodes == nil {
		s.ssoCodes = make(map[string]webmailSSOCode)
	}
	for k, v := range s.ssoCodes {
		if now.After(v.ExpiresAt) {
			delete(s.ssoCodes, k)
		}
	}
	if len(s.ssoCodes) >= 4096 {
		return "", fmt.Errorf("too many pending SSO launches")
	}
	s.ssoCodes[code] = webmailSSOCode{
		Email:      email,
		MailboxID:  mailboxID,
		IssuedByID: issuedByID,
		ExpiresAt:  now.Add(45 * time.Second),
	}
	return code, nil
}

func (s *server) consumeWebmailSSOCode(code string) (webmailSSOCode, bool) {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return webmailSSOCode{}, false
	}
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	if s.ssoCodes == nil {
		return webmailSSOCode{}, false
	}
	entry, ok := s.ssoCodes[trimmed]
	if !ok {
		return webmailSSOCode{}, false
	}
	delete(s.ssoCodes, trimmed)
	if time.Now().After(entry.ExpiresAt) {
		return webmailSSOCode{}, false
	}
	return entry, true
}

func (s *server) sealWebmailSSOToken(email string, mailboxID uuid.UUID) (string, int, error) {
	const ttlSeconds = 7200
	nonceBuf := make([]byte, 12)
	if _, err := rand.Read(nonceBuf); err != nil {
		return "", 0, err
	}
	claims := webmailSSOTokenClaims{
		Email:     email,
		MailboxID: mailboxID,
		Exp:       time.Now().Add(time.Duration(ttlSeconds) * time.Second).Unix(),
		Nonce:     hex.EncodeToString(nonceBuf),
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", 0, err
	}
	enc, err := s.box.Encrypt(raw)
	if err != nil {
		return "", 0, err
	}
	return "mp_wm_" + base64.RawURLEncoding.EncodeToString(enc), ttlSeconds, nil
}

func (s *server) openWebmailSSOToken(authHeader string) (*webmailSSOTokenClaims, error) {
	val := strings.TrimSpace(authHeader)
	if len(val) < 7 || !strings.EqualFold(val[:7], "Bearer ") {
		return nil, fmt.Errorf("missing bearer token")
	}
	tok := strings.TrimSpace(val[7:])
	if !strings.HasPrefix(tok, "mp_wm_") {
		return nil, fmt.Errorf("not a ManekPanel webmail SSO token")
	}
	enc, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, "mp_wm_"))
	if err != nil {
		return nil, fmt.Errorf("malformed token encoding")
	}
	plain, err := s.box.Decrypt(enc)
	if err != nil {
		return nil, fmt.Errorf("invalid token signature")
	}
	var claims webmailSSOTokenClaims
	if err := json.Unmarshal(plain, &claims); err != nil {
		return nil, fmt.Errorf("malformed token payload")
	}
	if claims.Email == "" || claims.MailboxID == uuid.Nil || time.Now().Unix() >= claims.Exp {
		return nil, fmt.Errorf("expired webmail SSO token")
	}
	return &claims, nil
}

func (s *server) handleWebmailJMAPProxy(w http.ResponseWriter, r *http.Request) {
	claims, err := s.openWebmailSSOToken(r.Header.Get("Authorization"))
	if err != nil {
		http.Error(w, "unauthorized webmail SSO session", http.StatusUnauthorized)
		return
	}
	if s.store != nil {
		mb, mErr := s.store.Q.GetMailbox(r.Context(), claims.MailboxID)
		if mErr != nil || !mb.IsActive {
			http.Error(w, "mailbox unavailable or suspended", http.StatusUnauthorized)
			return
		}
	}
	impUser, impPass, err := s.stalwartImpersonatorCreds()
	if err != nil {
		http.Error(w, "mail impersonation unavailable", http.StatusServiceUnavailable)
		return
	}
	target, err := url.Parse(s.cfg.StalwartBaseURL)
	if err != nil || target.Host == "" {
		http.Error(w, "stalwart upstream unavailable", http.StatusServiceUnavailable)
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	if target.Scheme == "https" && (strings.HasPrefix(target.Hostname(), "127.0.0.1") || strings.EqualFold(target.Hostname(), "localhost")) {
		proxy.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = target.Host
		req.Header.Del("Cookie")
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(claims.Email+"%"+impUser+":"+impPass)))
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("Set-Cookie")
		if loc := resp.Header.Get("Location"); loc != "" {
			prefix := target.Scheme + "://" + target.Host
			if strings.HasPrefix(loc, prefix) {
				trimmed := strings.TrimPrefix(loc, prefix)
				if trimmed == "" {
					trimmed = "/"
				}
				resp.Header.Set("Location", trimmed)
			}
		}
		return nil
	}
	proxy.ServeHTTP(w, r)
}
