package stalwart

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Client wraps Stalwart v1.x JMAP management, Webmail JMAP, and SMTP/LMTP injection.
type Client struct {
	baseURL    string
	adminKey   string
	smtpAddr   string
	lmtpAddr   string
	http       *http.Client
	reloadHTTP *http.Client

	mu             sync.Mutex
	adminAccountID string
	mailAccountID  string
}

func NewClient(baseURL, adminKey, smtpAddr, lmtpAddr string) *Client {
	tr := &http.Transport{}
	if strings.HasPrefix(baseURL, "https://127.0.0.1") || strings.HasPrefix(baseURL, "https://localhost") {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		adminKey:   adminKey,
		smtpAddr:   smtpAddr,
		lmtpAddr:   lmtpAddr,
		http:       &http.Client{Timeout: 15 * time.Second, Transport: tr},
		reloadHTTP: &http.Client{Timeout: 60 * time.Second, Transport: tr},
	}
}

type JMAPRequest struct {
	Using       []string        `json:"using"`
	MethodCalls [][]interface{} `json:"methodCalls"`
}

type JMAPResponse struct {
	MethodResponses [][]json.RawMessage `json:"methodResponses"`
}

func (c *Client) setAuth(req *http.Request, bearerOverride string) {
	tok := c.adminKey
	if bearerOverride != "" {
		tok = bearerOverride
	}
	if tok == "" {
		return
	}
	if strings.Contains(tok, ":") {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(tok)))
	} else {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
}

// Health pings Stalwart's authenticated /jmap/session endpoint and caches account IDs.
func (c *Client) Health(ctx context.Context) error {
	if c.baseURL == "" {
		return fmt.Errorf("stalwart base URL not configured")
	}
	_, _, err := c.fetchSession(ctx, "")
	return err
}

func (c *Client) fetchSession(ctx context.Context, bearerOverride string) (adminID, mailID string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/jmap/session", nil)
	if err != nil {
		return "", "", err
	}
	c.setAuth(req, bearerOverride)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("stalwart session HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var sess struct {
		PrimaryAccounts map[string]string `json:"primaryAccounts"`
	}
	if err := json.Unmarshal(raw, &sess); err != nil {
		return "", "", err
	}
	adminID = sess.PrimaryAccounts["urn:stalwart:jmap"]
	mailID = sess.PrimaryAccounts["urn:ietf:params:jmap:mail"]
	if bearerOverride == "" {
		c.mu.Lock()
		if adminID != "" {
			c.adminAccountID = adminID
		}
		if mailID != "" {
			c.mailAccountID = mailID
		}
		c.mu.Unlock()
	}
	return adminID, mailID, nil
}

func (c *Client) getAdminAccountID(ctx context.Context) (string, error) {
	c.mu.Lock()
	id := c.adminAccountID
	c.mu.Unlock()
	if id != "" {
		return id, nil
	}
	adminID, _, err := c.fetchSession(ctx, "")
	if err != nil {
		return "", err
	}
	if adminID == "" {
		return "d333333", nil
	}
	return adminID, nil
}

// PrimaryMailAccountID returns the default JMAP mail account ID for webmail requests.
func (c *Client) PrimaryMailAccountID(ctx context.Context, bearerOverride string) (string, error) {
	if bearerOverride == "" {
		c.mu.Lock()
		id := c.mailAccountID
		c.mu.Unlock()
		if id != "" {
			return id, nil
		}
	}
	_, mailID, err := c.fetchSession(ctx, bearerOverride)
	return mailID, err
}

// CallJMAP sends a raw JMAP batch to POST /jmap/ with optional user bearer override.
func (c *Client) CallJMAP(ctx context.Context, bearerOverride string, body JMAPRequest) (*JMAPResponse, error) {
	return c.callJMAPWithClient(ctx, c.http, bearerOverride, body)
}

func (c *Client) callJMAPForReload(ctx context.Context, bearerOverride string, body JMAPRequest) (*JMAPResponse, error) {
	hc := c.reloadHTTP
	if hc == nil {
		hc = c.http
	}
	return c.callJMAPWithClient(ctx, hc, bearerOverride, body)
}

func (c *Client) callJMAPWithClient(ctx context.Context, hc *http.Client, bearerOverride string, body JMAPRequest) (*JMAPResponse, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/jmap/", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req, bearerOverride)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stalwart jmap HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out JMAPResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode jmap response: %w", err)
	}
	return &out, nil
}

// UpsertDomain provisions a domain object in Stalwart v1.x via x:Domain/set if missing.
func (c *Client) UpsertDomain(ctx context.Context, domainName string) error {
	return c.ConfigureDomain(ctx, domainName, "", false)
}

// ConfigureDomain creates or updates a domain's enable/catchAll/manual-DKIM state in Stalwart.
func (c *Client) ConfigureDomain(ctx context.Context, domainName, catchAllEmail string, remoteMX bool) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	domObj := map[string]any{
		"name":           domainName,
		"enable":         !remoteMX,
		"dkimManagement": map[string]any{"@type": "Manual"},
	}
	if strings.TrimSpace(catchAllEmail) != "" {
		domObj["catchAllAddress"] = strings.TrimSpace(strings.ToLower(catchAllEmail))
	} else {
		domObj["catchAllAddress"] = nil
	}

	existingID, _ := c.findDomainID(ctx, domainName)
	var setArgs map[string]any
	if existingID != "" {
		delete(domObj, "name")
		setArgs = map[string]any{
			"accountId": acctID,
			"update":    map[string]any{existingID: domObj},
		}
	} else {
		setArgs = map[string]any{
			"accountId": acctID,
			"create":    map[string]any{"dom": domObj},
		}
	}
	req := JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Domain/set", setArgs, "0"}},
	}
	resp, err := c.CallJMAP(ctx, "", req)
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// DeleteDomain removes a domain object from Stalwart (use PurgeDomainResources for full teardown).
func (c *Client) DeleteDomain(ctx context.Context, domainName string) error {
	id, err := c.findDomainID(ctx, domainName)
	if err != nil || id == "" {
		return err
	}
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Domain/set", map[string]any{"accountId": acctID, "destroy": []string{id}}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// PurgeDomainResources removes all queued mail, accounts, forwarders, DKIM keys, and the domain itself from Stalwart.
func (c *Client) PurgeDomainResources(ctx context.Context, domainName string) error {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	if dom == "" {
		return fmt.Errorf("domain name required")
	}
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}

	// 1. Purge queued messages belonging to @domain.
	if qItems, qErr := c.ListQueue(ctx); qErr == nil {
		var qDestroy []string
		for _, qi := range qItems {
			match := strings.HasSuffix(strings.ToLower(qi.ReturnPath), "@"+dom)
			if !match {
				for rcpt := range qi.Recipients {
					if strings.HasSuffix(strings.ToLower(rcpt), "@"+dom) {
						match = true
						break
					}
				}
			}
			if match {
				qDestroy = append(qDestroy, qi.ID)
			}
		}
		if len(qDestroy) > 0 {
			resp, err := c.CallJMAP(ctx, "", JMAPRequest{
				Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
				MethodCalls: [][]interface{}{{"x:QueuedMessage/set", map[string]any{"accountId": acctID, "destroy": qDestroy}, "0"}},
			})
			if err != nil {
				return err
			}
			if err := checkJMAPSetError(resp); err != nil {
				return err
			}
		}
	} else {
		return fmt.Errorf("list stalwart queue: %w", qErr)
	}

	domID, err := c.findDomainID(ctx, dom)
	if err != nil {
		return err
	}

	// 2. Purge every Stalwart account/forwarder tied to domainId OR @domain suffix.
	gAcct, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/get", map[string]any{"accountId": acctID, "ids": nil}, "0"}},
	})
	if err != nil {
		return err
	}
	if len(gAcct.MethodResponses) > 0 && len(gAcct.MethodResponses[0]) > 1 {
		var acctList struct {
			List []struct {
				ID           string `json:"id"`
				DomainID     string `json:"domainId"`
				EmailAddress string `json:"emailAddress"`
			} `json:"list"`
		}
		if err := json.Unmarshal(gAcct.MethodResponses[0][1], &acctList); err == nil {
			var destroyAcct []string
			for _, a := range acctList.List {
				if (domID != "" && a.DomainID == domID) || strings.HasSuffix(strings.ToLower(a.EmailAddress), "@"+dom) {
					destroyAcct = append(destroyAcct, a.ID)
				}
			}
			if len(destroyAcct) > 0 {
				resp, err := c.CallJMAP(ctx, "", JMAPRequest{
					Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
					MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{"accountId": acctID, "destroy": destroyAcct}, "0"}},
				})
				if err != nil {
					return err
				}
				if err := checkJMAPSetError(resp); err != nil {
					return err
				}
			}
		}
	}

	// 3. Purge every DKIM key tied to domainId, then destroy the domain object itself.
	if domID != "" {
		gDKIM, err := c.CallJMAP(ctx, "", JMAPRequest{
			Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
			MethodCalls: [][]interface{}{{"x:DkimSignature/get", map[string]any{"accountId": acctID}, "0"}},
		})
		if err != nil {
			return err
		}
		if len(gDKIM.MethodResponses) > 0 && len(gDKIM.MethodResponses[0]) > 1 {
			var dkimList struct {
				List []struct {
					ID       string `json:"id"`
					DomainID string `json:"domainId"`
				} `json:"list"`
			}
			if err := json.Unmarshal(gDKIM.MethodResponses[0][1], &dkimList); err == nil {
				var destroyDKIM []string
				for _, d := range dkimList.List {
					if d.DomainID == domID {
						destroyDKIM = append(destroyDKIM, d.ID)
					}
				}
				if len(destroyDKIM) > 0 {
					resp, err := c.CallJMAP(ctx, "", JMAPRequest{
						Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
						MethodCalls: [][]interface{}{{"x:DkimSignature/set", map[string]any{"accountId": acctID, "destroy": destroyDKIM}, "0"}},
					})
					if err != nil {
						return err
					}
					if err := checkJMAPSetError(resp); err != nil {
						return err
					}
				}
			}
		}
		return c.DeleteDomain(ctx, dom)
	}
	return nil
}

// SyncDKIMSignature ensures Stalwart signs outbound mail for domainName using selector + privateKeyPEM.
func (c *Client) SyncDKIMSignature(ctx context.Context, domainName, selector, privateKeyPEM string) error {
	domID, err := c.findDomainID(ctx, domainName)
	if err != nil || domID == "" {
		if err := c.UpsertDomain(ctx, domainName); err != nil {
			return err
		}
		domID, err = c.findDomainID(ctx, domainName)
		if err != nil || domID == "" {
			return fmt.Errorf("domain %q not found in stalwart", domainName)
		}
	}
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}

	var destroyIDs []string
	if gResp, gErr := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:DkimSignature/get", map[string]any{"accountId": acctID}, "0"}},
	}); gErr == nil && len(gResp.MethodResponses) > 0 && len(gResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID       string `json:"id"`
				DomainID string `json:"domainId"`
				Selector string `json:"selector"`
			} `json:"list"`
		}
		if json.Unmarshal(gResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if item.DomainID == domID {
					destroyIDs = append(destroyIDs, item.ID)
				}
			}
		}
	}

	sigObj := map[string]any{
		"@type":            "Dkim1RsaSha256",
		"domainId":         domID,
		"selector":         selector,
		"stage":            "active",
		"canonicalization": "relaxed/relaxed",
		"report":           true,
		"headers": map[string]bool{
			"From":                  true,
			"To":                    true,
			"Cc":                    true,
			"Date":                  true,
			"Subject":               true,
			"Message-ID":            true,
			"Reply-To":              true,
			"MIME-Version":          true,
			"Content-Type":          true,
			"List-Unsubscribe":      true,
			"List-Unsubscribe-Post": true,
		},
		"privateKey": map[string]any{
			"@type":  "Text",
			"secret": privateKeyPEM,
		},
	}
	setArgs := map[string]any{
		"accountId": acctID,
		"create":    map[string]any{"dkim": sigObj},
	}
	if len(destroyIDs) > 0 {
		setArgs["destroy"] = destroyIDs
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:DkimSignature/set", setArgs, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

func (c *Client) findDomainID(ctx context.Context, domainName string) (string, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return "", err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Domain/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return "", err
	}
	if len(resp.MethodResponses) > 0 && len(resp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"list"`
		}
		if json.Unmarshal(resp.MethodResponses[0][1], &listRes) == nil {
			for _, d := range listRes.List {
				if strings.EqualFold(d.Name, domainName) {
					return d.ID, nil
				}
			}
		}
	}
	return "", nil
}

// UpsertAccount creates or updates a mailbox principal in Stalwart v1.x via x:Account/set.
func (c *Client) UpsertAccount(ctx context.Context, email, password string, quotaBytes int64) error {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(email)), "@", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid email %q", email)
	}
	localPart, domainName := parts[0], parts[1]

	if err := c.UpsertDomain(ctx, domainName); err != nil {
		return err
	}
	domainID, err := c.findDomainID(ctx, domainName)
	if err != nil || domainID == "" {
		return fmt.Errorf("domain %q not found in stalwart", domainName)
	}

	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	existingID, _ := c.findAccountID(ctx, email)
	acctObj := map[string]any{
		"@type":    "User",
		"domainId": domainID,
		"name":     localPart,
	}
	if quotaBytes > 0 {
		acctObj["quotas"] = map[string]any{"maxDiskQuota": quotaBytes}
	} else {
		acctObj["quotas"] = map[string]any{}
	}
	if password != "" {
		acctObj["credentials"] = map[string]any{
			"0": map[string]any{
				"@type":  "Password",
				"secret": password,
			},
		}
	}
	var setArgs map[string]any
	if existingID != "" {
		delete(acctObj, "@type")
		delete(acctObj, "domainId")
		delete(acctObj, "name")
		setArgs = map[string]any{
			"accountId": acctID,
			"update":    map[string]any{existingID: acctObj},
		}
	} else {
		setArgs = map[string]any{
			"accountId": acctID,
			"create":    map[string]any{"acct": acctObj},
		}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", setArgs, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// UpdateAccount updates quota, optional password, and active/suspended role on an existing Stalwart account.
func (c *Client) UpdateAccount(ctx context.Context, email, password string, quotaBytes int64, isActive bool) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	existingID, err := c.findAccountID(ctx, email)
	if err != nil || existingID == "" {
		if password != "" {
			return c.UpsertAccount(ctx, email, password, quotaBytes)
		}
		return fmt.Errorf("account %q not found in stalwart", email)
	}
	patch := map[string]any{}
	if quotaBytes > 0 {
		patch["quotas"] = map[string]any{"maxDiskQuota": quotaBytes}
	} else {
		patch["quotas"] = map[string]any{}
	}
	if password != "" {
		patch["credentials"] = map[string]any{
			"0": map[string]any{
				"@type":  "Password",
				"secret": password,
			},
		}
	}
	if !isActive {
		patch["roles"] = map[string]any{"@type": "Custom"}
	} else {
		patch["roles"] = map[string]any{"@type": "User"}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{"accountId": acctID, "update": map[string]any{existingID: patch}}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// DeleteAccount removes a mailbox or group account from Stalwart by email address.
func (c *Client) DeleteAccount(ctx context.Context, email string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	existingID, err := c.findAccountID(ctx, email)
	if err != nil || existingID == "" {
		return nil
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{"accountId": acctID, "destroy": []string{existingID}}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// SyncForwarderAccount ensures an alias/forwarder address exists in Stalwart to accept inbound RCPT TO.
func (c *Client) SyncForwarderAccount(ctx context.Context, sourceEmail string, isActive bool) error {
	if !isActive {
		return c.DeleteAccount(ctx, sourceEmail)
	}
	existingID, _ := c.findAccountID(ctx, sourceEmail)
	if existingID != "" {
		return nil
	}
	return c.UpsertAccount(ctx, sourceEmail, "", 1048576)
}

// AccountMailboxSummary describes one JMAP Mailbox folder (role + exact message counts) on a Stalwart account.
type AccountMailboxSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Role         string `json:"role"`
	TotalEmails  int    `json:"totalEmails"`
	UnreadEmails int    `json:"unreadEmails"`
}

// IMAPSConfig returns the Stalwart IMAPS listener address and admin SASL PLAIN credentials.
func (c *Client) IMAPSConfig() (addr, adminUser, adminPass string, ok bool) {
	u, p, hasColon := strings.Cut(c.adminKey, ":")
	if !hasColon || u == "" || p == "" {
		return "", "", "", false
	}
	host := "127.0.0.1"
	if parsed, err := url.Parse(c.baseURL); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	return host + ":993", u, p, true
}

// SetAccountActive sets whether an existing Stalwart account can authenticate (`User` vs `Custom` role).
func (c *Client) SetAccountActive(ctx context.Context, email string, isActive bool) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	existingID, err := c.findAccountID(ctx, email)
	if err != nil || existingID == "" {
		return fmt.Errorf("account %q not found in stalwart", email)
	}
	roleVal := map[string]any{"@type": "User"}
	if !isActive {
		roleVal = map[string]any{"@type": "Custom"}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/set", map[string]any{"accountId": acctID, "update": map[string]any{existingID: map[string]any{"roles": roleVal}}}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// ListAccountMailboxes fetches all folders and exact counts for a user account via Admin JMAP.
func (c *Client) ListAccountMailboxes(ctx context.Context, email string) ([]AccountMailboxSummary, error) {
	userAcctID, err := c.findAccountID(ctx, email)
	if err != nil {
		return nil, err
	}
	if userAcctID == "" {
		return nil, fmt.Errorf("account %q not found in stalwart", email)
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"},
		MethodCalls: [][]interface{}{{"Mailbox/get", map[string]any{"accountId": userAcctID}, "0"}},
	})
	if err != nil {
		return nil, err
	}
	if len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return nil, fmt.Errorf("empty Mailbox/get response")
	}
	var res struct {
		List []AccountMailboxSummary `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[0][1], &res); err != nil {
		return nil, err
	}
	return res.List, nil
}

func (c *Client) findAccountID(ctx context.Context, email string) (string, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return "", err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	localPart, domPart, _ := strings.Cut(email, "@")
	domID := ""
	if domPart != "" {
		domID, _ = c.findDomainID(ctx, domPart)
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Account/get", map[string]any{"accountId": acctID, "ids": nil}, "0"}},
	})
	if err != nil {
		return "", err
	}
	if len(resp.MethodResponses) > 0 && len(resp.MethodResponses[0]) > 1 {
		var payload struct {
			List []struct {
				ID           string `json:"id"`
				Name         string `json:"name"`
				DomainID     string `json:"domainId"`
				EmailAddress string `json:"emailAddress"`
			} `json:"list"`
		}
		if json.Unmarshal(resp.MethodResponses[0][1], &payload) == nil {
			for _, item := range payload.List {
				if item.EmailAddress != "" && strings.EqualFold(item.EmailAddress, email) {
					return item.ID, nil
				}
				if domID != "" && item.DomainID == domID && strings.EqualFold(item.Name, localPart) {
					return item.ID, nil
				}
			}
		}
	}
	return "", nil
}

// RelayRouteConfig defines a named Stalwart MtaRoute relay entry (Brevo/SES/Smarthost).
type RelayRouteConfig struct {
	Name        string
	Host        string
	Port        int
	Username    string
	Password    string
	ImplicitTLS bool
}

// SanitizeRouteName converts arbitrary user relay profile names into safe Stalwart route identifiers.
func SanitizeRouteName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "relay"
	}
	return out
}

func checkJMAPSetError(resp *JMAPResponse) error {
	for _, mr := range resp.MethodResponses {
		if len(mr) < 2 {
			continue
		}
		var method string
		_ = json.Unmarshal(mr[0], &method)
		if method == "error" {
			return fmt.Errorf("jmap error: %s", string(mr[1]))
		}
		var body struct {
			NotCreated   map[string]any `json:"notCreated"`
			NotUpdated   map[string]any `json:"notUpdated"`
			NotDestroyed map[string]any `json:"notDestroyed"`
		}
		if json.Unmarshal(mr[1], &body) == nil {
			if len(body.NotCreated) > 0 {
				b, _ := json.Marshal(body.NotCreated)
				return fmt.Errorf("jmap notCreated: %s", string(b))
			}
			if len(body.NotUpdated) > 0 {
				b, _ := json.Marshal(body.NotUpdated)
				return fmt.Errorf("jmap notUpdated: %s", string(b))
			}
			if len(body.NotDestroyed) > 0 {
				b, _ := json.Marshal(body.NotDestroyed)
				return fmt.Errorf("jmap notDestroyed: %s", string(b))
			}
		}
	}
	return nil
}

// SyncRelayRoute registers or updates an MtaRoute relay object in Stalwart via x:MtaRoute/set.
func (c *Client) SyncRelayRoute(ctx context.Context, route RelayRouteConfig) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	safeName := SanitizeRouteName(route.Name)

	// Destroy any existing Relay route with the same name in a dedicated step first
	// so Stalwart doesn't fail unique `name` primaryKeyViolation during create.
	var destroyIDs []string
	if getResp, gErr := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/get", map[string]any{"accountId": acctID}, "0"}},
	}); gErr == nil && len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				Type string `json:"@type"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if item.Type == "Relay" && item.Name == safeName {
					destroyIDs = append(destroyIDs, item.ID)
				}
			}
		}
	}
	if len(destroyIDs) > 0 {
		dResp, dErr := c.CallJMAP(ctx, "", JMAPRequest{
			Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
			MethodCalls: [][]interface{}{{"x:MtaRoute/set", map[string]any{"accountId": acctID, "destroy": destroyIDs}, "0"}},
		})
		if dErr != nil {
			return dErr
		}
		if err := checkJMAPSetError(dResp); err != nil {
			return err
		}
	}

	routeObj := map[string]any{
		"@type":       "Relay",
		"name":        safeName,
		"host":        route.Host,
		"port":        route.Port,
		"protocol":    "smtp",
		"implicitTls": route.ImplicitTLS,
	}
	if route.Username != "" || route.Password != "" {
		routeObj["auth"] = map[string]any{
			"@type":    "Basic",
			"username": route.Username,
			"secret": map[string]any{
				"@type":  "Value",
				"secret": route.Password,
			},
		}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"route": routeObj,
			},
		}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// DestroyRelayRoute removes an obsolete MtaRoute relay object by name in Stalwart.
func (c *Client) DestroyRelayRoute(ctx context.Context, name string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	safeName := SanitizeRouteName(name)
	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return err
	}
	var destroyIDs []string
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				Type string `json:"@type"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if item.Type == "Relay" && item.Name == safeName {
					destroyIDs = append(destroyIDs, item.ID)
				}
			}
		}
	}
	if len(destroyIDs) == 0 {
		return nil
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/set", map[string]any{"accountId": acctID, "destroy": destroyIDs}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// SyncOutboundStrategy writes per-sender routing expressions into Stalwart's MtaOutboundStrategy.
func (c *Client) SyncOutboundStrategy(ctx context.Context, senderRoutes map[string]string, fallbackRoute string) error {
	return c.SyncOutboundStrategyWithSystem(ctx, senderRoutes, "", nil, fallbackRoute)
}

// SyncOutboundStrategyWithSystem writes local, server/system, and per-mailbox routing expressions into Stalwart's MtaOutboundStrategy.
func (c *Client) SyncOutboundStrategyWithSystem(ctx context.Context, senderRoutes map[string]string, systemRoute string, systemSenders []string, fallbackRoute string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	if fallbackRoute == "" {
		fallbackRoute = "mx"
	} else {
		fallbackRoute = SanitizeRouteName(fallbackRoute)
	}

	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaOutboundStrategy/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return err
	}

	var existingID string
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID string `json:"id"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &listRes) == nil && len(listRes.List) > 0 {
			existingID = listRes.List[0].ID
		}
	}

	matches := map[string]any{
		"0": map[string]any{"if": "is_local_domain(rcpt_domain)", "then": "'local'"},
	}
	idx := 1

	// Deterministic system/server mail sender routing (bounces, DMARC/TLS-RPT, postmaster, root, empty return-path <>)
	if strings.TrimSpace(systemRoute) != "" && len(systemSenders) > 0 {
		safeSysRoute := SanitizeRouteName(systemRoute)
		seen := make(map[string]struct{}, len(systemSenders))
		sortedSys := make([]string, 0, len(systemSenders))
		for _, s := range systemSenders {
			clean := strings.ToLower(strings.TrimSpace(s))
			if clean != "" && strings.ContainsAny(clean, "'\"\\\r\n\t ;()") {
				continue
			}
			if _, ok := seen[clean]; ok {
				continue
			}
			seen[clean] = struct{}{}
			sortedSys = append(sortedSys, clean)
		}
		sort.Strings(sortedSys)
		for _, clean := range sortedSys {
			matches[fmt.Sprintf("%d", idx)] = map[string]any{
				"if":   fmt.Sprintf("sender == '%s'", clean),
				"then": fmt.Sprintf("'%s'", safeSysRoute),
			}
			idx++
		}
	}

	// Deterministic per-mailbox routing overrides
	sortedSenders := make([]string, 0, len(senderRoutes))
	for sender := range senderRoutes {
		sortedSenders = append(sortedSenders, sender)
	}
	sort.Strings(sortedSenders)
	for _, sender := range sortedSenders {
		routeName := senderRoutes[sender]
		cleanSender := strings.ToLower(strings.TrimSpace(sender))
		if cleanSender == "" || strings.ContainsAny(cleanSender, "'\"\\\r\n\t ;()") {
			continue
		}
		matches[fmt.Sprintf("%d", idx)] = map[string]any{
			"if":   fmt.Sprintf("sender == '%s'", cleanSender),
			"then": fmt.Sprintf("'%s'", SanitizeRouteName(routeName)),
		}
		idx++
	}

	routeExpr := map[string]any{
		"match": matches,
		"else":  fmt.Sprintf("'%s'", fallbackRoute),
	}
	setArgs := map[string]any{"accountId": acctID}
	if existingID != "" {
		setArgs["update"] = map[string]any{
			existingID: map[string]any{
				"route": routeExpr,
			},
		}
	} else {
		setArgs["create"] = map[string]any{
			"singleton": map[string]any{
				"route": routeExpr,
			},
		}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaOutboundStrategy/set", setArgs, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// GetAccountsDiskUsage queries Stalwart's x:Account/get for live usedDiskQuota (bytes) per email address.
func (c *Client) GetAccountsDiskUsage(ctx context.Context) (map[string]int64, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{"x:Account/get", map[string]any{"accountId": acctID, "ids": nil}, "0"},
		},
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]int64)
	if len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return out, nil
	}
	var payload struct {
		List []struct {
			EmailAddress  string `json:"emailAddress"`
			UsedDiskQuota int64  `json:"usedDiskQuota"`
		} `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[0][1], &payload); err != nil {
		return nil, err
	}
	for _, item := range payload.List {
		if item.EmailAddress != "" {
			out[strings.ToLower(item.EmailAddress)] = item.UsedDiskQuota
		}
	}
	return out, nil
}

// SyncSpamSettings updates Stalwart's built-in SpamSettings singleton via JMAP.
func (c *Client) SyncSpamSettings(ctx context.Context, enabled bool, scoreSpam, scoreReject, scoreDiscard float64, trustContacts, trustReplies bool) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	obj := map[string]any{
		"enable":        enabled,
		"scoreSpam":     scoreSpam,
		"scoreReject":   scoreReject,
		"scoreDiscard":  scoreDiscard,
		"trustContacts": trustContacts,
		"trustReplies":  trustReplies,
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{"x:SpamSettings/set", map[string]any{"accountId": acctID, "update": map[string]any{"singleton": obj}}, "0"},
		},
	})
	if err != nil {
		return err
	}
	if checkJMAPSetError(resp) == nil {
		return nil
	}
	resp2, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{"x:SpamSettings/set", map[string]any{"accountId": acctID, "create": map[string]any{"default": obj}}, "0"},
		},
	})
	if err != nil {
		return err
	}
	return checkJMAPSetError(resp2)
}

// SyncTLSCertificate installs or updates a PEM certificate + private key in Stalwart via x:Certificate/set.
func (c *Client) SyncTLSCertificate(ctx context.Context, certPEM, keyPEM string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	var destroyIDs []string
	if gResp, gErr := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Certificate/get", map[string]any{"accountId": acctID}, "0"}},
	}); gErr == nil && len(gResp.MethodResponses) > 0 && len(gResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID string `json:"id"`
			} `json:"list"`
		}
		if json.Unmarshal(gResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				destroyIDs = append(destroyIDs, item.ID)
			}
		}
	}
	setArgs := map[string]any{
		"accountId": acctID,
		"create": map[string]any{
			"le_cert": map[string]any{
				"certificate": map[string]any{"@type": "Text", "value": certPEM},
				"privateKey":  map[string]any{"@type": "Text", "secret": keyPEM},
			},
		},
	}
	if len(destroyIDs) > 0 {
		setArgs["destroy"] = destroyIDs
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:Certificate/set", setArgs, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// EnsureSubmissionListener ensures port 587 STARTTLS submission listener is active in Stalwart.
func (c *Client) EnsureSubmissionListener(ctx context.Context) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	gResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:NetworkListener/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return err
	}
	if len(gResp.MethodResponses) > 0 && len(gResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				Name string `json:"name"`
			} `json:"list"`
		}
		if json.Unmarshal(gResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if item.Name == "submission" {
					return nil
				}
			}
		}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{
				"x:NetworkListener/set",
				map[string]any{
					"accountId": acctID,
					"create": map[string]any{
						"submission": map[string]any{
							"name":        "submission",
							"bind":        map[string]bool{"[::]:587": true},
							"protocol":    "smtp",
							"useTls":      true,
							"implicitTls": false,
						},
					},
				},
				"0",
			},
		},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// QueuedMessageItem represents a live message sitting in Stalwart's MTA delivery queue.
type QueuedMessageItem struct {
	ID         string         `json:"id"`
	ReturnPath string         `json:"returnPath"`
	CreatedAt  string         `json:"createdAt"`
	NextRetry  string         `json:"nextRetry"`
	Size       int64          `json:"size"`
	Recipients map[string]any `json:"recipients"`
}

// ListQueue fetches queued messages from Stalwart via x:QueuedMessage/get.
func (c *Client) ListQueue(ctx context.Context) ([]QueuedMessageItem, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:QueuedMessage/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return nil, err
	}
	if len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return []QueuedMessageItem{}, nil
	}
	var payload struct {
		List []QueuedMessageItem `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[0][1], &payload); err != nil {
		return nil, err
	}
	if payload.List == nil {
		return []QueuedMessageItem{}, nil
	}
	return payload.List, nil
}

// RetryQueuedMessage reschedules a queued message to retry immediately.
func (c *Client) RetryQueuedMessage(ctx context.Context, id string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{
				"x:QueuedMessage/set",
				map[string]any{
					"accountId": acctID,
					"update": map[string]any{
						id: map[string]any{"nextRetry": time.Now().UTC().Format(time.RFC3339)},
					},
				},
				"0",
			},
		},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// DeleteQueuedMessage removes a message from Stalwart's delivery queue.
func (c *Client) DeleteQueuedMessage(ctx context.Context, id string) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:QueuedMessage/set", map[string]any{"accountId": acctID, "destroy": []string{id}}, "0"}},
	})
	if err != nil {
		return err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return err
	}
	_ = c.ReloadSettings(ctx)
	return nil
}

// InjectApprovedMessage injects a quarantine-approved raw RFC 5322 message back into Stalwart SMTP.
func (c *Client) InjectApprovedMessage(from string, to []string, rawEML []byte, releaseSig string) error {
	withHeader := append([]byte("X-Panel-Release: "+releaseSig+"\r\n"), rawEML...)
	return smtp.SendMail(c.smtpAddr, nil, from, to, withHeader)
}

// SendAutoReply injects an RFC 3834 loop-safe vacation auto-reply via local Stalwart SMTP.
func (c *Client) SendAutoReply(from, to, subject, body string) error {
	clean := strings.NewReplacer("\r", "", "\n", "", "\x00", "")
	fromAddr, err := mail.ParseAddress(clean.Replace(strings.TrimSpace(from)))
	if err != nil {
		return fmt.Errorf("invalid auto-reply sender: %w", err)
	}
	toAddr, err := mail.ParseAddress(clean.Replace(strings.TrimSpace(to)))
	if err != nil {
		return fmt.Errorf("invalid auto-reply recipient: %w", err)
	}
	safeSubj := clean.Replace(strings.TrimSpace(subject))
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: Re: %s\r\nAuto-Submitted: auto-replied\r\nPrecedence: bulk\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		fromAddr.Address, toAddr.Address, safeSubj, body)
	return smtp.SendMail(c.smtpAddr, nil, fromAddr.Address, []string{toAddr.Address}, []byte(msg))
}

// IdentitySyncInput represents an imported email identity and HTML/text signature.
type IdentitySyncInput struct {
	Name          string
	Email         string
	ReplyTo       string
	Bcc           string
	Signature     string
	HTMLSignature bool
}

// ContactTypedVal represents a labeled contact email or phone field.
type ContactTypedVal struct {
	Type  string
	Value string
}

// ContactSyncInput represents a contact imported into Stalwart JMAP Contacts (RFC 9553/9610).
type ContactSyncInput struct {
	UID          string
	FullName     string
	FirstName    string
	LastName     string
	MiddleName   string
	Nickname     string
	Organization string
	Title        string
	Emails       []ContactTypedVal
	Phones       []ContactTypedVal
	Websites     []string
	Notes        string
}

// SyncAccountProfile writes identities (signatures) and contacts directly into Stalwart via JMAP.
func (c *Client) SyncAccountProfile(ctx context.Context, accountEmail string, identities []IdentitySyncInput, contacts []ContactSyncInput) (identWritten, contactWritten int, err error) {
	if len(identities) == 0 && len(contacts) == 0 {
		return 0, 0, nil
	}
	userAcctID, err := c.findAccountID(ctx, accountEmail)
	if err != nil {
		return 0, 0, err
	}
	if userAcctID == "" {
		return 0, 0, fmt.Errorf("account %q not found in stalwart", accountEmail)
	}

	if len(identities) > 0 {
		w, iErr := c.syncJMAPIdentities(ctx, userAcctID, accountEmail, identities)
		if iErr != nil {
			return w, 0, iErr
		}
		identWritten = w
	}
	if len(contacts) > 0 {
		w, cErr := c.syncJMAPContacts(ctx, userAcctID, contacts)
		if cErr != nil {
			return identWritten, w, cErr
		}
		contactWritten = w
	}
	return identWritten, contactWritten, nil
}

func (c *Client) syncJMAPIdentities(ctx context.Context, userAcctID, fallbackEmail string, inputs []IdentitySyncInput) (int, error) {
	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"},
		MethodCalls: [][]interface{}{{"Identity/get", map[string]any{"accountId": userAcctID}, "0"}},
	})
	if err != nil {
		return 0, err
	}
	existingByEmail := map[string]string{}
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var res struct {
			List []struct {
				ID    string `json:"id"`
				Email string `json:"email"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &res) == nil {
			for _, it := range res.List {
				existingByEmail[strings.ToLower(strings.TrimSpace(it.Email))] = it.ID
			}
		}
	}

	creates := map[string]any{}
	updates := map[string]any{}
	count := 0
	for i, in := range inputs {
		em := strings.ToLower(strings.TrimSpace(in.Email))
		if em == "" {
			em = strings.ToLower(strings.TrimSpace(fallbackEmail))
		}
		if em == "" {
			continue
		}
		payload := map[string]any{
			"name":  strings.TrimSpace(in.Name),
			"email": em,
		}
		if rt := strings.TrimSpace(in.ReplyTo); rt != "" {
			payload["replyTo"] = []map[string]any{{"name": "", "email": rt}}
		}
		if bcc := strings.TrimSpace(in.Bcc); bcc != "" {
			payload["bcc"] = []map[string]any{{"name": "", "email": bcc}}
		}
		if sig := strings.TrimSpace(in.Signature); sig != "" {
			if in.HTMLSignature {
				payload["htmlSignature"] = in.Signature
			} else {
				payload["textSignature"] = in.Signature
			}
		}
		if existingID, ok := existingByEmail[em]; ok {
			delete(payload, "email") // JMAP Identity email is immutable on update
			updates[existingID] = payload
		} else {
			creates[fmt.Sprintf("id_%d", i)] = payload
		}
		count++
	}
	if len(creates) == 0 && len(updates) == 0 {
		return 0, nil
	}
	setArgs := map[string]any{"accountId": userAcctID}
	if len(creates) > 0 {
		setArgs["create"] = creates
	}
	if len(updates) > 0 {
		setArgs["update"] = updates
	}
	setResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"},
		MethodCalls: [][]interface{}{{"Identity/set", setArgs, "0"}},
	})
	if err != nil {
		return 0, err
	}
	if err := checkJMAPSetError(setResp); err != nil {
		return 0, err
	}
	return count, nil
}

func (c *Client) syncJMAPContacts(ctx context.Context, userAcctID string, inputs []ContactSyncInput) (int, error) {
	using := []string{"urn:ietf:params:jmap:core", "urn:ietf:params:jmap:contacts"}
	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: using,
		MethodCalls: [][]interface{}{
			{"AddressBook/get", map[string]any{"accountId": userAcctID}, "b0"},
			{"ContactCard/get", map[string]any{"accountId": userAcctID}, "c0"},
		},
	})
	if err != nil {
		return 0, err
	}

	bookID := ""
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var books struct {
			List []struct {
				ID        string `json:"id"`
				IsDefault bool   `json:"isDefault"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &books) == nil {
			for _, b := range books.List {
				if b.IsDefault {
					bookID = b.ID
					break
				}
				if bookID == "" {
					bookID = b.ID
				}
			}
		}
	}
	if bookID == "" {
		createBookResp, bErr := c.CallJMAP(ctx, "", JMAPRequest{
			Using:       using,
			MethodCalls: [][]interface{}{{"AddressBook/set", map[string]any{"accountId": userAcctID, "create": map[string]any{"book0": map[string]any{"name": "Contacts"}}}, "0"}},
		})
		if bErr != nil {
			return 0, bErr
		}
		if err := checkJMAPSetError(createBookResp); err != nil {
			return 0, err
		}
		if len(createBookResp.MethodResponses) > 0 && len(createBookResp.MethodResponses[0]) > 1 {
			var res struct {
				Created map[string]struct {
					ID string `json:"id"`
				} `json:"created"`
			}
			if json.Unmarshal(createBookResp.MethodResponses[0][1], &res) == nil {
				bookID = res.Created["book0"].ID
			}
		}
		if bookID == "" {
			return 0, fmt.Errorf("could not obtain JMAP AddressBook ID")
		}
	}

	existingUIDs := map[string]string{}
	existingEmails := map[string]string{}
	if len(getResp.MethodResponses) > 1 && len(getResp.MethodResponses[1]) > 1 {
		var cards struct {
			List []struct {
				ID     string `json:"id"`
				UID    string `json:"uid"`
				Emails map[string]struct {
					Address string `json:"address"`
				} `json:"emails"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[1][1], &cards) == nil {
			for _, card := range cards.List {
				if u := strings.TrimSpace(card.UID); u != "" {
					existingUIDs[u] = card.ID
				}
				for _, em := range card.Emails {
					if a := strings.ToLower(strings.TrimSpace(em.Address)); a != "" {
						existingEmails[a] = card.ID
					}
				}
			}
		}
	}

	creates := map[string]any{}
	updates := map[string]any{}
	count := 0
	for i, cIn := range inputs {
		card := map[string]any{
			"kind":           "individual",
			"addressBookIds": map[string]bool{bookID: true},
		}
		fullName := strings.TrimSpace(cIn.FullName)
		if fullName == "" {
			fullName = strings.TrimSpace(strings.TrimSpace(cIn.FirstName) + " " + strings.TrimSpace(cIn.LastName))
		}
		var comps []map[string]any
		if fn := strings.TrimSpace(cIn.FirstName); fn != "" {
			comps = append(comps, map[string]any{"kind": "given", "value": fn})
		}
		if mn := strings.TrimSpace(cIn.MiddleName); mn != "" {
			comps = append(comps, map[string]any{"kind": "middle", "value": mn})
		}
		if ln := strings.TrimSpace(cIn.LastName); ln != "" {
			comps = append(comps, map[string]any{"kind": "surname", "value": ln})
		}
		if fullName != "" || len(comps) > 0 {
			nameObj := map[string]any{}
			if fullName != "" {
				nameObj["full"] = fullName
			}
			if len(comps) > 0 {
				nameObj["components"] = comps
			}
			card["name"] = nameObj
		}
		if nn := strings.TrimSpace(cIn.Nickname); nn != "" {
			card["nicknames"] = map[string]any{"n0": map[string]any{"name": nn}}
		}
		if len(cIn.Emails) > 0 {
			emailsMap := map[string]any{}
			for j, em := range cIn.Emails {
				addr := strings.TrimSpace(em.Value)
				if addr == "" {
					continue
				}
				entry := map[string]any{"address": addr}
				if ctxName := mapJMAPContactContext(em.Type); ctxName != "" {
					entry["contexts"] = map[string]bool{ctxName: true}
				}
				emailsMap[fmt.Sprintf("e%d", j)] = entry
			}
			if len(emailsMap) > 0 {
				card["emails"] = emailsMap
			}
		}
		if len(cIn.Phones) > 0 {
			phonesMap := map[string]any{}
			for j, ph := range cIn.Phones {
				num := strings.TrimSpace(ph.Value)
				if num == "" {
					continue
				}
				entry := map[string]any{"number": num}
				if ctxName := mapJMAPContactContext(ph.Type); ctxName != "" {
					entry["contexts"] = map[string]bool{ctxName: true}
				}
				phonesMap[fmt.Sprintf("p%d", j)] = entry
			}
			if len(phonesMap) > 0 {
				card["phones"] = phonesMap
			}
		}
		if org := strings.TrimSpace(cIn.Organization); org != "" {
			card["organizations"] = map[string]any{"o0": map[string]any{"name": org}}
		}
		if title := strings.TrimSpace(cIn.Title); title != "" {
			card["titles"] = map[string]any{"t0": map[string]any{"name": title, "kind": "title"}}
		}
		if notes := strings.TrimSpace(cIn.Notes); notes != "" {
			card["notes"] = map[string]any{"note0": map[string]any{"note": notes}}
		}
		if len(cIn.Websites) > 0 {
			linksMap := map[string]any{}
			for j, w := range cIn.Websites {
				if u := strings.TrimSpace(w); u != "" {
					linksMap[fmt.Sprintf("l%d", j)] = map[string]any{"kind": "website", "uri": u}
				}
			}
			if len(linksMap) > 0 {
				card["links"] = linksMap
			}
		}

		uid := strings.TrimSpace(cIn.UID)
		existingID := ""
		if uid != "" {
			existingID = existingUIDs[uid]
		}
		if existingID == "" {
			for _, em := range cIn.Emails {
				if id, ok := existingEmails[strings.ToLower(strings.TrimSpace(em.Value))]; ok {
					existingID = id
					break
				}
			}
		}
		if existingID != "" {
			delete(card, "addressBookIds")
			updates[existingID] = card
		} else {
			if uid != "" {
				card["uid"] = uid
			}
			creates[fmt.Sprintf("c_%d", i)] = card
		}
		count++
	}
	if len(creates) == 0 && len(updates) == 0 {
		return 0, nil
	}
	// Respect Stalwart maxObjectsInSet (500) by writing ContactCard mutations in batches of 100.
	const contactBatchSize = 100
	createKeys := make([]string, 0, len(creates))
	for k := range creates {
		createKeys = append(createKeys, k)
	}
	updateKeys := make([]string, 0, len(updates))
	for k := range updates {
		updateKeys = append(updateKeys, k)
	}
	for i := 0; i < len(createKeys) || i < len(updateKeys); i += contactBatchSize {
		setArgs := map[string]any{"accountId": userAcctID}
		if i < len(createKeys) {
			end := i + contactBatchSize
			if end > len(createKeys) {
				end = len(createKeys)
			}
			chunk := make(map[string]any, end-i)
			for _, k := range createKeys[i:end] {
				chunk[k] = creates[k]
			}
			setArgs["create"] = chunk
		}
		if i < len(updateKeys) {
			end := i + contactBatchSize
			if end > len(updateKeys) {
				end = len(updateKeys)
			}
			chunk := make(map[string]any, end-i)
			for _, k := range updateKeys[i:end] {
				chunk[k] = updates[k]
			}
			setArgs["update"] = chunk
		}
		setResp, err := c.CallJMAP(ctx, "", JMAPRequest{
			Using:       using,
			MethodCalls: [][]interface{}{{"ContactCard/set", setArgs, "0"}},
		})
		if err != nil {
			return 0, err
		}
		if err := checkJMAPSetError(setResp); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func mapJMAPContactContext(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "work", "office", "business":
		return "work"
	case "home", "personal", "private":
		return "private"
	default:
		return ""
	}
}

// ServerMailIdentityResult holds the configured Stalwart system hostname, domain ID, and host DKIM TXT record.
type ServerMailIdentityResult struct {
	Hostname      string
	DomainID      string
	DKIMSelector  string
	DKIMPublicTXT string
}

// EnsureServerMailIdentity replaces Stalwart's default @localhost.local fallback using default selector "manekpanel".
func (c *Client) EnsureServerMailIdentity(ctx context.Context, hostname string, generateDKIM func() (privPEM, pubTXT string, err error)) (*ServerMailIdentityResult, error) {
	return c.EnsureServerMailIdentityWithSelector(ctx, hostname, "manekpanel", generateDKIM)
}

// EnsureServerMailIdentityWithSelector binds defaultHostname, defaultDomainId, outboundReportDomain,
// DSN sender, service hostnames, and an active 2048-bit RSA DKIM key using the configured defaultSelector.
func (c *Client) EnsureServerMailIdentityWithSelector(ctx context.Context, hostname, defaultSelector string, generateDKIM func() (privPEM, pubTXT string, err error)) (*ServerMailIdentityResult, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return nil, fmt.Errorf("invalid public mail hostname %q", hostname)
	}
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return nil, err
	}

	domID, _ := c.findDomainID(ctx, host)
	if domID == "" {
		if err := c.UpsertDomain(ctx, host); err != nil {
			return nil, fmt.Errorf("create server domain %s: %w", host, err)
		}
		domID, err = c.findDomainID(ctx, host)
		if err != nil || domID == "" {
			return nil, fmt.Errorf("resolve server domain id for %s: %v", host, err)
		}
	}

	targetSelector := sanitizeLocalPart(defaultSelector, "manekpanel")
	sel, pubTXT := c.findDomainDKIM(ctx, acctID, domID)
	if sel == "" && generateDKIM != nil {
		privPEM, genPub, gErr := generateDKIM()
		if gErr != nil {
			return nil, fmt.Errorf("generate server DKIM key: %w", gErr)
		}
		if sErr := c.SyncDKIMSignature(ctx, host, targetSelector, privPEM); sErr != nil {
			return nil, fmt.Errorf("sync server DKIM signature: %w", sErr)
		}
		sel = targetSelector
		pubTXT = genPub
	}

	// Only initialize DsnReportSettings if unset or still using localhost so custom admin sender names/addresses are preserved.
	needDSNDefault := true
	if dsnResp, dErr := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:DsnReportSettings/get", map[string]any{"accountId": acctID, "ids": []string{"singleton"}}, "0"}},
	}); dErr == nil && len(dsnResp.MethodResponses) > 0 && len(dsnResp.MethodResponses[0]) > 1 {
		var dsnList struct {
			List []struct {
				FromAddress struct {
					Else string `json:"else"`
				} `json:"fromAddress"`
			} `json:"list"`
		}
		if json.Unmarshal(dsnResp.MethodResponses[0][1], &dsnList) == nil && len(dsnList.List) > 0 {
			expr := strings.ToLower(strings.TrimSpace(dsnList.List[0].FromAddress.Else))
			if strings.Contains(expr, "system('report_domain')") && !strings.Contains(expr, "localhost") {
				needDSNDefault = false
			}
		}
	}

	services := map[string]any{}
	for _, svc := range []string{"caldav", "carddav", "imap", "jmap", "managesieve", "pop3", "smtp", "webdav"} {
		services[svc] = map[string]any{"hostname": host, "cleartext": false}
	}
	quotedHost := "'" + host + "'"
	calls := [][]interface{}{
		{"x:SystemSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				"singleton": map[string]any{
					"defaultDomainId": domID,
					"defaultHostname": host,
					"mailExchangers":  map[string]any{"0": map[string]any{"hostname": host, "priority": 10}},
					"services":        services,
				},
			},
		}, "sys"},
		{"x:ReportSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				"singleton": map[string]any{
					"outboundReportDomain":    host,
					"outboundReportSubmitter": map[string]any{"match": map[string]any{}, "else": quotedHost},
				},
			},
		}, "rep"},
	}
	if needDSNDefault {
		calls = append(calls, []interface{}{"x:DsnReportSettings/set", map[string]any{
			"accountId": acctID,
			"update": map[string]any{
				"singleton": map[string]any{
					"fromAddress": map[string]any{"match": map[string]any{}, "else": "'mailer-daemon@' + system('report_domain')"},
					"fromName":    map[string]any{"match": map[string]any{}, "else": "'Mail Delivery Subsystem'"},
				},
			},
		}, "dsn"})
	}
	req := JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: calls,
	}
	resp, err := c.CallJMAP(ctx, "", req)
	if err != nil {
		return nil, err
	}
	if err := checkJMAPSetError(resp); err != nil {
		return nil, err
	}
	_ = c.ReloadSettings(ctx)
	return &ServerMailIdentityResult{
		Hostname:      host,
		DomainID:      domID,
		DKIMSelector:  sel,
		DKIMPublicTXT: pubTXT,
	}, nil
}

func (c *Client) findDomainDKIM(ctx context.Context, acctID, domID string) (selector, pubTXT string) {
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:DkimSignature/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil || len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return "", ""
	}
	var listRes struct {
		List []struct {
			DomainID  string `json:"domainId"`
			Selector  string `json:"selector"`
			PublicKey string `json:"publicKey"`
			Stage     string `json:"stage"`
		} `json:"list"`
	}
	if json.Unmarshal(resp.MethodResponses[0][1], &listRes) != nil {
		return "", ""
	}
	for _, item := range listRes.List {
		if item.DomainID == domID && item.PublicKey != "" {
			return item.Selector, "v=DKIM1; k=rsa; h=sha256; p=" + item.PublicKey
		}
	}
	return "", ""
}
