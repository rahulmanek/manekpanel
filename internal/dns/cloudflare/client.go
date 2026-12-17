package cloudflare

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DesiredRecord describes a canonical DNS record expected for a mail domain.
type DesiredRecord struct {
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content"`
	TTL      int            `json:"ttl"`
	Proxied  bool           `json:"proxied"`
	Prio     *int           `json:"priority,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Note     string         `json:"note,omitempty"`
	Optional bool           `json:"optional"`
}

// CheckResult captures live DNS verification output per record.
type CheckResult struct {
	Type     string `json:"record_type"`
	Name     string `json:"record_name"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	IsValid  bool   `json:"is_valid"`
	Optional bool   `json:"optional"`
	Message  string `json:"message,omitempty"`
}

// IsOptionalRecord classifies client-discovery and transport-reporting DNS records
// (SRV, autoconfig, MTA-STS, TLS-RPT) so core routing/authentication checks
// (MX, SPF, DKIM, DMARC, A) stay consistent across domains, DNS verification, and overview alerts.
func IsOptionalRecord(recordType, recordName string) bool {
	t := strings.ToUpper(strings.TrimSpace(recordType))
	n := strings.ToLower(strings.TrimSpace(recordName))
	if t == "SRV" {
		return true
	}
	return strings.HasPrefix(n, "autoconfig.") ||
		strings.HasPrefix(n, "mta-sts.") ||
		strings.HasPrefix(n, "_mta-sts.") ||
		strings.HasPrefix(n, "_smtp._tls.")
}

type Client struct {
	baseURL string
	http    *http.Client
}

func NewClient() *Client {
	return &Client{
		baseURL: "https://api.cloudflare.com/client/v4",
		http:    &http.Client{Timeout: 15 * time.Second},
	}
}

// NewTestClient allows pointing Cloudflare API calls to a mock httptest server.
func NewTestClient(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: 5 * time.Second},
	}
}

// GenerateDKIMKeypair creates an RSA-2048 DKIM private PEM and DNS TXT record value ("v=DKIM1; k=rsa; p=...").
func GenerateDKIMKeypair() (privatePEM string, publicTXT string, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	privBytes := x509.MarshalPKCS1PrivateKey(priv)
	privBlock := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes})
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	pubB64 := base64.StdEncoding.EncodeToString(pubDER)
	return string(privBlock), "v=DKIM1; k=rsa; p=" + pubB64, nil
}

// BuildRequiredRecords builds MX, SPF, DKIM, DMARC, TLS-RPT,
// mail SRV autodiscovery, optional MTA-STS/Autoconfig subdomains, and in-zone mail host A records.
func BuildRequiredRecords(domain, mailHost, serverIP, dkimSelector, dkimPublicTXT string, includeBrevo, includeMTASTS bool) []DesiredRecord {
	prio10 := 10
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mailHost), "."))
	cleanIP := strings.TrimSpace(serverIP)

	records := []DesiredRecord{
		{
			Type:    "MX",
			Name:    cleanDom,
			Content: cleanHost,
			TTL:     300,
			Proxied: false,
			Prio:    &prio10,
			Note:    "Priority 10. Keep mail server hostname DNS Only (grey cloud) in Cloudflare.",
		},
	}

	spfParts := []string{"v=spf1"}
	if cleanIP != "" {
		spfParts = append(spfParts, "ip4:"+cleanIP)
	}
	if cleanHost != "" {
		spfParts = append(spfParts, "a:"+cleanHost)
	}
	if cleanIP == "" && cleanHost == "" {
		spfParts = append(spfParts, "mx")
	}
	if includeBrevo {
		spfParts = append(spfParts, "include:spf.brevo.com")
	}
	spfParts = append(spfParts, "~all")
	records = append(records, DesiredRecord{
		Type:    "TXT",
		Name:    cleanDom,
		Content: strings.Join(spfParts, " "),
		TTL:     300,
		Note:    "Explicit IP saves DNS lookups (RFC 7208 max 10). Switch ~all to -all once all senders pass.",
	})

	if strings.TrimSpace(dkimPublicTXT) != "" {
		sel := strings.TrimSpace(dkimSelector)
		if sel == "" {
			sel = "manekpanel"
		}
		records = append(records, DesiredRecord{
			Type:    "TXT",
			Name:    sel + "._domainkey." + cleanDom,
			Content: dkimPublicTXT,
			TTL:     300,
			Note:    "RSA-2048 DKIM key used by Stalwart to sign outbound mail. Publish before updating MX records.",
		})
	}

	records = append(records, DesiredRecord{
		Type:    "TXT",
		Name:    "_dmarc." + cleanDom,
		Content: "v=DMARC1; p=none; adkim=r; aspf=r",
		TTL:     300,
		Note:    "Start with p=none during migration, then tighten to p=quarantine or p=reject once SPF & DKIM pass.",
	})

	if cleanHost != "" {
		for _, srv := range []struct {
			service string
			port    int
		}{
			{"_imaps", 993},
			{"_pop3s", 995},
			{"_submissions", 465},
			{"_submission", 587},
			{"_autodiscover", 443},
		} {
			fqdn := fmt.Sprintf("%s._tcp.%s", srv.service, cleanDom)
			records = append(records, DesiredRecord{
				Type:    "SRV",
				Name:    fqdn,
				Content: fmt.Sprintf("0 1 %d %s", srv.port, cleanHost),
				TTL:     300,
				Data: map[string]any{
					"service":  srv.service,
					"proto":    "_tcp",
					"name":     cleanDom,
					"priority": 0,
					"weight":   1,
					"port":     srv.port,
					"target":   cleanHost,
				},
			})
		}
	}

	if includeMTASTS {
		if cleanHost != "" {
			records = append(records,
				DesiredRecord{Type: "CNAME", Name: "mta-sts." + cleanDom, Content: cleanHost, TTL: 300, Proxied: false, Note: "Keep DNS Only (grey cloud) so Let's Encrypt can verify MTA-STS SSL."},
				DesiredRecord{Type: "CNAME", Name: "autoconfig." + cleanDom, Content: cleanHost, TTL: 300, Proxied: false, Note: "Keep DNS Only (grey cloud) for Thunderbird/Apple autoconfig SSL."},
			)
		}
		records = append(records, DesiredRecord{
			Type:    "TXT",
			Name:    "_mta-sts." + cleanDom,
			Content: "v=STSv1; id=20261211",
			TTL:     300,
			Note:    "Requires TLS for inbound mail once the mta-sts certificate is active.",
		})
	}

	// Only include the mail host A record when this domain owns the mailHost zone.
	if cleanIP != "" && cleanHost != "" && (cleanHost == cleanDom || strings.HasSuffix(cleanHost, "."+cleanDom)) {
		records = append(records, DesiredRecord{
			Type:    "A",
			Name:    cleanHost,
			Content: cleanIP,
			TTL:     300,
			Proxied: false,
			Note:    "Keep DNS Only (grey cloud) — proxying SMTP breaks mail delivery.",
		})
	}
	for i := range records {
		records[i].Optional = IsOptionalRecord(records[i].Type, records[i].Name)
	}
	return records
}

type cfListResp struct {
	Success bool `json:"success"`
	Result  []struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
	} `json:"result"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// SyncRecords upserts desired DNS records into Cloudflare for zoneID using apiToken.
func (c *Client) SyncRecords(ctx context.Context, zoneID, apiToken string, records []DesiredRecord) error {
	if zoneID == "" || apiToken == "" {
		return fmt.Errorf("cloudflare zone_id and api_token are required")
	}
	existing, err := c.listZoneRecords(ctx, zoneID, apiToken)
	if err != nil {
		return err
	}

	byKey := make(map[string]string, len(existing.Result))
	for _, r := range existing.Result {
		byKey[strings.ToUpper(r.Type)+"|"+strings.ToLower(r.Name)] = r.ID
	}

	type cfDNSRecordPayload struct {
		Type    string         `json:"type"`
		Name    string         `json:"name"`
		Content string         `json:"content"`
		TTL     int            `json:"ttl"`
		Proxied bool           `json:"proxied"`
		Prio    *int           `json:"priority,omitempty"`
		Data    map[string]any `json:"data,omitempty"`
	}
	for _, rec := range records {
		key := strings.ToUpper(rec.Type) + "|" + strings.ToLower(rec.Name)
		payload, _ := json.Marshal(cfDNSRecordPayload{
			Type:    rec.Type,
			Name:    rec.Name,
			Content: rec.Content,
			TTL:     rec.TTL,
			Proxied: rec.Proxied,
			Prio:    rec.Prio,
			Data:    rec.Data,
		})
		method := http.MethodPost
		endpoint := fmt.Sprintf("%s/zones/%s/dns_records", c.baseURL, zoneID)
		if existingID, ok := byKey[key]; ok {
			method = http.MethodPut
			endpoint = fmt.Sprintf("%s/zones/%s/dns_records/%s", c.baseURL, zoneID, existingID)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("cloudflare %s %s failed (%d): %s", rec.Type, rec.Name, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
	}
	return nil
}

func (c *Client) listZoneRecords(ctx context.Context, zoneID, apiToken string) (*cfListResp, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records?per_page=100", c.baseURL, zoneID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare list records HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed cfListResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if !parsed.Success {
		return nil, fmt.Errorf("cloudflare api error: %+v", parsed.Errors)
	}
	return &parsed, nil
}

// VerifyLive checks live public DNS records against the expected records.
func VerifyLive(ctx context.Context, records []DesiredRecord) []CheckResult {
	return verifyLiveWithFuncs(ctx, defaultDNSLookupFuncs(), records)
}

func verifyLiveWithFuncs(ctx context.Context, fn DNSLookupFuncs, records []DesiredRecord) []CheckResult {
	results := make([]CheckResult, 0, len(records))
	for _, rec := range records {
		cr := CheckResult{
			Type:     rec.Type,
			Name:     rec.Name,
			Expected: rec.Content,
			Optional: rec.Optional || IsOptionalRecord(rec.Type, rec.Name),
		}
		switch strings.ToUpper(rec.Type) {
		case "MX":
			if mxs, err := fn.LookupMX(ctx, rec.Name); err == nil && len(mxs) > 0 {
				var hosts []string
				wantHost := strings.TrimSuffix(rec.Content, ".")
				for _, mx := range mxs {
					h := strings.TrimSuffix(mx.Host, ".")
					hosts = append(hosts, fmt.Sprintf("%d %s", mx.Pref, h))
					if strings.EqualFold(h, wantHost) {
						cr.IsValid = true
					}
				}
				cr.Actual = strings.Join(hosts, ", ")
			}
		case "TXT":
			if txts, err := fn.LookupTXT(ctx, rec.Name); err == nil && len(txts) > 0 {
				cr.Actual = strings.Join(txts, " | ")
				lowerName := strings.ToLower(rec.Name)
				lowerExp := strings.ToLower(strings.TrimSpace(rec.Content))
				switch {
				case strings.HasPrefix(lowerExp, "v=spf1"):
					host, ips, needBrevo := parseDesiredHostFromSPF(rec.Content)
					for _, t := range txts {
						if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
							cr.Actual = t
							v := InspectSPF(ctx, fn, rec.Name, t, host, ips, needBrevo)
							cr.IsValid = v.Valid
							if len(v.Errors) > 0 {
								cr.Message = strings.Join(v.Errors, "; ")
							} else if len(v.Warnings) > 0 {
								cr.Message = strings.Join(v.Warnings, "; ")
							}
							break
						}
					}
				case strings.Contains(lowerName, "._domainkey."):
					joined := strings.Join(txts, "")
					cr.Actual = joined
					v := InspectDKIM(joined, rec.Content)
					cr.IsValid = v.Valid
					if len(v.Errors) > 0 {
						cr.Message = strings.Join(v.Errors, "; ")
					}
				case strings.HasPrefix(lowerName, "_dmarc."):
					for _, t := range txts {
						if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
							cr.Actual = t
							v := InspectDMARC(t)
							cr.IsValid = v.Valid
							if len(v.Errors) > 0 {
								cr.Message = strings.Join(v.Errors, "; ")
							} else if len(v.Warnings) > 0 {
								cr.Message = strings.Join(v.Warnings, "; ")
							}
							break
						}
					}
				case strings.HasPrefix(lowerName, "_smtp._tls."):
					for _, t := range txts {
						if inspectTLSRPT(t) {
							cr.Actual = t
							cr.IsValid = true
							break
						}
					}
				case strings.HasPrefix(lowerName, "_mta-sts."):
					for _, t := range txts {
						if inspectMTASTS(t) {
							cr.Actual = t
							cr.IsValid = true
							break
						}
					}
				default:
					for _, t := range txts {
						if strings.Contains(t, rec.Content) || strings.EqualFold(strings.TrimSpace(t), strings.TrimSpace(rec.Content)) {
							cr.IsValid = true
						}
					}
				}
			}
		case "A":
			if ips, err := fn.LookupHost(ctx, rec.Name); err == nil && len(ips) > 0 {
				cr.Actual = strings.Join(ips, ", ")
				for _, ip := range ips {
					if ip == rec.Content {
						cr.IsValid = true
					}
				}
			}
		case "CNAME":
			r := PublicResolver()
			if target, err := r.LookupCNAME(ctx, rec.Name); err == nil && target != "" {
				cleanTarget := strings.TrimSuffix(target, ".")
				cr.Actual = cleanTarget
				if strings.EqualFold(cleanTarget, strings.TrimSuffix(rec.Content, ".")) {
					cr.IsValid = true
				}
			}
		case "SRV":
			r := PublicResolver()
			if _, addrs, err := r.LookupSRV(ctx, "", "", rec.Name); err == nil && len(addrs) > 0 {
				var parts []string
				wantPort, wantTarget := parseSRVPortTarget(rec.Content)
				for _, a := range addrs {
					t := strings.TrimSuffix(a.Target, ".")
					parts = append(parts, fmt.Sprintf("%d %d %d %s", a.Priority, a.Weight, a.Port, t))
					if strings.EqualFold(t, wantTarget) && (wantPort == 0 || int(a.Port) == wantPort) {
						cr.IsValid = true
					}
				}
				cr.Actual = strings.Join(parts, ", ")
			}
		}
		if !cr.IsValid && cr.Message != "" && !strings.Contains(cr.Actual, cr.Message) {
			if cr.Actual == "" {
				cr.Actual = cr.Message
			} else {
				cr.Actual = cr.Actual + " — " + cr.Message
			}
		}
		results = append(results, cr)
	}
	return results
}
