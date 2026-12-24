package stalwart

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// TelemetryEventsAllowlist returns the Stalwart event types used for delivery tracking.
func TelemetryEventsAllowlist() []string {
	return []string{
		"queue.authenticated-message-queued",
		"queue.report-queued",
		"queue.dsn-queued",
		"queue.rescheduled",
		"delivery.attempt-start",
		"delivery.domain-delivery-start",
		"delivery.mx-lookup",
		"delivery.ip-lookup",
		"delivery.ip-lookup-failed",
		"delivery.connect",
		"delivery.connect-error",
		"delivery.mail-from",
		"delivery.rcpt-to",
		"delivery.delivered",
		"delivery.failed",
		"delivery.message-rejected",
		"delivery.mail-from-rejected",
		"delivery.rcpt-to-rejected",
		"delivery.dsn-perm-fail",
		"delivery.completed",
		"mta-sts.policy-fetch",
		"mta-sts.authorized",
		"tls-rpt.record-fetch",
		"message-ingest.ham",
		"message-ingest.spam",
		"message-ingest.duplicate",
		"message-ingest.error",
	}
}

type TelemetryWebhookStatus struct {
	Configured bool     `json:"configured"`
	Enabled    bool     `json:"enabled"`
	Level      string   `json:"level"`
	URL        string   `json:"url"`
	EventCount int      `json:"event_count"`
	Events     []string `json:"events,omitempty"`
}

// GetTelemetryWebhook inspects Stalwart's panel_telemetry webhook configuration via x:WebHook/get.
func (c *Client) GetTelemetryWebhook(ctx context.Context) (TelemetryWebhookStatus, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return TelemetryWebhookStatus{}, err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:WebHook/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return TelemetryWebhookStatus{}, err
	}
	if len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return TelemetryWebhookStatus{}, nil
	}
	var listRes struct {
		List []struct {
			ID     string          `json:"id"`
			URL    string          `json:"url"`
			Enable bool            `json:"enable"`
			Level  string          `json:"level"`
			Events map[string]bool `json:"events"`
		} `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[0][1], &listRes); err != nil {
		return TelemetryWebhookStatus{}, err
	}
	for _, wh := range listRes.List {
		if strings.Contains(wh.URL, "/internal/hooks/stalwart-telemetry") {
			evNames := make([]string, 0, len(wh.Events))
			for k, on := range wh.Events {
				if on {
					evNames = append(evNames, k)
				}
			}
			sort.Strings(evNames)
			return TelemetryWebhookStatus{
				Configured: true,
				Enabled:    wh.Enable,
				Level:      wh.Level,
				URL:        wh.URL,
				EventCount: len(evNames),
				Events:     evNames,
			}, nil
		}
	}
	return TelemetryWebhookStatus{}, nil
}

// ReloadSettings forces Stalwart to apply updated JMAP objects (WebHook, MtaRoute, OutboundStrategy) without a restart.
func (c *Client) ReloadSettings(ctx context.Context) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using: []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{
			{
				"x:Action/set",
				map[string]any{
					"accountId": acctID,
					"create": map[string]any{
						"reload": map[string]any{
							"@type": "ReloadSettings",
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
	return checkJMAPSetError(resp)
}

// EnsureTelemetryWebhook registers or updates the real-time panel_telemetry WebHook in Stalwart.
func (c *Client) EnsureTelemetryWebhook(ctx context.Context, webhookURL, bearerSecret string) error {
	cur, gErr := c.GetTelemetryWebhook(ctx)
	if gErr == nil && cur.Configured && cur.Enabled && cur.URL == webhookURL && cur.Level == "debug" && cur.EventCount == len(TelemetryEventsAllowlist()) {
		return nil
	}

	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:WebHook/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return err
	}

	var destroyIDs []string
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if strings.Contains(item.URL, "/internal/hooks/stalwart-telemetry") {
					destroyIDs = append(destroyIDs, item.ID)
				}
			}
		}
	}

	eventsMap := make(map[string]bool, len(TelemetryEventsAllowlist()))
	for _, ev := range TelemetryEventsAllowlist() {
		eventsMap[ev] = true
	}

	allowInsecure := false
	if parsed, pErr := url.Parse(webhookURL); pErr == nil {
		h := strings.ToLower(parsed.Hostname())
		allowInsecure = h == "127.0.0.1" || h == "localhost" || h == "::1"
	}
	obj := map[string]any{
		"enable":            true,
		"url":               webhookURL,
		"level":             "debug",
		"timeout":           5000,
		"throttle":          250,
		"allowInvalidCerts": allowInsecure,
		"eventsPolicy":      "include",
		"events":            eventsMap,
	}
	if bearerSecret != "" {
		obj["httpAuth"] = map[string]any{
			"@type": "Bearer",
			"bearerToken": map[string]any{
				"@type":  "Value",
				"secret": bearerSecret,
			},
		}
	} else {
		obj["httpAuth"] = map[string]any{"@type": "Unauthenticated"}
	}

	setArgs := map[string]any{
		"accountId": acctID,
		"create": map[string]any{
			"panel_telemetry": obj,
		},
	}
	if len(destroyIDs) > 0 {
		setArgs["destroy"] = destroyIDs
	}

	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:WebHook/set", setArgs, "0"}},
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

// GetMXLookupStrategy returns Stalwart's current MX route ipLookupStrategy (e.g. v4ThenV6 or v4Only).
func (c *Client) GetMXLookupStrategy(ctx context.Context) (string, error) {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return "", err
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return "", err
	}
	if len(resp.MethodResponses) == 0 || len(resp.MethodResponses[0]) < 2 {
		return "", fmt.Errorf("empty MtaRoute/get response")
	}
	var listRes struct {
		List []struct {
			ID               string `json:"id"`
			Name             string `json:"name"`
			Type             string `json:"@type"`
			IPLookupStrategy string `json:"ipLookupStrategy"`
		} `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[0][1], &listRes); err != nil {
		return "", err
	}
	for _, r := range listRes.List {
		if r.Name == "mx" || r.Type == "Mx" {
			return r.IPLookupStrategy, nil
		}
	}
	return "", fmt.Errorf("mx route not found in Stalwart")
}

// SyncMXLookupStrategy updates Stalwart's MX route to v4Only or v4ThenV6 without dropping any custom routes.
func (c *Client) SyncMXLookupStrategy(ctx context.Context, ipv4Only bool) error {
	acctID, err := c.getAdminAccountID(ctx)
	if err != nil {
		return err
	}
	getResp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/get", map[string]any{"accountId": acctID}, "0"}},
	})
	if err != nil {
		return err
	}
	var mxID, currentStrategy string
	if len(getResp.MethodResponses) > 0 && len(getResp.MethodResponses[0]) > 1 {
		var listRes struct {
			List []struct {
				ID               string `json:"id"`
				Name             string `json:"name"`
				Type             string `json:"@type"`
				IPLookupStrategy string `json:"ipLookupStrategy"`
			} `json:"list"`
		}
		if json.Unmarshal(getResp.MethodResponses[0][1], &listRes) == nil {
			for _, item := range listRes.List {
				if item.Name == "mx" || item.Type == "Mx" {
					mxID = item.ID
					currentStrategy = item.IPLookupStrategy
					break
				}
			}
		}
	}
	strategy := "v4ThenV6"
	if ipv4Only {
		strategy = "v4Only"
	}
	if mxID != "" && currentStrategy == strategy {
		return nil
	}
	setArgs := map[string]any{"accountId": acctID}
	if mxID != "" {
		setArgs["update"] = map[string]any{
			mxID: map[string]any{
				"ipLookupStrategy": strategy,
			},
		}
	} else {
		setArgs["create"] = map[string]any{
			"mx": map[string]any{
				"@type":            "Mx",
				"name":             "mx",
				"description":      "MX delivery route",
				"ipLookupStrategy": strategy,
				"maxMultihomed":    2,
				"maxMxHosts":       2,
			},
		}
	}
	resp, err := c.CallJMAP(ctx, "", JMAPRequest{
		Using:       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		MethodCalls: [][]interface{}{{"x:MtaRoute/set", setArgs, "0"}},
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
