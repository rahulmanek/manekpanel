package telemetry

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var enhancedCodeRE = regexp.MustCompile(`\b([245]\.\d{1,3}\.\d{1,3})\b`)

// ParseEnhancedSMTPCode extracts an RFC 3463 enhanced status code (e.g. 5.7.1, 4.2.1)
// from diagnostic text when not explicitly sent by Stalwart.
func ParseEnhancedSMTPCode(s string) string {
	m := enhancedCodeRE.FindStringSubmatch(s)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

// ParseEventTime parses RFC3339 timestamps sent by Stalwart or relay webhooks
// with a bounded sanity check so corrupt clocks cannot create future-dated buckets.
func ParseEventTime(raw string, fallback time.Time) time.Time {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05Z07:00", "2006-01-02T15:04:05"} {
			if ts, err := time.Parse(layout, raw); err == nil {
				// Reject wildly out-of-range future timestamps (> 5m ahead) or stale pre-2020 noise.
				if ts.Before(fallback.Add(5*time.Minute)) && ts.Year() >= 2020 {
					return ts.UTC()
				}
			}
		}
	}
	return fallback.UTC()
}

// SecurityEvent represents an inbound/submission authentication, ban, or
// SMTP connection/TLS telemetry event parsed from Stalwart's telemetry stream.
type SecurityEvent struct {
	ExternalID string
	EventType  string // auth_failed, auth_success, auth_ban, smtp_connect, smtp_disconnect, smtp_tls_error
	Protocol   string
	RemoteIP   string
	Username   string
	DomainName string
	Reason     string
	OccurredAt time.Time
}

// ParseSecurityEvents extracts auth/connection/ban events from an authentic Stalwart
// WebHook batch (`{"events":[{"id":"...","createdAt":"...","type":"...","data":{...}}]}`)
// as well as flat test payloads.
func ParseSecurityEvents(body []byte) []SecurityEvent {
	var rawList []map[string]any
	var asArray []map[string]any
	if err := json.Unmarshal(body, &asArray); err == nil {
		rawList = asArray
	} else {
		var single map[string]any
		if err := json.Unmarshal(body, &single); err == nil && single != nil {
			if nested, ok := single["events"].([]any); ok {
				for _, item := range nested {
					if m, ok := item.(map[string]any); ok {
						rawList = append(rawList, m)
					}
				}
			} else if nested, ok := single["data"].([]any); ok {
				for _, item := range nested {
					if m, ok := item.(map[string]any); ok {
						rawList = append(rawList, m)
					}
				}
			} else {
				rawList = append(rawList, single)
			}
		}
	}

	now := time.Now().UTC()
	out := make([]SecurityEvent, 0, len(rawList))
	for _, rawEventMap := range rawList {
		// Merge Stalwart's nested `data` object onto flat map without overwriting top-level id/createdAt/type.
		m := flattenStalwartEventMap(rawEventMap)
		evTypeRaw := strings.ToLower(firstString(m, "type", "event"))
		mappedType := mapSecurityEventType(evTypeRaw)
		if mappedType == "" {
			continue
		}
		username := strings.ToLower(strings.TrimSpace(firstString(
			m, "accountName", "account", "saslLogin", "user", "login", "authId", "username",
		)))
		domain := strings.ToLower(strings.TrimSpace(firstString(m, "domain")))
		if domain == "" {
			if at := strings.LastIndex(username, "@"); at > 0 && at+1 < len(username) {
				domain = username[at+1:]
			}
		}
		ip := strings.TrimSpace(firstString(m, "remoteIp", "ip", "clientIp", "sourceIp"))
		proto := strings.ToLower(strings.TrimSpace(firstString(m, "listenerId", "protocol", "listener", "service")))
		reason := firstString(m, "reason", "details", "error")
		if cb, ok := m["causedBy"].(map[string]any); ok {
			cbMerged := flattenStalwartEventMap(cb)
			cbReason := firstString(cbMerged, "reason", "details")
			if reason == "" {
				reason = cbReason
			} else if cbReason != "" && !strings.Contains(reason, cbReason) {
				reason = reason + ": " + cbReason
			}
		}
		extID := firstString(m, "id", "eventId")
		tsRaw := firstString(m, "createdAt", "timestamp", "time")

		out = append(out, SecurityEvent{
			ExternalID: extID,
			EventType:  mappedType,
			Protocol:   proto,
			RemoteIP:   ip,
			Username:   username,
			DomainName: domain,
			Reason:     reason,
			OccurredAt: ParseEventTime(tsRaw, now),
		})
	}
	return out
}

func flattenStalwartEventMap(raw map[string]any) map[string]any {
	merged := make(map[string]any, len(raw)+8)
	if dataMap, ok := raw["data"].(map[string]any); ok {
		for k, v := range dataMap {
			merged[k] = v
		}
	}
	for k, v := range raw {
		if k == "data" {
			continue
		}
		merged[k] = v
	}
	return merged
}

func mapSecurityEventType(raw string) string {
	switch raw {
	case "auth.failed", "authentication.failed", "auth.token-expired", "auth.credential-expired", "auth.error":
		return "auth_failed"
	case "auth.success", "authentication.success":
		return "auth_success"
	case "auth.too-many-attempts", "security.authentication-ban", "auth.ban", "security.abuse-ban", "security.ip-blocked":
		return "auth_ban"
	case "smtp.connection-start":
		return "smtp_connect"
	case "smtp.connection-end":
		return "smtp_disconnect"
	case "smtp.tls-error", "delivery.start-tls-error", "delivery.implicit-tls-error":
		return "smtp_tls_error"
	default:
		return ""
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
