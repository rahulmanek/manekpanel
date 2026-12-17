package brevo

import (
	"crypto/subtle"
	"encoding/json"
	"strings"
)

// EventPayload represents a Brevo transactional/SMTP webhook JSON event.
type EventPayload struct {
	Event     string   `json:"event"`
	Email     string   `json:"email"`
	MessageID string   `json:"message-id"`
	Subject   string   `json:"subject,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Tag       string   `json:"tag,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Timestamp int64    `json:"ts_event,omitempty"`
}

// VerifySharedSecret compares a provided header/query token against expected secret in constant time.
func VerifySharedSecret(expected, provided string) bool {
	if expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(provided))) == 1
}

// NormalizeStatus maps Brevo event names to canonical mail_ledger statuses.
func NormalizeStatus(ev string) string {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "delivered":
		return "delivered"
	case "soft_bounce", "deferred":
		return "deferred"
	case "hard_bounce", "invalid_email", "blocked", "error":
		return "bounced"
	case "spam", "complaint":
		return "spam_complaint"
	case "request":
		return "relayed"
	default:
		return strings.ToLower(strings.TrimSpace(ev))
	}
}

// ParseEvents accepts either a single JSON object or a JSON array of Brevo events.
func ParseEvents(raw []byte) ([]EventPayload, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var list []EventPayload
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single EventPayload
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, err
	}
	return []EventPayload{single}, nil
}

// CleanMessageID strips surrounding angle brackets so lookups match mail_ledger consistently.
func CleanMessageID(id string) string {
	return strings.Trim(strings.TrimSpace(id), "<>")
}
