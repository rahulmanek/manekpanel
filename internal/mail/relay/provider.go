package relay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/rahulmanek/manekpanel/internal/mail/brevo"
)

// ProviderInfo describes a supported outbound relay provider and whether live webhook ingestion is wired.
type ProviderInfo struct {
	ID              string   `json:"id"`
	Label           string   `json:"label"`
	DefaultHost     string   `json:"default_host"`
	DefaultPort     int32    `json:"default_port"`
	DefaultTLS      string   `json:"default_tls"`
	SMTPReady       bool     `json:"smtp_ready"`
	WebhookReady    bool     `json:"webhook_ready"`
	WebhookPath     string   `json:"webhook_path"`
	SecretHeader    string   `json:"secret_header,omitempty"`
	SupportedEvents []string `json:"supported_events"`
	Notes           string   `json:"notes"`
}

// NormalizedEvent is the provider-agnostic delivery event emitted by any relay webhook adapter.
type NormalizedEvent struct {
	Provider      string          `json:"provider"`
	EventType     string          `json:"event_type"`
	Canonical     string          `json:"canonical"` // delivered | deferred | bounced | spam_complaint | relayed
	Recipient     string          `json:"recipient"`
	MessageID     string          `json:"message_id"`
	Reason        string          `json:"reason,omitempty"`
	TimestampUnix int64           `json:"timestamp_unix,omitempty"`
	Raw           json.RawMessage `json:"raw"`
}

// WebhookAdapter normalizes provider-specific delivery callbacks into the shared mail_ledger model.
type WebhookAdapter interface {
	Info() ProviderInfo
	VerifyAuth(r *http.Request, expectedSecret string) bool
	ParseEvents(raw []byte) ([]NormalizedEvent, error)
}

type brevoAdapter struct{}

func (brevoAdapter) Info() ProviderInfo {
	return ProviderInfo{
		ID:              "brevo",
		Label:           "Brevo (Sendinblue)",
		DefaultHost:     "smtp-relay.brevo.com",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    true,
		WebhookPath:     "/webhooks/relay/brevo",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"request", "delivered", "soft_bounce", "deferred", "hard_bounce", "invalid_email", "blocked", "error", "spam", "complaint"},
		Notes:           "Full SMTP relay + live webhook status tracking (legacy /webhooks/brevo alias also stays active).",
	}
}

func (brevoAdapter) VerifyAuth(r *http.Request, expectedSecret string) bool {
	provided := r.Header.Get("X-Panel-Webhook-Secret")
	if provided == "" {
		provided = r.URL.Query().Get("secret")
	}
	return brevo.VerifySharedSecret(expectedSecret, provided)
}

func (brevoAdapter) ParseEvents(raw []byte) ([]NormalizedEvent, error) {
	items, err := brevo.ParseEvents(raw)
	if err != nil {
		return nil, err
	}
	out := make([]NormalizedEvent, 0, len(items))
	for _, ev := range items {
		rawEv, _ := json.Marshal(ev)
		out = append(out, NormalizedEvent{
			Provider:      "brevo",
			EventType:     strings.TrimSpace(ev.Event),
			Canonical:     brevo.NormalizeStatus(ev.Event),
			Recipient:     strings.ToLower(strings.TrimSpace(ev.Email)),
			MessageID:     brevo.CleanMessageID(ev.MessageID),
			Reason:        strings.TrimSpace(ev.Reason),
			TimestampUnix: ev.Timestamp,
			Raw:           rawEv,
		})
	}
	return out, nil
}

type plannedAdapter struct {
	info ProviderInfo
}

func (p plannedAdapter) Info() ProviderInfo { return p.info }
func (p plannedAdapter) VerifyAuth(_ *http.Request, _ string) bool {
	return false
}
func (p plannedAdapter) ParseEvents(_ []byte) ([]NormalizedEvent, error) {
	return nil, fmt.Errorf("%s webhook support is not yet implemented", p.info.Label)
}

var adapters = map[string]WebhookAdapter{
	"brevo": brevoAdapter{},
	"mailjet": plannedAdapter{ProviderInfo{
		ID:              "mailjet",
		Label:           "Mailjet",
		DefaultHost:     "in-v3.mailjet.com",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/mailjet",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"sent", "bounce", "blocked", "spam"},
		Notes:           "SMTP relay supported. Webhook endpoint (/webhooks/relay/mailjet) is not yet active.",
	}},
	"ses": plannedAdapter{ProviderInfo{
		ID:              "ses",
		Label:           "Amazon SES",
		DefaultHost:     "email-smtp.us-east-1.amazonaws.com",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/ses",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"Delivery", "Bounce", "Complaint", "Rendering Failure"},
		Notes:           "SMTP relay supported. SNS HTTPS webhook (/webhooks/relay/ses) is not yet active.",
	}},
	"postmark": plannedAdapter{ProviderInfo{
		ID:              "postmark",
		Label:           "Postmark",
		DefaultHost:     "smtp.postmarkapp.com",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/postmark",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"Delivery", "Bounce", "SpamComplaint"},
		Notes:           "SMTP relay supported. Postmark webhook (/webhooks/relay/postmark) is not yet active.",
	}},
	"sendgrid": plannedAdapter{ProviderInfo{
		ID:              "sendgrid",
		Label:           "SendGrid",
		DefaultHost:     "smtp.sendgrid.net",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/sendgrid",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"delivered", "deferred", "bounce", "dropped", "spamreport"},
		Notes:           "SMTP relay supported. SendGrid Event Webhook (/webhooks/relay/sendgrid) is not yet active.",
	}},
	"mailgun": plannedAdapter{ProviderInfo{
		ID:              "mailgun",
		Label:           "Mailgun",
		DefaultHost:     "smtp.mailgun.org",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/mailgun",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{"delivered", "failed", "complained"},
		Notes:           "SMTP relay supported. Mailgun Events webhook (/webhooks/relay/mailgun) is not yet active.",
	}},
	"smarthost": plannedAdapter{ProviderInfo{
		ID:              "smarthost",
		Label:           "Custom Smarthost",
		DefaultHost:     "",
		DefaultPort:     587,
		DefaultTLS:      "starttls",
		SMTPReady:       true,
		WebhookReady:    false,
		WebhookPath:     "/webhooks/relay/smarthost",
		SecretHeader:    "X-Panel-Webhook-Secret",
		SupportedEvents: []string{},
		Notes:           "Connect a custom SMTP relay or smarthost.",
	}},
}

// Adapter returns the registered WebhookAdapter for a relay provider name.
func Adapter(provider string) (WebhookAdapter, bool) {
	a, ok := adapters[strings.ToLower(strings.TrimSpace(provider))]
	return a, ok
}

// Catalog returns ordered relay provider metadata for API & UI rendering.
func Catalog() []ProviderInfo {
	order := []string{"brevo", "mailjet", "ses", "postmark", "sendgrid", "mailgun", "smarthost"}
	out := make([]ProviderInfo, 0, len(order))
	for _, k := range order {
		if a, ok := adapters[k]; ok {
			out = append(out, a.Info())
		}
	}
	return out
}
