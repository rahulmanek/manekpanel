package relay

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProviderCatalogAndBrevoAdapter(t *testing.T) {
	cat := Catalog()
	if len(cat) < 7 {
		t.Fatalf("expected >=7 relay providers in catalog, got %d", len(cat))
	}

	var foundMailjet bool
	for _, p := range cat {
		if p.ID == "mailjet" {
			foundMailjet = true
			if !p.SMTPReady || p.WebhookPath != "/webhooks/relay/mailjet" {
				t.Fatalf("unexpected mailjet metadata: %+v", p)
			}
		}
	}
	if !foundMailjet {
		t.Fatalf("mailjet missing from catalog")
	}

	brevoAd, ok := Adapter("brevo")
	if !ok || !brevoAd.Info().WebhookReady {
		t.Fatalf("expected ready brevo adapter")
	}

	req := httptest.NewRequest("POST", "/webhooks/relay/brevo", nil)
	req.Header.Set("X-Panel-Webhook-Secret", "topsecret")
	if !brevoAd.VerifyAuth(req, "topsecret") {
		t.Fatalf("expected VerifyAuth to pass")
	}
	if brevoAd.VerifyAuth(req, "wrong") {
		t.Fatalf("expected VerifyAuth to reject mismatch")
	}

	evs, err := brevoAd.ParseEvents([]byte(`{"event":"hard_bounce","email":"User@Test.com","message-id":"<abc123@acme.test>","reason":"550 user unknown","ts_event":1733875200}`))
	if err != nil || len(evs) != 1 {
		t.Fatalf("ParseEvents failed: evs=%+v err=%v", evs, err)
	}
	if evs[0].Canonical != "bounced" || evs[0].Recipient != "user@test.com" || evs[0].MessageID != "abc123@acme.test" {
		t.Fatalf("unexpected normalized event: %+v", evs[0])
	}

	mj, _ := Adapter("mailjet")
	if _, err := mj.ParseEvents([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "Mailjet") {
		t.Fatalf("expected planned adapter error for mailjet, got %v", err)
	}
}
