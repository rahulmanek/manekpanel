package brevo

import "testing"

func TestParseAndNormalizeBrevoWebhook(t *testing.T) {
	raw := []byte(`{"event":"hard_bounce","email":"bad@example.com","message-id":"<abc-123@mail.example.com>","reason":"550 5.1.1 User unknown"}`)
	events, err := ParseEvents(raw)
	if err != nil {
		t.Fatalf("ParseEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if got := NormalizeStatus(events[0].Event); got != "bounced" {
		t.Fatalf("got %q want bounced", got)
	}
	if got := CleanMessageID(events[0].MessageID); got != "abc-123@mail.example.com" {
		t.Fatalf("got %q", got)
	}
	if !VerifySharedSecret("sec-1", "sec-1") || VerifySharedSecret("sec-1", "wrong") {
		t.Fatal("secret verification failed")
	}

	cases := map[string]string{
		"request":       "relayed",
		"delivered":     "delivered",
		"deferred":      "deferred",
		"soft_bounce":   "deferred",
		"hard_bounce":   "bounced",
		"blocked":       "bounced",
		"invalid_email": "bounced",
		"error":         "bounced",
		"complaint":     "spam_complaint",
		"spam":          "spam_complaint",
	}
	for rawEv, want := range cases {
		if got := NormalizeStatus(rawEv); got != want {
			t.Fatalf("NormalizeStatus(%q) = %q, want %q", rawEv, got, want)
		}
	}
}
