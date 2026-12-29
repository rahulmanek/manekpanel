package telemetry

import (
	"testing"
	"time"
)

func TestParseSecurityEventsAndEnhancedCodes(t *testing.T) {
	if got := ParseEnhancedSMTPCode("550 5.7.1 Service unavailable; Client host blocked"); got != "5.7.1" {
		t.Fatalf("expected 5.7.1, got %q", got)
	}
	if got := ParseEnhancedSMTPCode("421 4.2.1 Downstream server busy"); got != "4.2.1" {
		t.Fatalf("expected 4.2.1, got %q", got)
	}

	// Authentic Stalwart v1.3.x nested envelope format (`{"events":[{"id":..., "createdAt":..., "type":..., "data":{...}}]}`)
	batch := `{"events":[
		{"id":"1735430000001","type":"auth.failed","createdAt":"2026-12-28T10:00:00Z","data":{"remoteIp":"198.51.100.42","accountName":"alice@acme.test","listenerId":"smtp","reason":"Invalid credentials"}},
		{"id":"1735430000002","type":"security.authentication-ban","createdAt":"2026-12-28T10:01:00Z","data":{"remoteIp":"198.51.100.42","causedBy":{"type":"auth.too-many-attempts","data":{"reason":"Too many auth failures"}}}},
		{"id":"1735430000003","type":"auth.success","createdAt":"2026-12-28T10:02:00Z","data":{"remoteIp":"203.0.113.5","accountName":"bob@acme.test","listenerId":"submission"}}
	]}`
	evs := ParseSecurityEvents([]byte(batch))
	if len(evs) != 3 {
		t.Fatalf("expected 3 security events from authentic Stalwart nested envelope, got %d", len(evs))
	}
	if evs[0].EventType != "auth_failed" || evs[0].DomainName != "acme.test" || evs[0].Username != "alice@acme.test" || evs[0].RemoteIP != "198.51.100.42" || evs[0].Protocol != "smtp" || evs[0].ExternalID != "1735430000001" {
		t.Fatalf("unexpected parsed Stalwart auth.failed event: %+v", evs[0])
	}
	if evs[1].EventType != "auth_ban" || evs[1].RemoteIP != "198.51.100.42" {
		t.Fatalf("unexpected parsed ban event: %+v", evs[1])
	}
	if evs[2].EventType != "auth_success" || evs[2].Protocol != "submission" {
		t.Fatalf("unexpected parsed auth.success event: %+v", evs[2])
	}

	// Future clock skew protection
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if parsed := ParseEventTime("2099-01-01T00:00:00Z", now); !parsed.Equal(now) {
		t.Fatalf("expected wild future timestamp to clamp to fallback, got %v", parsed)
	}
}
