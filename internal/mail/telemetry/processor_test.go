package telemetry

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rahulmanek/manekpanel/internal/db"
)

func TestParseStalwartPayloadAndQueueID(t *testing.T) {
	raw := []byte(`{"events":[
		{"id":"e1","type":"delivery.mx-lookup","queueId":345346541690552320,"hostname":["gmail-smtp-in.l.google.com"],"elapsed":"8ms"},
		{"id":"e2","type":"delivery.connect-error","queueId":345476743722697728,"to":["alice@example.net"],"remoteIp":"64.233.180.27","causedBy":{"details":"I/O Error","reason":"Connection timed out (os error 110)"},"elapsed":135650},
		{"id":"e3","type":"delivery.message-rejected","queueId":345346541690552320,"to":["alice@example.net"],"code":550,"details":"Gmail has detected IPv6AuthError PTR missing","elapsed":134000}
	]}`)

	evs, err := ParseStalwartPayload(raw)
	if err != nil || len(evs) != 3 {
		t.Fatalf("ParseStalwartPayload failed: evs=%+v err=%v", evs, err)
	}
	if evs[0].QueueIDHex != "4caead995e00000" {
		t.Fatalf("expected hex 4caead995e00000, got %q", evs[0].QueueIDHex)
	}
	if evs[1].Details != "Connection timed out (os error 110)" || len(evs[1].IPs) != 1 || evs[1].IPs[0] != "64.233.180.27" {
		t.Fatalf("unexpected connect-error event: %+v", evs[1])
	}
	if evs[2].Recipient != "alice@example.net" || evs[2].Code != 550 || evs[2].ElapsedMs != 134000 {
		t.Fatalf("unexpected third event: %+v", evs[2])
	}
}

func TestComputeOverallStatusMultiRecipient(t *testing.T) {
	split := []db.MailLedgerRecipient{
		{RecipientEmail: "a@gmail.com", Status: "delivered"},
		{RecipientEmail: "b@yahoo.com", Status: "bounced"},
	}
	if got := ComputeOverallStatus(split, "direct"); got != "partial" {
		t.Fatalf("expected partial, got %q", got)
	}

	relayed := []db.MailLedgerRecipient{
		{RecipientEmail: "a@gmail.com", Status: "relayed"},
	}
	if got := ComputeOverallStatus(relayed, "brevo"); got != "relayed" {
		t.Fatalf("expected relayed, got %q", got)
	}
}

func TestBuildFlowchartCrashDiagnosis(t *testing.T) {
	now := time.Now()
	entry := db.MailLedger{
		FromAddr:        "hello@acme.test",
		ToAddrs:         []string{"recipient@example.org"},
		RouteUsed:       "direct",
		FinalStatus:     "bounced",
		StalwartQueueID: "4caead995e00000",
		Reason:          "Gmail IPv6AuthError PTR missing",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	det, _ := json.Marshal(map[string]any{
		"code":    550,
		"details": "[2604:a00:50:1d:5b::1] Gmail IPv6AuthError PTR",
	})
	events := []db.MailEvent{
		{Stage: "delivery_verdict", Status: "bounced", DetailJson: det, OccurredAt: now},
	}
	rcpts := []db.MailLedgerRecipient{
		{RecipientEmail: "recipient@example.org", Status: "bounced", SmtpCode: 550, MxHost: "gmail-smtp-in.l.google.com"},
	}
	fc := BuildFlowchart(entry, events, rcpts)
	if len(fc.Nodes) < 6 {
		t.Fatalf("expected full flowchart nodes, got %d", len(fc.Nodes))
	}
	if fc.Diagnosis == nil || fc.Diagnosis.ActionTab != "relays" {
		t.Fatalf("expected relays crash diagnosis, got %+v", fc.Diagnosis)
	}
}

func TestParseStalwartNestedDataAndRelayedFlowchart(t *testing.T) {
	raw := []byte(`{"events":[
		{"id":"e10","createdAt":"2026-12-12T04:43:45Z","type":"delivery.connect-error","data":{"queueId":345526772929924096,"hostname":"smtp-relay.brevo.com","remoteIp":"1.179.118.1","elapsed":18,"to":["bob@example.org"],"causedBy":{"type":"smtp.error","data":{"details":"I/O Error","reason":"Connection timed out"}}}},
		{"id":"e11","createdAt":"2026-12-12T01:46:45Z","type":"delivery.delivered","data":{"queueId":345526772929924096,"hostname":"smtp-relay.brevo.com","code":250,"details":"OK: queued as <abc@acme.test>","to":["bob@example.org"],"elapsed":240}}
	]}`)

	evs, err := ParseStalwartPayload(raw)
	if err != nil || len(evs) != 2 {
		t.Fatalf("ParseStalwartPayload nested data failed: evs=%+v err=%v", evs, err)
	}
	if evs[0].QueueIDHex != "4cb8ec4f0e00c00" || evs[0].Hostname != "smtp-relay.brevo.com" {
		t.Fatalf("expected qid 4cb8ec4f0e00c00 and hostname, got %+v", evs[0])
	}
	if evs[0].Reason != "Connection timed out" {
		t.Fatalf("expected nested causedBy.data reason, got %q", evs[0].Reason)
	}
	if evs[1].QueueIDHex != "4cb8ec4f0e00c00" || evs[1].Code != 250 || evs[1].ElapsedMs != 240 {
		t.Fatalf("expected delivered event fields, got %+v", evs[1])
	}

	now := time.Now()
	netDet, _ := json.Marshal(map[string]any{"ips": []string{"1.179.118.1"}, "type": "delivery.connect"})
	verdictDet, _ := json.Marshal(map[string]any{"code": 250, "type": "delivery.delivered", "details": "OK: queued as <abc@acme.test>"})
	fc := BuildFlowchart(
		db.MailLedger{
			FromAddr:        "hello@acme.test",
			ToAddrs:         []string{"bob@example.org"},
			RouteUsed:       "brevo:brevo relay",
			FinalStatus:     "relayed",
			StalwartQueueID: "4cb8ec4f0e00c00",
			CreatedAt:       now,
			UpdatedAt:       now,
		},
		[]db.MailEvent{
			{Stage: "network_connect", Status: "ok", DetailJson: netDet, OccurredAt: now},
			{Stage: "delivery_verdict", Status: "relayed", DetailJson: verdictDet, OccurredAt: now},
		},
		[]db.MailLedgerRecipient{
			{RecipientEmail: "bob@example.org", Status: "relayed", SmtpCode: 250},
		},
	)
	if len(fc.Nodes) != 7 {
		t.Fatalf("expected 7 nodes, got %d", len(fc.Nodes))
	}
	if fc.Nodes[5].Key != "verdict" || fc.Nodes[5].Status != "ok" {
		t.Fatalf("expected verdict node ok for relay handoff, got %+v", fc.Nodes[5])
	}
	if fc.Nodes[6].Key != "outcome" || fc.Nodes[6].Status != "warn" {
		t.Fatalf("expected outcome node warn awaiting webhook, got %+v", fc.Nodes[6])
	}
}

func TestInboundLocalIngestSpamFlowchartMarksDelivered(t *testing.T) {
	now := time.Now()
	det, _ := json.Marshal(map[string]any{"type": "message-ingest.spam"})
	fc := BuildFlowchart(
		db.MailLedger{
			Direction:   "inbound",
			DomainName:  "example.test",
			FromAddr:    "sender@bank.test",
			ToAddrs:     []string{"info@example.test"},
			RouteUsed:   "direct",
			FinalStatus: "delivered",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		[]db.MailEvent{
			{Stage: "data", Status: "accepted", OccurredAt: now},
			{Stage: "smtp_transaction", Status: "delivering", OccurredAt: now},
			{Stage: "local_ingest", Status: "delivered", DetailJson: det, OccurredAt: now},
		},
		[]db.MailLedgerRecipient{
			{RecipientEmail: "info@example.test", Status: "delivered"},
		},
	)
	if len(fc.Nodes) != 7 {
		t.Fatalf("expected 7 nodes, got %d", len(fc.Nodes))
	}
	if fc.Nodes[5].Title != "Mailbox Storage" || fc.Nodes[5].Status != "ok" || fc.Nodes[5].Subtitle != "Delivered to mailbox (Spam / Junk folder)" {
		t.Fatalf("unexpected inbound verdict node: %+v", fc.Nodes[5])
	}
	if fc.Nodes[6].Key != "outcome" || fc.Nodes[6].Status != "ok" {
		t.Fatalf("expected delivered outcome ok, got %+v", fc.Nodes[6])
	}

	dupDet, _ := json.Marshal(map[string]any{"type": "message-ingest.duplicate"})
	dupFC := BuildFlowchart(
		db.MailLedger{
			Direction:   "inbound",
			DomainName:  "example.test",
			FromAddr:    "sender@bank.test",
			ToAddrs:     []string{"info@example.test"},
			RouteUsed:   "direct",
			FinalStatus: "delivered",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		[]db.MailEvent{
			{Stage: "data", Status: "accepted", OccurredAt: now},
			{Stage: "local_ingest", Status: "delivered", DetailJson: dupDet, OccurredAt: now},
		},
		[]db.MailLedgerRecipient{{RecipientEmail: "info@example.test", Status: "delivered"}},
	)
	if dupFC.Nodes[5].Status != "ok" || !strings.Contains(dupFC.Nodes[5].Subtitle, "Duplicate") {
		t.Fatalf("expected duplicate ingest node subtitle, got %+v", dupFC.Nodes[5])
	}

	// Verify 64-bit queueId with non-zero low bits retains exact precision (no float64 rounding).
	exactEvents, pErr := ParseStalwartPayload([]byte(`{"type":"message-ingest.ham","queueId":347593112255931393}`))
	if pErr != nil || len(exactEvents) != 1 || exactEvents[0].QueueIDDec != "347593112255931393" || exactEvents[0].QueueIDHex != "4d2e6180e632401" {
		t.Fatalf("expected exact 64-bit queueId preservation, got err=%v events=%+v", pErr, exactEvents)
	}
}
