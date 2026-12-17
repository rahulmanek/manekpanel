package hooks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
)

type fakeStore struct {
	mbID          uuid.UUID
	rules         []rules.Rule
	outcomes      []LedgerOutcome
	quarantined   []QuarantineInput
	lookupErr     error
	recordErr     error
	quarantineErr error
}

func (f *fakeStore) LookupMailboxRules(_ context.Context, _ string, _ rules.Direction) (uuid.UUID, string, *uuid.UUID, []rules.Rule, bool, error) {
	if f.lookupErr != nil {
		return uuid.Nil, "direct", nil, nil, false, f.lookupErr
	}
	return f.mbID, "brevo-main", nil, f.rules, true, nil
}

func (f *fakeStore) RecordHookOutcome(_ context.Context, rec LedgerOutcome) (uuid.UUID, error) {
	if f.recordErr != nil {
		return uuid.Nil, f.recordErr
	}
	f.outcomes = append(f.outcomes, rec)
	return uuid.New(), nil
}

func (f *fakeStore) SaveQuarantine(_ context.Context, item QuarantineInput) error {
	if f.quarantineErr != nil {
		return f.quarantineErr
	}
	f.quarantined = append(f.quarantined, item)
	return nil
}

func TestHookBlocksAndQuarantinesWithZeroSilentDrops(t *testing.T) {
	box, _ := crypto.NewEphemeralBox()
	mbID := uuid.New()
	rBlockID := uuid.NewString()
	rQuarID := uuid.NewString()

	st := &fakeStore{
		mbID: mbID,
		rules: []rules.Rule{
			{
				ID:        rBlockID,
				MailboxID: mbID.String(),
				Direction: rules.DirectionInbound,
				Name:      "Block xyz.com",
				Priority:  1,
				IsActive:  true,
				Conditions: []rules.Condition{
					{Field: "sender_domain", Operator: "equals", Value: "xyz.com"},
				},
				Actions: []rules.Action{{Type: "block_logged", Value: "Blocked sender domain"}},
			},
			{
				ID:        rQuarID,
				MailboxID: mbID.String(),
				Direction: rules.DirectionOutbound,
				Name:      "Hold large/flagged outbound",
				Priority:  1,
				IsActive:  true,
				Conditions: []rules.Condition{
					{Field: "subject", Operator: "contains", Value: "confidential"},
				},
				Actions: []rules.Action{{Type: "quarantine", Value: "Needs approval"}},
			},
		},
	}

	proc := NewProcessor(st, box, "hook-secret")

	// 1. Inbound block must return Reject AND record ledger outcome.
	resp, err := proc.Process(context.Background(), HookRequest{
		Context: HookContext{SessionID: "s1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{
			MailFrom: "spam@xyz.com",
			RcptTo:   []string{"a@example.com"},
		},
		Message: &HookMessage{
			Headers: map[string][]string{"Subject": {"Hello"}, "Message-ID": {"<m1@xyz.com>"}},
			Body:    "hi",
		},
	})
	if err != nil {
		t.Fatalf("Process inbound: %v", err)
	}
	if resp.Action != "reject" || len(st.outcomes) != 1 || st.outcomes[0].FinalStatus != "blocked" {
		t.Fatalf("expected reject + blocked ledger, got resp=%+v outcomes=%+v", resp, st.outcomes)
	}

	// 2. Outbound quarantine must return discard + save quarantine blob + record quarantined ledger.
	resp2, err := proc.Process(context.Background(), HookRequest{
		Context: HookContext{SessionID: "s2", Stage: "data", Listener: "submission", SASLLogin: "a@example.com"},
		Envelope: HookEnvelope{
			MailFrom: "a@example.com",
			RcptTo:   []string{"ext@gmail.com"},
		},
		Message: &HookMessage{
			Headers: map[string][]string{"Subject": {"Confidential Report"}, "Message-ID": {"<m2@example.com>"}},
			Body:    "secret",
		},
	})
	if err != nil {
		t.Fatalf("Process outbound: %v", err)
	}
	if resp2.Action != "discard" || len(st.quarantined) != 1 || st.outcomes[1].FinalStatus != "quarantined" {
		t.Fatalf("expected discard + quarantine row, got resp=%+v quar=%d", resp2, len(st.quarantined))
	}

	// 3. Re-injected release with valid HMAC bypasses re-quarantine.
	sig := ReleaseToken(box, "a@example.com", []string{"ext@gmail.com"})
	resp3, err := proc.Process(context.Background(), HookRequest{
		Context: HookContext{SessionID: "s3", Stage: "data", Listener: "submission", SASLLogin: "a@example.com"},
		Envelope: HookEnvelope{
			MailFrom: "a@example.com",
			RcptTo:   []string{"ext@gmail.com"},
		},
		Message: &HookMessage{
			Headers: map[string][]string{
				"Subject":         {"Confidential Report"},
				"X-Panel-Release": {sig},
			},
			Body: "secret",
		},
	})
	if err != nil || resp3.Action != "accept" {
		t.Fatalf("expected accept on approved release, got err=%v resp=%+v", err, resp3)
	}
}

type rtFakeStore struct {
	fakeStore
	runtime       MailboxRuntime
	sendsThisHour int
	repliedOnce   bool
}

func (r *rtFakeStore) LookupMailboxRuntime(_ context.Context, _ string, _ []string, _ rules.Direction) (MailboxRuntime, error) {
	return r.runtime, nil
}

func (r *rtFakeStore) IncrementHourlySend(_ context.Context, _ uuid.UUID, maxPerHour int) (bool, int, error) {
	r.sendsThisHour++
	return r.sendsThisHour <= maxPerHour, r.sendsThisHour, nil
}

func (r *rtFakeStore) ReserveAutoReply(_ context.Context, _ uuid.UUID, _ string) (bool, error) {
	if r.repliedOnce {
		return false, nil
	}
	r.repliedOnce = true
	return true, nil
}

func TestSuspensionRateLimitForwardersAndAutoresponder(t *testing.T) {
	box, _ := crypto.NewEphemeralBox()
	mbID := uuid.New()
	st := &rtFakeStore{
		fakeStore: fakeStore{mbID: mbID},
		runtime: MailboxRuntime{
			IsActive:        true,
			MaxSendsPerHour: 1,
			ForwardTargets:  []string{"owner@gmail.com"},
			Autoresponder:   AutoresponderConfig{Enabled: true, Subject: "OOO", Body: "Back Monday"},
		},
	}
	proc := NewProcessor(st, box, "hook-secret")
	replySent := make(chan string, 2)
	proc.SetAutoReplySender(func(from, to, subj, body string) error {
		replySent <- from + "->" + to + ":" + subj
		return nil
	})

	// 1. Outbound send 1 allowed, send 2 rate-limited and logged.
	r1, err := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "o1", Stage: "data", Listener: "submission", SASLLogin: "a@example.com"},
		Envelope: HookEnvelope{MailFrom: "a@example.com", RcptTo: []string{"client@gmail.com"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"One"}}, Body: "hi"},
	})
	if err != nil || r1.Action != "accept" {
		t.Fatalf("expected 1st outbound accepted, got %+v err=%v", r1, err)
	}
	r2, err := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "o2", Stage: "data", Listener: "submission", SASLLogin: "a@example.com"},
		Envelope: HookEnvelope{MailFrom: "a@example.com", RcptTo: []string{"client@gmail.com"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Two"}}, Body: "hi"},
	})
	if err != nil || r2.Action != "reject" || st.outcomes[len(st.outcomes)-1].FinalStatus != "rate_limited" {
		t.Fatalf("expected 2nd outbound rate_limited, got %+v", r2)
	}

	// 2. Inbound attaches forwarder recipient and fires autoresponder once.
	rIn, err := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "i1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "friend@partner.com", RcptTo: []string{"a@example.com"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Ping"}}, Body: "hello"},
	})
	if err != nil || len(rIn.Modifications) == 0 || rIn.Modifications[0].Value != "owner@gmail.com" {
		t.Fatalf("expected addRecipient owner@gmail.com, got %+v", rIn.Modifications)
	}
	gotReply := <-replySent
	if gotReply != "a@example.com->friend@partner.com:OOO" {
		t.Fatalf("unexpected auto-reply: %s", gotReply)
	}

	// 3. Suspended mailbox rejects immediately.
	st.runtime.IsActive = false
	rSusp, _ := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "s1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "friend@partner.com", RcptTo: []string{"a@example.com"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Ping"}}, Body: "hello"},
	})
	if rSusp.Action != "reject" {
		t.Fatalf("expected suspended mailbox reject, got %+v", rSusp)
	}
}

func TestRedirectRuleDeduplicatesExistingRecipients(t *testing.T) {
	box, _ := crypto.NewEphemeralBox()
	st := &rtFakeStore{
		fakeStore: fakeStore{
			mbID: uuid.New(),
			rules: []rules.Rule{
				{
					ID:        uuid.NewString(),
					Direction: rules.DirectionInbound,
					Name:      "Migrated cPanel Forwarder",
					Priority:  5,
					IsActive:  true,
					Conditions: []rules.Condition{
						{Field: "recipient", Operator: "equals", Value: "support@acme.test"},
					},
					Actions: []rules.Action{
						{Type: "redirect", Value: "hello@acme.test, ops@acme.test"},
					},
				},
			},
		},
		runtime: MailboxRuntime{
			IsActive:        true,
			MaxSendsPerHour: 50,
		},
	}
	proc := NewProcessor(st, box, "sec")

	// When only support@acme.test is in RCPT TO, both hello@ and ops@ are added.
	res, err := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "r1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "client@example.org", RcptTo: []string{"support@acme.test"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Help"}}, Body: "hi"},
	})
	if err != nil || res.Action != "accept" || len(res.Modifications) != 2 {
		t.Fatalf("expected 2 addRecipient modifications, got %+v (err=%v)", res.Modifications, err)
	}

	// When hello@acme.test is already in RCPT TO, do not add duplicate copy or self-loop.
	res2, err := proc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "r2", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "client@example.org", RcptTo: []string{"support@acme.test", "hello@acme.test"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Help"}}, Body: "hi"},
	})
	if err != nil || res2.Action != "accept" || len(res2.Modifications) != 1 || res2.Modifications[0].Value != "ops@acme.test" {
		t.Fatalf("expected only ops@acme.test added when hello@ already in RCPT TO, got %+v", res2.Modifications)
	}
}

func TestHookSecurityFailClosedAndHeaderSanitization(t *testing.T) {
	box, _ := crypto.NewEphemeralBox()

	// Empty secret must NEVER verify (fail-closed auth).
	emptyProc := NewProcessor(&fakeStore{}, box, "")
	if emptyProc.VerifyBearer("") || emptyProc.VerifyBearer("Bearer ") || emptyProc.VerifyBearer("Bearer anything") {
		t.Fatal("VerifyBearer must return false when hook secret is empty")
	}

	proc := NewProcessor(&fakeStore{}, box, "top-secret-hook")
	if proc.VerifyBearer("Bearer wrong") {
		t.Fatal("expected wrong bearer token to fail")
	}
	if !proc.VerifyBearer("Bearer top-secret-hook") {
		t.Fatal("expected valid bearer token to succeed")
	}

	// Lookup error must tempfail (451 4.3.0), never silently accept.
	failProc := NewProcessor(&fakeStore{lookupErr: errors.New("db down")}, box, "sec")
	resp, err := failProc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "err1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "a@b.com", RcptTo: []string{"sales@example.com"}},
	})
	if err == nil || resp.Action != "reject" || resp.Response == nil || resp.Response.Status != 451 {
		t.Fatalf("expected 451 tempfail on lookup error, got resp=%+v err=%v", resp, err)
	}

	// Header injection (CR/LF) in rule actions must be stripped before emitting SMTP modifications.
	mbID := uuid.New()
	injStore := &fakeStore{
		mbID: mbID,
		rules: []rules.Rule{
			{
				ID:        uuid.NewString(),
				MailboxID: mbID.String(),
				Direction: rules.DirectionInbound,
				Name:      "Header inject test",
				Priority:  1,
				IsActive:  true,
				Conditions: []rules.Condition{
					{Field: "sender_domain", Operator: "equals", Value: "evil.test"},
				},
				Actions: []rules.Action{
					{Type: "prepend_subject", Value: "TAG\r\nBcc: leak@evil.test"},
					{Type: "add_header", Value: "X-Custom: ok\r\nX-Injected: pwn"},
				},
			},
		},
	}
	injProc := NewProcessor(injStore, box, "sec")
	injResp, err := injProc.Process(context.Background(), HookRequest{
		Context:  HookContext{SessionID: "inj1", Stage: "data", Listener: "smtp"},
		Envelope: HookEnvelope{MailFrom: "user@evil.test", RcptTo: []string{"sales@example.com"}},
		Message:  &HookMessage{Headers: map[string][]string{"Subject": {"Hello"}}, Body: "hi"},
	})
	if err != nil {
		t.Fatalf("Process inj: %v", err)
	}
	for _, m := range injResp.Modifications {
		if strings.ContainsAny(m.Value, "\r\n") {
			t.Fatalf("CRLF leaked into hook modification %+v", m)
		}
	}
}
