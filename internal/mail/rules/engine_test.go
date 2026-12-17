package rules

import "testing"

func TestSeparateInboundAndOutboundRules(t *testing.T) {
	all := []Rule{
		{
			ID:        "r-in-block-xyz",
			MailboxID: "mb-a",
			Direction: DirectionInbound,
			Name:      "Block inbound from xyz.com",
			Priority:  10,
			IsActive:  true,
			Conditions: []Condition{
				{Field: "sender_domain", Operator: "equals", Value: "xyz.com"},
			},
			Actions: []Action{
				{Type: "block_logged", Value: "Mailbox A cannot receive from xyz.com"},
			},
		},
		{
			ID:        "r-out-tag-and-bcc",
			MailboxID: "mb-a",
			Direction: DirectionOutbound,
			Name:      "Auto-BCC compliance on outbound to partner",
			Priority:  10,
			IsActive:  true,
			Conditions: []Condition{
				{Field: "recipient_domain", Operator: "equals", Value: "partner.io"},
			},
			Actions: []Action{
				{Type: "auto_bcc", Value: "compliance@company.com"},
				{Type: "tag_subject", Value: "[EXT] "},
			},
		},
		{
			ID:        "r-out-quarantine-exe",
			MailboxID: "mb-a",
			Direction: DirectionOutbound,
			Name:      "Quarantine outbound zip/exe",
			Priority:  20,
			IsActive:  true,
			Conditions: []Condition{
				{Field: "attachment_ext", Operator: "equals", Value: "exe"},
			},
			Actions: []Action{
				{Type: "quarantine", Value: "Executable attachment requires admin approval"},
			},
		},
	}

	// Inbound from xyz.com must be blocked.
	inRes := Evaluate(all, MessageContext{
		Direction:  DirectionInbound,
		Sender:     "bob@xyz.com",
		Recipients: []string{"a@company.com"},
	})
	if inRes.Decision != DecisionBlock || inRes.MatchedRuleID != "r-in-block-xyz" {
		t.Fatalf("expected block from xyz.com, got %+v", inRes)
	}

	// Outbound TO xyz.com must NOT trigger inbound rule.
	outToXYZ := Evaluate(all, MessageContext{
		Direction:  DirectionOutbound,
		Sender:     "a@company.com",
		Recipients: []string{"bob@xyz.com"},
	})
	if outToXYZ.Decision != DecisionAllow {
		t.Fatalf("expected outbound to xyz.com allowed (no outbound block rule), got %+v", outToXYZ)
	}

	// Outbound to partner.io gets tag + auto_bcc, and if it has .exe also gets quarantined.
	outPartnerExe := Evaluate(all, MessageContext{
		Direction:      DirectionOutbound,
		Sender:         "a@company.com",
		Recipients:     []string{"cto@partner.io"},
		AttachmentExts: []string{".exe"},
	})
	if outPartnerExe.Decision != DecisionQuarantine {
		t.Fatalf("expected quarantine, got %+v", outPartnerExe)
	}
	if len(outPartnerExe.AddRecipients) != 1 || outPartnerExe.AddRecipients[0] != "compliance@company.com" {
		t.Fatalf("expected auto_bcc compliance@company.com, got %+v", outPartnerExe.AddRecipients)
	}
	if outPartnerExe.SubjectPrefix != "[EXT] " {
		t.Fatalf("expected subject prefix [EXT], got %q", outPartnerExe.SubjectPrefix)
	}
}

func TestPolicyListsVisualOrderAndTrace(t *testing.T) {
	pipeline := []Rule{
		{
			ID:         "r1",
			PolicyName: "Allow Server Alerts",
			Direction:  DirectionInbound,
			Name:       "Allow Server Senders",
			IsActive:   true,
			Conditions: []Condition{{Field: "sender", Operator: "equals", Value: "alerts@mail.example.com"}},
			Actions:    []Action{{Type: "allow", Value: "Server alert"}},
		},
		{
			ID:         "r2",
			PolicyName: "Strict Allowlist",
			Direction:  DirectionInbound,
			Name:       "Allow Trusted Domains",
			IsActive:   true,
			Conditions: []Condition{{Field: "sender_domain", Operator: "equals", Value: "trusted.example, partner.example"}},
			Actions:    []Action{{Type: "allow", Value: "Trusted domain"}},
		},
		{
			ID:         "r3",
			PolicyName: "Strict Allowlist",
			Direction:  DirectionInbound,
			Name:       "Block All Others",
			IsActive:   true,
			Conditions: []Condition{{Field: "all_messages", Operator: "equals", Value: "*"}},
			Actions:    []Action{{Type: "block_logged", Value: "Sender domain not allowed"}},
		},
	}

	// 1. Server alert hits r1 and stops before r3.
	rAlert := Evaluate(pipeline, MessageContext{
		Direction:  DirectionInbound,
		Sender:     "alerts@mail.example.com",
		Recipients: []string{"a@x.com"},
	})
	if rAlert.Decision != DecisionAllow || len(rAlert.Trace) != 1 || !rAlert.Trace[0].Stopped {
		t.Fatalf("expected immediate allow on r1, got %+v", rAlert)
	}

	// 2. Trusted domain misses r1, hits r2, stops before r3.
	rTrusted := Evaluate(pipeline, MessageContext{
		Direction:  DirectionInbound,
		Sender:     "alerts@trusted.example",
		Recipients: []string{"a@x.com"},
	})
	if rTrusted.Decision != DecisionAllow || rTrusted.MatchedRuleID != "r2" || len(rTrusted.Trace) != 2 {
		t.Fatalf("expected allow on r2 with 2 trace steps, got %+v", rTrusted)
	}

	// 3. Random domain misses r1 & r2, blocked by r3.
	rRandom := Evaluate(pipeline, MessageContext{
		Direction:  DirectionInbound,
		Sender:     "promo@random.com",
		Recipients: []string{"a@x.com"},
	})
	if rRandom.Decision != DecisionBlock || rRandom.MatchedPolicyName != "Strict Allowlist" || len(rRandom.Trace) != 3 {
		t.Fatalf("expected block by r3, got %+v", rRandom)
	}

	// 4. Comma-separated values work directly.
	if res := Evaluate(pipeline, MessageContext{Direction: DirectionInbound, Sender: "notice@partner.example"}); res.Decision != DecisionAllow {
		t.Fatalf("expected comma-separated equals to allow partner.example, got %+v", res)
	}

	// 5. Client IP CIDR matching works.
	ipRules := []Rule{
		{
			ID:         "ip1",
			Direction:  DirectionInbound,
			Name:       "Block Bad Subnet",
			IsActive:   true,
			Conditions: []Condition{{Field: "client_ip", Operator: "cidr", Value: "198.51.100.0/24, 203.0.113.5"}},
			Actions:    []Action{{Type: "block_logged", Value: "Blocked IP"}},
		},
	}
	if res := Evaluate(ipRules, MessageContext{Direction: DirectionInbound, ClientIP: "198.51.100.42"}); res.Decision != DecisionBlock {
		t.Fatalf("expected CIDR 198.51.100.42 blocked, got %+v", res)
	}
	if res := Evaluate(ipRules, MessageContext{Direction: DirectionInbound, ClientIP: "8.8.8.8"}); res.Decision != DecisionAllow {
		t.Fatalf("expected 8.8.8.8 allowed, got %+v", res)
	}
}
