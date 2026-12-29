package hooks

import (
	"encoding/json"
	"testing"
)

func TestExtractAuthResultsAndHookMetadata(t *testing.T) {
	headers := map[string][]string{
		"Authentication-Results": {
			"mail.example.test; dkim=pass header.d=sender.example; spf=pass smtp.mailfrom=sender.example; dmarc=pass (p=REJECT)",
		},
	}
	res := ExtractAuthResults(headers)
	if res.SPF != "pass" || res.DKIM != "pass" || res.DMARC != "pass" {
		t.Fatalf("expected pass/pass/pass, got %+v", res)
	}

	// Received-SPF fallback and softfail/fail preservation
	res2 := ExtractAuthResults(map[string][]string{
		"Received-SPF":           {"SoftFail (domain of x designates y as permitted)"},
		"Authentication-Results": {"mx; dkim=fail; dmarc=permerror"},
	})
	if res2.SPF != "softfail" || res2.DKIM != "fail" || res2.DMARC != "permerror" {
		t.Fatalf("unexpected fallback parse: %+v", res2)
	}

	// Missing headers must stay empty (never fabricated)
	res3 := ExtractAuthResults(map[string][]string{"Subject": {"hello"}})
	if res3.SPF != "" || res3.DKIM != "" || res3.DMARC != "" {
		t.Fatalf("missing auth headers must remain empty, got %+v", res3)
	}

	// Test HookRequest UnmarshalJSON captures TLS version, client PTR, and message size
	rawJSON := `{
		"context": {
			"stage": "data",
			"client": {"ip": "203.0.113.9", "ptr": "mail.sender.example", "helo": "mail.sender.example"},
			"tls": {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
			"server": {"name": "mx1", "port": 25},
			"queue": {"id": "Q12345"}
		},
		"envelope": {"from": {"address": "a@sender.example"}, "to": [{"address": "b@local.example"}]},
		"message": {"size": 4096, "headers": [["Subject", "Invoice"]]}
	}`
	var req HookRequest
	if err := json.Unmarshal([]byte(rawJSON), &req); err != nil {
		t.Fatalf("unmarshal hook request: %v", err)
	}
	if !req.Context.TLS || req.Context.TLSVersion != "TLSv1.3" {
		t.Fatalf("expected TLS=true TLSVersion=TLSv1.3, got tls=%v ver=%q", req.Context.TLS, req.Context.TLSVersion)
	}
	if req.Context.ClientPTR != "mail.sender.example" {
		t.Fatalf("expected ClientPTR=mail.sender.example, got %q", req.Context.ClientPTR)
	}
	if req.Message == nil || req.Message.Size != 4096 {
		t.Fatalf("expected message size 4096, got %+v", req.Message)
	}
}
