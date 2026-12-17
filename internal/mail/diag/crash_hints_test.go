package diag

import "testing"

func TestExplainSMTP(t *testing.T) {
	tests := []struct {
		name    string
		code    int
		enh     string
		raw     string
		wantTab string
	}{
		{
			name:    "gmail ipv6 ptr error",
			code:    550,
			enh:     "5.7.1",
			raw:     "[2604:a00:50:1d:5b::1] Gmail has detected that this message does not meet IPv6 sending guidelines regarding PTR records and authentication https://support.google.com/mail/?p=IPv6AuthError",
			wantTab: "relays",
		},
		{
			name:    "port 25 timeout",
			code:    0,
			raw:     "Connection timed out on port 25",
			wantTab: "relays",
		},
		{
			name:    "dmarc rejection",
			code:    550,
			enh:     "5.7.26",
			raw:     "550-5.7.26 Unauthenticated email from example.com is not accepted due to domain's DMARC policy",
			wantTab: "domains",
		},
		{
			name:    "user unknown",
			code:    550,
			enh:     "5.1.1",
			raw:     "550 5.1.1 The email account that you tried to reach does not exist",
			wantTab: "",
		},
		{
			name:    "temporary deferral",
			code:    451,
			enh:     "4.7.1",
			raw:     "451 4.7.1 Greylisted, please try again later",
			wantTab: "queue",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := ExplainSMTP(tc.code, tc.enh, tc.raw)
			if d.Summary == "" {
				t.Fatalf("expected non-empty summary for %s", tc.name)
			}
			if d.ActionTab != tc.wantTab {
				t.Fatalf("ActionTab=%q, want %q", d.ActionTab, tc.wantTab)
			}
		})
	}
}
