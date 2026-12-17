package firewall

import (
	"strings"
	"testing"
)

func TestRenderNftablesAntiLockoutAndValidation(t *testing.T) {
	script, err := RenderNftables([]Rule{
		{Protocol: "tcp", Port: "3306", SourceCIDR: "0.0.0.0/0", Action: "drop", IsActive: true},
		{Protocol: "tcp", Port: "8000-8100", SourceCIDR: "10.0.0.0/8", Action: "accept", IsActive: true},
	})
	if err != nil {
		t.Fatalf("RenderNftables: %v", err)
	}
	if !strings.Contains(script, "tcp dport { 22, 2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190 } accept") {
		t.Fatalf("missing anti-lockout pinned ports:\n%s", script)
	}
	if !strings.Contains(script, "ip protocol icmp limit rate 10/second accept") {
		t.Fatalf("missing ICMP rate limit:\n%s", script)
	}
	if !strings.Contains(script, "ip saddr 0.0.0.0/0 tcp dport 3306 drop") {
		t.Fatalf("missing custom drop rule:\n%s", script)
	}

	customSSH, err := RenderNftablesWithSSHPort(nil, 22222)
	if err != nil {
		t.Fatalf("RenderNftablesWithSSHPort: %v", err)
	}
	if !strings.Contains(customSSH, "tcp dport { 22222, 22, 2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190 } accept") {
		t.Fatalf("expected custom SSH port 22222 in anti-lockout allowlist:\n%s", customSSH)
	}

	if _, err := RenderNftables([]Rule{{Protocol: "icmp", Port: "80", SourceCIDR: "0.0.0.0/0", Action: "drop", IsActive: true}}); err == nil {
		t.Fatal("expected invalid protocol error")
	}
	if _, err := RenderNftables([]Rule{{Protocol: "tcp", Port: "80", SourceCIDR: "not-a-cidr", Action: "drop", IsActive: true}}); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
}
