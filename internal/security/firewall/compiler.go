package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var portRangeRe = regexp.MustCompile(`^(\d{1,5})(-(\d{1,5}))?$`)

// Rule represents a declarative input firewall rule.
type Rule struct {
	Protocol   string // tcp | udp
	Port       string // "8080" or "8000-8100"
	SourceCIDR string // "0.0.0.0/0" or "1.2.3.4/32"
	Action     string // accept | drop
	Comment    string
	IsActive   bool
}

// RenderNftables builds an nftables ruleset for 'table inet manekpanel' with required anti-lockout ports.
func RenderNftables(rules []Rule) (string, error) {
	return RenderNftablesWithSSHPort(rules, 22)
}

// RenderNftablesWithSSHPort builds an nftables ruleset keeping core mail/web/panel/SSH ports open.
func RenderNftablesWithSSHPort(rules []Rule, sshPort int) (string, error) {
	ports := []string{"22", "2222", "80", "443", "25", "465", "587", "993", "995", "2022", "4190"}
	if sshPort > 0 && sshPort <= 65535 {
		sp := strconv.Itoa(sshPort)
		seen := false
		for _, p := range ports {
			if p == sp {
				seen = true
				break
			}
		}
		if !seen {
			ports = append([]string{sp}, ports...)
		}
	}

	var b strings.Builder
	b.WriteString("table inet manekpanel\n")
	b.WriteString("delete table inet manekpanel\n")
	b.WriteString("table inet manekpanel {\n")
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy accept;\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        ip protocol icmp limit rate 10/second accept\n")
	b.WriteString("        ip6 nexthdr icmpv6 limit rate 10/second accept\n")
	b.WriteString("        # Always-allowed ports to prevent lockout (SSH, Panel/Web, Mail, SFTP)\n")
	b.WriteString(fmt.Sprintf("        tcp dport { %s } accept\n", strings.Join(ports, ", ")))

	for _, r := range rules {
		if !r.IsActive {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto != "tcp" && proto != "udp" {
			return "", fmt.Errorf("invalid protocol %q", r.Protocol)
		}
		portExpr, err := validatePortExpr(r.Port)
		if err != nil {
			return "", err
		}
		cidr := strings.TrimSpace(r.SourceCIDR)
		if cidr == "" {
			cidr = "0.0.0.0/0"
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return "", fmt.Errorf("invalid source_cidr %q: %w", r.SourceCIDR, err)
		}
		act := strings.ToLower(strings.TrimSpace(r.Action))
		if act != "accept" && act != "drop" {
			return "", fmt.Errorf("invalid action %q", r.Action)
		}
		ipMatch := "ip saddr"
		if pfx.Addr().Is6() {
			ipMatch = "ip6 saddr"
		}
		b.WriteString(fmt.Sprintf("        %s %s %s dport %s %s\n", ipMatch, pfx.String(), proto, portExpr, act))
	}

	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func validatePortExpr(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	m := portRangeRe.FindStringSubmatch(p)
	if m == nil {
		return "", fmt.Errorf("invalid port %q", raw)
	}
	start, err := strconv.Atoi(m[1])
	if err != nil || start < 1 || start > 65535 {
		return "", fmt.Errorf("port out of range %q", raw)
	}
	if m[3] == "" {
		return strconv.Itoa(start), nil
	}
	end, err := strconv.Atoi(m[3])
	if err != nil || end < start || end > 65535 {
		return "", fmt.Errorf("invalid port range %q", raw)
	}
	return fmt.Sprintf("%d-%d", start, end), nil
}
