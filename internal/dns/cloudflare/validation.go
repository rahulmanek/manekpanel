package cloudflare

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// DNSLookupFuncs abstracts DNS lookups so validation runs identically in production and unit tests.
type DNSLookupFuncs struct {
	LookupTXT  func(ctx context.Context, name string) ([]string, error)
	LookupHost func(ctx context.Context, host string) ([]string, error)
	LookupMX   func(ctx context.Context, name string) ([]*net.MX, error)
	LookupAddr func(ctx context.Context, addr string) ([]string, error)
}

// PublicResolver returns a Go net.Resolver querying public DNS (1.1.1.1 / 8.8.8.8) directly.
func PublicResolver() *net.Resolver {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if conn, err := dialer.DialContext(ctx, network, "1.1.1.1:53"); err == nil {
				return conn, nil
			}
			return dialer.DialContext(ctx, network, "8.8.8.8:53")
		},
	}
}

// PublicDNSLookupFuncs uses public DNS directly and bypasses /etc/hosts for A/AAAA lookups.
func PublicDNSLookupFuncs() DNSLookupFuncs {
	r := PublicResolver()
	return DNSLookupFuncs{
		LookupTXT: r.LookupTXT,
		LookupHost: func(ctx context.Context, host string) ([]string, error) {
			return lookupPublicAAndAAAA(ctx, host)
		},
		LookupMX:   r.LookupMX,
		LookupAddr: r.LookupAddr,
	}
}

func defaultDNSLookupFuncs() DNSLookupFuncs {
	return PublicDNSLookupFuncs()
}

func lookupPublicAAndAAAA(ctx context.Context, host string) ([]string, error) {
	qName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if qName == "" {
		return nil, fmt.Errorf("empty host")
	}
	var out []string
	var lastErr error
	for _, qType := range []uint16{1, 28} { // A, AAAA
		ips, err := queryDNSRecordIPs(ctx, qName, qType)
		if err != nil {
			lastErr = err
			continue
		}
		out = append(out, ips...)
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

func queryDNSRecordIPs(ctx context.Context, host string, qType uint16) ([]string, error) {
	pkt := buildDNSQueryPacket(host, qType)
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	var conn net.Conn
	var err error
	for _, ns := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		conn, err = dialer.DialContext(ctx, "udp", ns)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseDNSIPAnswers(buf[:n], qType), nil
}

func buildDNSQueryPacket(host string, qType uint16) []byte {
	buf := make([]byte, 12, 64)
	buf[0], buf[1] = 0x12, 0x34 // Transaction ID
	buf[2] = 0x01               // Recursion Desired
	buf[5] = 0x01               // QDCOUNT = 1
	for _, lbl := range strings.Split(host, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			continue
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qType)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	return append(buf, tail[:]...)
}

func parseDNSIPAnswers(pkt []byte, wantType uint16) []string {
	if len(pkt) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	skipName := func(pos int) int {
		for pos < len(pkt) {
			l := int(pkt[pos])
			if l == 0 {
				return pos + 1
			}
			if l&0xC0 == 0xC0 {
				return pos + 2
			}
			pos += 1 + l
		}
		return len(pkt)
	}
	for i := 0; i < qdCount && off < len(pkt); i++ {
		off = skipName(off) + 4
	}
	var ips []string
	for i := 0; i < anCount && off < len(pkt); i++ {
		off = skipName(off)
		if off+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		if rrType == wantType {
			if wantType == 1 && rdLen == 4 {
				ips = append(ips, net.IP(pkt[off:off+4]).String())
			} else if wantType == 28 && rdLen == 16 {
				ips = append(ips, net.IP(pkt[off:off+16]).String())
			}
		}
		off += rdLen
	}
	return ips
}

// SPFValidation describes the compliance and authorization status of an SPF TXT record.
type SPFValidation struct {
	Valid            bool     `json:"valid"`
	Record           string   `json:"record,omitempty"`
	DNSLookups       int      `json:"dns_lookups"`
	LoopDetected     bool     `json:"loop_detected,omitempty"`
	AuthorizesServer bool     `json:"authorizes_server"`
	Policy           string   `json:"policy,omitempty"`
	Errors           []string `json:"errors,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// DMARCValidation describes compliance and policy visibility for a DMARC record.
type DMARCValidation struct {
	Valid    bool     `json:"valid"`
	Record   string   `json:"record,omitempty"`
	Policy   string   `json:"policy,omitempty"`
	HasRUA   bool     `json:"has_rua"`
	RUA      string   `json:"rua,omitempty"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// DKIMValidation describes syntax and key-match status for a DKIM TXT record.
type DKIMValidation struct {
	Valid    bool     `json:"valid"`
	Record   string   `json:"record,omitempty"`
	KeyMatch bool     `json:"key_match"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// ServerMailIdentity captures server-level FCrDNS and mail authentication readiness.
type ServerMailIdentity struct {
	MailHost      string   `json:"mail_host"`
	IPv4          string   `json:"ipv4,omitempty"`
	HostIPv4      string   `json:"host_ipv4,omitempty"`
	ARecordOK     bool     `json:"a_record_ok"`
	IPv4PTR       string   `json:"ipv4_ptr,omitempty"`
	IPv4FCrDNSOK  bool     `json:"ipv4_fcrdns_ok"`
	IPv6          string   `json:"ipv6,omitempty"`
	IPv6PTR       string   `json:"ipv6_ptr,omitempty"`
	IPv6AAAAOK    bool     `json:"ipv6_aaaa_ok"`
	IPv6FCrDNSOK  bool     `json:"ipv6_fcrdns_ok"`
	MXOK          bool     `json:"mx_ok"`
	ObservedMX    []string `json:"observed_mx,omitempty"`
	SPFOK         bool     `json:"spf_ok"`
	ObservedSPF   string   `json:"observed_spf,omitempty"`
	DKIMSelector  string   `json:"dkim_selector,omitempty"`
	DKIMOK        bool     `json:"dkim_ok"`
	ObservedDKIM  string   `json:"observed_dkim,omitempty"`
	DMARCOK       bool     `json:"dmarc_ok"`
	ObservedDMARC string   `json:"observed_dmarc,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// InspectSPF validates RFC 7208 lookup limits, self-loops, unsafe qualifiers, and server authorization.
func InspectSPF(ctx context.Context, fn DNSLookupFuncs, domain, spfRecord, expectedHost string, expectedIPs []string, requireBrevo bool) SPFValidation {
	res := SPFValidation{Record: strings.TrimSpace(spfRecord)}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	expectedHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."))
	if res.Record == "" {
		res.Errors = append(res.Errors, "Missing SPF TXT record (v=spf1 ...)")
		return res
	}

	ipSet := make(map[string]bool)
	var cidrs []*net.IPNet
	for _, rawIP := range expectedIPs {
		clean := strings.TrimSpace(rawIP)
		if ip := net.ParseIP(clean); ip != nil {
			ipSet[ip.String()] = true
		}
	}

	var hasBrevo, hasExplicitAll bool
	var walk func(curDom, rec string, depth int, stack map[string]bool)
	walk = func(curDom, rec string, depth int, stack map[string]bool) {
		fields := strings.Fields(rec)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
			if depth == 0 {
				res.Errors = append(res.Errors, "SPF record must begin with v=spf1")
			}
			return
		}
		for _, tok := range fields[1:] {
			q := "+"
			mech := tok
			if strings.HasPrefix(tok, "+") || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "~") || strings.HasPrefix(tok, "?") {
				q = tok[:1]
				mech = tok[1:]
			}
			lower := strings.ToLower(mech)

			switch {
			case lower == "all":
				if depth == 0 {
					hasExplicitAll = true
					res.Policy = q + "all"
					if q == "+" {
						res.Errors = append(res.Errors, "'+all' allows any server on the internet to spoof emails for your domain")
					} else if q == "?" {
						res.Warnings = append(res.Warnings, "'?all' is neutral and weakens SPF protection; use '~all' or '-all'")
					}
				}
			case strings.HasPrefix(lower, "ip4:") || strings.HasPrefix(lower, "ip6:"):
				val := strings.TrimSpace(mech[4:])
				if strings.Contains(val, "/") {
					if _, netCidr, err := net.ParseCIDR(val); err == nil {
						cidrs = append(cidrs, netCidr)
					}
				} else if ip := net.ParseIP(val); ip != nil && (q == "+" || q == "") {
					if ipSet[ip.String()] {
						res.AuthorizesServer = true
					}
				}
			case strings.HasPrefix(lower, "include:"):
				target := strings.TrimSuffix(strings.TrimSpace(lower[len("include:"):]), ".")
				res.DNSLookups++
				if target == "spf.brevo.com" {
					hasBrevo = true
				}
				if target == "spf.sendinblue.com" {
					res.Warnings = append(res.Warnings, "Replace deprecated 'include:spf.sendinblue.com' with 'include:spf.brevo.com'")
				}
				if target == domain || stack[target] {
					res.LoopDetected = true
					res.Errors = append(res.Errors, fmt.Sprintf("Self-referencing SPF loop 'include:%s' causes SPF PermError", target))
					continue
				}
				if depth < 5 && fn.LookupTXT != nil {
					stack[target] = true
					if txts, err := fn.LookupTXT(ctx, target); err == nil {
						for _, t := range txts {
							if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
								walk(target, t, depth+1, stack)
								break
							}
						}
					}
					delete(stack, target)
				}
			case strings.HasPrefix(lower, "redirect="):
				target := strings.TrimSuffix(strings.TrimSpace(lower[len("redirect="):]), ".")
				res.DNSLookups++
				if depth == 0 {
					hasExplicitAll = true
				}
				if target == domain || stack[target] {
					res.LoopDetected = true
					res.Errors = append(res.Errors, fmt.Sprintf("Self-referencing SPF redirect loop 'redirect=%s' causes SPF PermError", target))
					continue
				}
				if depth < 5 && fn.LookupTXT != nil {
					stack[target] = true
					if txts, err := fn.LookupTXT(ctx, target); err == nil {
						for _, t := range txts {
							if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
								walk(target, t, depth+1, stack)
								break
							}
						}
					}
					delete(stack, target)
				}
			case lower == "a" || strings.HasPrefix(lower, "a:"):
				res.DNSLookups++
				host := curDom
				if strings.HasPrefix(lower, "a:") {
					host = strings.TrimSuffix(strings.TrimSpace(lower[2:]), ".")
					if idx := strings.Index(host, "/"); idx > 0 {
						host = host[:idx]
					}
				}
				if expectedHost != "" && host == expectedHost && (q == "+" || q == "") {
					res.AuthorizesServer = true
				}
				if fn.LookupHost != nil && len(ipSet) > 0 && (q == "+" || q == "") {
					if ips, err := fn.LookupHost(ctx, host); err == nil {
						for _, ipStr := range ips {
							if ipSet[ipStr] {
								res.AuthorizesServer = true
							}
						}
					}
				}
			case lower == "mx" || strings.HasPrefix(lower, "mx:"):
				res.DNSLookups++
				host := curDom
				if strings.HasPrefix(lower, "mx:") {
					host = strings.TrimSuffix(strings.TrimSpace(lower[3:]), ".")
					if idx := strings.Index(host, "/"); idx > 0 {
						host = host[:idx]
					}
				}
				if fn.LookupMX != nil && (q == "+" || q == "") {
					if mxs, err := fn.LookupMX(ctx, host); err == nil {
						for _, mx := range mxs {
							mxHost := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
							if expectedHost != "" && mxHost == expectedHost {
								res.AuthorizesServer = true
							}
							if fn.LookupHost != nil && len(ipSet) > 0 {
								if ips, hErr := fn.LookupHost(ctx, mxHost); hErr == nil {
									for _, ipStr := range ips {
										if ipSet[ipStr] {
											res.AuthorizesServer = true
										}
									}
								}
							}
						}
					}
				}
			case lower == "ptr" || strings.HasPrefix(lower, "ptr:"):
				res.DNSLookups++
				res.Warnings = append(res.Warnings, "Remove deprecated 'ptr' mechanism from SPF")
			case strings.HasPrefix(lower, "exists:"):
				res.DNSLookups++
			}
		}
	}

	stack := map[string]bool{domain: true}
	walk(domain, res.Record, 0, stack)

	for ipStr := range ipSet {
		parsed := net.ParseIP(ipStr)
		for _, c := range cidrs {
			if parsed != nil && c.Contains(parsed) {
				res.AuthorizesServer = true
			}
		}
	}

	if !hasExplicitAll {
		res.Warnings = append(res.Warnings, "Add '~all' (or '-all' after verification) at the end of the SPF record")
	}
	if res.DNSLookups > 10 {
		res.Errors = append(res.Errors, fmt.Sprintf("SPF exceeds RFC 7208 limit of 10 DNS lookups (%d used)", res.DNSLookups))
	}
	if !res.AuthorizesServer && (len(expectedIPs) > 0 || expectedHost != "") {
		res.Errors = append(res.Errors, fmt.Sprintf("SPF does not authorize mail server %s (%s)", expectedHost, strings.Join(expectedIPs, ", ")))
	}
	if requireBrevo && !hasBrevo {
		res.Errors = append(res.Errors, "SPF is missing 'include:spf.brevo.com' required for Brevo relay routing")
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// InspectDKIM validates DKIM TXT format and optionally compares against expectedPublicTXT.
func InspectDKIM(record, expectedPublicTXT string) DKIMValidation {
	clean := normalizeTXTRecord(record)
	res := DKIMValidation{Record: clean}
	if clean == "" {
		res.Errors = append(res.Errors, "DKIM TXT record is missing")
		return res
	}
	if !strings.Contains(strings.ToLower(clean), "v=dkim1") {
		res.Errors = append(res.Errors, "DKIM TXT record must contain v=DKIM1")
	}
	pubKey := extractTagValue(clean, "p")
	if pubKey == "" {
		res.Errors = append(res.Errors, "DKIM public key tag p= is empty or revoked")
	}
	if strings.TrimSpace(expectedPublicTXT) != "" {
		expKey := extractTagValue(normalizeTXTRecord(expectedPublicTXT), "p")
		if expKey != "" {
			res.KeyMatch = pubKey == expKey
			if !res.KeyMatch {
				res.Errors = append(res.Errors, "Published DKIM public key does not match this server's active DKIM key")
			}
		}
	} else {
		res.KeyMatch = pubKey != ""
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// InspectDMARC validates DMARC syntax, policy strength, and rua reporting configuration.
func InspectDMARC(record string) DMARCValidation {
	clean := strings.TrimSpace(record)
	res := DMARCValidation{Record: clean}
	if clean == "" {
		res.Errors = append(res.Errors, "DMARC TXT record (_dmarc) is missing")
		return res
	}
	if !strings.HasPrefix(strings.ToLower(clean), "v=dmarc1") {
		res.Errors = append(res.Errors, "DMARC record must start with v=DMARC1")
		return res
	}
	policy := strings.ToLower(extractTagValue(clean, "p"))
	res.Policy = policy
	switch policy {
	case "none":
		res.Warnings = append(res.Warnings, "DMARC is in monitoring mode (p=none) — upgrade to p=quarantine or p=reject after verifying reports")
	case "quarantine", "reject":
	default:
		res.Errors = append(res.Errors, "DMARC must specify p=none, p=quarantine, or p=reject")
	}
	rua := extractTagValue(clean, "rua")
	res.RUA = rua
	res.HasRUA = strings.Contains(strings.ToLower(rua), "mailto:")
	res.Valid = len(res.Errors) == 0
	return res
}

// CheckServerMailIdentity audits the panel mail host's public IPv4/IPv6 A, AAAA, PTR, MX, SPF, and DMARC records.
func CheckServerMailIdentity(ctx context.Context, mailHost string) ServerMailIdentity {
	return CheckServerMailIdentityWithDKIM(ctx, mailHost, "", "")
}

// CheckServerMailIdentityWithDKIM audits all server mail host records including the live server DKIM TXT record.
func CheckServerMailIdentityWithDKIM(ctx context.Context, mailHost, dkimSelector, expectedDKIMTXT string) ServerMailIdentity {
	v4, v6 := detectLocalGlobalIPs()
	return checkServerMailIdentityWithFuncs(ctx, defaultDNSLookupFuncs(), mailHost, v4, v6, dkimSelector, expectedDKIMTXT)
}

func checkServerMailIdentityWithFuncs(ctx context.Context, fn DNSLookupFuncs, mailHost string, localV4, localV6 string, dkimSelector, expectedDKIMTXT string) ServerMailIdentity {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mailHost), "."))
	out := ServerMailIdentity{
		MailHost:     host,
		IPv4:         localV4,
		IPv6:         localV6,
		DKIMSelector: strings.TrimSpace(dkimSelector),
	}
	if host == "" || strings.Contains(host, "localhost") {
		out.Warnings = append(out.Warnings, "Set a real public mail hostname (e.g. post.yourdomain.com) in Server Settings.")
		return out
	}

	var hostV4, hostV6 string
	if fn.LookupHost != nil {
		if ips, err := fn.LookupHost(ctx, host); err == nil {
			for _, ipStr := range ips {
				ip := net.ParseIP(ipStr)
				if ip == nil {
					continue
				}
				if ip.To4() != nil && hostV4 == "" {
					hostV4 = ip.String()
				} else if ip.To4() == nil && hostV6 == "" {
					hostV6 = ip.String()
				}
			}
		}
	}
	out.HostIPv4 = hostV4
	if out.IPv4 == "" {
		out.IPv4 = hostV4
	}
	if hostV4 != "" && (out.IPv4 == "" || hostV4 == out.IPv4) {
		out.ARecordOK = true
	}
	if hostV6 != "" {
		if out.IPv6 == "" {
			out.IPv6 = hostV6
		}
		out.IPv6AAAAOK = (hostV6 == out.IPv6)
	}

	checkPTR := func(ip string) (string, bool) {
		if ip == "" || fn.LookupAddr == nil {
			return "", false
		}
		names, err := fn.LookupAddr(ctx, ip)
		if err != nil || len(names) == 0 {
			return "", false
		}
		first := strings.TrimSuffix(strings.ToLower(names[0]), ".")
		for _, n := range names {
			if strings.EqualFold(strings.TrimSuffix(n, "."), host) {
				return strings.TrimSuffix(n, "."), true
			}
		}
		return first, false
	}

	if out.IPv4 != "" {
		out.IPv4PTR, out.IPv4FCrDNSOK = checkPTR(out.IPv4)
		if !out.IPv4FCrDNSOK {
			out.Warnings = append(out.Warnings, fmt.Sprintf("IPv4 PTR for %s is %q (expected %s) — update rDNS in your VPS host panel", out.IPv4, out.IPv4PTR, host))
		}
		if hostV4 != "" && hostV4 != out.IPv4 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("A record for %s resolves to %s instead of server IP %s", host, hostV4, out.IPv4))
		} else if hostV4 == "" {
			out.Warnings = append(out.Warnings, fmt.Sprintf("No public A record found for %s -> %s", host, out.IPv4))
		}
	}
	if out.IPv6 != "" {
		out.IPv6PTR, out.IPv6FCrDNSOK = checkPTR(out.IPv6)
		if hostV6 == "" {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Server has IPv6 %s, but %s has no AAAA record. Add an AAAA record and IPv6 PTR in your VPS panel, or enable IPv4-only outbound SMTP.", out.IPv6, host))
		} else if !out.IPv6FCrDNSOK {
			out.Warnings = append(out.Warnings, fmt.Sprintf("IPv6 PTR for %s is %q (expected %s) — Gmail rejects direct IPv6 mail without a matching PTR record", out.IPv6, out.IPv6PTR, host))
		}
	}

	if fn.LookupMX != nil {
		mxs, err := fn.LookupMX(ctx, host)
		if err == nil {
			for _, mx := range mxs {
				tgt := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
				out.ObservedMX = append(out.ObservedMX, fmt.Sprintf("%d %s", mx.Pref, tgt))
				if tgt == host {
					out.MXOK = true
				}
			}
		}
		if !out.MXOK {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Add an MX record for %s pointing to 10 %s so system bounces and reports pass remote sender checks.", host, host))
		}
	}
	if fn.LookupTXT != nil {
		if txts, err := fn.LookupTXT(ctx, host); err == nil {
			for _, t := range txts {
				norm := normalizeTXTRecord(t)
				if strings.HasPrefix(strings.ToLower(norm), "v=spf1") {
					out.ObservedSPF = norm
					out.SPFOK = true
					break
				}
			}
		}
		if !out.SPFOK {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Add an SPF TXT record on %s (\"v=spf1 mx a:%s -all\") so server alerts and bounces pass SPF.", host, host))
		}

		if out.DKIMSelector != "" && expectedDKIMTXT != "" {
			dkimHost := out.DKIMSelector + "._domainkey." + host
			if txts, err := fn.LookupTXT(ctx, dkimHost); err == nil {
				for _, t := range txts {
					norm := normalizeTXTRecord(t)
					if strings.Contains(strings.ToLower(norm), "v=dkim1") {
						out.ObservedDKIM = norm
						if dkimCheck := InspectDKIM(expectedDKIMTXT, norm); dkimCheck.Valid && dkimCheck.KeyMatch {
							out.DKIMOK = true
						}
						break
					}
				}
			}
			if !out.DKIMOK {
				out.Warnings = append(out.Warnings, fmt.Sprintf("Add a DKIM TXT record on %s so server bounces and DMARC/TLS reports are signed.", dkimHost))
			}
		}

		if txts, err := fn.LookupTXT(ctx, "_dmarc."+host); err == nil {
			for _, t := range txts {
				norm := normalizeTXTRecord(t)
				if strings.HasPrefix(strings.ToLower(norm), "v=dmarc1") {
					out.ObservedDMARC = norm
					out.DMARCOK = InspectDMARC(norm).Valid
					break
				}
			}
		}
		if !out.DMARCOK {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Add a DMARC TXT record on _dmarc.%s (\"v=DMARC1; p=quarantine; adkim=r; aspf=r\").", host))
		}
	}
	return out
}

// ResolveServerIPv4 resolves the server's public IPv4 via public DNS first, then global interface addresses.
func ResolveServerIPv4(ctx context.Context, mailHost string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mailHost), "."))
	if host != "" && !strings.Contains(host, "localhost") {
		if ips, err := queryDNSRecordIPs(ctx, host, 1); err == nil {
			for _, ipStr := range ips {
				if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil && isPublicIP(ip) {
					return ip.String()
				}
			}
		}
	}
	v4, _ := detectLocalGlobalIPs()
	return v4
}

func detectLocalGlobalIPs() (v4 string, v6 string) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip := ipNet.IP
		if !isPublicIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if v4 == "" {
				v4 = ip4.String()
			}
		} else if v6 == "" {
			v6 = ip.String()
		}
	}
	return v4, v6
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func normalizeTXTRecord(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\"", "")
	return s
}

func extractTagValue(record, tag string) string {
	want := strings.ToLower(tag) + "="
	for _, part := range strings.Split(record, ";") {
		p := strings.TrimSpace(part)
		if len(p) >= len(want) && strings.EqualFold(p[:len(want)], want) {
			val := strings.TrimSpace(p[len(want):])
			if tag == "p" {
				val = strings.Join(strings.Fields(val), "")
			}
			return val
		}
	}
	return ""
}

func matchSPFValues(expected string, actual string) bool {
	return strings.EqualFold(strings.TrimSpace(expected), strings.TrimSpace(actual))
}

func inspectTLSRPT(record string) bool {
	lower := strings.ToLower(strings.TrimSpace(record))
	return strings.HasPrefix(lower, "v=tlsrptv1") && strings.Contains(lower, "rua=mailto:")
}

func inspectMTASTS(record string) bool {
	lower := strings.ToLower(strings.TrimSpace(record))
	return strings.HasPrefix(lower, "v=stsv1") && strings.Contains(lower, "id=")
}

func parseDesiredHostFromSPF(spfContent string) (host string, ips []string, requireBrevo bool) {
	for _, tok := range strings.Fields(spfContent) {
		lower := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(lower, "ip4:") || strings.HasPrefix(lower, "ip6:"):
			ips = append(ips, tok[4:])
		case strings.HasPrefix(lower, "a:"):
			host = strings.TrimSuffix(tok[2:], ".")
		case lower == "include:spf.brevo.com":
			requireBrevo = true
		}
	}
	return host, ips, requireBrevo
}

func parseSRVPortTarget(content string) (int, string) {
	fields := strings.Fields(content)
	if len(fields) < 4 {
		return 0, ""
	}
	p, _ := strconv.Atoi(fields[2])
	return p, strings.TrimSuffix(fields[3], ".")
}
