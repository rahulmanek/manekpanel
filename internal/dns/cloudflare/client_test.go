package cloudflare

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildRequiredRecordsAndSync(t *testing.T) {
	priv, pub, err := GenerateDKIMKeypair()
	if err != nil {
		t.Fatalf("GenerateDKIMKeypair: %v", err)
	}
	if !strings.Contains(priv, "RSA PRIVATE KEY") || !strings.HasPrefix(pub, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("unexpected DKIM output")
	}

	recs := BuildRequiredRecords("example.com", "mail.example.com", "203.0.113.10", "dkim", pub, true, false)
	var spf string
	var srvCount int
	for _, r := range recs {
		if r.Type == "TXT" && r.Name == "example.com" {
			spf = r.Content
		}
		if r.Type == "SRV" {
			srvCount++
			if !r.Optional {
				t.Fatalf("expected SRV record %s to be marked optional=true", r.Name)
			}
		} else if r.Optional {
			t.Fatalf("expected core record %s %s to have optional=false", r.Type, r.Name)
		}
		if r.Type == "A" && r.Name == "example.com" {
			t.Fatalf("mail-only mode should not require root @ A record")
		}
		if r.Name == "_mta-sts.example.com" {
			t.Fatalf("did not expect _mta-sts when includeMTASTS=false")
		}
	}
	if !IsOptionalRecord("TXT", "_mta-sts.example.com") || !IsOptionalRecord("CNAME", "autoconfig.example.com") || IsOptionalRecord("MX", "example.com") {
		t.Fatalf("IsOptionalRecord classification mismatch")
	}
	if !strings.Contains(spf, "include:spf.brevo.com") || !strings.Contains(spf, "ip4:203.0.113.10") {
		t.Fatalf("expected merged SPF with Brevo + IP, got %q", spf)
	}
	if srvCount != 5 {
		t.Fatalf("expected 5 mail autodiscovery SRV records, got %d", srvCount)
	}
	for _, r := range recs {
		if r.Type == "PTR" {
			t.Fatalf("did not expect bogus PTR record inside per-domain DNS records")
		}
		if r.Type == "TXT" && r.Name == "_smtp._tls.example.com" {
			t.Fatalf("did not expect _smtp._tls record by default")
		}
	}
	// Off-zone mailHost must NOT generate out-of-zone A record.
	offZone := BuildRequiredRecords("client.org", "mail.example.net", "203.0.113.10", "dkim", pub, false, false)
	for _, r := range offZone {
		if r.Type == "A" {
			t.Fatalf("did not expect out-of-zone A record %+v for client.org", r)
		}
	}

	withSTS := BuildRequiredRecords("example.com", "mail.example.com", "", "dkim", pub, false, true)
	var hasSTSTxt, hasAutoconfigCNAME bool
	for _, r := range withSTS {
		if r.Type == "TXT" && r.Name == "_mta-sts.example.com" {
			hasSTSTxt = true
		}
		if r.Type == "CNAME" && r.Name == "autoconfig.example.com" {
			hasAutoconfigCNAME = true
		}
	}
	if !hasSTSTxt || !hasAutoconfigCNAME {
		t.Fatalf("expected _mta-sts TXT and autoconfig CNAME when includeMTASTS=true")
	}

	var creates, updates int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rec-mx-1", "type": "MX", "name": "example.com", "content": "old.example.com"},
				},
			})
			return
		}
		if r.Method == http.MethodPut {
			updates++
		} else if r.Method == http.MethodPost {
			creates++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv.Close()

	cl := NewTestClient(srv.URL)
	if err := cl.SyncRecords(context.Background(), "zone-123", "tok-abc", recs); err != nil {
		t.Fatalf("SyncRecords: %v", err)
	}
	if updates != 1 || creates != len(recs)-1 {
		t.Fatalf("expected 1 update and %d creates, got updates=%d creates=%d", len(recs)-1, updates, creates)
	}
}

func TestDNSValidators(t *testing.T) {
	ctx := context.Background()
	fn := DNSLookupFuncs{
		LookupTXT: func(ctx context.Context, name string) ([]string, error) {
			if name == "spf.brevo.com" {
				return []string{"v=spf1 include:_spf.brevo.com ~all"}, nil
			}
			return nil, nil
		},
	}

	// Self-referencing loop like include:acme.test MUST fail validation!
	badSPF := InspectSPF(ctx, fn, "acme.test", "v=spf1 include:spf.brevo.com include:acme.test +ip4:198.51.100.5 +a +mx ~all", "mail.example.net", []string{"203.0.113.10"}, false)
	if badSPF.Valid || !badSPF.LoopDetected {
		t.Fatalf("expected self-loop SPF to fail with LoopDetected=true, got %+v", badSPF)
	}

	// Clean SPF authorizing server IP + host + Brevo passes.
	goodSPF := InspectSPF(ctx, fn, "acme.test", "v=spf1 ip4:203.0.113.10 a:mail.example.net include:spf.brevo.com ~all", "mail.example.net", []string{"203.0.113.10"}, true)
	if !goodSPF.Valid || !goodSPF.AuthorizesServer {
		t.Fatalf("expected clean SPF to pass, got %+v", goodSPF)
	}

	// Wrong IP SPF fails when server IP isn't authorized.
	wrongIPSPF := InspectSPF(ctx, fn, "acme.test", "v=spf1 ip4:198.51.100.5 ~all", "mail.example.net", []string{"203.0.113.10"}, false)
	if wrongIPSPF.Valid || wrongIPSPF.AuthorizesServer {
		t.Fatalf("expected unauthorized IP SPF to fail, got %+v", wrongIPSPF)
	}

	// DKIM validation catches key mismatch.
	_, pub1, _ := GenerateDKIMKeypair()
	_, pub2, _ := GenerateDKIMKeypair()
	if d := InspectDKIM(pub1, pub1); !d.Valid || !d.KeyMatch {
		t.Fatalf("expected matching DKIM key to validate, got %+v", d)
	}
	if d := InspectDKIM(pub1, pub2); d.Valid || d.KeyMatch {
		t.Fatalf("expected mismatched DKIM key to fail, got %+v", d)
	}

	// DMARC validation accepts policy without rua= and rejects invalid p=.
	dm := InspectDMARC("v=DMARC1; p=quarantine;")
	if !dm.Valid || dm.HasRUA {
		t.Fatalf("expected DMARC without rua= to be valid, got %+v", dm)
	}
	badDM := InspectDMARC("v=DMARC1; p=broken;")
	if badDM.Valid {
		t.Fatalf("expected invalid DMARC policy to fail")
	}

	// Server identity check warns when IPv6 exists on interface without AAAA or PTR, and validates full auth flags.
	id := checkServerMailIdentityWithFuncs(ctx, DNSLookupFuncs{
		LookupHost: func(ctx context.Context, host string) ([]string, error) {
			return []string{"203.0.113.10"}, nil
		},
		LookupAddr: func(ctx context.Context, addr string) ([]string, error) {
			if addr == "203.0.113.10" {
				return []string{"mail.example.net."}, nil
			}
			return nil, nil
		},
		LookupMX: func(ctx context.Context, name string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mail.example.net.", Pref: 10}}, nil
		},
		LookupTXT: func(ctx context.Context, name string) ([]string, error) {
			switch name {
			case "mail.example.net":
				return []string{"v=spf1 mx a:mail.example.net -all"}, nil
			case "dkim._domainkey.mail.example.net":
				return []string{pub1}, nil
			case "_dmarc.mail.example.net":
				return []string{"v=DMARC1; p=quarantine; adkim=r; aspf=r"}, nil
			default:
				return nil, nil
			}
		},
	}, "mail.example.net", "203.0.113.10", "2001:db8::1", "dkim", pub1)
	if !id.ARecordOK || !id.IPv4FCrDNSOK || !id.MXOK || !id.SPFOK || !id.DKIMOK || !id.DMARCOK || id.IPv6FCrDNSOK || len(id.Warnings) == 0 {
		t.Fatalf("expected IPv4/MX/SPF/DKIM/DMARC ok and IPv6 AAAA/PTR warning, got %+v", id)
	}

	// Verify RFC 1035 DNS answer parser extracts the public A record.
	q := buildDNSQueryPacket("mail.example.net", 1)
	ans := append(q,
		0xC0, 0x0C, // name pointer to offset 12
		0x00, 0x01, // type A
		0x00, 0x01, // class IN
		0x00, 0x00, 0x01, 0x2C, // TTL 300
		0x00, 0x04, // RDLEN 4
		203, 0, 113, 10,
	)
	ans[7] = 1 // ANCOUNT = 1
	ips := parseDNSIPAnswers(ans, 1)
	if len(ips) != 1 || ips[0] != "203.0.113.10" {
		t.Fatalf("expected [203.0.113.10] from DNS answer parser, got %v", ips)
	}
}
