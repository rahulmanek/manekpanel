package netguard

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestIsRestrictedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.4.20",
		"192.168.1.50",
		"169.254.169.254",
		"fe80::1",
		"100.64.0.1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !IsRestrictedAddr(addr) {
			t.Fatalf("expected %s to be blocked as restricted/private SSRF address", raw)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"8.8.8.8",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if IsRestrictedAddr(addr) {
			t.Fatalf("expected public IP %s to be allowed", raw)
		}
	}
}

func TestSafeDialContextBlocksLoopbackUnlessAllowed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if c, dErr := SafeDialContext(ctx, "tcp", ln.Addr().String(), 2*time.Second, false); dErr == nil {
		_ = c.Close()
		t.Fatal("expected SafeDialContext(allowPrivate=false) to block loopback dial")
	}

	c, dErr := SafeDialContext(ctx, "tcp", ln.Addr().String(), 2*time.Second, true)
	if dErr != nil {
		t.Fatalf("expected SafeDialContext(allowPrivate=true) to allow loopback dial, got %v", dErr)
	}
	_ = c.Close()
}
