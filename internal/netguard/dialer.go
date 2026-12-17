package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var (
	cgnatPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix  = netip.MustParsePrefix("198.18.0.0/15")
	testNet1     = netip.MustParsePrefix("192.0.2.0/24")
	testNet2     = netip.MustParsePrefix("198.51.100.0/24")
	testNet3     = netip.MustParsePrefix("203.0.113.0/24")
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	teredoPrefix = netip.MustParsePrefix("2001::/32")
)

// IsRestrictedAddr returns true if ip targets loopback, private/RFC1918, link-local, metadata, or non-routable space.
func IsRestrictedAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		if cgnatPrefix.Contains(ip) || benchPrefix.Contains(ip) ||
			testNet1.Contains(ip) || testNet2.Contains(ip) || testNet3.Contains(ip) {
			return true
		}
	} else {
		if nat64Prefix.Contains(ip) || teredoPrefix.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateDialAddress checks whether a single resolved address string (ip or ip:port) is safe to connect to.
func ValidateDialAddress(address string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid target address %q", host)
	}
	if IsRestrictedAddr(addr) {
		return fmt.Errorf("refusing connection to restricted internal/private IP %s", addr.String())
	}
	return nil
}

// NewSafeDialer returns a net.Dialer whose Control hook enforces post-DNS SSRF blocking unless allowPrivate is true.
func NewSafeDialer(timeout time.Duration, allowPrivate bool) *net.Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	if !allowPrivate {
		d.Control = func(_ string, address string, _ syscall.RawConn) error {
			return ValidateDialAddress(address, false)
		}
	}
	return d
}

// SafeDialContext dials network/address while validating the resolved destination IP against SSRF ranges.
func SafeDialContext(ctx context.Context, network, addr string, timeout time.Duration, allowPrivate bool) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	return NewSafeDialer(timeout, allowPrivate).DialContext(ctx, network, addr)
}
