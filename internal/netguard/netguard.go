// Package netguard holds the one link-local rule every outbound client of gpm
// shares, so the clients cannot drift apart: a connection to a link-local
// address (where cloud metadata services live) is refused at connect time.
// It imports the standard library only, so internal/model can use it too.
package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215
	sixToFour      = netip.MustParsePrefix("2002::/16")       // RFC 3056
	ipv4Compatible = netip.MustParsePrefix("::/96")           // RFC 4291, deprecated
	ipv4Translated = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765, RFC 7915
)

// EmbeddedIPv4 returns the IPv4 addresses a packet to the IPv6 address a can
// end up at, or none: IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96),
// IPv4-translated (::ffff:0:0:0/96), the NAT64 prefixes 64:ff9b::/96 and
// 64:ff9b:1::/48, and 6to4 (2002::/16). A caller that judges a by the result
// must accept every address in it, and must refuse a when ok is false: it is in
// a translation prefix and has no valid reading. A zone is ignored. A NAT64
// prefix taken from a site's own address space cannot be recognised.
func EmbeddedIPv4(a netip.Addr) (v4s []netip.Addr, ok bool) {
	if !a.Is6() {
		return nil, true
	}
	a = a.WithZone("")
	b := a.As16()
	v4 := func(i, j, k, l int) netip.Addr { return netip.AddrFrom4([4]byte{b[i], b[j], b[k], b[l]}) }
	switch {
	case a.Is4In6(), ipv4Compatible.Contains(a), ipv4Translated.Contains(a), nat64WellKnown.Contains(a):
		return []netip.Addr{v4(12, 13, 14, 15)}, true
	case sixToFour.Contains(a):
		return []netip.Addr{v4(2, 3, 4, 5)}, true
	case nat64Local.Contains(a):
		// A translator may use any prefix length RFC 6052 allows from /48 up,
		// and the address does not say which, so it has one reading per length.
		if b[8] != 0 {
			return nil, false // bits 64 to 71 are zero under every length
		}
		out := []netip.Addr{v4(12, 13, 14, 15)} // /96
		if b[6]|b[7]|b[9]|b[10]|b[11] != 0 {
			out = append(out, v4(6, 7, 9, 10), v4(7, 9, 10, 11), v4(9, 10, 11, 12)) // /48, /56, /64
		}
		// With all of those bytes zero (64:ff9b:1::/96) the shorter lengths read
		// 0.0.0.0 or 0.0.0.x, which is fill and not an address: /96 only.
		return out, true
	}
	return nil, true
}

// IsLinkLocal reports whether a is a link-local unicast or multicast address,
// or an IPv6 address that may embed one: any reading counts, and so does an
// address in a translation prefix without a valid one (EmbeddedIPv4).
func IsLinkLocal(a netip.Addr) bool {
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return true
	}
	embedded, ok := EmbeddedIPv4(a)
	return !ok || slices.ContainsFunc(embedded, func(v4 netip.Addr) bool {
		return v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast()
	})
}

// IsLinkLocalLiteral is IsLinkLocal for text; a string that is not an address
// literal is not link-local.
func IsLinkLocalLiteral(s string) bool {
	a, err := parseIP(s)
	return err == nil && IsLinkLocal(a)
}

// IsLocalHost reports whether a URL with this host connects to gpm's own host:
// no host at all ("http://:8080/"), the name localhost in any case and with or
// without a trailing dot, or a loopback or unspecified address literal. Any
// other name is not resolved.
func IsLocalHost(host string) bool {
	if host == "" || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	a, err := parseIP(host)
	return err == nil && (a.Unmap().IsLoopback() || a.Unmap().IsUnspecified())
}

// parseIP drops a zone before parsing, since netip refuses one on an IPv4
// address and an IPv4-mapped literal with a zone reaches a dialer as
// "169.254.169.254%eth0".
func parseIP(s string) (netip.Addr, error) {
	bare, _, _ := strings.Cut(s, "%")
	return netip.ParseAddr(bare)
}

// Refused is the error of CheckDial.
type Refused struct {
	Dest string
	// Unreadable is set when Dest is not an IP address, rather than link-local.
	Unreadable bool
}

func (e *Refused) Error() string {
	if e.Unreadable {
		return fmt.Sprintf("destination %q is not an IP address; refused", e.Dest)
	}
	return fmt.Sprintf("link-local destination %s refused", e.Dest)
}

// CheckDial applies the link-local rule to the resolved destination a dialer is
// about to connect to. An address that does not parse is refused: the guard
// never lets through a destination it cannot read. Loopback and private
// addresses pass.
func CheckDial(network, address string) *Refused {
	if strings.HasPrefix(network, "unix") {
		return nil // a socket path, not a network address
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	} else if host == "" {
		return nil // ":port": net dials the local system
	}
	a, err := parseIP(host)
	if err != nil {
		return &Refused{Dest: host, Unreadable: true}
	}
	if IsLinkLocal(a) {
		return &Refused{Dest: host}
	}
	return nil
}

// Control returns CheckDial as a net.Dialer Control hook. Control runs per
// connection attempt with the RESOLVED address, so neither a DNS name nor a
// rebinding resolver gets around it. A non-empty client name prefixes the error.
func Control(client string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		refused := CheckDial(network, address)
		switch {
		case refused == nil:
			return nil
		case client == "":
			return refused
		}
		return fmt.Errorf("%s: %w", client, refused)
	}
}
