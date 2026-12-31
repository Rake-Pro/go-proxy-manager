package dataplane

import (
	"net"

	"github.com/Rake-Pro/go-proxy-manager/internal/netguard"
)

// refuseLinkLocal is the net.Dialer Control hook of the data plane's own
// outbound clients (the bouncer): a destination that resolved to a link-local
// address is refused at connect time, so an operator-configured URL cannot be
// pointed at a cloud metadata service. Private ranges stay allowed, which is
// where a CrowdSec LAPI normally lives. The integrations outside this package use
// the same rule (netguard). Proxied traffic does not: upstreams, health probes,
// stream targets, the auth-request subrequest and the OIDC provider connect
// wherever the operator points them, link-local included.
var refuseLinkLocal = netguard.Control("")

// ipBucketKey is the per-client key the rate limiter uses (the basic-auth
// lockout groups IPv6 wider, see authGateKey). IPv6 clients are grouped by /64, as the admin login gate does:
// one subscriber holds a whole /64, so keying each address on its own would
// hand them a fresh bucket per address (a bypass) and let one prefix fill a
// bounded map on its own (a lockout for everyone else). IPv4 keys stay the
// address.
func ipBucketKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip.String()
}
