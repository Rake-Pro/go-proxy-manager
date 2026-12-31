package dataplane

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// router is an immutable compiled snapshot of the data plane: the per-domain
// handlers and the certificate resolver. A new router is built on each reload
// and swapped in atomically.
type router struct {
	hosts map[string]*hostHandler // proxy hosts (full middleware chain)
	// unroutedRedact serves the request observer only (see redactorFor).
	unroutedRedact map[string]pathRedactor

	redirects map[string]*redirectHandler
	parked    map[string]*parkedHandler
	certs     *certResolver

	// tlsConfigs holds a per-domain TLS config for any host (of any type) whose
	// minimum TLS version differs from the fleet floor; absent = the fleet
	// default (defaultTLS below, or the listener config when that is nil).
	tlsConfigs map[string]*tls.Config

	// tlsFleetFloor is settings.tls.minVersion as a crypto/tls constant, read
	// once per build. defaultTLS is the config serving any SNI with no entry in
	// tlsConfigs: nil when the fleet floor is the listener's own 1.2, and a 1.3
	// config when settings raised the floor, which is what makes a fleet-wide
	// switch cover an unknown or absent SNI too, not just configured hosts.
	tlsFleetFloor uint16
	defaultTLS    *tls.Config

	// clientAuth records, per domain, a host's mTLS requirement so it can be
	// re-checked per REQUEST at dispatch. mTLS is negotiated in the per-SNI
	// tls.Config, but Go does not enforce that the request's Host header matches
	// the handshake SNI - so without this gate a client could handshake with a
	// non-mTLS SNI (or none) and then target an mTLS host by Host header,
	// reaching the protected backend with no verified client certificate.
	clientAuth map[string]*clientAuthReq

	// clientIP resolves the real client IP (XFF-aware via the access-list trusted
	// nets) for logging. Identity-header stripping is host-scoped on each
	// hostHandler (see hostHandler.stripUntrustedIdentity).
	clientIP func(*http.Request) net.IP

	// securityHeaders is the settings-level default response-header set, split by
	// scope and applied set-if-absent to responses that have no proxy host to
	// carry a per-host merge: the no-such-host 404, the mTLS 421, and
	// redirect/parked hosts (all gpm-generated, so only the generated subset can
	// ever apply). A proxy host uses its own merged hostHandler.securityHeaders
	// instead. nil when settings.securityHeaders is empty.
	securityHeaders *scopedHeaders

	// clientCAs are this build's client-CA anchors. Reload publishes them to
	// the CRL watch only once the build is the live router (registerCRLAnchors).
	clientCAs map[string]*clientCAAnchor

	// live returns the owning Server's current router; set by Reload. Upgraded
	// connections are tracked against it (see tunnels.go). nil for a router
	// built outside a Server, which tracks none.
	live func() *router

	// owned are the connection pools this build created for itself (per-host
	// transport clones, auth-request and bouncer clients). Reload closes their
	// idle connections once a new router replaces this one (closeReplacedIdle).
	owned []idleCloser
}

// idleCloser is a connection pool whose idle connections can be closed:
// *http.Transport and *http.Client.
type idleCloser interface{ CloseIdleConnections() }

// own records a pool this build created, for closeReplacedIdle. The shared
// dataplaneTransport is never recorded.
func (reg *registry) own(c idleCloser) {
	if reg == nil || c == nil || c == idleCloser(dataplaneTransport) {
		return
	}
	reg.owned = append(reg.owned, c)
}

// closeReplacedIdle closes the idle connections of every pool old owned that
// next does not. CloseIdleConnections leaves in-flight requests and upgraded
// (hijacked) connections alone. A connection a request still running on old
// hands back is closed on return, unless another request on old reused the
// pool meanwhile; then the pool's IdleConnTimeout reaps it. The close is best
// effort, not a guarantee that old pools are empty.
func closeReplacedIdle(old, next *router) {
	keep := make(map[idleCloser]struct{}, len(next.owned))
	for _, c := range next.owned {
		keep[c] = struct{}{}
	}
	for _, c := range old.owned {
		if _, ok := keep[c]; ok || c == idleCloser(dataplaneTransport) {
			continue
		}
		c.CloseIdleConnections()
	}
}

// clientAuthReq is a host's per-request mTLS enforcement record. cfg is the host's
// own per-SNI tls.Config (the one carrying its ClientCAs and any min-version pin);
// a request is only allowed to reach this host if the handshake actually used that
// config, i.e. the negotiated SNI resolves to this same config pointer - proving
// SNI==Host at the routing layer. requireChain additionally demands a verified
// client-certificate chain (require mode); optional mode leaves it false.
type clientAuthReq struct {
	cfg          *tls.Config
	requireChain bool
	anchor       *clientCAAnchor // the host's trust anchor, for per-request revocation
}

// buildRouter compiles the config into a router. certDir resolves relative
// custom-certificate paths; health supplies the live upstream-group state that
// group-backed hosts bind to (reconciled by the caller before the build).
func buildRouter(cfg model.Config, certDir string, health groupResolver) (*router, error) {
	certs, err := buildCertResolver(cfg.Certificates, certDir)
	if err != nil {
		return nil, err
	}
	clientCAs, err := buildClientCAAnchors(cfg.ClientCAs, certDir)
	if err != nil {
		return nil, err
	}
	reg := buildRegistry(cfg)
	reg.health = health
	reg.states = chainStatesFor(health)

	fleetFloor := currentTLSFleetFloor()
	rt := &router{
		hosts:         map[string]*hostHandler{},
		redirects:     map[string]*redirectHandler{},
		parked:        map[string]*parkedHandler{},
		certs:         certs,
		tlsConfigs:    map[string]*tls.Config{},
		tlsFleetFloor: fleetFloor,
		clientAuth:    map[string]*clientAuthReq{},
		clientIP:      reg.clientIP,
		// Settings-level default headers for host-less responses (404/421) and
		// redirect/parked hosts. A proxy host composes its own merge below.
		securityHeaders: partitionSecurityHeaders(currentSecurityHeaders()),
		clientCAs:       clientCAs,
		unroutedRedact:  unroutedRedactors(cfg.ProxyHosts),
	}
	// Only a raised fleet floor needs a config of its own: at 1.2 the listener's
	// own TLSConfig already is the default, so nil keeps the zero-overhead path.
	if fleetFloor != tls.VersionTLS12 {
		rt.defaultTLS = baseHostTLSConfig(fleetFloor, certs)
	}
	// pinTLS records the per-host TLS config (min-version pin and/or mTLS) for each
	// domain. It composes both dimensions into one config, since a host with both a
	// version pin and client-cert auth needs a single tls.Config carrying both.
	pinTLS := func(domains []string, tlsSettings model.TLSSettings) error {
		c, err := hostSNIConfig(tlsSettings, rt.tlsFleetFloor, clientCAs, certs)
		if err != nil {
			return err
		}
		if c == nil {
			return nil
		}
		for _, d := range domains {
			rt.tlsConfigs[hostKey(d)] = c
		}
		if tlsSettings.ClientAuth != nil {
			// require is the fail-closed default; only an explicit "optional" mode
			// waives the verified-chain requirement (matching clientAuthType).
			req := &clientAuthReq{cfg: c, requireChain: tlsSettings.ClientAuth.Mode != "optional", anchor: clientCAs[tlsSettings.ClientAuth.CARef]}
			for _, d := range domains {
				rt.clientAuth[hostKey(d)] = req
			}
		}
		return nil
	}

	for _, h := range cfg.ProxyHosts {
		if h.Disabled {
			continue
		}
		// Host-level errorPages override, compiled once per host so every gpm-
		// generated error site below (the terminal proxy and every middleware in
		// its chain) shares the same compiled templates. nil when the host sets
		// none - the settings-level pages (SetErrorPages) still apply as a
		// fallback in that case (see serveErrorPage).
		var hostEP *compiledErrorPages
		if h.ErrorPages != nil {
			var epErr error
			hostEP, epErr = compileErrorPages(*h.ErrorPages, certDir)
			if epErr != nil {
				return nil, fmt.Errorf("proxy host %q: errorPages: %w", h.Name, epErr)
			}
		}
		ident := assertedIdentityHeaders(h, reg)
		proxy, upLabel, err := hostProxy(h, ident, reg, hostEP)
		if err != nil {
			return nil, fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
		handler := buildChain(proxy, h, reg, hostEP)
		hh := &hostHandler{host: h.Name, handler: handler, forceSSL: h.TLS.ForceSSL, upstream: upLabel, errorPages: hostEP, maintenance: h.Maintenance}
		// The front door is exempt whatever hostname reaches it; every other
		// host is exempt per REQUEST hostname (see serveHTTPS), so a host that
		// also happens to carry an exempt name is not exempt on its other names.
		hh.maintenanceExempt = h.AdminEdge
		if hh.locations, err = buildLocations(h, ident, reg, hostEP); err != nil {
			return nil, fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
		specs, owned := locationOnlyGates(h, reg)
		for i := range specs {
			// The host route with ONE of those gates added, for that gate's
			// paths only: the host's own tiers apply as they do on the host
			// route, and the gate answers, so the upstream is never reached.
			// One route per gate, so that a sign-in at one location never has
			// to pass another location's gate first.
			ph := h
			ph.Locations = nil
			inline := hostInline(h)
			inline.auth = append(inline.auth, specs[i])
			hh.passThrough = append(hh.passThrough, passThroughRoute{
				owned:   owned[i],
				handler: buildChainInline(proxy, ph, inline, reg, hostEP),
			})
		}
		hh.identityHeaders, hh.trustedNets = hostIdentityTrust(h, reg)
		// A DIFFERENT trust tier from trustedNets above: this one decides whose
		// X-Forwarded-For sets the client IP, that one decides who may assert an
		// identity header. Compiled here so dispatch can derive the client IP once
		// per request, before the chain runs (see clientip.go).
		hh.trustedProxies = hostTrustedProxies(h)
		hh.chainKey = hostChainKey(h, cfg, hh.trustedProxies)
		hh.redact = compilePathRedactor(h)
		// Client-certificate passthrough headers ride the same strip model: the
		// fixed names are in the baseline denylist, and a custom subject header is
		// added to this host's strip set, so no untrusted peer can assert either -
		// only gpm sets them, after the strip, from a verified certificate.
		if hh.certID = compileCertIdentity(h.TLS); hh.certID != nil {
			hh.identityHeaders = append(hh.identityHeaders, hh.certID.subject)
		}
		// settings.stripIdentityHeaders joins the host's strip set the same way:
		// a name a gate sets as well still reaches the upstream, because the gate
		// runs after the strip.
		hh.identityHeaders = append(hh.identityHeaders, currentStripIdentityHeaders()...)
		hh.hsts = hstsHeader(h.TLS.HSTS)
		hh.robots = robotsHeader(h.RobotsNoIndex)
		hh.securityHeaders = partitionSecurityHeaders(mergedSecurityHeaders(h.SecurityHeaders))
		for _, d := range h.Domains {
			rt.hosts[hostKey(d)] = hh
		}
		if err := pinTLS(h.Domains, h.TLS); err != nil {
			return nil, fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
	}
	for _, h := range cfg.RedirectHosts {
		if h.Disabled {
			continue
		}
		rh := newRedirectHandler(h)
		for _, d := range h.Domains {
			rt.redirects[hostKey(d)] = rh
		}
		if err := pinTLS(h.Domains, h.TLS); err != nil {
			return nil, fmt.Errorf("redirect host %q: %w", h.Name, err)
		}
	}
	for _, h := range cfg.ParkedHosts {
		if h.Disabled {
			continue
		}
		ph := newParkedHandler(h)
		for _, d := range h.Domains {
			rt.parked[hostKey(d)] = ph
		}
		if err := pinTLS(h.Domains, h.TLS); err != nil {
			return nil, fmt.Errorf("parked host %q: %w", h.Name, err)
		}
	}
	rt.owned = reg.owned
	return rt, nil
}

// hostKey normalizes a domain or Host header to the router map key: port stripped,
// lower-cased, trimmed.
func hostKey(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSpace(host))
}

// upstreamLabel renders an upstream as scheme://host:port for debug/logging.
func upstreamLabel(up model.Upstream) string {
	return up.Scheme + "://" + net.JoinHostPort(up.Host, strconv.Itoa(up.Port))
}

// hstsDefaultMaxAge is used when HSTS is enabled without an explicit maxAge:
// one year, the common floor (the preload list requires >= 1 year).
const hstsDefaultMaxAge = 31536000

// hstsHeader renders the Strict-Transport-Security value for a host's HSTS
// settings, or "" when disabled. maxAge defaults to one year; includeSubDomains
// and preload are appended when set.
func hstsHeader(h model.HSTS) string {
	if !h.Enabled {
		return ""
	}
	maxAge := h.MaxAge
	if maxAge <= 0 {
		maxAge = hstsDefaultMaxAge
	}
	v := "max-age=" + strconv.Itoa(maxAge)
	if h.IncludeSubdomains {
		v += "; includeSubDomains"
	}
	if h.Preload {
		v += "; preload"
	}
	return v
}

// robotsHeader returns the X-Robots-Tag value for a host that opts into
// no-indexing, or "" otherwise. "nofollow" is included so linked pages are not
// crawled either - the common intent for an internal/admin host.
func robotsHeader(noIndex bool) string {
	if !noIndex {
		return ""
	}
	return "noindex, nofollow"
}

// routeOrder returns a copy of locs in the order a request path is tried
// against them: longest path first, the first match wins (see
// hostHandler.route).
func routeOrder(locs []model.Location) []model.Location {
	out := append([]model.Location{}, locs...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Path) > len(out[j].Path) })
	return out
}

// normalizeLocationPrefix canonicalizes a configured location path for boundary
// matching: cleaned, and with any trailing slash trimmed (root stays "/") so the
// "prefix + \"/\"" boundary test in route() composes correctly.
func normalizeLocationPrefix(p string) string {
	c := cleanPath(p)
	if c != "/" {
		c = strings.TrimRight(c, "/")
	}
	return c
}

// hostProxy returns the terminal reverse-proxy handler and its upstream label
// for a host: a single upstream, or a health-checked failover group resolved
// from the live health state (reconciled before the router build, so a missing
// group here is a hard build error rather than a silently unreachable host). ep is the
// host's compiled errorPages override (nil if it has none), handed to the
// reverse proxy for a 502/504 page and InterceptUpstream. When the host opts
// into compression, the terminal handler is wrapped to gzip eligible responses
// - outside (closer to the client than) any InterceptUpstream body
// replacement, so a rendered error page is itself eligible for compression.
// ident is the restore list of the WHOLE host (assertedIdentityHeaders), which a
// location's host copy cannot supply: that copy leaves out the inline blocks.
func hostProxy(h model.ProxyHost, ident []string, reg *registry, ep *compiledErrorPages) (http.Handler, string, error) {
	// The host's effective strip list (settings default unioned with its own),
	// handed to the reverse proxy so ModifyResponse can remove those headers from
	// the upstream's own response before the stdlib copies it out. A location
	// inherits it, since buildLocations derives each location from this host.
	strip := mergedStripResponseHeaders(h.StripResponseHeaders)
	var proxy http.Handler
	var label string
	if h.UpstreamGroupRef == "" {
		// A pin only means something on a TLS connection; validation enforces
		// https, and a config that skipped validation fails the build rather
		// than proxying in the clear with the pin ignored.
		if !h.Upstream.TLS.IsZero() && h.Upstream.Scheme != "https" {
			return nil, "", fmt.Errorf("upstream.tls: requires scheme https, got %q", h.Upstream.Scheme)
		}
		transport := reg.upstreamTransport(h.Timeouts, h.Upstream)
		proxy, label = newReverseProxy(h.Upstream, h.Name, transport, ident, ep, strip), upstreamLabel(h.Upstream)
	} else {
		var gh *groupHealth
		if reg.health != nil {
			gh = reg.health.lookup(h.UpstreamGroupRef)
		}
		if gh == nil {
			return nil, "", fmt.Errorf("upstream group %q is not available", h.UpstreamGroupRef)
		}
		// Unpinned members share the host's transport; each pinned member gets
		// the transport of its own pin set (with the host's timeouts), so the
		// group's failover attempts each carry the right trust decision.
		transport := reg.upstreamTransport(h.Timeouts, model.Upstream{})
		var members map[*upstreamHealth]http.RoundTripper
		for _, u := range gh.ups {
			if u.up.TLS.IsZero() {
				continue
			}
			if u.up.Scheme != "https" {
				return nil, "", fmt.Errorf("upstream group %q: upstream %s: tls requires scheme https", h.UpstreamGroupRef, u.label)
			}
			if members == nil {
				members = map[*upstreamHealth]http.RoundTripper{}
			}
			members[u] = reg.pinnedTransport(h.Timeouts, u.up.TLS)
		}
		proxy, label = newGroupReverseProxy(gh, h.Name, transport, members, ident, ep, strip), groupLabel(h.UpstreamGroupRef)
	}
	if h.Compression.Enabled {
		proxy = compressionHandler(h.Compression, proxy)
	}
	return proxy, label, nil
}

// assertedIdentityHeaders is the canonical set of header names gpm may set on a
// request to this host on its own authority: the baseline denylist (which is
// exactly the set of names gpm strips from untrusted clients and then re-asserts
// from a verified identity), the host's provider-configured headers, the
// settings.stripIdentityHeaders names, and its client-certificate subject
// header. It is handed to the reverse proxy so those
// names can be restored after the stdlib's Connection-header purge (see
// reassertIdentity); it is NOT an authorization input.
//
// It is computed once per host, from the host as configured with all of its
// locations, and shared by every route, exactly like the strip set
// (hostHandler.identityHeaders): both come from hostIdentityTrust, so a name
// gpm strips is a name gpm restores, however the gate that sets it is attached.
// On a route whose gates do not set a name there is nothing inbound to restore,
// because the strip removed the client's copy.
func assertedIdentityHeaders(h model.ProxyHost, reg *registry) []string {
	extra, _ := hostIdentityTrust(h, reg)
	names := make([]string, 0, len(baselineIdentityHeaders)+len(extra)+1)
	seen := make(map[string]struct{}, cap(names))
	add := func(n string) {
		k := textproto.CanonicalMIMEHeaderKey(n)
		if k == "" {
			return
		}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		names = append(names, k)
	}
	for _, n := range baselineIdentityHeaders {
		add(n)
	}
	for _, n := range extra {
		add(n)
	}
	for _, n := range currentStripIdentityHeaders() {
		add(n)
	}
	if ci := compileCertIdentity(h.TLS); ci != nil {
		add(ci.subject)
	}
	return names
}

// buildLocations compiles a host's path-scoped locations into routes ordered
// longest-prefix first, so the most specific path wins. Each location proxies to
// its own upstream (falling back to the host upstream or upstream group) and
// inherits the host's middleware/access-list chain with its own appended, so
// per-location auth is applied on top of the host gate rather than replacing it.
// The request path is forwarded unchanged unless the location sets
// stripPrefix, which removes the matched prefix on the way to the upstream (see
// stripPrefixHandler). ep is the host's compiled errorPages override
// (already resolved by the caller); a location has no override of its own, so
// it shares its host's. ident is the host's restore list (see hostProxy).
func buildLocations(h model.ProxyHost, ident []string, reg *registry, ep *compiledErrorPages) ([]locationRoute, error) {
	if len(h.Locations) == 0 {
		return nil, nil
	}
	locs := routeOrder(h.Locations)
	routes := make([]locationRoute, 0, len(locs))
	for _, loc := range locs {
		lh := h
		switch {
		case loc.Upstream != nil: // explicit single upstream overrides any group
			lh.Upstream = *loc.Upstream
			lh.UpstreamGroupRef = ""
		case loc.UpstreamGroupRef != "": // location's own group overrides the host backend
			lh.UpstreamGroupRef = loc.UpstreamGroupRef
			lh.Upstream = model.Upstream{}
		}
		lh.Middlewares = append(append([]string{}, h.Middlewares...), loc.Middlewares...)
		// The location's own access lists travel in locationInline as a
		// separate group; lh keeps the host's lists and the host's mode.
		lh.Locations = nil
		proxy, upLabel, err := hostProxy(lh, ident, reg, ep)
		if err != nil {
			return nil, fmt.Errorf("location %q: %w", loc.Path, err)
		}
		routes = append(routes, locationRoute{
			prefix:   normalizeLocationPrefix(loc.Path),
			handler:  buildChainInline(proxy, lh, locationInline(h, loc), reg, ep),
			upstream: upLabel,
		})
	}
	return routes, nil
}

// locationOnlyGates returns the interactive gate specs (oidc, auth-request)
// that locations of h carry while the host itself carries no interactive gate,
// with the pass-through paths of each. Such a gate starts a sign-in under its
// location, and the flow returns on the gate's own path (the OIDC callback, the
// outpost prefix), which lies outside the location: route sends that path to a
// chain that holds these gates, or the sign-in could never complete.
//
// The result is deliberately narrow, and empty whenever serving the path could
// give a request fewer checks than the host route did, or leaves a doubt about
// which gate answers:
//   - a host that carries an interactive gate of its own, working or not, keeps
//     every path on its routes as before (that gate serves, gates or refuses
//     them);
//   - the same spec on several locations counts once (one middleware, or
//     inline blocks that agree once the mode is resolved and the roles are
//     sorted: either instance can finish the other's sign-in);
//   - two DIFFERENT specs that own a common path are both left out, since the
//     wrong one would redeem the other's sign-in (other roles, other provider);
//   - an outpost prefix of "/" is left out: it would claim the whole host.
//
// A gate whose provider is missing or of another type (interactiveOwned) is
// returned too, so its own path answers 503 like that of a gate whose secret
// does not resolve, instead of reaching the upstream. Such gates come last, and
// route takes the first match, so one never takes a path from a gate that works.
func locationOnlyGates(h model.ProxyHost, reg *registry) ([]model.AuthMiddleware, []ownedPaths) {
	resolve := func(names []string, inline *model.AuthMiddleware) []model.AuthMiddleware {
		var out []model.AuthMiddleware
		for _, name := range names {
			if mw, ok := reg.middlewares[name]; ok && mw.Type == model.MWTypeAuth && mw.Auth != nil {
				out = append(out, *mw.Auth)
			}
		}
		if inline != nil {
			out = append(out, *inline)
		}
		return out
	}
	for _, a := range resolve(h.Middlewares, h.Auth) {
		if interactiveMode(a, reg) {
			return nil, nil
		}
	}
	var specs, unusable []model.AuthMiddleware
	var owned, unusableOwned []ownedPaths
	seen := map[string]struct{}{}
	for _, loc := range h.Locations {
		for _, a := range resolve(loc.Middlewares, loc.Auth) {
			o, usable, ok := interactiveOwned(a, reg)
			if !ok || o.prefix == "/" {
				continue
			}
			if !usable {
				unusable = append(unusable, a)
				unusableOwned = append(unusableOwned, o)
				continue
			}
			// Two blocks that differ only in how they are written are one gate.
			norm := a
			if norm.Mode == "" {
				norm.Mode = reg.idps[a.IdentityProvider].Type
			}
			norm.RequiredRoles = append([]string(nil), a.RequiredRoles...)
			sort.Strings(norm.RequiredRoles)
			key, err := json.Marshal(norm)
			if err != nil {
				continue
			}
			if _, dup := seen[string(key)]; dup {
				continue
			}
			seen[string(key)] = struct{}{}
			specs = append(specs, a)
			owned = append(owned, o)
		}
	}
	var keptSpecs []model.AuthMiddleware
	var keptOwned []ownedPaths
	for i := range specs {
		clash := false
		for j := range specs {
			if i != j && owned[i].overlaps(owned[j]) {
				clash = true
				break
			}
		}
		if !clash {
			keptSpecs = append(keptSpecs, specs[i])
			keptOwned = append(keptOwned, owned[i])
		}
	}
	return append(keptSpecs, unusable...), append(keptOwned, unusableOwned...)
}

// baseHostTLSConfig returns a per-host TLS config with the shared cert resolver,
// AEAD cipher suites, h2 ALPN, and the given minimum version: a complete drop-in
// for the handshake via GetConfigForClient that callers then specialise.
func baseHostTLSConfig(minVersion uint16, certs *certResolver) *tls.Config {
	return &tls.Config{
		MinVersion:     minVersion,
		CipherSuites:   secureCipherSuites, // ignored for 1.3 (suites are fixed), kept for consistency
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: certs.GetCertificate,
	}
}

// hostTLSConfig returns a per-host TLS config pinning a minimum version that
// differs from the fleet floor, or nil when the host is content with it (the
// listener default already applies, so there is nothing to swap in per SNI).
func hostTLSConfig(minTLSVersion string, fleet uint16, certs *certResolver) *tls.Config {
	eff := effectiveTLSFloor(minTLSVersion, fleet)
	if eff == fleet {
		return nil
	}
	return baseHostTLSConfig(eff, certs)
}

// clientAuthType maps a ClientAuth mode to the tls.ClientAuthType. An empty mode
// defaults to require, the fail-closed choice for a host that opted into mTLS.
func clientAuthType(mode string) tls.ClientAuthType {
	if mode == "optional" {
		return tls.VerifyClientCertIfGiven
	}
	return tls.RequireAndVerifyClientCert
}

// hostSNIConfig composes a host's per-SNI TLS config from its version pin and
// optional mTLS client-auth. It returns nil when the host needs neither (the
// listener default applies). A clientAuth referencing a CA that did not compile
// into a pool is a hard error, so the host fails closed rather than serving
// without the client-certificate check.
func hostSNIConfig(t model.TLSSettings, fleet uint16, clientCAs map[string]*clientCAAnchor, certs *certResolver) (*tls.Config, error) {
	c := hostTLSConfig(t.MinTLSVersion, fleet, certs)
	if t.ClientAuth == nil {
		return c, nil // version pin only (may be nil)
	}
	if c == nil {
		c = baseHostTLSConfig(fleet, certs)
	}
	anchor := clientCAs[t.ClientAuth.CARef]
	if anchor == nil || anchor.pool == nil {
		return nil, fmt.Errorf("clientAuth references client CA %q with no usable certificates", t.ClientAuth.CARef)
	}
	c.ClientCAs = anchor.pool
	c.ClientAuth = clientAuthType(t.ClientAuth.Mode)
	if anchor.crlConfigured {
		// Revocation is the one check stdlib chain verification does not make, so
		// it hangs off VerifyPeerCertificate - which runs after the chain builds,
		// on the handshake, for every host referencing this CA.
		c.VerifyPeerCertificate = anchor.verifyPeer
		// ... except on a resumed session, where the stdlib skips chain
		// verification and VerifyPeerCertificate alike. VerifyConnection runs
		// on every connection, so revocation is re-checked there too.
		c.VerifyConnection = anchor.verifyResumed
	}
	return c, nil
}

// tlsConfigForSNI returns the TLS config for the SNI server name: the host's own
// when it differs from the fleet floor, else the fleet default (nil to use the
// listener's own config). Wired to tls.Config.GetConfigForClient so a host can
// pin a minimum TLS version either side of the fleet floor.
func (rt *router) tlsConfigForSNI(serverName string) *tls.Config {
	if c, ok := rt.tlsConfigs[hostKey(serverName)]; ok {
		return c
	}
	// nil unless settings.tls raised the fleet floor above the listener's own,
	// in which case every other name (including an unknown or absent SNI) gets
	// the fleet config so the switch really is fleet-wide.
	return rt.defaultTLS
}

// securityHeadersFor returns the response-header set to inject for a request
// keyed by host: a proxy host's own merged set, else the settings-level default
// (used for redirect/parked hosts and the no-such-host / misdirected responses).
func (rt *router) securityHeadersFor(name string) *scopedHeaders {
	if hh, ok := rt.hosts[name]; ok {
		return hh.securityHeaders
	}
	return rt.securityHeaders
}

// lookup returns the proxy-host handler for the request's Host (port stripped),
// if any. Redirect and parked hosts are dispatched separately in serveHTTP(S).
func (rt *router) lookup(hostHeader string) (*hostHandler, bool) {
	hh, ok := rt.hosts[hostKey(hostHeader)]
	return hh, ok
}

// cleanPath returns the canonical, dot-segment-free form of an HTTP request
// path, mirroring net/http's own cleanPath: a leading slash is ensured and a
// trailing slash is preserved (it is semantically distinct for prefix matching
// and some upstreams). path.Clean cannot escape the root, so "/x/../../etc"
// collapses to "/etc", never above "/".
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	np := path.Clean(p)
	if p[len(p)-1] == '/' && np != "/" {
		np += "/"
	}
	return np
}

// normalizeRequestPath rewrites r.URL to the cleaned path so location/guard
// matching, access control, and the upstream all agree on one canonical path -
// a request cannot present "/x/../admin" (or an encoded "%2e%2e") to dodge a
// location's auth and then reach the upstream's "/admin". RawPath is cleared so
// the cleaned, decoded Path is what gets forwarded.
//
// It returns false (caller replies 400) when the path contains a backslash or a
// ';' matrix parameter. path.Clean treats neither as path structure, so a
// request like "/admin;x" or "/admin\..\x" survives normalization unchanged and
// fails to match a path-scoped location's auth or a guard trigger keyed on
// "/admin" - yet some upstreams re-collapse it onto the protected path (IIS
// treats '\' as a separator; Servlet containers strip ';jsessionid'). Rejecting
// these keeps gpm's matched path and the forwarded path byte-identical, so no
// such matcher/backend divergence exists.
func normalizeRequestPath(r *http.Request) bool {
	p := cleanPath(r.URL.Path)
	if strings.ContainsAny(p, `\;`) {
		return false
	}
	r.URL.Path = p
	r.URL.RawPath = ""
	return true
}

// stripUntrustedIdentity removes identity headers from a request unless its peer
// is a proxy this host trusts, so a direct client can never forge an identity to
// a backend. The baseline denylist is stripped for every host (even one with no
// IdP); a host's own provider headers are stripped on top.
func (hh *hostHandler) stripUntrustedIdentity(r *http.Request) {
	ip := peerIP(r)
	// URL and method overrides are dropped from every peer; the client-address
	// headers (True-Client-IP, CF-Connecting-IP, Forwarded, ...) ride the
	// client-IP trust tier: a proxy whose X-Forwarded-For this host believes
	// (settings/host trustedProxies) may carry them to the backend, as a CDN
	// or load balancer does, any other peer may not.
	for _, name := range baselineOverrideHeaders {
		r.Header.Del(name)
	}
	addressTrusted := ip != nil && ipInNets(ip, hh.trustedProxies)
	if !addressTrusted {
		for _, name := range clientAddressHeaders {
			r.Header.Del(name)
		}
	}
	identityTrusted := ip != nil && ipInNets(ip, hh.trustedNets)
	stripUnderscoreSpellings(r.Header, hh.identityHeaders, addressTrusted, identityTrusted)
	if identityTrusted {
		return // a proxy this host trusts may assert identity headers
	}
	stripIdentityHeaders(r.Header, hh.identityHeaders)
}

// clientAuthSatisfied reports whether a request may reach an mTLS-protected host.
// It requires (a) the handshake used this host's own per-SNI tls.Config - i.e. the
// negotiated SNI resolves to the same config pointer, so SNI==Host and the host's
// client-cert requirement (and any pinned min-TLS version) actually applied - and
// (b) for require mode, a client certificate verified during the handshake. An
// empty or foreign SNI resolves to a different (or nil) config and fails (a), which
// is also what closes the min-TLS-version-by-SNI dodge for any mTLS host.
func (rt *router) clientAuthSatisfied(req *clientAuthReq, r *http.Request) bool {
	if r.TLS == nil {
		return false
	}
	if rt.tlsConfigForSNI(r.TLS.ServerName) != req.cfg {
		return false
	}
	if req.requireChain && len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	// A chain verified before a reload changed the host's client CA must still
	// end in the CURRENT anchor.
	if len(r.TLS.VerifiedChains) > 0 && !req.anchor.anchorsConn(r.Context(), r.TLS.VerifiedChains) {
		return false
	}
	// A certificate revoked after the handshake is refused on the next request
	// of a long-lived connection, not only at the next handshake.
	if req.anchor != nil && len(r.TLS.VerifiedChains) > 0 && req.anchor.chainRevoked(r.TLS.VerifiedChains) {
		return false
	}
	return true
}

// serveHTTPS dispatches a TLS-terminated request to its host by Host header:
// proxy hosts run the middleware chain; redirect and parked hosts serve directly.
func (rt *router) serveHTTPS(w http.ResponseWriter, r *http.Request) {
	if !validHostHeader(r.Host) {
		http.Error(w, "bad request host", http.StatusBadRequest)
		return
	}
	if !originFormTarget(r) {
		http.Error(w, "bad request target", http.StatusBadRequest)
		return
	}
	name := hostKey(r.Host)
	// Configured security headers are injected set-if-absent at this dispatch
	// layer - the same response layer HSTS rides - so they reach every response
	// gpm generates below (the mTLS 421, the 400 bad path, the 404 no-such-host,
	// every auth-gate denial and sign-in redirect in the chain, redirect/parked
	// hosts) regardless of the auth outcome, while a proxied upstream response
	// keeps its own headers untouched.
	w = withSecurityHeaders(w, rt.securityHeadersFor(name))
	// mTLS is enforced per REQUEST here, not only by the SNI-selected tls.Config:
	// reject any request whose Host targets an mTLS host unless the handshake used
	// that host's own config (SNI==Host) and, for require mode, actually verified a
	// client certificate. Hosts without mTLS take no new rejection path.
	if req := rt.clientAuth[name]; req != nil && !rt.clientAuthSatisfied(req, r) {
		// Close the connection with the 421 (HTTP/1.1 closes; the HTTP/2 server
		// turns this header into a GOAWAY). The client's next request then opens a
		// fresh handshake under this host's own SNI config, where the certificate
		// is actually asked for. Without it a connection negotiated before the host
		// turned mTLS on, or coalesced from a non-mTLS host under the same cert,
		// keeps answering 421 for as long as the client keeps it busy.
		w.Header().Set("Connection", "close")
		http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		return
	}
	// A host's minimum TLS version is applied by SNI at the handshake. A request
	// whose Host names a host with a higher floor than this connection negotiated
	// gets the same 421 + close, so the client re-handshakes under that name.
	if c := rt.tlsConfigForSNI(name); c != nil && r.TLS != nil && r.TLS.Version < c.MinVersion {
		w.Header().Set("Connection", "close")
		http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		return
	}
	if hh, ok := rt.hosts[name]; ok {
		r = withRedaction(r, hh.redact)
		// Maintenance short-circuits the whole chain: no path normalization, no
		// auth work, no upstream dial - the host is deliberately out of service,
		// so gpm answers for it. It sits INSIDE the mTLS gate above, so a host
		// that requires a client certificate still refuses an uncertified request
		// with a 421 rather than disclosing a maintenance window to it.
		if maintenanceActive(hh.maintenance, hh.maintenanceExempt || isMaintenanceExempt(name)) {
			serveMaintenance(w, r, hh.errorPages, hh.host)
			return
		}
		if !normalizeRequestPath(r) {
			http.Error(w, "bad request path", http.StatusBadRequest)
			return
		}
		// Derive the client IP ONCE, from this host's trusted-proxy set, and stash
		// it for the whole request: the chain's access list, geo, rate limit,
		// guards, allowFrom exemptions, the upstream X-Forwarded-For/X-Real-IP
		// rewrite and the access log all read this one value rather than each
		// re-interpreting the header (see clientip.go).
		r = withClientIP(r, deriveClientIP(r, hh.trustedProxies))
		hh.stripUntrustedIdentity(r)
		if hh.certID != nil {
			hh.certID.apply(r)
		}
		// HSTS (HTTPS-only) and X-Robots-Tag ride the dispatch writer, emitted at
		// the FINAL WriteHeader, so an upstream 1xx interim response's header-map
		// clear (httputil.ReverseProxy's Got1xxResponse) cannot drop them.
		w = withHostResponseHeaders(w, hh.hsts, hh.robots)
		// Stash the dispatch writer so a proxied upstream response (detected in the
		// reverse proxy's ModifyResponse) can select the proxied header subset; a
		// gpm-generated response below never marks it and keeps the generated subset.
		r = requestWithSecurityWriter(r, w)
		handler, _ := hh.route(r.URL.Path)
		rt.serveRoute(handler, w, r, name, hh)
		return
	}
	if rh, ok := rt.redirects[name]; ok {
		rh.serve(w, r)
		return
	}
	if ph, ok := rt.parked[name]; ok {
		ph.serve(w, r)
		return
	}
	http.Error(w, "no such host", http.StatusNotFound)
}

// serveRoute runs a proxy host's route handler; an upgrade request is served
// so that the tunnel it may open is tracked (see serveTracked).
func (rt *router) serveRoute(handler http.Handler, w http.ResponseWriter, r *http.Request, name string, hh *hostHandler) {
	if rt.live != nil && isUpgradeRequest(r) {
		serveTracked(handler, w, r, rt.live, name, hh.chainKey)
		return
	}
	handler.ServeHTTP(w, r)
}

// originFormTarget reports false for a request target not in origin form
// (URL.Opaque set), which is refused before routing: routing and every
// path-scoped tier read URL.Path, which is empty for it. Asterisk-form
// ("OPTIONS *") and absolute-form targets leave URL.Opaque empty.
func originFormTarget(r *http.Request) bool {
	return r.URL.Opaque == ""
}

// validHostHeader accepts a Host header the router can route and forward
// safely: a non-empty name, optionally with a numeric port in range. The
// router routes on the name alone (hostKey), so without this a port part of
// any shape would reach the upstream verbatim in the Host it forwards
// (applyHostHeader keeps the client's Host by default).
func validHostHeader(h string) bool {
	if h == "" {
		return false
	}
	// Visible ASCII only. hostKey trims whitespace, so a name with a tab or
	// other control byte would route as the trimmed name while the upstream
	// is sent the raw value (which the outbound transport replaces with an
	// empty Host). Internationalized names arrive as punycode.
	for i := 0; i < len(h); i++ {
		if c := h[i]; c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	host, port := h, ""
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return false
		}
		if ip, err := netip.ParseAddr(h[1:end]); err != nil || !ip.Is6() {
			return false // only an IPv6 literal (zone allowed) goes in brackets
		}
		host = h[:end+1]
		rest := h[end+1:]
		if rest != "" {
			if rest[0] != ':' || len(rest) == 1 {
				return false
			}
			port = rest[1:]
		}
	} else if i := strings.IndexByte(h, ':'); i >= 0 {
		host, port = h[:i], h[i+1:]
		if port == "" || strings.Contains(port, ":") {
			return false // "host:" and "host:1:2" are not a host and a port
		}
	}
	if host == "" || strings.ContainsAny(host, " /\\?#@") {
		return false
	}
	if port == "" {
		return true
	}
	if len(port) > 5 || (len(port) > 1 && port[0] == '0') {
		return false
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

// serveHTTP handles plaintext requests: force-SSL hosts (of any type) are
// redirected to https, others are served in the clear.
func (rt *router) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !validHostHeader(r.Host) {
		http.Error(w, "bad request host", http.StatusBadRequest)
		return
	}
	if !originFormTarget(r) {
		http.Error(w, "bad request target", http.StatusBadRequest)
		return
	}
	name := hostKey(r.Host)
	// Same set-if-absent injection as serveHTTPS (HSTS aside, which is HTTPS-only):
	// gpm-generated plaintext responses (a non-forceSSL host's denial, a 400/404)
	// carry the configured headers too.
	w = withSecurityHeaders(w, rt.securityHeadersFor(name))
	// An mTLS-required host must never be served in the clear: redirect to HTTPS so
	// the client re-arrives on the TLS listener, where serveHTTPS enforces the
	// per-request client-cert gate. Config validation forces forceSSL:true for any
	// mTLS host, so this only fires for a config that bypassed validation (e.g.
	// hand-edited or imported) - defense in depth that fails closed regardless.
	if rt.clientAuth[name] != nil {
		redirectToHTTPS(w, r)
		return
	}
	if hh, ok := rt.hosts[name]; ok {
		r = withRedaction(r, hh.redact)
		if !normalizeRequestPath(r) {
			http.Error(w, "bad request path", http.StatusBadRequest)
			return
		}
		if hh.forceSSL {
			redirectToHTTPS(w, r)
			return
		}
		// Same short-circuit as serveHTTPS, placed after the force-SSL redirect so
		// an HTTPS-only host still bounces the client to TLS and serves the
		// maintenance page there. ACME HTTP-01 is answered before host routing
		// (see dispatchHTTP), so certificates still renew during a window.
		if maintenanceActive(hh.maintenance, hh.maintenanceExempt || isMaintenanceExempt(name)) {
			serveMaintenance(w, r, hh.errorPages, hh.host)
			return
		}
		r = withClientIP(r, deriveClientIP(r, hh.trustedProxies)) // see serveHTTPS
		hh.stripUntrustedIdentity(r)
		// X-Robots-Tag rides the dispatch writer for the same 1xx-survival reason
		// as HSTS on the HTTPS path; HSTS itself is never emitted over plain HTTP.
		w = withHostResponseHeaders(w, "", hh.robots)
		r = requestWithSecurityWriter(r, w) // see serveHTTPS
		handler, _ := hh.route(r.URL.Path)
		rt.serveRoute(handler, w, r, name, hh)
		return
	}
	if rh, ok := rt.redirects[name]; ok {
		if rh.forceSSL {
			redirectToHTTPS(w, r)
			return
		}
		rh.serve(w, r)
		return
	}
	if ph, ok := rt.parked[name]; ok {
		if ph.forceSSL {
			redirectToHTTPS(w, r)
			return
		}
		ph.serve(w, r)
		return
	}
	http.Error(w, "no such host", http.StatusNotFound)
}

// redirectToHTTPS sends a plaintext request to the canonical https URL on the
// same host (port stripped), preserving path and query.
func redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	u := *r.URL
	u.Scheme = "https"
	u.Host = hostKey(r.Host)
	http.Redirect(w, r, u.String(), http.StatusPermanentRedirect)
}

// certIdentity is a host's compiled client-certificate identity passthrough:
// which attributes of the VERIFIED peer certificate are forwarded upstream and
// under which header names.
type certIdentity struct {
	subject     string // canonicalized header name for the certificate subject
	san         bool
	serial      bool
	fingerprint bool
}

// compileCertIdentity returns the passthrough for a host's TLS settings, or nil
// when the host did not opt in (no clientAuth, or no identityHeaders block).
func compileCertIdentity(t model.TLSSettings) *certIdentity {
	if t.ClientAuth == nil || t.ClientAuth.IdentityHeaders == nil {
		return nil
	}
	ih := t.ClientAuth.IdentityHeaders
	name := ih.SubjectHeader
	if name == "" {
		name = model.DefaultClientCertSubjectHeader
	}
	return &certIdentity{
		subject:     textproto.CanonicalMIMEHeaderKey(name),
		san:         ih.SAN,
		serial:      ih.Serial,
		fingerprint: ih.Fingerprint,
	}
}

// apply sets the passthrough headers from the client certificate the handshake
// VERIFIED. It is a no-op without a verified chain - in optional mode a certless
// (or unverified) request must not reach the upstream carrying an identity - and
// it always runs AFTER stripUntrustedIdentity, so gpm is the only asserter.
func (ci *certIdentity) apply(r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return
	}
	c := r.TLS.PeerCertificates[0]
	r.Header.Set(ci.subject, headerSafe(c.Subject.String()))
	if ci.san {
		r.Header.Set(model.ClientCertSANHeader, headerSafe(strings.Join(certSANs(c), ",")))
	}
	if ci.serial {
		r.Header.Set(model.ClientCertSerialHeader, serialKey(c.SerialNumber))
	}
	if ci.fingerprint {
		sum := sha256.Sum256(c.Raw)
		r.Header.Set(model.ClientCertFingerprintHeader, hex.EncodeToString(sum[:]))
	}
}

// certSANs flattens a certificate's subject alternative names into one ordered
// list (DNS, email, IP, URI) for the X-Client-Cert-SAN header.
func certSANs(c *x509.Certificate) []string {
	var out []string
	out = append(out, c.DNSNames...)
	out = append(out, c.EmailAddresses...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

// headerSafe strips anything outside printable US-ASCII from a value taken from
// a certificate, so an attacker-chosen subject (which a CA operator may allow to
// contain arbitrary UTF-8) cannot inject CR/LF or control bytes into the
// upstream request.
func headerSafe(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if c := v[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}
