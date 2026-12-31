package model

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Validate checks every object individually and then verifies referential
// integrity across the whole config: no host may reference a certificate,
// middleware, access list, identity provider or DNS provider that does not
// exist. This turns the old "dangling reference / textual collision" runtime
// failure into a load-time error that blocks the commit.
func (c Config) Validate() error {
	var errs []error

	certs := map[string]bool{}
	clientCAs := map[string]bool{}
	disabledClientCAs := map[string]bool{}
	mws := map[string]bool{}
	als := map[string]bool{}
	idps := map[string]bool{}
	dns := map[string]bool{}
	ugs := map[string]bool{}
	disabledUGs := map[string]bool{}

	// First pass: per-object validation + duplicate-name detection + name sets.
	register := func(kind, name string, seen map[string]bool) {
		if name == "" {
			return
		}
		if seen[name] {
			errs = append(errs, fmt.Errorf("name: duplicate %s name %q", kind, name))
		}
		seen[name] = true
	}

	for _, o := range c.Certificates {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("certificate", o.Name, certs)
	}
	for _, o := range c.ClientCAs {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("clientCA", o.Name, clientCAs)
		if o.Disabled {
			disabledClientCAs[o.Name] = true
		}
	}
	for _, o := range c.DNSProviders {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("dnsProvider", o.Name, dns)
	}
	for _, o := range c.Middlewares {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("middleware", o.Name, mws)
	}
	for _, o := range c.AccessLists {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("accessList", o.Name, als)
	}
	// idpTypes carries each provider's type as well as its existence: an auth
	// middleware that leaves mode unset inherits it from the provider, so a
	// mode-dependent rule can only be checked once every provider is known.
	idpTypes := map[string]string{}
	for _, o := range c.IdentityProviders {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("identityProvider", o.Name, idps)
		idpTypes[o.Name] = o.Type
	}
	for _, o := range c.UpstreamGroups {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("upstreamGroup", o.Name, ugs)
		if o.Disabled {
			disabledUGs[o.Name] = true
		}
	}
	tokens := map[string]bool{}
	for _, o := range c.APITokens {
		if err := o.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("apiToken", o.Name, tokens)
	}

	for _, o := range c.Middlewares {
		if o.Type == MWTypePathBlock && o.PathBlock != nil {
			for _, a := range o.PathBlock.AccessListRefs() {
				checkRef(&errs, "middleware", o.Name, "pathBlock.allowFrom", "accessList", a, als)
			}
		}
		if o.Type != MWTypeRateLimit || o.RateLimit == nil {
			continue
		}
		for _, a := range o.RateLimit.AccessListRefs() {
			checkRef(&errs, "middleware", o.Name, "rateLimit.allowFrom", "accessList", a, als)
		}
	}
	basicAuthLists := basicAuthListNames(c.AccessLists)
	anyRefused := anyModeRefusals(c.AccessLists)
	seenHost := map[string]bool{}
	for _, h := range c.ProxyHosts {
		if err := h.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("host", h.Name, seenHost)
		checkRef(&errs, "proxy host", h.Name, "tls.certificateRef", "certificate", h.TLS.CertificateRef, certs)
		checkClientAuthRef(&errs, "proxy host", h.Name, h.TLS, clientCAs, disabledClientCAs)
		// A disabled group is excluded from the compiled health state, so an enabled
		// host referencing it would fail the whole router build; reject at validation
		// like a disabled clientCA.
		// field is the dotted path of the reference ("upstreamGroupRef", or
		// `locations: location "/x": upstreamGroupRef` inside a location).
		checkGroupRef := func(field, ref string) {
			checkRef(&errs, "proxy host", h.Name, field, "upstreamGroup", ref, ugs)
			if !h.Disabled && ref != "" && ugs[ref] && disabledUGs[ref] {
				errs = append(errs, refError("proxy host", h.Name, field, ref, "upstreamGroup %q is disabled (enable the group or use a single upstream)", ref))
			}
		}
		checkGroupRef("upstreamGroupRef", h.UpstreamGroupRef)
		for _, m := range h.Middlewares {
			checkRef(&errs, "proxy host", h.Name, "middlewares", "middleware", m, mws)
		}
		for _, a := range h.AccessLists {
			checkRef(&errs, "proxy host", h.Name, "accessLists", "accessList", a, als)
		}
		checkAnyModeMembers(&errs, "proxy host", h.Name, "", h.AccessListsMode, h.AccessLists, anyRefused)
		checkInlineAuth(&errs, "proxy host", h.Name, "", h.Auth, idps, idpTypes)
		if h.RateLimit != nil {
			for _, a := range h.RateLimit.AccessListRefs() {
				checkRef(&errs, "proxy host", h.Name, "rateLimit.allowFrom", "accessList", a, als)
			}
		}
		for _, l := range h.Locations {
			loc := fmt.Sprintf("locations: location %q: ", l.Path)
			if l.RateLimit != nil {
				for _, a := range l.RateLimit.AccessListRefs() {
					checkRef(&errs, "proxy host", h.Name, loc+"rateLimit.allowFrom", "accessList", a, als)
				}
			}
			checkGroupRef(loc+"upstreamGroupRef", l.UpstreamGroupRef)
			for _, m := range l.Middlewares {
				checkRef(&errs, "proxy host", h.Name, loc+"middlewares", "middleware", m, mws)
			}
			for _, a := range l.AccessLists {
				checkRef(&errs, "proxy host", h.Name, loc+"accessLists", "accessList", a, als)
			}
			checkAnyModeMembers(&errs, "proxy host", h.Name, loc, l.AccessListsMode, l.AccessLists, anyRefused)
			checkInlineAuth(&errs, "proxy host", h.Name, loc, l.Auth, idps, idpTypes)
		}
	}
	for _, h := range c.RedirectHosts {
		if err := h.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("host", h.Name, seenHost)
		checkRef(&errs, "redirect host", h.Name, "tls.certificateRef", "certificate", h.TLS.CertificateRef, certs)
		checkClientAuthRef(&errs, "redirect host", h.Name, h.TLS, clientCAs, disabledClientCAs)
	}
	for _, h := range c.ParkedHosts {
		if err := h.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("host", h.Name, seenHost)
		checkRef(&errs, "parked host", h.Name, "tls.certificateRef", "certificate", h.TLS.CertificateRef, certs)
		checkClientAuthRef(&errs, "parked host", h.Name, h.TLS, clientCAs, disabledClientCAs)
	}
	// Stream hosts: per-object validation, then the two cross-object rules that
	// need the whole config - what an access list actually contains, and who else
	// is already on the listen port.
	requestScopedLists := map[string]bool{}
	for _, a := range c.AccessLists {
		if a.HasRequestScopedRules() {
			requestScopedLists[a.Name] = true
		}
	}
	type portClaim struct {
		host string
		sni  []string
	}
	tcpPorts := map[int][]portClaim{}
	udpPorts := map[int]string{}
	for _, h := range c.StreamHosts {
		if err := h.Validate(); err != nil {
			errs = append(errs, err)
		}
		register("host", h.Name, seenHost)
		if h.TLS != nil {
			checkRef(&errs, "stream host", h.Name, "tls.certificateRef", "certificate", h.TLS.CertificateRef, certs)
		}
		for _, a := range h.AccessLists {
			checkRef(&errs, "stream host", h.Name, "accessLists", "accessList", a, als)
			// Basic auth is an HTTP challenge/response; a raw TCP/UDP stream has no
			// way to issue one. Reject the reference rather than silently evaluating
			// only half the list an operator believed was gating the port.
			if basicAuthLists[a] {
				errs = append(errs, fmt.Errorf("stream host %q: accessLists: %q has basicAuth users, which do not apply at L4 (basic auth is an HTTP challenge; use a list with only ip rules and/or geo, or attach this list to a proxy host)", h.Name, a))
			}
			// Same reasoning one step further: a path-scoped rule needs a request
			// path and a source-backed rule needs the fetched ledger the HTTP data
			// plane resolves. A raw stream has neither, so the reference is
			// rejected rather than evaluated as half the gate the operator wrote.
			if requestScopedLists[a] {
				errs = append(errs, fmt.Errorf("stream host %q: accessLists: %q has path rules, which do not apply at L4 (path-scoped and source-backed rules need an HTTP request; use a list with only literal cidr rules and/or geo, or attach this list to a proxy host)", h.Name, a))
			}
		}
		if h.Disabled {
			continue
		}
		if h.Protocol == "tcp" || h.Protocol == "both" {
			tcpPorts[h.ListenPort] = append(tcpPorts[h.ListenPort], portClaim{host: h.Name, sni: h.SNINames()})
		}
		if h.Protocol == "udp" || h.Protocol == "both" {
			if other, dup := udpPorts[h.ListenPort]; dup {
				errs = append(errs, fmt.Errorf("stream host %q: listenPort: udp %d is also used by stream host %q (a udp port carries no SNI and cannot be shared; pick another port)", h.Name, h.ListenPort, other))
			} else {
				udpPorts[h.ListenPort] = h.Name
			}
		}
	}
	// A TCP listen port may be shared ONLY when every host on it routes by SNI -
	// that is the sole thing that tells two connections apart. Without it the
	// forwarder would have to pick one backend arbitrarily (previously: whichever
	// host compiled last), which is exactly the order-dependent routing the
	// duplicate-domain check above exists to prevent.
	for port, claims := range tcpPorts {
		if len(claims) < 2 {
			continue
		}
		names := map[string]string{}
		for _, cl := range claims {
			if len(cl.sni) == 0 {
				otherHost := claims[0].host
				if otherHost == cl.host {
					otherHost = claims[1].host
				}
				errs = append(errs, fmt.Errorf("stream host %q: listenPort: tcp %d is also used by stream host %q; set tls.sniMatch on both or pick another port", cl.host, port, otherHost))
				continue
			}
			for _, n := range cl.sni {
				if other, dup := names[n]; dup {
					errs = append(errs, fmt.Errorf("stream host %q: tls.sniMatch: %q is already claimed on tcp port %d by stream host %q", cl.host, n, port, other))
					continue
				}
				names[n] = cl.host
			}
		}
	}

	// Reject two ENABLED hosts claiming the same domain. The router keys its
	// host/redirect/dead maps by domain, so a duplicate is resolved by whichever
	// object happens to be compiled last (i.e. by YAML filename order), not by
	// intent - and an automated writer such as Ingress discovery could therefore
	// shadow an operator-authored host simply by sorting after it. Making a
	// duplicate a load-time error means no source of writes can produce one.
	//
	// The check is scoped to ENABLED hosts on purpose: a disabled host is excluded
	// from the compiled data plane entirely, so staging a replacement host beside
	// the live one (disable old, enable new, or vice versa) stays legal.
	type domainClaim struct{ kind, name string }
	hostDomains := map[string]domainClaim{}
	claimDomains := func(kind, name string, disabled bool, domains []string) {
		if disabled {
			return
		}
		for _, d := range domains {
			key := strings.ToLower(strings.TrimSpace(d))
			if key == "" {
				continue
			}
			if other, dup := hostDomains[key]; dup {
				errs = append(errs, fmt.Errorf("%s %q: domains: %s is already claimed by %s %q (an enabled domain may be served by exactly one host; disable one of them)", kind, name, key, other.kind, other.name))
				continue
			}
			hostDomains[key] = domainClaim{kind, name}
		}
	}
	for _, h := range c.ProxyHosts {
		claimDomains("proxy host", h.Name, h.Disabled, h.Domains)
	}
	for _, h := range c.RedirectHosts {
		claimDomains("redirect host", h.Name, h.Disabled, h.Domains)
	}
	for _, h := range c.ParkedHosts {
		claimDomains("parked host", h.Name, h.Disabled, h.Domains)
	}

	// Certificate -> DNS provider references.
	for _, ct := range c.Certificates {
		if ct.ACME != nil {
			checkRef(&errs, "certificate", ct.Name, "acme.dnsProvider", "dnsProvider", ct.ACME.DNSProvider, dns)
		}
	}
	// Reject two enabled certificates claiming the same domain: SNI selection
	// would otherwise be order-dependent and could silently serve the wrong cert.
	certDomains := map[string]string{}
	for _, ct := range c.Certificates {
		if ct.Disabled {
			continue
		}
		for _, d := range ct.Domains {
			key := strings.ToLower(strings.TrimSpace(d))
			if key == "" {
				continue
			}
			if other, dup := certDomains[key]; dup {
				errs = append(errs, fmt.Errorf("certificate %q: domains: %s is already claimed by certificate %q", ct.Name, key, other))
				continue
			}
			certDomains[key] = ct.Name
		}
	}
	// Auth middleware -> identity provider references.
	for _, m := range c.Middlewares {
		if m.Auth != nil {
			checkRef(&errs, "middleware", m.Name, "auth.identityProvider", "identityProvider", m.Auth.IdentityProvider, idps)
			checkAuthAllowFromMode(&errs, "middleware", m.Name, "", *m.Auth, idpTypes)
		}
	}

	return errors.Join(errs...)
}

// checkClientCertMode warns about a client-cert auth gate (inline or by
// middleware, on the host or a location) on a proxy host that has no
// tls.clientAuth of its own. Such a gate would only ever see a certificate the
// handshake verified under ANOTHER host's SNI configuration (a connection
// coalesced from an mTLS host under a shared certificate), and would accept
// a chain this host never asked for (issue #50). The gate itself refuses a
// certificate verified under another host's SNI, so on such a host it can
// admit nothing but its allowFrom exemptions; this is a warning rather than a
// validation error so a config written before the rule still loads.
func checkClientCertMode(out *[]string, h ProxyHost, clientCertMWs map[string]bool) {
	if h.TLS.ClientAuth != nil {
		return
	}
	fail := func(where string) {
		*out = append(*out, fmt.Sprintf("proxy host %q: %s uses auth mode client-cert, which needs this host's own tls.clientAuth (the certificate must be verified under this host's SNI configuration); the gate admits only its allowFrom exemptions until it is set", h.Name, where))
	}
	if h.Auth != nil && h.Auth.Mode == AuthModeClientCert {
		fail("auth")
	}
	for _, m := range h.Middlewares {
		if clientCertMWs[m] {
			fail(fmt.Sprintf("middleware %q", m))
		}
	}
	for _, l := range h.Locations {
		loc := fmt.Sprintf("location %q", l.Path)
		if l.Auth != nil && l.Auth.Mode == AuthModeClientCert {
			fail(loc + ": auth")
		}
		for _, m := range l.Middlewares {
			if clientCertMWs[m] {
				fail(fmt.Sprintf("%s: middleware %q", loc, m))
			}
		}
	}
}

// checkClientAuthRef verifies a host's mTLS trust anchor resolves to a known,
// ENABLED ClientCA. A missing CA fails closed (refusing every client); a disabled
// CA is worse - it is excluded from the compiled CA pools, yielding a nil pool and
// a hard TLS-config error that fails the entire router reload. Catching both at
// validation turns that opaque operational trap into a clear load-time rejection.
func checkClientAuthRef(errs *[]error, ownerKind, ownerName string, tlsSettings TLSSettings, set, disabled map[string]bool) {
	if tlsSettings.ClientAuth == nil {
		return
	}
	ref := tlsSettings.ClientAuth.CARef
	checkRef(errs, ownerKind, ownerName, "tls.clientAuth.caRef", "clientCA", ref, set)
	if ref != "" && set[ref] && disabled[ref] {
		*errs = append(*errs, refError(ownerKind, ownerName, "tls.clientAuth.caRef", ref, "clientCA %q is disabled (a disabled trust anchor would fail the TLS reload; enable it or remove the mTLS requirement)", ref))
	}
}

// RefError is a reference that does not resolve to a usable object. Field (the
// dotted path of the reference) and Object (the name it holds) identify it: two
// errors with the same pair are the same broken reference, whatever the text
// says about why it is broken.
type RefError struct {
	Field  string
	Object string
	text   string
}

func (e *RefError) Error() string { return e.text }

// refError builds a RefError whose text leads with refPrefix.
func refError(ownerKind, ownerName, field, object, format string, args ...any) *RefError {
	path := field
	if ownerKind == "" {
		path = ownerName + "." + field
	}
	return &RefError{Field: path, Object: object, text: refPrefix(ownerKind, ownerName, field) + fmt.Sprintf(format, args...)}
}

// refPrefix is the leading text of a reference error: the object ("proxy host
// \"app\": ") followed by the dotted path of the field, so the admin UI can jump
// to it. An empty ownerKind means ownerName is already a path prefix (the
// discovery template blocks inside Settings, which have no name of their own).
func refPrefix(ownerKind, ownerName, field string) string {
	if ownerKind == "" {
		return ownerName + "." + field + ": "
	}
	return fmt.Sprintf("%s %q: %s: ", ownerKind, ownerName, field)
}

// basicAuthListNames returns the access lists that still carry the deprecated
// basicAuth users.
func basicAuthListNames(lists []AccessList) map[string]bool {
	out := map[string]bool{}
	for _, a := range lists {
		if len(a.BasicAuth) > 0 {
			out[a.Name] = true
		}
	}
	return out
}

// anyModeRefusals maps every access list that may not be a member of an
// accessListsMode: any group to the reason. any composes allow-lists only: a
// member may grant only what its allow rules (or geo.countryAllow) name, so a
// blocklist-style list (defaultAction: allow, or a geo.countryDeny deny-list)
// cannot turn into a grant for everyone it does not block. A list with the
// deprecated basicAuth users answers with a 401 challenge, not an IP verdict,
// and OR-ing a credential prompt with other lists has no reading that is both
// useful and never wider than the operator meant.
func anyModeRefusals(lists []AccessList) map[string]string {
	out := map[string]string{}
	for _, a := range lists {
		switch {
		case len(a.BasicAuth) > 0:
			out[a.Name] = "has basicAuth users, which cannot be combined under accessListsMode: any (migrate the list's basic auth to an auth middleware with mode: basic, or use accessListsMode: all)"
		case a.DefaultAction == ActionAllow:
			out[a.Name] = "has defaultAction: allow, which under accessListsMode: any would admit every client its rules do not deny (any composes allow-lists only: set defaultAction: deny, or use accessListsMode: all)"
		case a.Geo != nil && len(a.Geo.CountryDeny) > 0:
			out[a.Name] = "has geo.countryDeny, which under accessListsMode: any would admit every address outside those countries, including every address the GeoIP database cannot place (any composes allow-lists only: use geo.countryAllow, or accessListsMode: all)"
		}
	}
	return out
}

// checkAnyModeMembers refuses, in an accessListsMode: any group, every list
// anyModeRefusals names. prefix is the location prefix ("" for the host
// level).
func checkAnyModeMembers(errs *[]error, ownerKind, ownerName, prefix, mode string, names []string, refused map[string]string) {
	if mode != AccessListsModeAny {
		return
	}
	for _, a := range names {
		if why, ok := refused[a]; ok {
			*errs = append(*errs, refError(ownerKind, ownerName, prefix+"accessLists", a, "%q %s", a, why))
		}
	}
}

func checkRef(errs *[]error, ownerKind, ownerName, field, refKind, ref string, set map[string]bool) {
	if ref == "" {
		return
	}
	if !set[ref] {
		*errs = append(*errs, refError(ownerKind, ownerName, field, ref, "references unknown %s %q", refKind, ref))
	}
}

// checkAuthAllowFromMode closes the gap the per-object validator cannot: an auth
// middleware with allowFrom and NO explicit mode inherits its mode from the
// referenced provider's type, which only the whole config knows. Middleware.Validate
// already refuses allowFrom against an explicit oidc/forward-auth mode; without
// this, the same middleware written with mode omitted passes validation and then
// silently drops the exemption at runtime (internal/dataplane/auth.go resolves the
// mode from idp.Type, and neither of those branches is handed the parsed networks).
//
// A silently ignored network exemption is the worst failure shape available here:
// the operator believes the LAN is exempt, every LAN client is challenged instead,
// and nothing anywhere says why. An unresolvable provider is refused for the same
// reason - the effective mode cannot be established, so neither can the promise.
// loc is the location prefix ("" for a middleware or the host level), so an
// inline auth block on a host or location is held to the same rule and reads the
// same way when it fails.
func checkAuthAllowFromMode(errs *[]error, ownerKind, ownerName, loc string, a AuthMiddleware, idpTypes map[string]string) {
	if len(a.AllowFrom) == 0 || a.Mode != "" {
		return // explicit modes are settled by the per-object validator
	}
	t, ok := idpTypes[a.IdentityProvider]
	if !ok {
		// The dangling-reference error above already names the missing provider;
		// this adds why it matters for allowFrom specifically.
		*errs = append(*errs, refError(ownerKind, ownerName, loc+"auth.allowFrom", a.IdentityProvider, "needs a known auth mode, but auth.mode is unset and identityProvider %q does not resolve, so the effective mode cannot be determined - set auth.mode explicitly",
			a.IdentityProvider))
		return
	}
	switch t {
	case IdPTypeAuthRequest:
	default:
		*errs = append(*errs, refError(ownerKind, ownerName, loc+"auth.allowFrom", a.IdentityProvider, "is only supported in auth-request and client-cert modes; auth.mode is unset, so it defaults to identityProvider %q's type (%q), where the exemption would be silently ignored - set auth.mode explicitly or remove auth.allowFrom",
			a.IdentityProvider, t))
	}
}

// checkInlineAuth applies the auth middleware's cross-object rules to an INLINE
// auth block on a proxy host or location: the identity provider must resolve
// (the block is the whole gate, so a dangling reference is the same load-time
// error a middleware's would be), and an allowFrom with no explicit mode is
// checked against the provider's type exactly as checkAuthAllowFromMode does for
// a middleware. A nil block is absent and checks nothing.
func checkInlineAuth(errs *[]error, ownerKind, ownerName, loc string, a *AuthMiddleware, idps map[string]bool, idpTypes map[string]string) {
	if a == nil {
		return
	}
	checkRef(errs, ownerKind, ownerName, loc+"auth.identityProvider", "identityProvider", a.IdentityProvider, idps)
	checkAuthAllowFromMode(errs, ownerKind, ownerName, loc, *a, idpTypes)
}

// certCovers reports whether a certificate's domain list covers name, using the
// same rule the data plane's SNI resolver uses (exact match, or a "*.parent"
// wildcard one label up). See internal/dataplane/cert.go.
func certCovers(domains []string, name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	parent := ""
	if i := strings.IndexByte(name, '.'); i >= 0 {
		parent = name[i+1:]
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == name {
			return true
		}
		if parent != "" && strings.HasPrefix(d, "*.") && d[2:] == parent {
			return true
		}
	}
	return false
}

// Warnings lists non-fatal config smells the operator should see in the startup
// log. Unlike Validate, nothing here blocks a load or a commit: every item is a
// configuration that works, just not the way the field name suggests.
//
// Today it reports exactly one: an L7 host (proxy, redirect or parked) whose
// tls.certificateRef names a certificate that does not cover any of the host's
// domains. For those kinds the ref is a documentation-only intent record - the
// data plane picks the certificate by SNI across ALL certificates - so this
// config serves a DIFFERENT certificate than the field implies, or fails the
// handshake outright when no certificate covers the domain. (tls.certificateRef
// is authoritative only for stream hosts in terminate mode.)
func (c Config) Warnings() []string {
	byName := map[string][]string{}
	for _, ct := range c.Certificates {
		byName[ct.Name] = ct.Domains
	}
	var out []string
	// Auth middlewares by mode, for the two per-host gate checks below.
	clientCertMWs := map[string]bool{}
	oidcMWs := map[string]string{}
	idpTypes := map[string]string{}
	for _, p := range c.IdentityProviders {
		idpTypes[p.Name] = p.Type
	}
	// oidcProvider names the provider an OIDC gate uses, or "" for a gate
	// that is not OIDC.
	oidcProvider := func(a *AuthMiddleware) string {
		if a == nil {
			return ""
		}
		if a.Mode == AuthModeOIDC || (a.Mode == "" && idpTypes[a.IdentityProvider] == IdPTypeOIDC) {
			return a.IdentityProvider
		}
		return ""
	}
	// requiredRoles names ROLES ("admin", "user"), which the provider's
	// roleMapping derives from groups. Three shapes load and then do not do
	// what was written: an entry that is not a role (a group name, typically)
	// admits no one; requiredRoles on a gate whose provider maps no role
	// refuses every user; and requiredRoles on a gate that takes auth-request
	// mode from its provider is not applied at all (written with an explicit
	// mode it is a load error). A forward-auth gate refuses every user of a
	// provider that maps no role even without requiredRoles (forwardAuthGate
	// admits only a mapped role). An oidc gate without requiredRoles does so
	// only when the provider HAS a roleMapping that maps nothing: without the
	// block any signed-in user passes, with it the user needs a role (see
	// dataOIDC.authorized). They are warnings so that a config that loads
	// today keeps loading.
	idpMapsRoles := map[string]bool{}
	idpHasMapping := map[string]bool{}
	for _, p := range c.IdentityProviders {
		rm := p.RoleMapping
		idpHasMapping[p.Name] = rm != nil
		idpMapsRoles[p.Name] = rm != nil && (len(rm.AdminGroups) > 0 || len(rm.UserGroups) > 0 || rm.DefaultRole != "")
	}
	checkRequiredRoles := func(owner string, a *AuthMiddleware) {
		if a == nil {
			return
		}
		mode := a.Mode
		if mode == "" {
			mode = idpTypes[a.IdentityProvider]
		}
		if len(a.RequiredRoles) == 0 {
			if _, known := idpTypes[a.IdentityProvider]; known && mode == AuthModeForwardAuth && !idpMapsRoles[a.IdentityProvider] {
				out = append(out, fmt.Sprintf("%s: auth: a forward-auth gate admits only a user with a role, but the roleMapping of identity provider %q gives no user a role, so every request is refused; map groups to roles on the provider (roleMapping.adminGroups, userGroups or defaultRole)", owner, a.IdentityProvider))
			}
			if mode == AuthModeOIDC && idpTypes[a.IdentityProvider] == IdPTypeOIDC && idpHasMapping[a.IdentityProvider] && !idpMapsRoles[a.IdentityProvider] {
				out = append(out, fmt.Sprintf("%s: auth: the roleMapping of identity provider %q is set but gives no user a role, so an oidc gate refuses every user; map groups to roles on the provider (roleMapping.adminGroups, userGroups or defaultRole), or remove roleMapping to admit any signed-in user", owner, a.IdentityProvider))
			}
			return
		}
		if mode == AuthModeAuthRequest {
			out = append(out, fmt.Sprintf("%s: auth.requiredRoles is not applied: the gate takes auth-request mode from identity provider %q, where the auth server decides who may pass; remove requiredRoles", owner, a.IdentityProvider))
			return
		}
		if mode != AuthModeOIDC && mode != AuthModeForwardAuth {
			return
		}
		var unknown []string
		for _, r := range a.RequiredRoles {
			if r != "admin" && r != "user" {
				unknown = append(unknown, strconv.Quote(r))
			}
		}
		if len(unknown) > 0 {
			out = append(out, fmt.Sprintf("%s: auth.requiredRoles: %s is not a role, so it admits no one; the roles are \"admin\" and \"user\" (a roleMapping maps groups to them)", owner, strings.Join(unknown, ", ")))
		}
		if !idpMapsRoles[a.IdentityProvider] {
			out = append(out, fmt.Sprintf("%s: auth.requiredRoles is set but the roleMapping of identity provider %q gives no user a role, so every request is refused; map groups to roles on the provider or remove requiredRoles", owner, a.IdentityProvider))
		}
	}
	checkClientCertRoles := func(owner string, a *AuthMiddleware) {
		if a == nil || a.Mode != AuthModeClientCert {
			return
		}
		for _, k := range slices.Sorted(maps.Keys(a.ClientCertRoles)) {
			if clientCertRoleKeyDead(k) {
				out = append(out, fmt.Sprintf("%s: auth.clientCertRoles: key %q can match no certificate: a key that contains \"=\" is compared with the full subject only, and gpm never writes a subject that way; use the exact subject (for example \"CN=ops,O=Example\": upper-case attribute names, no space after the comma, most specific attribute first)", owner, k))
			}
		}
	}
	for _, m := range c.Middlewares {
		if m.Auth != nil && m.Auth.Mode == AuthModeClientCert {
			clientCertMWs[m.Name] = true
		}
		if p := oidcProvider(m.Auth); p != "" {
			oidcMWs[m.Name] = p
		}
		checkRequiredRoles(fmt.Sprintf("middleware %q", m.Name), m.Auth)
		checkClientCertRoles(fmt.Sprintf("middleware %q", m.Name), m.Auth)
	}
	for _, h := range c.ProxyHosts {
		checkClientCertMode(&out, h, clientCertMWs)
		checkRequiredRoles(fmt.Sprintf("proxy host %q", h.Name), h.Auth)
		checkClientCertRoles(fmt.Sprintf("proxy host %q", h.Name), h.Auth)
		for _, l := range h.Locations {
			checkRequiredRoles(fmt.Sprintf("proxy host %q: location %q", h.Name, l.Path), l.Auth)
			checkClientCertRoles(fmt.Sprintf("proxy host %q: location %q", h.Name, l.Path), l.Auth)
		}
		if h.TLS.MinTLSVersion == "1.3" && !h.TLS.ForceSSL {
			out = append(out, fmt.Sprintf("proxy host %q: tls.minTLSVersion is \"1.3\" but tls.forceSSL is off, so the host is also served on the plain HTTP listener; set tls.forceSSL: true", h.Name))
		}
		// Every OIDC gate on a host shares one session cookie and one callback
		// path, and a session is bound to the provider that minted it, so gates
		// for two DIFFERENT providers on one host sign the user in and out of
		// each other. Several gates for one provider (a role-restricted
		// location, say) share the session and are fine.
		providers := map[string]struct{}{}
		if p := oidcProvider(h.Auth); p != "" {
			providers[p] = struct{}{}
		}
		for _, m := range h.Middlewares {
			if p := oidcMWs[m]; p != "" {
				providers[p] = struct{}{}
			}
		}
		for _, l := range h.Locations {
			if p := oidcProvider(l.Auth); p != "" {
				providers[p] = struct{}{}
			}
			for _, m := range l.Middlewares {
				if p := oidcMWs[m]; p != "" {
					providers[p] = struct{}{}
				}
			}
		}
		if len(providers) > 1 {
			names := make([]string, 0, len(providers))
			for p := range providers {
				names = append(names, p)
			}
			sort.Strings(names)
			out = append(out, fmt.Sprintf("proxy host %q: OIDC gates for %d different identity providers (%s) on one host; they share one session cookie and callback, so each login invalidates the other. Keep one OIDC provider per host", h.Name, len(names), strings.Join(names, ", ")))
		}
	}
	check := func(kind, name, ref string, domains []string) {
		if ref == "" {
			return
		}
		certDomains, ok := byName[ref]
		if !ok {
			return // a dangling ref is already a hard Validate error
		}
		for _, d := range domains {
			if certCovers(certDomains, d) {
				return
			}
		}
		out = append(out, fmt.Sprintf("%s %q sets tls.certificateRef to certificate %q, which covers none of its domains (%s); %s certificates are selected by SNI across every certificate, so this ref changes nothing and the host will be served by whichever certificate covers its domain - or fail the handshake if none does",
			kind, name, ref, strings.Join(domains, ", "), kind))
	}
	for _, h := range c.ProxyHosts {
		check("proxy host", h.Name, h.TLS.CertificateRef, h.Domains)
	}
	for _, h := range c.RedirectHosts {
		check("redirect host", h.Name, h.TLS.CertificateRef, h.Domains)
	}
	for _, h := range c.ParkedHosts {
		check("parked host", h.Name, h.TLS.CertificateRef, h.Domains)
	}
	// allowInsecureLocal skips every address-literal check when the URL is
	// validated, so a literal the outbound client refuses on connect anyway
	// loads, and fails only when a challenge is attempted. A placeholder is
	// resolved only then, so it cannot be checked here.
	for _, p := range c.DNSProviders {
		key := p.urlConfigKey()
		if key == "" || !IsTruthyConfig(string(p.Config["allowInsecureLocal"])) || p.Config[key].IsPlaceholder() {
			continue
		}
		if host, refused := dialRefusedHost(string(p.Config[key])); refused {
			out = append(out, fmt.Sprintf("dns provider %q: config.%s points at the link-local address %s, which gpm refuses to connect to even with config.allowInsecureLocal set, so every DNS-01 challenge through this provider fails; point config.%s at the service's own address", p.Name, key, host, key))
		}
	}
	// Deprecated access-list basic auth. It still works, so this is a warning and
	// not a validation error, but it is the one login mechanism living in the
	// IP/geo tier and it is removed in v2 - name the lists so an operator can see
	// which files need migrating without grepping the config tree.
	var legacyBasic []string
	for _, a := range c.AccessLists {
		if len(a.BasicAuth) > 0 {
			legacyBasic = append(legacyBasic, a.Name)
		}
	}
	if len(legacyBasic) > 0 {
		out = append(out, fmt.Sprintf("access list(s) %s still use the deprecated basicAuth/satisfyAny fields; move the users to an auth middleware with mode: basic (POST /api/access-lists/{name}/migrate-basic-auth does it in one commit). They keep working now and are removed in v2",
			strings.Join(legacyBasic, ", ")))
	}
	// Unknown YAML keys Store.Load found and silently ignored (see
	// ConfigWarnings and UnknownYAMLKeys) - a config a newer gpm wrote, now
	// loaded by an older one.
	out = append(out, c.ConfigWarnings...)
	collisions := c.DomainKeyCollisions()
	// The compiled admin front door's key is reported by the store's load
	// (ConfigWarnings), which also sees it when the config is not compiled.
	for _, h := range c.ProxyHosts {
		if h.AdminEdge {
			for _, d := range h.Domains {
				delete(collisions, DomainKey(d))
			}
		}
	}
	keys := make([]string, 0, len(collisions))
	for k := range collisions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, collisions[k]+"; edit the domains so each name is claimed once (new writes with such a collision are refused)")
	}
	invalid := c.InvalidDomains()
	owners := make([]string, 0, len(invalid))
	for o := range invalid {
		owners = append(owners, o)
	}
	sort.Strings(owners)
	for _, o := range owners {
		out = append(out, invalidDomainsMessage(o, invalid[o])+"; edit the domains (new writes that add such a domain are refused)")
	}
	out = append(out, fieldIssueWarnings(c.FieldIssues())...)
	return out
}

// domainNameRe matches a lower-case LDH hostname of one or more labels.
var domainNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// IsDomainName reports whether d is a name a host or certificate may claim:
// dot-separated letter, digit and hyphen labels, at most 253 characters, with
// no port and no trailing dot (the router would file such a spelling under a
// different key than its hostname, see DomainKey). Case and surrounding space
// are allowed, because every consumer folds them. With wildcard, one leading
// "*." is allowed.
func IsDomainName(d string, wildcard bool) bool {
	d = strings.TrimSpace(d)
	if wildcard {
		d = strings.TrimPrefix(d, "*.")
	}
	return len(d) <= 253 && domainNameRe.MatchString(strings.ToLower(d))
}

// InvalidDomains returns, per object ("<kind>/<name>"), the domains that fail
// IsDomainName: proxy, redirect and parked host domains (no wildcard; the
// router matches exact names) and certificate domains (a leading "*." is
// allowed). Disabled objects are included. A stored config with such a domain
// still loads and is warned about (Warnings); the store refuses a write that
// adds one.
func (c Config) InvalidDomains() map[string][]string {
	out := map[string][]string{}
	add := func(kind, name string, wildcard bool, domains []string) {
		for _, d := range domains {
			if !IsDomainName(d, wildcard) {
				out[kind+"/"+name] = append(out[kind+"/"+name], d)
			}
		}
	}
	for _, h := range c.ProxyHosts {
		add("proxy host", h.Name, false, h.Domains)
	}
	for _, h := range c.RedirectHosts {
		add("redirect host", h.Name, false, h.Domains)
	}
	for _, h := range c.ParkedHosts {
		add("parked host", h.Name, false, h.Domains)
	}
	for _, ct := range c.Certificates {
		add("certificate", ct.Name, true, ct.Domains)
	}
	return out
}

// InvalidDomainsError reports the first object in after that has an invalid
// domain (InvalidDomains) the same object does not have in before, or nil.
// Domains compare ignoring case and surrounding space. A write may keep or
// remove a stored invalid domain, so such an object stays editable, but may
// not add one.
func InvalidDomainsError(before, after map[string][]string) error {
	owners := make([]string, 0, len(after))
	for o := range after {
		owners = append(owners, o)
	}
	sort.Strings(owners)
	for _, o := range owners {
		var added []string
		for _, d := range after[o] {
			if !slices.ContainsFunc(before[o], func(b string) bool {
				return strings.EqualFold(strings.TrimSpace(b), strings.TrimSpace(d))
			}) {
				added = append(added, d)
			}
		}
		if len(added) > 0 {
			return errors.New(invalidDomainsMessage(o, added))
		}
	}
	return nil
}

// invalidDomainsMessage renders "<kind> "<name>": domains: ..." for owner
// "<kind>/<name>".
func invalidDomainsMessage(owner string, domains []string) string {
	kind, name, _ := strings.Cut(owner, "/")
	quoted := make([]string, len(domains))
	for i, d := range domains {
		quoted[i] = fmt.Sprintf("%q", d)
	}
	hint := "a hostname"
	if kind == "certificate" {
		hint = "a hostname or *.<hostname>"
	}
	return fmt.Sprintf("%s %q: domains: %s must be %s (letters, digits and hyphens in dot-separated labels, no port, no trailing dot)", kind, name, strings.Join(quoted, ", "), hint)
}

// DomainKey is the key the data-plane router files a host domain (and looks a
// request Host up) under: everything from the first ":" is dropped, and the
// rest is lower-cased and trimmed. It must stay identical to the router's
// hostKey (internal/dataplane/router.go).
func DomainKey(d string) string {
	if i := strings.IndexByte(d, ':'); i >= 0 {
		d = d[:i]
	}
	return strings.ToLower(strings.TrimSpace(d))
}

// DomainKeyCollisions returns, per router key, a description of the enabled
// hosts whose domains are spelled differently but route under that same key
// (for example "app.example.com" and "app.example.com:8443"), so only one of
// them is ever served. Exact duplicates are already a Validate error; this is
// reported as a load warning so a stored config keeps loading, and the store
// refuses a write that adds a new one.
func (c Config) DomainKeyCollisions() map[string]string {
	out := map[string]string{}
	for k, claims := range c.domainKeyClaims() {
		parts := make([]string, 0, len(claims))
		for _, cl := range claims {
			parts = append(parts, fmt.Sprintf("%s %q (%s)", cl.kind, cl.name, cl.domain))
		}
		out[k] = fmt.Sprintf("domain %s is claimed by %s: the router serves it from only one of them", k, strings.Join(parts, ", "))
	}
	return out
}

// DomainKeyOwners returns, for every key DomainKeyCollisions reports, the set
// of hosts claiming it ("<kind>/<name>").
func (c Config) DomainKeyOwners() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for k, claims := range c.domainKeyClaims() {
		out[k] = domainKeyOwners(claims)
	}
	return out
}

type domainKeyClaim struct{ kind, name, domain string }

func domainKeyOwners(claims []domainKeyClaim) map[string]bool {
	owners := map[string]bool{}
	for _, cl := range claims {
		owners[cl.kind+"/"+cl.name] = true
	}
	return owners
}

// domainKeyClaims returns the claims of every router key that two or more
// enabled hosts claim.
func (c Config) domainKeyClaims() map[string][]domainKeyClaim {
	byKey := map[string][]domainKeyClaim{}
	add := func(kind, name string, disabled bool, domains []string) {
		if disabled {
			return
		}
		for _, d := range domains {
			k := DomainKey(d)
			if k == "" {
				continue
			}
			byKey[k] = append(byKey[k], domainKeyClaim{kind, name, d})
		}
	}
	for _, h := range c.ProxyHosts {
		add("proxy host", h.Name, h.Disabled, h.Domains)
	}
	for _, h := range c.RedirectHosts {
		add("redirect host", h.Name, h.Disabled, h.Domains)
	}
	for _, h := range c.ParkedHosts {
		add("parked host", h.Name, h.Disabled, h.Domains)
	}
	for k, claims := range byKey {
		if len(domainKeyOwners(claims)) < 2 {
			delete(byKey, k)
		}
	}
	return byKey
}
