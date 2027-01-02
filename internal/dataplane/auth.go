package dataplane

import (
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/Rake-Pro/go-proxy-manager/internal/auth"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
)

// authHandler gates a proxied host behind an identity provider. It is the ONE
// compiler for the auth chain position: a `type: auth` middleware and the inline
// `auth` block on a proxy host or location both come through here, so the gate,
// its metrics, its error pages and its denial counting are identical.
//
//   - forward-auth: accept a trusted forward-auth identity (header-spoof safe),
//     map groups to a role, and enforce the middleware's RequiredRoles.
//   - oidc: gpm acts as the OIDC relying party for the host - unauthenticated
//     requests are redirected to the IdP and a signed SSO session cookie admits
//     subsequent ones (see oidcgate.go).
//   - client-cert: admit only requests whose TLS handshake verified a client
//     certificate, optionally mapping its subject to a role, with the same
//     AllowFrom network exemption auth-request has (see clientCertGate).
//   - basic: HTTP basic auth against the middleware's own username/bcrypt-hash
//     set, no identity provider involved, with the same AllowFrom exemption
//     (see basicAuthGate). This replaces the deprecated AccessList.basicAuth.
//
// Every terminal 401/403 a gate writes calls countDenial with a per-mode reason
// ("auth-forward", "auth-client-cert", "auth-request", "auth-oidc",
// "auth-basic"), so a host behind SSO or mTLS shows its refusals in /metrics
// beside the access-list, guard, bouncer and rate-limit tiers. A redirect into
// a sign-in flow is not a denial and is not counted.
//
// domains are the gated host's configured domains; the OIDC gate validates the
// request Host against them before caching a per-Host relying-party client.
//
// ep is the host's resolved error pages, threaded in exactly as the access-list,
// guard, bouncer and rate-limit tiers already thread it (see buildChain). Every
// TERMINAL refusal these gates write themselves - 401, 403, and the 4xx/5xx an
// auth backend failure produces - renders through it, falling back to the same
// plain-text body as before when nothing is configured. Redirects into a sign-in
// flow and responses proxied from the IdP are deliberately untouched.
func authHandler(a model.AuthMiddleware, reg *registry, hostName string, domains []string, clientIP func(*http.Request) net.IP, ep *compiledErrorPages, next http.Handler) http.Handler {
	// client-cert takes its identity from the TLS handshake and basic from a
	// local credential set, so both are handled before the identity-provider
	// lookup - they are the two modes with no IdP.
	if a.Mode == model.AuthModeClientCert {
		return clientCertGate(a, clientIP, allowFromNets(a.AllowFrom), hostName, ep, next, domains...)
	}
	if a.Mode == model.AuthModeBasic {
		gate := reg.authGateFor(hostName+"\x00basic", a)
		return basicAuthGateWith(gate, a, hostName, clientIP, allowFromNets(a.AllowFrom), hostName, ep, next)
	}
	idpName := a.IdentityProvider
	idp, ok := reg.idps[idpName]
	if !ok {
		return failClosed(hostName, "auth references unknown identity provider "+idpName, ep)
	}

	mode := a.Mode
	if mode == "" {
		mode = idp.Type // default the mode from the IdP type
	}

	switch mode {
	case model.AuthModeForwardAuth:
		if idp.ForwardAuth == nil {
			return failClosed(hostName, "forward-auth mode requires a forward-auth identity provider", ep)
		}
		fa := auth.CompileForwardAuth(*idp.ForwardAuth, idpName)
		return forwardAuthGate(fa, idp.RoleMapping, a.RequiredRoles, hostName, ep, next)
	case model.AuthModeAuthRequest:
		if idp.AuthRequest == nil {
			return interactiveGate{Handler: failClosed(hostName, "auth-request mode requires an auth-request identity provider", ep)}
		}
		arp, err := compileAuthRequest(*idp.AuthRequest)
		if err != nil {
			return interactiveGate{Handler: failClosed(hostName, "auth-request: "+err.Error(), ep)}
		}
		reg.own(arp.client)
		return interactiveGate{Handler: arp.handler(clientIP, allowFromNets(a.AllowFrom), hostName, ep, next), owns: arp.owns}
	case model.AuthModeOIDC:
		if idp.OIDC == nil {
			return interactiveGate{Handler: failClosed(hostName, "oidc mode requires an oidc identity provider", ep)}
		}
		gate, err := compileDataOIDC(idp, a.RequiredRoles, hostName, domains)
		if err != nil {
			return interactiveGate{Handler: failClosed(hostName, "oidc: "+err.Error(), ep)}
		}
		gate.ep = ep
		return interactiveGate{Handler: gate.handler(next), owns: gate.owns}
	default:
		return failClosed(hostName, "unknown auth mode "+mode, ep)
	}
}

// interactiveGate is an auth gate with a sign-in flow of its own (oidc,
// auth-request). owns reports whether a request path is one of the gate's
// pass-through paths, which Handler serves itself without calling the next
// handler; it is nil for a gate that failed to compile. buildChainInline uses
// it so a pass-through request still meets the route's other non-interactive
// gates (see passThroughGate).
type interactiveGate struct {
	http.Handler
	owns func(path string) bool
}

// ownedPaths is the pass-through path set of one interactive gate: the exact
// OIDC callback and sign-out paths (oidcOwnedPaths), or an auth-request outpost
// prefix.
type ownedPaths struct {
	exact  []string
	prefix string
}

func (o ownedPaths) owns(path string) bool {
	if len(o.exact) > 0 {
		return slices.Contains(o.exact, path)
	}
	return ownsOutpostPath(o.prefix, path)
}

// overlaps reports whether some path is owned by both sets.
func (o ownedPaths) overlaps(p ownedPaths) bool {
	switch {
	case len(o.exact) > 0:
		return slices.ContainsFunc(o.exact, p.owns)
	case len(p.exact) > 0:
		return slices.ContainsFunc(p.exact, o.owns)
	}
	return o.owns(p.prefix) || p.owns(o.prefix)
}

// interactiveMode reports whether an auth spec asks for an interactive mode
// (oidc, auth-request), whether or not the gate can compile: a spec whose
// provider is of the wrong type still becomes a (fail-closed) gate of that
// mode.
func interactiveMode(a model.AuthMiddleware, reg *registry) bool {
	mode := a.Mode
	if mode == "" {
		mode = reg.idps[a.IdentityProvider].Type
	}
	return mode == model.AuthModeOIDC || mode == model.AuthModeAuthRequest
}

// interactiveOwned returns the pass-through paths of the interactive gate an
// auth spec asks for; ok is false when the spec is not an interactive gate. It
// follows authHandler's mode resolution and compiles nothing. usable is false
// when the provider is missing or of another type, so the gate can only answer
// 503; an auth-request gate then owns the default outpost prefix, as there is
// no provider setting to read another from.
func interactiveOwned(a model.AuthMiddleware, reg *registry) (o ownedPaths, usable, ok bool) {
	idp := reg.idps[a.IdentityProvider]
	mode := a.Mode
	if mode == "" {
		mode = idp.Type
	}
	switch mode {
	case model.AuthModeAuthRequest:
		if idp.AuthRequest == nil {
			return ownedPaths{prefix: defaultOutpostPrefix}, false, true
		}
		return ownedPaths{prefix: outpostPrefix(*idp.AuthRequest)}, true, true
	case model.AuthModeOIDC:
		return ownedPaths{exact: oidcOwnedPaths}, idp.OIDC != nil, true
	}
	return o, false, false
}

// forwardAuthGate enforces a trusted forward-auth identity and role policy. host
// and ep resolve the custom error page for either refusal (see refuse).
func forwardAuthGate(fa auth.ForwardAuth, rm *model.RoleMapping, required []string, host string, ep *compiledErrorPages, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := fa.Identity(r)
		if !ok {
			// Either the peer is untrusted or no identity was asserted. Strip any
			// forged identity headers before refusing so nothing leaks upstream.
			// The strip stays AHEAD of the refusal: rendering an error page must
			// not change what this request carries onward.
			fa.Strip(r)
			countDenial(r, "auth-forward")
			refuse(w, r, http.StatusUnauthorized, ep, host, "authentication required")
			return
		}
		role := auth.MapRole(id.Groups, rm)
		if !roleAllowed(role, required) {
			countDenial(r, "auth-forward")
			refuse(w, r, http.StatusForbidden, ep, host, "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientCertGate admits a request only when the TLS handshake VERIFIED a client
// certificate for this host, i.e. the mTLS trust anchor (and, when configured,
// its CRL) accepted it. It is the auth-tier half of per-host mTLS: the host runs
// tls.clientAuth in "optional" mode so certless clients still reach the chain,
// and this gate is what actually refuses them - leaving an SSO middleware free
// to cover a different host or location.
//
// With clientCertRoles set, the certificate subject (RFC 2253 form, or its bare
// common name, unless it contains '=') must map to a role, and that role must
// satisfy requiredRoles; an unmapped subject is refused. With no mapping, a
// verified certificate is enough.
//
// allowNets are the middleware's AllowFrom networks and carry exactly the meaning
// they do in auth-request mode: a client on one of them is proxied straight
// through with no certificate requirement and no role check at all - the pattern
// for "the LAN does not need a client certificate, the internet does". Such a
// request necessarily reaches the upstream with no client-certificate identity
// headers, because those are set only from a handshake-verified certificate (see
// the identity-passthrough strip in router.go), and it has none.
//
// domains, when given, are the host's own domains: the certificate must have
// been verified in a handshake whose SNI is one of them, so a chain verified
// under another mTLS host's configuration (a connection coalesced under a
// shared certificate) is not accepted here. The router's per-request mTLS
// check enforces the same for hosts with tls.clientAuth; this is the gate's
// own belt. A certificate revoked after its handshake is refused on the next
// request (revokedNow), not only on the next handshake.
func clientCertGate(spec model.AuthMiddleware, clientIP func(*http.Request) net.IP, allowNets []*net.IPNet, host string, ep *compiledErrorPages, next http.Handler, domains ...string) http.Handler {
	roles := spec.ClientCertRoles
	required := spec.RequiredRoles
	own := map[string]struct{}{}
	for _, d := range domains {
		if k := hostKey(d); k != "" {
			own[k] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The network exemption is decided first, so an exempt client is never
		// asked for a certificate and never role-checked.
		if len(allowNets) > 0 && clientIP != nil {
			if ip := clientIP(r); ip != nil && ipInNets(ip, allowNets) {
				next.ServeHTTP(w, r)
				return
			}
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			countDenial(r, "auth-client-cert")
			refuse(w, r, http.StatusUnauthorized, ep, host, "authentication required")
			return
		}
		if len(own) > 0 {
			if _, ok := own[hostKey(r.TLS.ServerName)]; !ok {
				log.Warn().Str("host", host).Str("sni", r.TLS.ServerName).
					Msg("client-cert: certificate was verified under another host's SNI configuration; refusing")
				countDenial(r, "auth-client-cert")
				refuse(w, r, http.StatusUnauthorized, ep, host, "authentication required")
				return
			}
		}
		if revokedNow(r.TLS.VerifiedChains) {
			countDenial(r, "auth-client-cert")
			refuse(w, r, http.StatusUnauthorized, ep, host, "authentication required")
			return
		}
		if len(roles) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		subj := r.TLS.PeerCertificates[0].Subject
		role, ok := roles[subj.String()]
		// A common name containing '=' can spell another certificate's full
		// subject (CN "CN=admin,O=Example"), so it never matches on its own.
		if !ok && !strings.Contains(subj.CommonName, "=") {
			role, ok = roles[subj.CommonName]
		}
		if !ok || !roleAllowed(auth.Role(role), required) {
			countDenial(r, "auth-client-cert")
			refuse(w, r, http.StatusForbidden, ep, host, "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allowFromNets parses a middleware's AllowFrom CIDR/IP list into networks,
// dropping anything malformed (config validation already rejects those, so this
// is the belt).
func allowFromNets(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		if n := parseNet(c); n != nil {
			out = append(out, n)
		}
	}
	return out
}

// roleAllowed denies RoleNone always; with no RequiredRoles any mapped role
// passes; otherwise the role must be in the required set.
func roleAllowed(role auth.Role, required []string) bool {
	if role == auth.RoleNone {
		return false
	}
	if len(required) == 0 {
		return true
	}
	for _, r := range required {
		if auth.Role(r) == role {
			return true
		}
	}
	return false
}

func failClosed(host, msg string, ep *compiledErrorPages) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Warn().Str("host", host).Msg(msg)
		refuse(w, r, http.StatusServiceUnavailable, ep, host, "authentication not available")
	})
}
