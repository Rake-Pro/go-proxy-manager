package model

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// UpstreamHostHeaderUpstream is the sentinel value of Upstream.HostHeader that
// asks for the upstream's own "host:port" to be sent as the Host header instead
// of the client's, for backends that key virtual hosts off their own address.
const UpstreamHostHeaderUpstream = "upstream"

// Upstream is a single backend target a proxy forwards to.
type Upstream struct {
	Scheme string `json:"scheme" yaml:"scheme"` // http | https
	Host   string `json:"host" yaml:"host"`
	Port   int    `json:"port" yaml:"port"`

	// Path is an optional base path prefixed to every request forwarded to this
	// upstream: with Path "/api", a client request for "/v1/x" reaches the
	// backend as "/api/v1/x". It is applied last, after any location prefix
	// strip and any rewrite middleware, so the composed path is what the backend
	// sees and every gpm-side matcher still works on the client path. Empty
	// (default) forwards the path unchanged. Must be absolute and free of
	// dot-segments; it carries no query string.
	Path string `json:"path,omitempty" yaml:"path,omitempty"`

	// HostHeader selects the Host header sent to this upstream:
	//   ""         - keep the client's Host (the default, unchanged behaviour),
	//   "upstream" - send the upstream's own "host:port",
	//   any other  - send that literal hostname (optionally "name:port").
	HostHeader string `json:"hostHeader,omitempty" yaml:"hostHeader,omitempty"`

	// TLS configures how gpm trusts an https upstream. The zero value (the key
	// absent) is the default: the upstream's certificate is verified against
	// the system roots with the usual name check. Valid only with scheme https.
	TLS UpstreamTLS `json:"tls,omitzero" yaml:"tls,omitempty"`
}

// MaxUpstreamCertPins is the most fingerprints one upstream may pin. More than
// one exists so a certificate can be rotated without downtime: pin the new one
// next to the old, swap the certificate, then drop the old pin.
const MaxUpstreamCertPins = 4

// UpstreamTLS is the trust configuration of an https upstream.
//
// PinnedCertSHA256 lists SHA-256 fingerprints of the upstream's leaf
// certificate in DER form (what `openssl x509 -noout -fingerprint -sha256`
// prints). With pins, the TLS connection to the upstream is accepted if and
// only if the SHA-256 of the leaf certificate the server presents equals one of
// them: chain building, name matching and validity dates are NOT evaluated, the
// pin is the whole trust decision. Everything else about the connection is
// unchanged (protocol versions, ALPN / HTTP/2, SNI). Without pins the upstream
// is verified exactly as before.
//
// Entries are accepted in upper or lower case, with or without ":" between the
// bytes, and are stored as 64 lower-case hex characters. An empty list (or an
// empty tls object) is the same as no tls key at all and is never written.
type UpstreamTLS struct {
	PinnedCertSHA256 []string `json:"pinnedCertSHA256,omitempty" yaml:"pinnedCertSHA256,omitempty"`
}

// IsZero reports whether no pin is set; encoding/json (omitzero) and yaml.v3
// (omitempty) use it to leave the key out.
func (t UpstreamTLS) IsZero() bool { return len(t.PinnedCertSHA256) == 0 }

// NormalizeCertFingerprint returns s as 64 lower-case hex characters, or false
// when s is not a SHA-256 fingerprint: 64 hex digits, or 32 two-digit hex
// bytes separated by single ":" (the openssl form). Nothing else is accepted.
func NormalizeCertFingerprint(s string) (string, bool) {
	if strings.Contains(s, ":") {
		if len(s) != 32*3-1 {
			return "", false
		}
		var b strings.Builder
		for i := 0; i < len(s); i += 3 {
			if i+2 < len(s) && s[i+2] != ':' {
				return "", false
			}
			b.WriteString(s[i : i+2])
		}
		s = b.String()
	}
	if len(s) != 64 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

// normalize rewrites every well-formed pin into its stored form and collapses
// an empty list to nil. A malformed entry is left as written so validate
// reports it verbatim.
func (t *UpstreamTLS) normalize() {
	if len(t.PinnedCertSHA256) == 0 {
		t.PinnedCertSHA256 = nil
		return
	}
	for i, p := range t.PinnedCertSHA256 {
		if n, ok := NormalizeCertFingerprint(p); ok {
			t.PinnedCertSHA256[i] = n
		}
	}
}

// UnmarshalJSON normalizes the pins on the way in, so the API stores them in
// the canonical form.
func (t *UpstreamTLS) UnmarshalJSON(b []byte) error {
	type plain UpstreamTLS
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*t = UpstreamTLS(p)
	t.normalize()
	return nil
}

// UnmarshalYAML normalizes the pins of a hand-written YAML file the same way.
func (t *UpstreamTLS) UnmarshalYAML(n *yaml.Node) error {
	type plain UpstreamTLS
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*t = UpstreamTLS(p)
	t.normalize()
	return nil
}

func (t UpstreamTLS) validate(path string) error {
	pins := t.PinnedCertSHA256
	if len(pins) > MaxUpstreamCertPins {
		return fmt.Errorf("%s.pinnedCertSHA256: at most %d fingerprints, got %d", path, MaxUpstreamCertPins, len(pins))
	}
	seen := make(map[string]bool, len(pins))
	for i, p := range pins {
		n, ok := NormalizeCertFingerprint(p)
		if !ok {
			return fmt.Errorf("%s.pinnedCertSHA256[%d]: %q is not a SHA-256 fingerprint (want 64 hex characters, optionally as 32 \":\"-separated bytes)", path, i, p)
		}
		if seen[n] {
			return fmt.Errorf("%s.pinnedCertSHA256[%d]: duplicate fingerprint %s", path, i, n)
		}
		seen[n] = true
	}
	return nil
}

// Clone returns a copy of u that shares no slice with it, so a host derived
// from a template (or a location copied off one) cannot alias the template's
// pin list.
func (u Upstream) Clone() Upstream {
	u.TLS.PinnedCertSHA256 = slices.Clone(u.TLS.PinnedCertSHA256)
	return u
}

// Equal reports whether two upstreams are the same backend with the same
// settings. An empty and a nil pin list are equal (both mean "no pins").
func (u Upstream) Equal(o Upstream) bool {
	return u.Scheme == o.Scheme && u.Host == o.Host && u.Port == o.Port &&
		u.Path == o.Path && u.HostHeader == o.HostHeader &&
		slices.Equal(u.TLS.PinnedCertSHA256, o.TLS.PinnedCertSHA256)
}

// Empty reports whether u is the zero upstream (nothing set at all).
func (u Upstream) Empty() bool { return u.Equal(Upstream{}) }

// validate checks the upstream; path is the dotted JSON path of the upstream
// object ("upstream" on a host), which every message leads with.
func (u Upstream) validate(path string) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s.scheme: must be http or https, got %q", path, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("%s.host: is required", path)
	}
	if u.Port < 1 || u.Port > 65535 {
		return fmt.Errorf("%s.port: %d is out of range (1-65535)", path, u.Port)
	}
	if err := validateUpstreamPath(path+".path", u.Path); err != nil {
		return err
	}
	if !u.TLS.IsZero() {
		if u.Scheme != "https" {
			return fmt.Errorf("%s.tls: requires scheme https (a certificate pin has no meaning for plain http), got %q", path, u.Scheme)
		}
		if err := u.TLS.validate(path + ".tls"); err != nil {
			return err
		}
	}
	return validateUpstreamHostHeader(path+".hostHeader", u.HostHeader)
}

// validateUpstreamPath checks an Upstream.Path base path. It must be absolute,
// carry no query or fragment, and contain no "." / ".." segment: a dot-segment
// would let a base path climb back out of the namespace it is supposed to pin
// the backend into, which is exactly the confusion normalizeRequestPath exists
// to prevent on the client side.
func validateUpstreamPath(field, p string) error {
	if p == "" {
		return nil
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%s: %q must be absolute (start with %q)", field, p, "/")
	}
	if strings.ContainsAny(p, "?#") {
		return fmt.Errorf("%s: %q must not contain a query string or fragment", field, p)
	}
	if strings.ContainsAny(p, `\;`) {
		return fmt.Errorf("%s: %q must not contain %q or %q", field, p, `\`, ";")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%s: %q must not contain %q or %q segments", field, p, ".", "..")
		}
	}
	return nil
}

// upstreamHostHeaderRe matches a hostname (one or more LDH labels) with an
// optional ":port". Deliberately stricter than what a Host header may carry -
// no userinfo, no path, no spaces - so a configured value cannot smuggle
// anything else into the outbound request line.
var upstreamHostHeaderRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(:[0-9]{1,5})?$`)

func validateUpstreamHostHeader(field, h string) error {
	if h == "" || h == UpstreamHostHeaderUpstream {
		return nil
	}
	if len(h) > 253 || !upstreamHostHeaderRe.MatchString(h) {
		return fmt.Errorf("%s: %q must be %q or a hostname (optionally %q)", field, h, UpstreamHostHeaderUpstream, "host:port")
	}
	return nil
}

// HSTS configures HTTP Strict Transport Security for a host.
type HSTS struct {
	Enabled           bool `json:"enabled" yaml:"enabled"`
	MaxAge            int  `json:"maxAge,omitempty" yaml:"maxAge,omitempty"` // seconds
	IncludeSubdomains bool `json:"includeSubdomains,omitempty" yaml:"includeSubdomains,omitempty"`
	Preload           bool `json:"preload,omitempty" yaml:"preload,omitempty"`
}

// TLSSettings holds per-host TLS termination options. CertificateRef names a
// Certificate object; the cert content itself lives in the cert store.
type TLSSettings struct {
	CertificateRef string `json:"certificateRef,omitempty" yaml:"certificateRef,omitempty"`
	ForceSSL       bool   `json:"forceSSL,omitempty" yaml:"forceSSL,omitempty"` // redirect http->https
	// Deprecated: no effect. HTTP/2 is always offered - the listener's ALPN is
	// unconditionally "h2,http/1.1" (see internal/dataplane baseHostTLSConfig), so
	// there is nothing per-host to switch. The field is retained only so existing
	// YAML keeps loading; it is dropped from the UI, the API docs and the config
	// reference.
	HTTP2 bool `json:"http2,omitempty" yaml:"http2,omitempty"`
	HSTS  HSTS `json:"hsts,omitempty" yaml:"hsts,omitempty"`
	// MinTLSVersion is the lowest TLS version this host accepts: "1.2" (default,
	// empty) or "1.3". Set "1.3" only where every client supports it; the edge
	// otherwise negotiates 1.2 or 1.3 per client with a 1.2 floor.
	MinTLSVersion string `json:"minTLSVersion,omitempty" yaml:"minTLSVersion,omitempty"`
	// ClientAuth opts this host into mTLS: presented client certificates are
	// verified at the TLS handshake against a referenced ClientCA. nil (default)
	// means no client-certificate requirement.
	ClientAuth *ClientAuth `json:"clientAuth,omitempty" yaml:"clientAuth,omitempty"`
}

// ClientAuth configures per-host mTLS client-certificate verification. CARef
// names the ClientCA trust anchor; Mode selects handshake enforcement.
type ClientAuth struct {
	// CARef names the ClientCA object whose bundle verifies client certificates.
	CARef string `json:"caRef" yaml:"caRef"`
	// Mode is "require" (default) or "optional". require rejects the handshake
	// unless a certificate valid against CARef is presented; optional verifies a
	// presented certificate but lets certless requests proceed (so mTLS can be a
	// fallback alongside SSO/forward-auth).
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty"`
	// IdentityHeaders opts this host into forwarding the VERIFIED client
	// certificate's identity to the upstream as gpm-asserted request headers.
	// nil (default) forwards nothing. These headers ride the existing identity
	// model: they are in the baseline denylist, so a direct client can never
	// assert them, and only gpm sets them - after the strip - from a certificate
	// the handshake actually verified.
	IdentityHeaders *ClientCertHeaders `json:"identityHeaders,omitempty" yaml:"identityHeaders,omitempty"`
}

// Default header names for client-certificate identity passthrough. They are
// part of the data plane's baseline identity denylist, so no direct client can
// forge them regardless of whether a host enables passthrough.
const (
	DefaultClientCertSubjectHeader = "X-Client-Cert-Subject"
	ClientCertSANHeader            = "X-Client-Cert-SAN"
	ClientCertSerialHeader         = "X-Client-Cert-Serial"
	ClientCertFingerprintHeader    = "X-Client-Cert-Fingerprint"
)

// ClientCertHeaders selects which verified-client-certificate attributes are
// forwarded upstream. The subject is always sent (under SubjectHeader); the
// other three are opt-in and use fixed header names so the denylist covers them.
type ClientCertHeaders struct {
	// SubjectHeader overrides the header carrying the certificate subject (RFC
	// 2253 form). Empty selects DefaultClientCertSubjectHeader. A custom name is
	// added to this host's strip set, so it is still refused from an untrusted peer.
	SubjectHeader string `json:"subjectHeader,omitempty" yaml:"subjectHeader,omitempty"`
	// SAN sends the certificate's subject alternative names (DNS, email, IP,
	// URI), comma-separated, as X-Client-Cert-SAN.
	SAN bool `json:"san,omitempty" yaml:"san,omitempty"`
	// Serial sends the certificate serial number in lower-case hex as
	// X-Client-Cert-Serial.
	Serial bool `json:"serial,omitempty" yaml:"serial,omitempty"`
	// Fingerprint sends the SHA-256 fingerprint of the DER certificate in
	// lower-case hex as X-Client-Cert-Fingerprint.
	Fingerprint bool `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
}

func (t TLSSettings) validate() error {
	switch t.MinTLSVersion {
	case "", "1.2", "1.3":
	default:
		return fmt.Errorf(`tls.minTLSVersion: must be "1.2" or "1.3", got %q`, t.MinTLSVersion)
	}
	if t.ClientAuth != nil {
		// mTLS must never be servable in the clear: require forceSSL so the plaintext
		// listener redirects to HTTPS where the per-request client-cert gate applies.
		if !t.ForceSSL {
			return fmt.Errorf("tls.clientAuth: requires forceSSL: true")
		}
		if t.ClientAuth.CARef == "" {
			return fmt.Errorf("tls.clientAuth.caRef: is required when clientAuth is set")
		}
		switch t.ClientAuth.Mode {
		case "", "require", "optional":
		default:
			return fmt.Errorf(`tls.clientAuth.mode: must be "require" or "optional", got %q`, t.ClientAuth.Mode)
		}
		if ih := t.ClientAuth.IdentityHeaders; ih != nil && ih.SubjectHeader != "" {
			if !validHeaderName(ih.SubjectHeader) {
				return fmt.Errorf("tls.clientAuth.identityHeaders.subjectHeader: %q is not a valid header name", ih.SubjectHeader)
			}
			if strings.HasPrefix(strings.ToLower(ih.SubjectHeader), "x-forwarded-") {
				return fmt.Errorf("tls.clientAuth.identityHeaders.subjectHeader: must not be an X-Forwarded-* header (gpm sets those itself), got %q", ih.SubjectHeader)
			}
		}
	}
	return nil
}

// validHeaderName reports whether s is a non-empty RFC 7230 field-name token,
// so a configured passthrough header can never inject CR/LF or a separator into
// the upstream request.
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 0x7e || r <= 0x20 {
			return false
		}
		if strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r) {
			return false
		}
	}
	return true
}

// HostTimeouts overrides the default upstream timeouts for a single proxy host.
// Zero fields fall back to the shared transport's defaults. A non-nil value makes
// the host use its own cloned transport (with its own connection pool) so the
// override cannot affect any other host. Values are whole seconds.
type HostTimeouts struct {
	// ConnectSeconds caps establishing the TCP/TLS connection to the upstream.
	ConnectSeconds int `json:"connectSeconds,omitempty" yaml:"connectSeconds,omitempty"`
	// ReadSeconds caps time awaiting the upstream's response headers
	// (time-to-first-byte). It does not bound a slow streaming body once headers
	// have arrived, so it stays safe for SSE / long-poll / websocket upstreams.
	ReadSeconds int `json:"readSeconds,omitempty" yaml:"readSeconds,omitempty"`
}

func (t *HostTimeouts) validate() error {
	if t == nil {
		return nil
	}
	if t.ConnectSeconds < 0 || t.ConnectSeconds > 3600 {
		return fmt.Errorf("timeouts.connectSeconds: %d is out of range (0-3600)", t.ConnectSeconds)
	}
	if t.ReadSeconds < 0 || t.ReadSeconds > 3600 {
		return fmt.Errorf("timeouts.readSeconds: %d is out of range (0-3600)", t.ReadSeconds)
	}
	return nil
}

// HostAccessLog sets what the request records of one proxy host may contain.
// Whether requests are recorded at all is the instance-wide access log switch.
type HostAccessLog struct {
	// RedactPaths lists path prefixes whose remainder is replaced by a fixed
	// marker before the path is stored or logged anywhere: "/api/webhook/"
	// records "/api/webhook/<redacted>". A prefix matches on a segment boundary
	// ("/api/webhook" and "/api/webhook/" are the same entry and never match
	// "/api/webhooks"), without regard to letter case, against the decoded and
	// cleaned path the client sent. Below a location with stripPrefix an entry
	// also matches behind the location's path. At most MaxRedactPaths entries of
	// MaxRedactPathLen bytes. Empty (the default) redacts nothing.
	RedactPaths []string `json:"redactPaths,omitempty" yaml:"redactPaths,omitempty"`
}

// Bounds of accessLog.redactPaths. Every recorded request is compared with each
// entry of its host.
const (
	MaxRedactPaths   = 64
	MaxRedactPathLen = 256
)

// Clone copies the block, so a host derived from a discovery template shares
// no list with the settings object. nil stays nil.
func (a *HostAccessLog) Clone() *HostAccessLog {
	if a == nil {
		return nil
	}
	return &HostAccessLog{RedactPaths: append([]string(nil), a.RedactPaths...)}
}

// validate refuses, besides an empty prefix and one without a leading slash,
// every form that could never match the decoded and cleaned path it is compared
// with: such an entry would leave the secret in the log without a word.
func (a *HostAccessLog) validate() error {
	if a == nil {
		return nil
	}
	if n := len(a.RedactPaths); n > MaxRedactPaths {
		return fmt.Errorf("accessLog.redactPaths: at most %d entries, got %d", MaxRedactPaths, n)
	}
	for i, p := range a.RedactPaths {
		switch {
		case len(p) > MaxRedactPathLen:
			return fmt.Errorf("accessLog.redactPaths[%d]: must be at most %d bytes, got %d", i, MaxRedactPathLen, len(p))
		case p == "":
			return fmt.Errorf("accessLog.redactPaths[%d]: must not be empty", i)
		case p[0] != '/':
			return fmt.Errorf("accessLog.redactPaths[%d]: must start with \"/\", got %q", i, p)
		case strings.TrimSpace(p) != p:
			return fmt.Errorf("accessLog.redactPaths[%d]: must not end in white space, got %q", i, p)
		case strings.ContainsAny(p, "?#%\\;"):
			return fmt.Errorf("accessLog.redactPaths[%d]: must be a plain path prefix without \"?\", \"#\", \"%%\", \"\\\" or \";\" (it is compared with the decoded path), got %q", i, p)
		case strings.Contains(p, "//") || (p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")):
			return fmt.Errorf("accessLog.redactPaths[%d]: must not contain \"//\", \".\" or \"..\" segments, got %q", i, p)
		}
	}
	return nil
}

// Location is a path-scoped override within a proxy host. Locations carry their
// own upstream (a single backend OR an upstream-group reference; at most one)
// and their own ordered middleware/access-list references, so per-location auth
// and access control are first-class config, not text snippets. A location with
// neither inherits the host's backend.
type Location struct {
	Path             string    `json:"path" yaml:"path"`
	Upstream         *Upstream `json:"upstream,omitempty" yaml:"upstream,omitempty"`
	UpstreamGroupRef string    `json:"upstreamGroupRef,omitempty" yaml:"upstreamGroupRef,omitempty"`
	Middlewares      []string  `json:"middlewares,omitempty" yaml:"middlewares,omitempty"`
	AccessLists      []string  `json:"accessLists,omitempty" yaml:"accessLists,omitempty"`
	// AccessListsMode composes this location's own AccessLists: "all" (default)
	// or "any". The host's lists are a separate group under the host's mode, and
	// both groups must pass.
	AccessListsMode string `json:"accessListsMode,omitempty" yaml:"accessListsMode,omitempty"`

	// StripPrefix removes this location's matched path prefix before the request
	// is forwarded: with Path "/app", a request for "/app/foo" reaches the
	// backend as "/foo" and "/app" itself as "/". It is applied INSIDE the whole
	// security chain (after rate-limit, access list, bouncer, auth and guards, all
	// of which still evaluate the original client path) and just before any
	// rewrite middleware. False (default) forwards the path unchanged.
	StripPrefix bool `json:"stripPrefix,omitempty" yaml:"stripPrefix,omitempty"`

	// Auth gates this location through an identity provider WITHOUT a separate
	// Middleware object. It has the same shape, the same validation and compiles
	// to the same handler as a `type: auth` middleware; see ProxyHost.Auth.
	Auth *AuthMiddleware `json:"auth,omitempty" yaml:"auth,omitempty"`

	// RateLimit throttles this location without a separate Middleware object.
	// Same shape, validation and handler as a `type: rate-limit` middleware;
	// see ProxyHost.RateLimit.
	RateLimit *RateLimitMiddleware `json:"rateLimit,omitempty" yaml:"rateLimit,omitempty"`
}

// DefaultCompressionMinBytes is the smallest response body gzip bothers with
// when Compression.MinBytes is unset (0). Smaller bodies are sent uncompressed:
// gzip's own framing overhead can make them larger, not smaller.
const DefaultCompressionMinBytes = 1024

// DefaultCompressionTypes is applied when Compression.Types is empty: a
// conventional text/JS/CSS/SVG/XML/JSON allowlist. Binary and already-compressed
// formats (images, video, fonts, archives) are deliberately excluded - gzipping
// them wastes CPU for no size win.
var DefaultCompressionTypes = []string{
	"text/html", "text/plain", "text/css", "text/csv",
	"application/json", "application/javascript", "text/javascript",
	"application/xml", "text/xml", "image/svg+xml",
}

// Compression optionally gzip-compresses eligible response bodies from this
// host's upstream before they reach the client, honouring the client's
// Accept-Encoding. Off by default (Enabled: false), so an unconfigured host
// behaves exactly as before this feature shipped. See dataplane's compression
// handler for the exclusions (upstream already encoded, non-matching type,
// below MinBytes, websocket/streaming/event-stream responses, 204/304/HEAD).
type Compression struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// MinBytes is the smallest response body gzip bothers with. 0 (default)
	// selects DefaultCompressionMinBytes.
	MinBytes int `json:"minBytes,omitempty" yaml:"minBytes,omitempty"`
	// Types lists the response Content-Types (the media type only; parameters
	// like charset are ignored) eligible for compression. Empty (default)
	// selects DefaultCompressionTypes.
	Types []string `json:"types,omitempty" yaml:"types,omitempty"`
}

// EffectiveMinBytes returns MinBytes, or DefaultCompressionMinBytes when unset.
func (c Compression) EffectiveMinBytes() int {
	if c.MinBytes > 0 {
		return c.MinBytes
	}
	return DefaultCompressionMinBytes
}

// EffectiveTypes returns Types, or DefaultCompressionTypes when unset.
func (c Compression) EffectiveTypes() []string {
	if len(c.Types) > 0 {
		return c.Types
	}
	return DefaultCompressionTypes
}

func (c Compression) validate() error {
	if !c.Enabled {
		return nil
	}
	if c.MinBytes < 0 {
		return fmt.Errorf("compression.minBytes: must be >= 0, got %d", c.MinBytes)
	}
	for _, t := range c.Types {
		if strings.TrimSpace(t) == "" {
			return fmt.Errorf("compression.types: entries must not be empty")
		}
	}
	return nil
}

// ProxyHost terminates TLS for one or more domains and reverse-proxies to an
// upstream, applying an ordered middleware chain and access lists.
type ProxyHost struct {
	ObjectMeta `json:",inline" yaml:",inline"`

	Domains []string `json:"domains" yaml:"domains"`

	// Exactly one of Upstream / UpstreamGroupRef is set. Upstream forwards to a
	// single backend; UpstreamGroupRef names an UpstreamGroup whose ordered
	// upstreams are tried with health-checked failover.
	Upstream         Upstream `json:"upstream,omitempty" yaml:"upstream,omitempty"`
	UpstreamGroupRef string   `json:"upstreamGroupRef,omitempty" yaml:"upstreamGroupRef,omitempty"`

	// Deprecated: no effect. WebSocket upgrades always work - the reverse proxy
	// forwards the Upgrade handshake and both the compression and
	// strip-headers layers special-case a 101 response. The field is retained
	// only so existing YAML keeps loading; it is dropped from the UI, the API
	// docs and the config reference.
	WebsocketsUpgrade bool `json:"websocketsUpgrade,omitempty" yaml:"websocketsUpgrade,omitempty"`

	// RobotsNoIndex emits an "X-Robots-Tag: noindex, nofollow" response header so
	// search engines do not index this host. A headers middleware that sets
	// X-Robots-Tag explicitly still wins (it is applied closer to the response).
	RobotsNoIndex bool `json:"robotsNoIndex,omitempty" yaml:"robotsNoIndex,omitempty"`

	// Timeouts optionally overrides upstream dial/response timeouts for this host;
	// nil keeps the shared, pooled transport used by every host (the default).
	Timeouts *HostTimeouts `json:"timeouts,omitempty" yaml:"timeouts,omitempty"`

	TLS TLSSettings `json:"tls,omitempty" yaml:"tls,omitempty"`

	// DNS opts this host into automatic DNS record management for its domains
	// (see settings.dnsSync). A nil policy publishes nothing. It is a POINTER
	// because encoding/json ignores omitempty on a struct value: as a plain
	// struct every proxy-host response carried a noise `"dns":{}`.
	DNS *DNSSyncPolicy `json:"dns,omitempty" yaml:"dns,omitempty"`

	// Middlewares/AccessLists apply host-wide (top-down), before any Location-scoped ones.
	Middlewares []string `json:"middlewares,omitempty" yaml:"middlewares,omitempty"`
	AccessLists []string `json:"accessLists,omitempty" yaml:"accessLists,omitempty"`
	// AccessListsMode composes AccessLists: "all" (default, every list must
	// allow) or "any" (at least one list must allow).
	AccessListsMode string     `json:"accessListsMode,omitempty" yaml:"accessListsMode,omitempty"`
	Locations       []Location `json:"locations,omitempty" yaml:"locations,omitempty"`

	// AdminEdge marks the host the admin front door compiles to (see
	// AdminEdgeSettings.Host). Never serialized, so no stored or API-written
	// host can carry it: the data plane's maintenance exemption keys on this,
	// not on the host's name or labels.
	AdminEdge bool `json:"-" yaml:"-"`

	// Auth gates every request to this host through an identity provider WITHOUT
	// needing a separate Middleware object: it carries exactly the AuthMiddleware
	// shape, is validated by the same rules and compiles to the same data-plane
	// handler as a `type: auth` middleware. Middleware objects remain the REUSE
	// path - one gate shared by a fleet of hosts - while this block is the direct
	// one for a handful of hosts that each want their own.
	//
	// Order: the inline block runs at the auth chain position, BEFORE any auth
	// middleware this host references. Setting both is allowed; every gate must
	// pass. nil (default) means no inline gate.
	Auth *AuthMiddleware `json:"auth,omitempty" yaml:"auth,omitempty"`

	// RateLimit throttles this host with a per-client-IP token bucket WITHOUT a
	// separate Middleware object. Same shape, same validation and the same
	// handler as a `type: rate-limit` middleware, applied at the rate-limit chain
	// position (outermost) before any rate-limit middleware this host references.
	// nil (default) means no inline limit.
	RateLimit *RateLimitMiddleware `json:"rateLimit,omitempty" yaml:"rateLimit,omitempty"`

	// Compression opts this host into gzip response compression. The zero value
	// (Enabled: false) is today's behaviour: no compression.
	Compression Compression `json:"compression,omitempty" yaml:"compression,omitempty"`

	// ErrorPages overrides settings.errorPages for this host's own gpm-generated
	// error responses (upstream unreachable, access denied, rate-limited, a
	// dangling middleware/access-list reference). nil (default) uses the
	// settings-level pages, if any. POINTER for the same reason as DNS above: a
	// struct value's omitempty is ignored by encoding/json.
	ErrorPages *ErrorPagesConfig `json:"errorPages,omitempty" yaml:"errorPages,omitempty"`

	// SecurityHeaders overrides/merges over settings.securityHeaders for this
	// host. It is a per-key merge: a header this map names replaces the settings
	// default value (including its scope), and a header it omits still falls
	// through to the settings default (matching how errorPages templates resolve).
	// Same per-header scope and set-if-absent-on-proxied rules as the
	// settings-level default. nil (default) uses the settings-level headers
	// unchanged.
	SecurityHeaders map[string]SecurityHeaderValue `json:"securityHeaders,omitempty" yaml:"securityHeaders,omitempty"`

	// Maintenance takes this host out of service without removing or disabling
	// it: while true gpm answers every request itself with a 503 maintenance
	// response (see settings.maintenance) and never dials the upstream. Unlike
	// Disabled the host keeps its domains, its certificate and its routing, so
	// flipping the flag back restores service on the next reload.
	//
	// It is OPERATOR-owned runtime state, exactly like Disabled: Kubernetes
	// Ingress discovery carries it forward across a reconcile instead of
	// deriving it from the Ingress, so a host put into maintenance stays there
	// until an operator takes it out (see internal/k8s/discovery.go).
	// settings.maintenance.enabled turns maintenance on FLEET-WIDE regardless of
	// this flag; the global toggle wins over a per-host false.
	Maintenance bool `json:"maintenance,omitempty" yaml:"maintenance,omitempty"`

	// StripResponseHeaders adds to settings.stripResponseHeaders for this host:
	// the effective set is the UNION of the two, so the fleet baseline always
	// applies and a host can only strip MORE (see Settings.StripResponseHeaders
	// for why a list unions rather than replaces, and for exactly which headers
	// the removal can reach). Names are matched case-insensitively and removed
	// from what the upstream sent, never from headers gpm adds.
	StripResponseHeaders []string `json:"stripResponseHeaders,omitempty" yaml:"stripResponseHeaders,omitempty"`

	// PathBlock is this host's switch for the fleet path block list
	// (settings.pathBlock): "inherit" (the default, also when unset) applies it,
	// "off" does not, for an application that serves the blocked paths on
	// purpose. It has no effect on a `type: path-block` middleware the host or a
	// location references, which always applies.
	PathBlock string `json:"pathBlock,omitempty" yaml:"pathBlock,omitempty"`

	// AccessLog sets what this host's request records may contain (see
	// HostAccessLog). nil (default) records the request path as it is.
	AccessLog *HostAccessLog `json:"accessLog,omitempty" yaml:"accessLog,omitempty"`

	// TrustedProxies REPLACES settings.trustedProxies for this host (it does not
	// merge): the L7 proxies whose X-Forwarded-For gpm believes when it derives
	// this host's client IP.
	//
	// It is a POINTER because absent and empty mean different things:
	//
	//	omitted / null      inherit settings.trustedProxies (the default)
	//	[] (present, empty) trust NOBODY for this host, whatever the fleet
	//	                    default is - X-Forwarded-For is not read at all and
	//	                    the connection peer is the client
	//
	// It replaces rather than adds so a host CAN narrow the fleet default - the
	// point of a per-host override is usually "this one host sits behind a
	// different proxy" or "this host is reached directly, trust nothing".
	//
	// See Settings.TrustedProxies for what the derived client IP governs and how
	// this tier differs from proxyProtocol.trustedCIDRs (L4) and
	// forwardAuth.trustedProxies (identity headers).
	TrustedProxies *[]string `json:"trustedProxies,omitempty" yaml:"trustedProxies,omitempty"`
}

func (h ProxyHost) Kind() string { return "ProxyHost" }

func (h ProxyHost) Validate() error {
	if err := ValidateName(h.Name); err != nil {
		return err
	}
	if len(h.Domains) == 0 {
		return fmt.Errorf("proxy host %q: domains: at least one domain is required", h.Name)
	}
	if h.UpstreamGroupRef == "" {
		if err := h.Upstream.validate("upstream"); err != nil {
			return fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
	} else if !h.Upstream.Empty() {
		return fmt.Errorf("proxy host %q: upstream: upstream and upstreamGroupRef are mutually exclusive", h.Name)
	}
	if err := h.TLS.validate(); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if err := h.Timeouts.validate(); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if err := h.Compression.validate(); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if h.ErrorPages != nil {
		if err := h.ErrorPages.validate(); err != nil {
			return fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
	}
	if err := validateSecurityHeaders(h.SecurityHeaders); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if err := validateStripResponseHeaders(h.StripResponseHeaders); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if err := validatePathBlockSwitch(h.PathBlock); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if err := h.AccessLog.validate(); err != nil {
		return fmt.Errorf("proxy host %q: %w", h.Name, err)
	}
	if h.TrustedProxies != nil {
		// A present-but-empty list is valid and means "trust nobody"; only the
		// entries of a non-empty one are checked.
		if err := ValidateTrustedProxies(fmt.Sprintf("proxy host %q: trustedProxies", h.Name), *h.TrustedProxies); err != nil {
			return err
		}
	}
	// Inline auth/rateLimit blocks are held to exactly the rules a middleware of
	// the same kind is: one validator per kind, shared with Middleware.Validate.
	if err := h.Auth.validateInline(fmt.Sprintf("proxy host %q", h.Name)); err != nil {
		return err
	}
	if err := h.RateLimit.validateInline(fmt.Sprintf("proxy host %q", h.Name)); err != nil {
		return err
	}
	if err := validateAccessListsMode(fmt.Sprintf("proxy host %q", h.Name), h.AccessListsMode, h.AccessLists); err != nil {
		return err
	}
	return validateLocations(fmt.Sprintf("proxy host %q", h.Name), h.Locations)
}

// validateLocations is the one location validator, shared by ProxyHost and by
// a discovery template/profile (which stamps its locations onto derived hosts
// and must therefore be held to the same rules at settings-write time). owner
// prefixes every error, e.g. `proxy host "x"`.
func validateLocations(owner string, locs []Location) error {
	for _, l := range locs {
		if l.Path == "" {
			return fmt.Errorf("%s: locations: location with empty path", owner)
		}
		if l.Upstream != nil {
			if l.UpstreamGroupRef != "" {
				return fmt.Errorf("%s: locations: location %q: upstream and upstreamGroupRef are mutually exclusive", owner, l.Path)
			}
			if err := l.Upstream.validate("upstream"); err != nil {
				return fmt.Errorf("%s: locations: location %q: %w", owner, l.Path, err)
			}
		}
		lo := fmt.Sprintf("%s: locations: location %q", owner, l.Path)
		if err := l.Auth.validateInline(lo); err != nil {
			return err
		}
		if err := l.RateLimit.validateInline(lo); err != nil {
			return err
		}
		if l.RateLimit != nil && l.RateLimit.Scope == RateLimitScopeHost {
			return fmt.Errorf("%s: rateLimit.scope: host is not allowed on a location's own block (it applies to that location only); set it on the host's block or a middleware", lo)
		}
		if err := validateAccessListsMode(lo, l.AccessListsMode, l.AccessLists); err != nil {
			return err
		}
	}
	return nil
}

// CloneLocations copies a location list so a host derived from a discovery
// template owns its own slices and pointers: assigning the template's straight
// through would give every derived host, and the settings object they came
// from, the same *Upstream, *AuthMiddleware and *RateLimitMiddleware (the
// reason Timeouts is copied by value at the derive sites).
func CloneLocations(ls []Location) []Location {
	if len(ls) == 0 {
		return nil
	}
	out := make([]Location, len(ls))
	for i, l := range ls {
		c := l
		if l.Upstream != nil {
			u := l.Upstream.Clone()
			c.Upstream = &u
		}
		if l.Auth != nil {
			a := *l.Auth
			c.Auth = &a
		}
		if l.RateLimit != nil {
			r := *l.RateLimit
			c.RateLimit = &r
		}
		c.Middlewares = append([]string(nil), l.Middlewares...)
		c.AccessLists = append([]string(nil), l.AccessLists...)
		out[i] = c
	}
	return out
}

// RedirectHost issues HTTP redirects for its domains.
type RedirectHost struct {
	ObjectMeta `json:",inline" yaml:",inline"`

	Domains      []string    `json:"domains" yaml:"domains"`
	TargetScheme string      `json:"targetScheme,omitempty" yaml:"targetScheme,omitempty"` // http|https|auto
	TargetDomain string      `json:"targetDomain" yaml:"targetDomain"`
	StatusCode   int         `json:"statusCode,omitempty" yaml:"statusCode,omitempty"` // 301|302|307|308
	PreservePath bool        `json:"preservePath,omitempty" yaml:"preservePath,omitempty"`
	TLS          TLSSettings `json:"tls,omitempty" yaml:"tls,omitempty"`
}

func (h RedirectHost) Kind() string { return "RedirectHost" }

func (h RedirectHost) Validate() error {
	if err := ValidateName(h.Name); err != nil {
		return err
	}
	if len(h.Domains) == 0 {
		return fmt.Errorf("redirect host %q: domains: at least one domain is required", h.Name)
	}
	if h.TargetDomain == "" {
		return fmt.Errorf("redirect host %q: targetDomain: is required", h.Name)
	}
	switch h.StatusCode {
	case 0, 301, 302, 307, 308:
	default:
		return fmt.Errorf("redirect host %q: statusCode: %d is not valid (want 301, 302, 307 or 308)", h.Name, h.StatusCode)
	}
	return nil
}

// Stream TLS modes (StreamTLS.Mode).
const (
	// StreamTLSPassthrough peeks the ClientHello for SNI and forwards the
	// connection byte-for-byte, encrypted end to end. gpm never sees plaintext
	// and needs no certificate.
	StreamTLSPassthrough = "passthrough"
	// StreamTLSTerminate completes the TLS handshake at gpm using the referenced
	// certificate and forwards plaintext to the backend.
	StreamTLSTerminate = "terminate"
)

// StreamTLS adds TLS awareness to a TCP stream host: SNI-based routing on a
// shared listen port, with the handshake either forwarded untouched
// (passthrough) or terminated at gpm (terminate).
//
// It is TCP-only. UDP carries no TLS record stream to inspect, so a UDP (or
// "both") stream host cannot express it - see StreamHost.Validate.
type StreamTLS struct {
	// Mode is passthrough or terminate. Required when tls is set.
	Mode string `json:"mode" yaml:"mode"`
	// SNIMatch lists the server names this host claims on its listen port.
	// Entries may be exact ("db.example.com") or a single-label wildcard
	// ("*.example.com"). It is REQUIRED for every host that shares its listen
	// port with another stream host - that is the only thing that makes two
	// hosts on one port separable. A host alone on its port may leave it empty
	// and take every connection.
	SNIMatch []string `json:"sniMatch,omitempty" yaml:"sniMatch,omitempty"`
	// CertificateRef names the Certificate used to terminate. Required in
	// terminate mode, and forbidden in passthrough (which never decrypts).
	CertificateRef string `json:"certificateRef,omitempty" yaml:"certificateRef,omitempty"`
}

func (t *StreamTLS) validate(hostName, protocol string) error {
	if t == nil {
		return nil
	}
	if protocol != "tcp" {
		return fmt.Errorf("stream host %q: tls: requires protocol tcp (TLS/SNI has no meaning for udp), got %q", hostName, protocol)
	}
	switch t.Mode {
	case StreamTLSPassthrough:
		if t.CertificateRef != "" {
			return fmt.Errorf("stream host %q: tls.certificateRef: is not allowed in passthrough mode (the connection is never decrypted)", hostName)
		}
	case StreamTLSTerminate:
		if t.CertificateRef == "" {
			return fmt.Errorf("stream host %q: tls.certificateRef: is required in terminate mode", hostName)
		}
	default:
		return fmt.Errorf("stream host %q: tls.mode: must be %s|%s, got %q", hostName, StreamTLSPassthrough, StreamTLSTerminate, t.Mode)
	}
	seen := map[string]bool{}
	for _, n := range t.SNIMatch {
		name := strings.ToLower(strings.TrimSpace(n))
		if name == "" {
			return fmt.Errorf("stream host %q: tls.sniMatch: contains an empty server name", hostName)
		}
		if !validSNIMatch(name) {
			return fmt.Errorf("stream host %q: tls.sniMatch: %q is invalid (want a hostname or a *.suffix wildcard)", hostName, n)
		}
		if seen[name] {
			return fmt.Errorf("stream host %q: tls.sniMatch: duplicate entry %q", hostName, name)
		}
		seen[name] = true
	}
	return nil
}

var sniLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validSNIMatch reports whether s is an acceptable SNI match: a dotted hostname,
// optionally prefixed with "*." for a single-level wildcard.
func validSNIMatch(s string) bool {
	s = strings.TrimPrefix(s, "*.")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !sniLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// StreamTarget is the backend a stream host forwards to. It mirrors Upstream's
// host/port vocabulary deliberately, minus the scheme: a raw TCP/UDP stream
// carries an arbitrary protocol, so an http/https scheme has no meaning for it.
type StreamTarget struct {
	Host string `json:"host" yaml:"host"`
	Port int    `json:"port" yaml:"port"`
}

func (t StreamTarget) validate(hostName string) error {
	if t.Host == "" {
		return fmt.Errorf("stream host %q: target.host: is required", hostName)
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("stream host %q: target.port: %d is out of range (1-65535)", hostName, t.Port)
	}
	return nil
}

// StreamHost forwards raw TCP/UDP from a listen port to a backend.
type StreamHost struct {
	ObjectMeta `json:",inline" yaml:",inline"`

	ListenPort int    `json:"listenPort" yaml:"listenPort"`
	Protocol   string `json:"protocol" yaml:"protocol"` // tcp | udp | both

	// Target is the backend this port forwards to.
	Target StreamTarget `json:"target" yaml:"target"`

	// LegacyForwardHost/LegacyForwardPort exist ONLY so a config still written in
	// the pre-target shape fails loudly instead of silently losing its backend.
	// Neither encoding/json nor yaml.v3 errors on an unknown key here, so the two
	// retired keys are decoded into these fields and rejected by Validate. They
	// are omitempty, so nothing gpm writes ever carries them.
	LegacyForwardHost string `json:"forwardHost,omitempty" yaml:"forwardHost,omitempty"`
	LegacyForwardPort int    `json:"forwardPort,omitempty" yaml:"forwardPort,omitempty"`

	// TLS opts a TCP stream host into SNI routing and/or TLS termination. nil
	// (the default) keeps the historical blind byte forwarder.
	TLS *StreamTLS `json:"tls,omitempty" yaml:"tls,omitempty"`

	// AccessLists gate the connection at L4 on the client IP, evaluated before
	// any backend is dialled. Only the IP/CIDR and geo dimensions of a list
	// apply - basic auth is an HTTP challenge/response and has nowhere to live
	// in a raw stream, so a list carrying basicAuth is rejected at validation
	// rather than silently ignored.
	AccessLists []string `json:"accessLists,omitempty" yaml:"accessLists,omitempty"`

	// IdleTimeout (Go duration, TCP only) closes a connection that carried no
	// data in either direction for this long. Empty: no idle limit.
	IdleTimeout string `json:"idleTimeout,omitempty" yaml:"idleTimeout,omitempty"`
	// MaxConnsPerSource (TCP only) caps the open connections one client address
	// (IPv6 by /56, as the UDP per-source session cap) may hold to this host; a
	// connection over the cap is closed before the backend is dialled. 0: no cap.
	MaxConnsPerSource int `json:"maxConnsPerSource,omitempty" yaml:"maxConnsPerSource,omitempty"`
	// MaxConns (TCP only) caps the open connections to this host from all
	// clients together; a connection over the cap is closed before a TLS
	// handshake or a backend dial. 0: no cap.
	MaxConns int `json:"maxConns,omitempty" yaml:"maxConns,omitempty"`
	// NewSessionsPerMinute (UDP only) caps how many new sessions one client
	// address (IPv6 by /56) may open per minute, with a burst of the same size;
	// a packet that would open one over the limit is dropped before the backend
	// is dialled. Packets on an open session are never limited. 0: no limit.
	NewSessionsPerMinute int `json:"newSessionsPerMinute,omitempty" yaml:"newSessionsPerMinute,omitempty"`
}

func (h StreamHost) Kind() string { return "StreamHost" }

func (h StreamHost) Validate() error {
	if err := ValidateName(h.Name); err != nil {
		return err
	}
	switch h.Protocol {
	case "tcp", "udp", "both":
	default:
		return fmt.Errorf("stream host %q: protocol: must be tcp|udp|both, got %q", h.Name, h.Protocol)
	}
	if h.ListenPort < 1 || h.ListenPort > 65535 {
		return fmt.Errorf("stream host %q: listenPort: %d is out of range (1-65535)", h.Name, h.ListenPort)
	}
	if h.LegacyForwardHost != "" || h.LegacyForwardPort != 0 {
		return fmt.Errorf("stream host %q: target: forwardHost/forwardPort were replaced by a single target; write `target: {host: <host>, port: <port>}` instead", h.Name)
	}
	if err := h.Target.validate(h.Name); err != nil {
		return err
	}
	if err := h.TLS.validate(h.Name, h.Protocol); err != nil {
		return err
	}
	if h.IdleTimeout != "" {
		if durationOr(h.IdleTimeout, 0) == 0 {
			return fmt.Errorf("stream host %q: idleTimeout: must be a duration > 0 (e.g. \"10m\", \"1h\"), got %q", h.Name, h.IdleTimeout)
		}
	}
	if h.MaxConnsPerSource < 0 {
		return fmt.Errorf("stream host %q: maxConnsPerSource: must be >= 0, got %d", h.Name, h.MaxConnsPerSource)
	}
	if h.MaxConns < 0 {
		return fmt.Errorf("stream host %q: maxConns: must be >= 0, got %d", h.Name, h.MaxConns)
	}
	if h.Protocol == "udp" && h.MaxConns != 0 {
		return fmt.Errorf("stream host %q: maxConns applies to TCP only; protocol is udp (see newSessionsPerMinute for UDP)", h.Name)
	}
	if h.Protocol == "udp" && (h.IdleTimeout != "" || h.MaxConnsPerSource != 0) {
		return fmt.Errorf("stream host %q: idleTimeout and maxConnsPerSource apply to TCP only; protocol is udp (see newSessionsPerMinute for UDP)", h.Name)
	}
	if h.NewSessionsPerMinute < 0 {
		return fmt.Errorf("stream host %q: newSessionsPerMinute: must be >= 0, got %d", h.Name, h.NewSessionsPerMinute)
	}
	if h.Protocol == "tcp" && h.NewSessionsPerMinute != 0 {
		return fmt.Errorf("stream host %q: newSessionsPerMinute applies to UDP only; protocol is tcp (see maxConnsPerSource for TCP)", h.Name)
	}
	return nil
}

// SNINames returns this stream host's lower-cased SNI matches, or nil when it
// does not route by SNI.
func (h StreamHost) SNINames() []string {
	if h.TLS == nil || len(h.TLS.SNIMatch) == 0 {
		return nil
	}
	out := make([]string, 0, len(h.TLS.SNIMatch))
	for _, n := range h.TLS.SNIMatch {
		out = append(out, strings.ToLower(strings.TrimSpace(n)))
	}
	return out
}

// ParkedHost serves a 404 (or custom status) for claimed domains: it reserves a
// name without serving anything, absorbing unmatched vhosts so nothing leaks to
// a default host.
type ParkedHost struct {
	ObjectMeta `json:",inline" yaml:",inline"`

	Domains    []string    `json:"domains" yaml:"domains"`
	StatusCode int         `json:"statusCode,omitempty" yaml:"statusCode,omitempty"` // default 404
	TLS        TLSSettings `json:"tls,omitempty" yaml:"tls,omitempty"`
}

func (h ParkedHost) Kind() string { return "ParkedHost" }

func (h ParkedHost) Validate() error {
	if err := ValidateName(h.Name); err != nil {
		return err
	}
	if len(h.Domains) == 0 {
		return fmt.Errorf("parked host %q: domains: at least one domain is required", h.Name)
	}
	return nil
}
