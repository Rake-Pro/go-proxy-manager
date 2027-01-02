package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template/parse"
	"time"

	"go.yaml.in/yaml/v3"
)

// AdminAuthSettings governs how operators authenticate to the admin panel.
type AdminAuthSettings struct {
	// Providers names IdentityProvider objects allowed to log into the panel.
	Providers []string `json:"providers,omitempty" yaml:"providers,omitempty"`
	// LocalLoginEnabled keeps username/password login available (anti-lockout).
	LocalLoginEnabled bool `json:"localLoginEnabled" yaml:"localLoginEnabled"`
	// SSOOnly enforces SSO and disables local login entirely. Recovery from an
	// SSO outage is by redeploying with local login re-enabled (no in-band
	// break-glass: a network-position-trusted local door is a spoofing risk).
	SSOOnly bool `json:"ssoOnly,omitempty" yaml:"ssoOnly,omitempty"`
}

// AdminLoginProviderTypes are the IdentityProvider types that can actually
// produce a sign-in button on the admin login page (see
// internal/auth.Authenticator.LoginOptions). A forward-auth or auth-request
// provider authenticates DATA-PLANE traffic through a middleware; it renders
// nothing on the panel's own login page, so naming one in adminAuth.providers
// grants no way in.
var AdminLoginProviderTypes = []string{IdPTypeOIDC}

// adminLoginCapable reports whether an IdentityProvider of this type renders an
// admin sign-in button.
func adminLoginCapable(idpType string) bool {
	for _, t := range AdminLoginProviderTypes {
		if idpType == t {
			return true
		}
	}
	return false
}

// AdminLoginIssues is what is wrong with the panel's SSO sign-in in a config.
type AdminLoginIssues struct {
	// Unresolved has one error per adminAuth.providers entry that names no
	// identity provider, or one whose type renders no sign-in button.
	Unresolved []error
	// Lockout is set when no listed provider can sign anyone in. It says why for
	// each of them, the unresolved ones included.
	Lockout error
}

// AdminLoginIssues checks adminAuth.providers against the identity providers
// that actually EXIST, and is the anti-lockout guard Validate cannot be: a
// Settings value on its own knows only that the provider list is non-empty.
//
// It has something to say only while the local password form is off (ssoOnly, or
// localLoginEnabled: false), which makes the SSO buttons the only door. A
// provider opens it when AdminLoginError has no objection, the conditions the
// authenticator itself applies. A total lockout is recoverable only by editing
// git and redeploying, so landing the error on the write that causes it is the
// difference between a typo and an outage. With the local form on, an
// unresolved name is a dead button and is left to the operator.
func (s Settings) AdminLoginIssues(cfg Config) AdminLoginIssues {
	a := s.AdminAuth
	if !a.SSOOnly && a.LocalLoginEnabled {
		return AdminLoginIssues{}
	}
	idps := map[string]IdentityProvider{}
	for _, p := range cfg.IdentityProviders {
		idps[p.Name] = p
	}
	var out AdminLoginIssues
	var reasons []string
	usable := false
	for _, name := range a.Providers {
		p, ok := idps[name]
		why := ""
		switch {
		case !ok:
			why = "which does not exist"
		case !adminLoginCapable(p.Type):
			why = fmt.Sprintf("whose type is %q; only %s providers sign admins in", p.Type, strings.Join(AdminLoginProviderTypes, ", "))
		}
		if why != "" {
			out.Unresolved = append(out.Unresolved, refError("", "adminAuth", "providers", name, "names identityProvider %q, %s (correct the name or remove it)", name, why))
		} else if err := p.AdminLoginError(s.ExternalBaseURL); err != nil {
			why = "but " + err.Error()
		} else {
			usable = true
		}
		reasons = append(reasons, fmt.Sprintf("identityProvider %q, %s", name, why))
	}
	if usable {
		return out
	}
	policy, undo := "adminAuth.ssoOnly", "turn ssoOnly off"
	if !a.SSOOnly {
		policy, undo = "adminAuth.localLoginEnabled off", "turn localLoginEnabled on"
	}
	if len(reasons) == 0 {
		reasons = []string{"no identityProvider"} // Validate refuses this one first
	}
	// Keyed without an object: the state is one, whichever providers and
	// whichever policy cause it.
	out.Lockout = &RefError{Field: "adminAuth", text: fmt.Sprintf("adminAuth.providers: names %s; with %s there is no local password form, so nobody could sign in to the admin panel (fix a provider or %s)",
		strings.Join(reasons, "; and "), policy, undo)}
	return out
}

// WebhookConfig is a single outbound lifecycle webhook: gpm POSTs a small JSON
// event to URL after every successful config change (create/update/delete,
// restore, revert, settings). Dispatch is asynchronous and best-effort, so a slow
// or unreachable endpoint never blocks or fails the config write.
type WebhookConfig struct {
	// Name is a stable identifier for the target (shown in logs).
	Name string `json:"name" yaml:"name"`
	// URL is the absolute http(s) endpoint that receives the POST, or a value
	// that is wholly a ${ENV:...} / ${FILE:...} placeholder resolved at dispatch
	// (see ResolveURL).
	URL string `json:"url" yaml:"url"`
	// Secret, if set, signs every delivery: the receiver gets the signing time in
	// X-GPM-Webhook-Timestamp and "v1=" + hex(HMAC-SHA256(secret, time + "." +
	// body)) in X-GPM-Webhook-Signature, never the secret itself, so it
	// can authenticate the call. Stored as a placeholder, resolved at dispatch.
	Secret Secret `json:"secret,omitempty" yaml:"secret,omitempty"`
	// Disabled keeps the target in config without firing it.
	Disabled bool `json:"disabled,omitempty" yaml:"disabled,omitempty"`
}

// Notification target types (NotificationTarget.Type).
const (
	NotificationTypeNtfy    = "ntfy"
	NotificationTypeDiscord = "discord"
	NotificationTypeGeneric = "generic"
)

// Notification event kinds (NotificationTarget.Events, DefaultNotificationEvents).
const (
	EventCertRenewalFailed = "cert.renewal_failed"
	EventCertExpiring      = "cert.expiring"
	EventCertExpired       = "cert.expired"
	EventUpstreamUnhealthy = "upstream.unhealthy"
	EventUpstreamRecovered = "upstream.recovered"
	EventACMEAccountError  = "acme.account_error"
	EventDiscoveryFrozen   = "discovery.frozen"
	EventConfigChanged     = "config.changed"
)

// notificationEventKinds is every event kind a target may subscribe to. Order
// matches the list above; used for validation and for DefaultNotificationEvents.
var notificationEventKinds = []string{
	EventCertRenewalFailed, EventCertExpiring, EventCertExpired,
	EventUpstreamUnhealthy, EventUpstreamRecovered,
	EventACMEAccountError, EventDiscoveryFrozen, EventConfigChanged,
}

// DefaultNotificationEvents is the event set a target subscribes to when its
// own Events list is empty. EventConfigChanged is deliberately excluded: it
// fires on every save, which is noisy by default and opt-in per target.
func DefaultNotificationEvents() []string {
	out := make([]string, 0, len(notificationEventKinds)-1)
	for _, k := range notificationEventKinds {
		if k != EventConfigChanged {
			out = append(out, k)
		}
	}
	return out
}

func isNotificationEventKind(k string) bool {
	for _, known := range notificationEventKinds {
		if k == known {
			return true
		}
	}
	return false
}

// NotificationTarget is a single outbound alert receiver: gpm POSTs a
// formatted message when an enabled, subscribed event fires (renewal failure,
// approaching/actual cert expiry, upstream health flap, ACME account error,
// a frozen discovery reconciler, or an opt-in config change). Delivery is
// asynchronous and best-effort, mirroring WebhookConfig - see internal/notify.
type NotificationTarget struct {
	// Name is a stable identifier for the target (shown in logs and status).
	Name string `json:"name" yaml:"name"`
	// Type selects the payload shape and how Secret is used: "ntfy" (topic URL,
	// optional bearer access token), "discord" (webhook URL, Secret unused),
	// "generic" (JSON envelope, optional bearer token).
	Type string `json:"type" yaml:"type"`
	// URL is the absolute http(s) endpoint that receives the notification: an
	// ntfy topic URL, a Discord webhook URL (must contain "/api/webhooks/"), or
	// any http(s) endpoint for "generic". It may instead be wholly a
	// ${ENV:...} / ${FILE:...} placeholder, resolved at dispatch (see ResolveURL).
	URL string `json:"url" yaml:"url"`
	// Secret, if set, authenticates the call: an ntfy access token or a generic
	// bearer token, sent as "Authorization: Bearer <value>". Unused for discord
	// (the webhook URL itself is the credential). Stored as a placeholder,
	// resolved at dispatch.
	Secret Secret `json:"secret,omitempty" yaml:"secret,omitempty"`
	// Disabled keeps the target in config without firing it.
	Disabled bool `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	// Events is the subset of notification kinds this target receives. Empty
	// selects DefaultNotificationEvents().
	Events []string `json:"events,omitempty" yaml:"events,omitempty"`
}

// ResolveURL returns the URL a delivery to this webhook is sent to.
func (w WebhookConfig) ResolveURL() (string, error) {
	return resolveOutboundURL("webhook", w.Name, w.URL, false)
}

// ResolveURL returns the URL a send to this notification target goes to.
func (t NotificationTarget) ResolveURL() (string, error) {
	return resolveOutboundURL("notification target", t.Name, t.URL, t.Type == NotificationTypeDiscord)
}

// resolveOutboundURL returns a literal url unchanged: it was shape-checked at
// write time. A url that is wholly a placeholder (Secret.IsPlaceholder) cannot
// be checked there, so it is resolved here and held to the same rules: an
// absolute http(s) URL, and for discord a path containing "/api/webhooks/".
// The resolved value is the credential, so no error from here carries it or
// any part of it, host included; errors name the target and the placeholder
// instead. The senders hide the transport errors of such a url the same way
// (webhook.PlaceholderTransportCause). A url that mixes
// literal text and a placeholder is a literal, as it always was.
func resolveOutboundURL(what, name, raw string, discord bool) (string, error) {
	ref := Secret(raw)
	if !ref.IsPlaceholder() {
		return raw, nil
	}
	placeholder := strings.TrimSpace(raw)
	v, err := ref.Resolve()
	if err != nil {
		return "", fmt.Errorf("%s %q: url %s: %w", what, name, placeholder, err)
	}
	v = strings.TrimSpace(v)
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%s %q: url %s does not resolve to an absolute http(s) URL", what, name, placeholder)
	}
	if discord && !strings.Contains(v, "/api/webhooks/") {
		return "", fmt.Errorf("%s %q is a discord target, so url %s must resolve to a URL containing \"/api/webhooks/\"", what, name, placeholder)
	}
	return v, nil
}

// NotificationsSettings configures outbound alerting (settings.notifications).
// The zero value (no targets) is inert: nothing is sent, matching every
// existing deployment before this feature.
type NotificationsSettings struct {
	// Targets are the configured receivers.
	Targets []NotificationTarget `json:"targets,omitempty" yaml:"targets,omitempty"`
	// ExpiringThresholdDays is how close to expiry an ACME certificate must be
	// before it appears in the daily cert.expiring digest. 0 selects
	// DefaultExpiringThresholdDays.
	ExpiringThresholdDays int `json:"expiringThresholdDays,omitempty" yaml:"expiringThresholdDays,omitempty"`
}

// DefaultExpiringThresholdDays is ExpiringThresholdDays' fallback: two weeks'
// notice before an ACME certificate expires, which is comfortably inside the
// 30-day renewal window (see DefaultRenewBefore in internal/acme) so an
// operator sees the digest before a stuck renewal becomes an outage.
const DefaultExpiringThresholdDays = 14

// ExpiringThreshold returns the configured digest threshold, or
// DefaultExpiringThresholdDays when unset.
func (n NotificationsSettings) ExpiringThreshold() int {
	if n.ExpiringThresholdDays <= 0 {
		return DefaultExpiringThresholdDays
	}
	return n.ExpiringThresholdDays
}

func (n NotificationsSettings) validate() error {
	seen := map[string]struct{}{}
	for i, t := range n.Targets {
		if err := ValidateName(t.Name); err != nil {
			return fmt.Errorf("notifications.targets[%d]: %w", i, err)
		}
		if _, dup := seen[t.Name]; dup {
			return fmt.Errorf("notifications.targets: duplicate target name %q", t.Name)
		}
		seen[t.Name] = struct{}{}
		switch t.Type {
		case NotificationTypeNtfy, NotificationTypeDiscord, NotificationTypeGeneric:
		default:
			return fmt.Errorf("notifications.targets: target %q type must be one of %s/%s/%s, got %q",
				t.Name, NotificationTypeNtfy, NotificationTypeDiscord, NotificationTypeGeneric, t.Type)
		}
		// A placeholder url is shape-checked once resolved, at send time
		// (ResolveURL): the secret may not exist where the config is edited.
		if !Secret(t.URL).IsPlaceholder() {
			u, err := url.Parse(t.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("notifications.targets: target %q url must be an absolute http(s) URL, got %q", t.Name, RedactURL(t.URL))
			}
			if t.Type == NotificationTypeDiscord && !strings.Contains(t.URL, "/api/webhooks/") {
				return fmt.Errorf("notifications.targets: target %q is a discord target, so its url must contain \"/api/webhooks/\"", t.Name)
			}
		}
		for _, ev := range t.Events {
			if !isNotificationEventKind(ev) {
				return fmt.Errorf("notifications.targets: target %q has unknown event kind %q", t.Name, ev)
			}
		}
	}
	if n.ExpiringThresholdDays < 0 {
		return fmt.Errorf("notifications.expiringThresholdDays: must not be negative, got %d", n.ExpiringThresholdDays)
	}
	return nil
}

// DefaultProxyProtocolTimeout bounds how long a trusted peer has to deliver a
// complete PROXY protocol header before the connection is closed. It is short on
// purpose: the header is the very first thing a conforming sender writes, so a
// stall is a broken or hostile peer, not a slow one.
const DefaultProxyProtocolTimeout = 5 * time.Second

// maxProxyProtocolTimeout caps the configurable header deadline. A large value
// would let a trusted-CIDR peer pin a connection (and its file descriptor) for
// that long by opening a socket and never writing the header.
const maxProxyProtocolTimeout = time.Minute

// ProxyProtocolSettings enables inbound HAProxy PROXY protocol (v1 and v2) on
// the data-plane HTTP/HTTPS listeners and on every TCP stream listener, so gpm
// behind an L4 load balancer sees the real client address instead of the
// balancer's.
//
// The header is honoured ONLY from a peer inside TrustedCIDRs. From anyone else
// the bytes are treated as ordinary payload and the connection peer stays the
// client IP - a PROXY header is an unauthenticated claim about who the client
// is, so accepting one from an arbitrary peer would let any client assert any
// source address and walk straight through IP access lists, geo rules, rate
// limits and the basic-auth lockout.
type ProxyProtocolSettings struct {
	// Enabled turns header parsing on. Off (the default) leaves every listener
	// byte-for-byte as it was.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// TrustedCIDRs are the peers whose PROXY header is believed: the addresses of
	// your load balancers, as CIDRs or bare IPs. Required when Enabled - there is
	// no "trust everyone" mode.
	TrustedCIDRs []string `json:"trustedCIDRs,omitempty" yaml:"trustedCIDRs,omitempty"`
	// Timeout is the deadline for reading a complete header from a trusted peer,
	// as a Go duration ("5s"). Empty selects DefaultProxyProtocolTimeout.
	Timeout string `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// HeaderTimeout returns the configured header deadline, or the default when
// unset or unparseable (Validate rejects an unparseable value at write time, so
// this fallback only covers a config that predates validation).
func (p *ProxyProtocolSettings) HeaderTimeout() time.Duration {
	if p == nil || p.Timeout == "" {
		return DefaultProxyProtocolTimeout
	}
	d, err := time.ParseDuration(p.Timeout)
	if err != nil || d <= 0 {
		return DefaultProxyProtocolTimeout
	}
	return d
}

func (p *ProxyProtocolSettings) validate() error {
	if p == nil || !p.Enabled {
		return nil
	}
	if len(p.TrustedCIDRs) == 0 {
		return fmt.Errorf("proxyProtocol.trustedCIDRs: is required when proxyProtocol.enabled is true (a PROXY header from an untrusted peer would let any client spoof its source IP)")
	}
	for _, c := range p.TrustedCIDRs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			if net.ParseIP(c) == nil {
				return fmt.Errorf("proxyProtocol.trustedCIDRs: invalid cidr/ip %q", c)
			}
		}
	}
	if p.Timeout != "" {
		d, err := time.ParseDuration(p.Timeout)
		if err != nil {
			return fmt.Errorf("proxyProtocol.timeout: %q is not a duration (e.g. 5s)", p.Timeout)
		}
		if d <= 0 || d > maxProxyProtocolTimeout {
			return fmt.Errorf("proxyProtocol.timeout: %s is out of range (0 < timeout <= %s)", d, maxProxyProtocolTimeout)
		}
	}
	return nil
}

// ValidateTrustedProxies checks that every entry of a trustedProxies list parses
// as a CIDR or a bare IP. field names the YAML key, so the same validator serves
// settings.trustedProxies and a proxy host's override.
//
// A wildcard entry (0.0.0.0/0, ::/0) is NOT an error - an operator on a closed
// network may genuinely mean it - but it makes the client IP entirely
// client-controlled, so callers warn about it; see TrustedProxyWildcards.
func ValidateTrustedProxies(field string, entries []string) error {
	for i, c := range entries {
		if strings.TrimSpace(c) == "" {
			return fmt.Errorf("%s[%d]: empty entry", field, i)
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			if net.ParseIP(c) == nil {
				return fmt.Errorf("%s: invalid cidr/ip %q (expected a CIDR like 10.0.0.0/8 or a bare address)", field, c)
			}
		}
	}
	return nil
}

// TrustedProxyWildcards returns the entries of a trustedProxies list whose mask
// covers the whole address space (0.0.0.0/0 or ::/0). Trusting every peer means
// believing any X-Forwarded-For, which hands every client control of the IP that
// access lists, geo, rate limits and every allowFrom exemption compare.
func TrustedProxyWildcards(entries []string) []string {
	var out []string
	for _, c := range entries {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			out = append(out, c)
		}
	}
	return out
}

// ErrorPagesConfig configures custom HTML pages served for errors gpm ITSELF
// generates - upstream unreachable (502/504), no healthy upstream, access
// denied (access-list/guard/geo), rate-limited (429), a parked host, or a host
// whose middleware/access-list reference cannot be resolved (503). The
// upstream's own error response is left untouched unless its status is also
// listed in InterceptUpstream. See dataplane's error-page renderer.
type ErrorPagesConfig struct {
	// Dir is a directory of html/template files named "<status>.html" (e.g.
	// "502.html") plus an optional "default.html" fallback, relative to the
	// managed cert store - confined exactly like a custom certificate's files
	// (no absolute path, no ".."), so config can never point the loader at an
	// arbitrary host file.
	Dir string `json:"dir,omitempty" yaml:"dir,omitempty"`
	// Inline maps a status code (as a decimal string, e.g. "502") - or the
	// literal "default" for the fallback - directly to html/template source,
	// for a handful of pages an operator would rather keep in config than mount
	// a directory.
	Inline map[string]string `json:"inline,omitempty" yaml:"inline,omitempty"`
	// InterceptUpstream lists status codes for which the UPSTREAM's own error
	// response body is also replaced by the configured page (by default only
	// errors gpm itself generates are replaced, never the upstream's own).
	InterceptUpstream []int `json:"interceptUpstream,omitempty" yaml:"interceptUpstream,omitempty"`
}

// DefaultMaintenanceRetryAfter is the Retry-After (seconds) sent with every
// maintenance 503 when MaintenanceSettings.RetryAfterSeconds is unset: five
// minutes. It is short enough that a client re-checks within a typical
// maintenance window and long enough that a fleet of retrying clients does not
// hammer an edge that is deliberately down.
const DefaultMaintenanceRetryAfter = 300

// maxMaintenanceRetryAfter caps the configurable Retry-After at 24h. A larger
// value is indistinguishable from "gone" to a crawler and would keep clients
// away long after the window closed.
const maxMaintenanceRetryAfter = 86400

// MaintenanceSettings is the fleet-wide downtime switch. It is the global half
// of maintenance mode; the per-host half is ProxyHost.Maintenance.
//
// While a host is in maintenance gpm answers every request to it itself, with a
// 503 and a Retry-After, and never dials the upstream. The page served is the
// configured errorPages template for 503 (host override first, then the
// settings-level pages, exactly like every other gpm-generated error), or gpm's
// built-in maintenance body when neither configures one.
//
// Only proxy hosts are affected. Redirect, parked and stream hosts proxy
// nothing to take out of service, so they keep serving.
type MaintenanceSettings struct {
	// Enabled puts EVERY proxy host into maintenance, whatever its own
	// maintenance flag says: the global toggle wins over a per-host false, so an
	// operator can take the whole edge down (and bring it back) with one write.
	// Off (the default) leaves each host to its own flag.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// RetryAfterSeconds is the Retry-After header value on every maintenance
	// response. 0 (the default) selects DefaultMaintenanceRetryAfter.
	RetryAfterSeconds int `json:"retryAfterSeconds,omitempty" yaml:"retryAfterSeconds,omitempty"`
}

// EffectiveRetryAfter returns RetryAfterSeconds, or DefaultMaintenanceRetryAfter
// when unset.
func (m MaintenanceSettings) EffectiveRetryAfter() int {
	if m.RetryAfterSeconds > 0 {
		return m.RetryAfterSeconds
	}
	return DefaultMaintenanceRetryAfter
}

func (m MaintenanceSettings) validate() error {
	if m.RetryAfterSeconds < 0 || m.RetryAfterSeconds > maxMaintenanceRetryAfter {
		return fmt.Errorf("maintenance.retryAfterSeconds: %d is out of range (0-%d)", m.RetryAfterSeconds, maxMaintenanceRetryAfter)
	}
	return nil
}

// SecurityScope selects which responses a configured security header applies to.
// The empty scope is normalised to SecurityScopeAll (today's behaviour), so an
// old plain-string-map config keeps working unchanged.
type SecurityScope string

const (
	// SecurityScopeAll applies the header to both gpm-generated and proxied
	// upstream responses (set-if-absent on each). This is the default.
	SecurityScopeAll SecurityScope = "all"
	// SecurityScopeGenerated applies the header ONLY to responses gpm itself
	// writes (auth-gate refusals, sign-in redirects, error pages, the
	// path-rejection 400, the no-such-host 404, parked/redirect hosts) and NEVER
	// to a proxied upstream response. This is the safe placement for headers like
	// Content-Security-Policy frame-ancestors and Permissions-Policy, which can
	// break a proxied app that ships none of its own.
	SecurityScopeGenerated SecurityScope = "generated-only"
	// SecurityScopeProxied applies the header ONLY to proxied upstream responses
	// (still set-if-absent) and never to a gpm-generated response - for headers
	// meaningful only alongside real app content.
	SecurityScopeProxied SecurityScope = "proxied-only"
)

// SecurityHeaderValue is one configured response header: its value plus the
// scope selecting which responses it lands on. It is the map value of both
// settings.securityHeaders and proxyHost.securityHeaders.
//
// Backward compatibility: the config/API historically stored securityHeaders as
// a plain map[string]string (name -> value, no scope). Both wire formats still
// accept that form - a bare string unmarshals to this struct with an empty scope
// (which the data plane treats as SecurityScopeAll), or an object
// {value, scope} carries an explicit scope. The marshallers invert it: an
// all-scope (or empty-scope) header marshals back to a bare string, so an
// unchanged config round-trips byte-for-byte and existing API consumers keep
// seeing plain strings; only a header carrying a non-default scope marshals as
// the {value, scope} object.
type SecurityHeaderValue struct {
	Value string        `json:"value" yaml:"value"`
	Scope SecurityScope `json:"scope,omitempty" yaml:"scope,omitempty"`
}

// securityHeaderObject is the object wire form, used by the (un)marshallers so
// the struct's own methods can accept/emit either shape without recursing.
type securityHeaderObject struct {
	Value string        `json:"value" yaml:"value"`
	Scope SecurityScope `json:"scope,omitempty" yaml:"scope,omitempty"`
}

// UnmarshalJSON accepts either the legacy bare string ("name": "value") or the
// scoped object ("name": {"value": ..., "scope": ...}).
func (v *SecurityHeaderValue) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v.Value, v.Scope = s, ""
		return nil
	}
	var o securityHeaderObject
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	v.Value, v.Scope = o.Value, o.Scope
	return nil
}

// MarshalJSON emits a bare string for an all/empty-scope header (so old-form
// config and API responses are unchanged) and the {value, scope} object only
// when a non-default scope is set.
func (v SecurityHeaderValue) MarshalJSON() ([]byte, error) {
	if v.Scope == "" || v.Scope == SecurityScopeAll {
		return json.Marshal(v.Value)
	}
	return json.Marshal(securityHeaderObject(v))
}

// UnmarshalYAML mirrors UnmarshalJSON: a scalar node is the legacy bare value; a
// mapping node is the scoped object.
func (v *SecurityHeaderValue) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		v.Value, v.Scope = n.Value, ""
		return nil
	}
	var o securityHeaderObject
	if err := n.Decode(&o); err != nil {
		return err
	}
	v.Value, v.Scope = o.Value, o.Scope
	return nil
}

// MarshalYAML mirrors MarshalJSON.
func (v SecurityHeaderValue) MarshalYAML() (interface{}, error) {
	if v.Scope == "" || v.Scope == SecurityScopeAll {
		return v.Value, nil
	}
	return securityHeaderObject(v), nil
}

// RecommendedSecurityHeaders is a safe, paste-ready default set operators can
// copy into settings.securityHeaders. It is documentation only: gpm ships
// NOTHING by default (an empty map is today's behaviour), so an existing
// deployment is never surprised by a new header. Content-Security-Policy
// (frame-ancestors) and Permissions-Policy are placed at scope generated-only:
// safe on gpm's own pages but liable to break a proxied app that ships none of
// its own (see docs/reference/config/settings/security-headers.md). The rest
// are scope all.
var RecommendedSecurityHeaders = map[string]SecurityHeaderValue{
	"X-Content-Type-Options":  {Value: "nosniff", Scope: SecurityScopeAll},
	"Referrer-Policy":         {Value: "strict-origin-when-cross-origin", Scope: SecurityScopeAll},
	"X-Frame-Options":         {Value: "DENY", Scope: SecurityScopeAll},
	"Permissions-Policy":      {Value: "geolocation=(), camera=(), microphone=()", Scope: SecurityScopeGenerated},
	"Content-Security-Policy": {Value: "frame-ancestors 'none'", Scope: SecurityScopeGenerated},
}

// hopByHopHeaders are the RFC 7230 connection-scoped headers. They are
// meaningless (and dangerous) as a configured, per-response header, so
// securityHeaders rejects them.
var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

// validHeaderValue reports whether v is a valid HTTP field value: no CR, LF or
// NUL and no other control byte except horizontal tab. This is what blocks a
// configured value from injecting an extra response header (CRLF injection).
func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// validateSecurityHeaders validates a settings- or host-level securityHeaders
// map: every key must be a valid RFC 7230 field-name token, keys are
// de-duplicated case-insensitively (so a header is declared exactly once, at one
// scope - it cannot appear at two different scopes), Strict-Transport-Security
// is refused (the per-host hsts setting owns it), hop-by-hop headers are
// refused, every value must be free of CR/LF/control bytes, and every scope must
// be one of the three known values (the empty scope is allowed and means "all").
func validateSecurityHeaders(m map[string]SecurityHeaderValue) error {
	seen := make(map[string]struct{}, len(m))
	for k, v := range m {
		if !validHeaderName(k) {
			return fmt.Errorf("securityHeaders: %q is not a valid header name", k)
		}
		lk := strings.ToLower(k)
		if lk == "strict-transport-security" {
			return fmt.Errorf("securityHeaders: Strict-Transport-Security is managed by the per-host hsts setting, not securityHeaders")
		}
		if hopByHopHeaders[lk] {
			return fmt.Errorf("securityHeaders: %q is a hop-by-hop header and cannot be set as a response header", k)
		}
		if _, dup := seen[lk]; dup {
			return fmt.Errorf("securityHeaders: duplicate header %q (names are case-insensitive; a header is declared once, at one scope)", k)
		}
		seen[lk] = struct{}{}
		if !validHeaderValue(v.Value) {
			return fmt.Errorf("securityHeaders: header %q value contains an invalid character (CR/LF/control)", k)
		}
		switch v.Scope {
		case "", SecurityScopeAll, SecurityScopeGenerated, SecurityScopeProxied:
		default:
			return fmt.Errorf("securityHeaders: header %q has unknown scope %q (want %q, %q, or %q)", k, v.Scope, SecurityScopeAll, SecurityScopeGenerated, SecurityScopeProxied)
		}
	}
	return nil
}

// unstrippableHeaders are response headers that carry the response's own
// semantics rather than a backend detail, so removing one corrupts the response
// instead of hiding an implementation. They are refused alongside the hop-by-hop
// set.
//
// Content-Type is the sharpest of them: net/http falls back to
// DetectContentType when a handler sets no Content-Type, so stripping it hands
// the body to content sniffing - a JSON or text response whose bytes happen to
// look like markup would be re-labelled text/html, turning a config typo into
// stored XSS. Content-Length and Content-Encoding are framing and body encoding
// (dropping Content-Encoding leaves a gzip body labelled as plain), Vary is the
// cache key (dropping it lets a shared cache serve one variant to every client),
// and Location is the entire meaning of a 3xx.
//
// The Sec-Websocket-* trio is here for the same reason, and matters because 101
// Upgrade responses ARE in scope for stripping: Sec-Websocket-Accept is the
// server's proof it understood the handshake, and every browser aborts the
// connection without it, so stripping one would break WebSockets on the host
// entirely. Protocol and Extensions are the negotiated result the client must
// see. (These are the canonical MIME forms - textproto lower-cases the "S" in
// "WebSocket" - but the check is case-insensitive regardless.)
//
// Set-Cookie and WWW-Authenticate are deliberately NOT here. Both are sharp -
// stripping the backend's Set-Cookie breaks that app's own sessions, and
// stripping WWW-Authenticate suppresses its basic-auth challenge - but both are
// legitimate operator choices, and stripping only ever touches what the upstream
// sent (see the data plane's ModifyResponse hook), never a cookie gpm's own
// forward-auth refresh added. They are documented as sharp edges instead of
// refused.
var unstrippableHeaders = map[string]bool{
	"content-encoding":         true,
	"content-length":           true,
	"content-type":             true,
	"location":                 true,
	"vary":                     true,
	"sec-websocket-accept":     true,
	"sec-websocket-protocol":   true,
	"sec-websocket-extensions": true,
}

// validateStripResponseHeaders validates a settings- or host-level
// stripResponseHeaders list: every entry must be a valid RFC 7230 field-name
// token (an empty or malformed name is a config error, not a silent no-op),
// entries are de-duplicated case-insensitively (a header is named once; matching
// is case-insensitive anyway), and hop-by-hop and response-semantic headers are
// refused (see unstrippableHeaders).
//
// There is deliberately NO denylist for the headers gpm itself sets: stripping
// happens on the UPSTREAM's response header map, before those headers are copied
// onto the client response, so nothing gpm adds (securityHeaders, HSTS,
// X-Robots-Tag, a forward-auth Set-Cookie refresh, gzip's Content-Encoding, a
// headers middleware's setResponse) is reachable by it in the first place.
func validateStripResponseHeaders(names []string) error {
	seen := make(map[string]struct{}, len(names))
	for _, k := range names {
		if !validHeaderName(k) {
			return fmt.Errorf("stripResponseHeaders: %q is not a valid header name", k)
		}
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] {
			return fmt.Errorf("stripResponseHeaders: %q is a hop-by-hop header and cannot be stripped (it carries the response's own framing)", k)
		}
		if unstrippableHeaders[lk] {
			return fmt.Errorf("stripResponseHeaders: %q carries the response's own semantics and cannot be stripped", k)
		}
		if _, dup := seen[lk]; dup {
			return fmt.Errorf("stripResponseHeaders: duplicate header %q (names are case-insensitive)", k)
		}
		seen[lk] = struct{}{}
	}
	return nil
}

// StripResponseHeaderRefused reports whether a header name is refused by
// stripResponseHeaders validation (hop-by-hop or response-semantic). It is
// exported for the data plane's defence-in-depth compile step, which drops such
// a name rather than trusting that every config reaching it passed validation.
func StripResponseHeaderRefused(name string) bool {
	lk := strings.ToLower(name)
	return hopByHopHeaders[lk] || unstrippableHeaders[lk]
}

// MaxStripIdentityHeaders caps settings.stripIdentityHeaders: every name costs
// a lookup on every request.
const MaxStripIdentityHeaders = 64

// unstrippableRequestHeaders are request headers stripIdentityHeaders refuses
// because removing one breaks proxying, or because gpm reads or writes it
// itself: credentials and cookies (the gates, the admin API and backends read
// them), body and content negotiation, the CSRF tokens of the admin UI and of
// Authentik, and the forwarded headers gpm writes. The hop-by-hop set and the
// unstrippableRequestPrefixes families are refused on top.
var unstrippableRequestHeaders = map[string]bool{
	"host":              true,
	"cookie":            true,
	"authorization":     true,
	"accept":            true,
	"accept-encoding":   true,
	"expect":            true,
	"origin":            true,
	"range":             true,
	"proxy-connection":  true,
	"x-csrf-token":      true,
	"x-authentik-csrf":  true,
	"x-forwarded-for":   true,
	"x-forwarded-host":  true,
	"x-forwarded-proto": true,
	"x-real-ip":         true,
}

// unstrippableRequestPrefixes are header families refused as a whole: the
// body's own headers (Content-*), the conditional requests (If-*) and the
// WebSocket handshake and fetch metadata (Sec-*).
var unstrippableRequestPrefixes = []string{"content-", "if-", "sec-"}

// StripIdentityHeaderRefused reports whether stripIdentityHeaders refuses a
// header name. "_" counts as "-", because the strip removes both spellings.
// Exported for the data plane's compile step, like StripResponseHeaderRefused.
func StripIdentityHeaderRefused(name string) bool {
	k := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	if hopByHopHeaders[k] || unstrippableRequestHeaders[k] {
		return true
	}
	for _, p := range unstrippableRequestPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// validateStripIdentityHeaders validates settings.stripIdentityHeaders: header
// name tokens, each named once ("_" and "-" are one name), none of them
// refused by StripIdentityHeaderRefused.
func validateStripIdentityHeaders(names []string) error {
	if len(names) > MaxStripIdentityHeaders {
		return fmt.Errorf("stripIdentityHeaders: has %d entries, at most %d are allowed", len(names), MaxStripIdentityHeaders)
	}
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		if !validHeaderName(n) {
			return fmt.Errorf("stripIdentityHeaders: %q is not a valid header name", n)
		}
		if StripIdentityHeaderRefused(n) {
			return fmt.Errorf("stripIdentityHeaders: %q cannot be stripped (proxying, or gpm itself, needs it)", n)
		}
		k := strings.ReplaceAll(strings.ToLower(n), "_", "-")
		if _, dup := seen[k]; dup {
			return fmt.Errorf("stripIdentityHeaders: duplicate header %q (names are case-insensitive, and _ counts as -)", n)
		}
		seen[k] = struct{}{}
	}
	return nil
}

// MaxInlineErrorPageBytes bounds one inline error-page template source. The
// data plane separately caps a rendered page at 1 MiB and serves the built-in
// response when a template exceeds it.
const MaxInlineErrorPageBytes = 256 << 10

func (e ErrorPagesConfig) validate() error {
	if f := e.Dir; f != "" {
		// Same confinement as a custom certificate's files / a ClientCA's crlFile.
		if filepath.IsAbs(f) || strings.HasPrefix(f, "/") || strings.HasPrefix(f, `\`) || strings.Contains(filepath.Clean(f), "..") {
			return fmt.Errorf("errorPages.dir: %q must be relative to the cert store (no absolute or .. paths)", f)
		}
	}
	for k, src := range e.Inline {
		if k != "default" {
			n, err := strconv.Atoi(k)
			if err != nil || n < 100 || n > 599 {
				return fmt.Errorf(`errorPages.inline: key %q must be a 3-digit status code or "default"`, k)
			}
		}
		if len(src) > MaxInlineErrorPageBytes {
			return fmt.Errorf("errorPages.inline: template %q is %d bytes, over the %d-byte limit", k, len(src), MaxInlineErrorPageBytes)
		}
		// Parse-check at WRITE time. Without it a broken inline template commits
		// cleanly, the running instance keeps its previously compiled pages (the
		// reload path is fail-safe), and the NEXT restart is where it surfaces -
		// a config error that only bites hours later, on the one path where it
		// is hardest to diagnose. The UI's inline editor makes it easy to hit.
		if _, err := template.New(k).Parse(src); err != nil {
			return fmt.Errorf("errorPages.inline: template %q does not parse: %w", k, err)
		}
	}
	for _, s := range e.InterceptUpstream {
		if s < 400 || s > 599 {
			return fmt.Errorf("errorPages.interceptUpstream: %d must be a 4xx/5xx status code", s)
		}
	}
	return nil
}

// The data of an error page is four short scalar fields, so its template is
// checked against an allow-list in which every action has a small fixed upper
// bound on the value it builds: the size-capped output writer only sees a value
// once its action has built it whole, so the bound per action plus that cap is
// what bounds one render. Allowed: text, the documented fields, dot inside a
// with on a field (where dot is that field), if/else/with, the comparison and
// boolean functions on fields and short literals, one field through a print or
// escape function, and printf with a short format and up to four fields.
// Anything else (a loop, a template call, a variable, a nested pipeline,
// index/slice/call, an unknown node) is refused. The number of actions that
// print is capped too: html/template drops what an action prints inside an
// HTML, JS or CSS comment and shortens an unsafe URL or CSS value to a fixed
// marker, so there the output cap never sees what the action built, and only
// the count bounds the page.
var (
	errorPageFields       = map[string]bool{"Status": true, "StatusText": true, "Host": true, "RequestID": true}
	errorPageCompareFuncs = map[string]bool{"eq": true, "ne": true, "lt": true, "le": true, "gt": true, "ge": true, "and": true, "or": true, "not": true}
	errorPagePrintFuncs   = map[string]bool{"html": true, "js": true, "urlquery": true, "print": true, "len": true}
)

// Limits of the error-page allow-list: the bytes of a printf format and of any
// other string literal, the arguments of one call (after a printf format), the
// width and precision digits of a printf verb, the actions that print a value,
// the if/with conditions and their nesting depth (an else if or else with is
// one level deeper) in one template, and the template's source bytes.
// html/template's escaper takes time quadratic in some text, and every level
// of nesting holds stack for the whole render, so neither may grow with the
// 256 KiB that validation allows for an inline page.
const (
	maxErrorPageLiteralBytes  = 64
	maxErrorPageArgs          = 4
	maxErrorPageFormatDigits  = 3
	maxErrorPageActions       = 128
	maxErrorPageConditions    = 512
	maxErrorPageDepth         = 16
	MaxErrorPageTemplateBytes = 32 << 10
)

// errorPageWalk carries the counts of one template's check.
type errorPageWalk struct {
	actions, conditions int
	end                 int // source offset past the last node seen
}

// CheckErrorPageTemplate reports the first construct in a parsed error-page
// template that is not on the allow-list above, or nil when there is none.
// The source size is taken from the parse tree's offsets, so it covers
// everything up to the end of the last text or action.
func CheckErrorPageTemplate(t *template.Template) error {
	for _, tt := range t.Templates() {
		if tt.Name() != t.Name() {
			return fmt.Errorf("{{define %q}} is not allowed in an error page template", tt.Name())
		}
		if tt.Tree == nil {
			continue
		}
		var w errorPageWalk
		if err := checkErrorPageList(tt.Tree.Root, false, 0, &w); err != nil {
			return err
		}
		if w.end > MaxErrorPageTemplateBytes {
			return fmt.Errorf("an error page template over %d bytes is not allowed", MaxErrorPageTemplateBytes)
		}
	}
	return nil
}

func errorPageRefusal(n parse.Node, why string) error {
	return fmt.Errorf("%q is not allowed in an error page template: %s", n.String(), why)
}

// checkErrorPageList checks the nodes of a list at nesting depth. scalarDot is
// set inside a with on a field, where dot is that one field; elsewhere dot is
// the whole page data and may not be used.
func checkErrorPageList(l *parse.ListNode, scalarDot bool, depth int, w *errorPageWalk) error {
	if l == nil {
		return nil
	}
	for _, n := range l.Nodes {
		var err error
		switch n := n.(type) {
		case *parse.TextNode:
			w.end = max(w.end, int(n.Pos)+len(n.Text))
		case *parse.CommentNode:
		case *parse.ActionNode:
			w.end = max(w.end, int(n.Pos)+len(n.String()))
			if w.actions++; w.actions > maxErrorPageActions {
				return fmt.Errorf("more than %d actions that print a value are not allowed in an error page template", maxErrorPageActions)
			}
			err = checkErrorPagePipe(n.Pipe, false, scalarDot)
		case *parse.IfNode:
			err = checkErrorPageBranch(&n.BranchNode, scalarDot, scalarDot, depth, w)
		case *parse.WithNode:
			// Dot inside is the with's value: one field when the pipeline is
			// one field, a bool for a comparison.
			p := n.Pipe
			inner := len(p.Cmds) == 1 && len(p.Cmds[0].Args) == 1 && isErrorPageField(p.Cmds[0].Args[0], scalarDot)
			err = checkErrorPageBranch(&n.BranchNode, scalarDot, inner, depth, w)
		default:
			err = errorPageRefusal(n, "only text, fields, if/else/with and the documented functions are allowed")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func checkErrorPageBranch(b *parse.BranchNode, scalarDot, innerDot bool, depth int, w *errorPageWalk) error {
	w.end = max(w.end, int(b.Pos)+len(b.Pipe.String()))
	if w.conditions++; w.conditions > maxErrorPageConditions {
		return fmt.Errorf("more than %d if or with conditions are not allowed in an error page template", maxErrorPageConditions)
	}
	if depth++; depth > maxErrorPageDepth {
		return fmt.Errorf("if or with nested more than %d levels deep (an else if or else with counts as a level) is not allowed in an error page template", maxErrorPageDepth)
	}
	if err := checkErrorPagePipe(b.Pipe, true, scalarDot); err != nil {
		return err
	}
	if err := checkErrorPageList(b.List, innerDot, depth, w); err != nil {
		return err
	}
	return checkErrorPageList(b.ElseList, scalarDot, depth, w)
}

// checkErrorPagePipe allows one command, or one field piped into one function
// (.Host | html, the same as html .Host). cond is set for the pipeline of an if
// or with, which may only be a field or a comparison or boolean function.
func checkErrorPagePipe(p *parse.PipeNode, cond, scalarDot bool) error {
	if len(p.Decl) > 0 {
		return errorPageRefusal(p, "variables are not allowed")
	}
	cmds, piped := p.Cmds, 0
	if len(cmds) == 2 && len(cmds[0].Args) == 1 && isErrorPageField(cmds[0].Args[0], scalarDot) {
		cmds, piped = cmds[1:], 1
	}
	if len(cmds) != 1 || len(cmds[0].Args) == 0 {
		return errorPageRefusal(p, "a pipeline may only pass one field to one function")
	}
	c := cmds[0]
	fn, ok := c.Args[0].(*parse.IdentifierNode)
	if !ok {
		if piped > 0 || len(c.Args) != 1 || !isErrorPageField(c.Args[0], scalarDot) {
			return errorPageRefusal(c, "only the fields .Status, .StatusText, .Host and .RequestID (and dot inside a with on one of them) can be printed")
		}
		return nil
	}
	args := c.Args[1:]
	switch {
	case errorPageCompareFuncs[fn.Ident]:
		if len(args)+piped > maxErrorPageArgs {
			return errorPageRefusal(c, fmt.Sprintf("%s takes at most %d arguments here", fn.Ident, maxErrorPageArgs))
		}
		for _, a := range args {
			if !isErrorPageField(a, scalarDot) && !isErrorPageLiteral(a) {
				return errorPageRefusal(c, fmt.Sprintf("comparison arguments must be fields or literals of at most %d bytes", maxErrorPageLiteralBytes))
			}
		}
		return nil
	case cond:
		return errorPageRefusal(c, "a condition must be a field or a comparison or boolean function")
	case fn.Ident == "printf":
		var format *parse.StringNode
		if len(args) > 0 {
			format, _ = args[0].(*parse.StringNode)
		}
		if format == nil {
			return errorPageRefusal(c, "the printf format must be a string literal")
		}
		if err := checkErrorPageFormat(format.Text); err != nil {
			return errorPageRefusal(c, err.Error())
		}
		args = args[1:]
	case errorPagePrintFuncs[fn.Ident]:
		if len(args)+piped != 1 {
			return errorPageRefusal(c, fn.Ident+" takes exactly one field here")
		}
	default:
		return errorPageRefusal(c, "function "+fn.Ident+" is not allowed")
	}
	if len(args)+piped > maxErrorPageArgs {
		return errorPageRefusal(c, fmt.Sprintf("%s takes at most %d fields here", fn.Ident, maxErrorPageArgs))
	}
	for _, a := range args {
		if !isErrorPageField(a, scalarDot) {
			return errorPageRefusal(c, "the arguments of "+fn.Ident+" must be fields")
		}
	}
	return nil
}

// isErrorPageField reports whether n is one of the documented fields, or dot
// where dot is one field (scalarDot).
func isErrorPageField(n parse.Node, scalarDot bool) bool {
	switch n := n.(type) {
	case *parse.DotNode:
		return scalarDot
	case *parse.FieldNode:
		return len(n.Ident) == 1 && errorPageFields[n.Ident[0]]
	}
	return false
}

func isErrorPageLiteral(n parse.Node) bool {
	switch n := n.(type) {
	case *parse.StringNode:
		return len(n.Text) <= maxErrorPageLiteralBytes
	case *parse.NumberNode:
		return len(n.Text) <= maxErrorPageLiteralBytes
	case *parse.BoolNode:
		return true
	}
	return false
}

// checkErrorPageFormat bounds a printf format: its length, and the width and
// precision of each verb to maxErrorPageFormatDigits digits. A width or
// precision taken from an argument (*), explicit argument indexes and the '#'
// and ' ' flags are refused.
func checkErrorPageFormat(f string) error {
	if len(f) > maxErrorPageLiteralBytes {
		return fmt.Errorf("the printf format is over %d bytes", maxErrorPageLiteralBytes)
	}
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			continue
		}
		i++
		for i < len(f) && strings.IndexByte("+-# 0", f[i]) >= 0 {
			// '#' and ' ' widen hex and other verbs well past their width.
			if f[i] == '#' || f[i] == ' ' {
				return fmt.Errorf("the printf flag %q is not allowed", f[i])
			}
			i++
		}
		for part := 0; part < 2; part++ { // width, then precision
			n := 0
			for i < len(f) && f[i] >= '0' && f[i] <= '9' {
				i++
				n++
			}
			if n > maxErrorPageFormatDigits {
				return fmt.Errorf("a printf width or precision is over %d digits", maxErrorPageFormatDigits)
			}
			if i < len(f) && (f[i] == '*' || f[i] == '[') {
				return fmt.Errorf("printf %q is not allowed", f[i])
			}
			if part == 1 || i >= len(f) || f[i] != '.' {
				break
			}
			i++
		}
	}
	return nil
}

// CheckNewTemplates refuses, at write time, an inline template in e that fails
// CheckErrorPageTemplate unless stored holds the same source under the same
// key. A stored template that fails it keeps loading: the data plane skips it
// with a warning and serves the next fallback page instead, so an existing
// config is never turned into one that fails to load or build. stored may be
// nil.
func (e ErrorPagesConfig) CheckNewTemplates(stored *ErrorPagesConfig) error {
	keys := make([]string, 0, len(e.Inline))
	for k := range e.Inline {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		src := e.Inline[k]
		if stored != nil && stored.Inline[k] == src {
			continue
		}
		t, err := template.New(k).Parse(src)
		if err != nil {
			continue // validate reports a parse error
		}
		if err := CheckErrorPageTemplate(t); err != nil {
			return fmt.Errorf("errorPages.inline: template %q: %w", k, err)
		}
	}
	return nil
}

// ErrorPagesByHost maps each proxy host that sets errorPages to that block, so
// a write can compare its result against the stored config
// (CheckNewErrorPageTemplates).
func (c Config) ErrorPagesByHost() map[string]*ErrorPagesConfig {
	out := map[string]*ErrorPagesConfig{}
	for _, h := range c.ProxyHosts {
		if h.ErrorPages != nil {
			out[h.Name] = h.ErrorPages
		}
	}
	return out
}

// CheckNewErrorPageTemplates runs CheckNewTemplates on every proxy host's
// errorPages against the same host's block in stored (ErrorPagesByHost of the
// stored config).
func (c Config) CheckNewErrorPageTemplates(stored map[string]*ErrorPagesConfig) error {
	for _, h := range c.ProxyHosts {
		if h.ErrorPages == nil {
			continue
		}
		if err := h.ErrorPages.CheckNewTemplates(stored[h.Name]); err != nil {
			return fmt.Errorf("proxy host %q: %w", h.Name, err)
		}
	}
	return nil
}

// TLSFleetSettings is the fleet-wide TLS floor: the minimum version every
// HTTPS and stream-terminate listener negotiates, for deployments that want to
// harden the whole edge in one place instead of per host.
//
// A ProxyHost's own tls.minTLSVersion OVERRIDES this for that host, in either
// direction: with a fleet floor of "1.3" a single legacy host can still pin
// "1.2", and with the default fleet floor a host can still pin "1.3".
type TLSFleetSettings struct {
	// MinVersion is the lowest TLS version the edge accepts: "1.2" (the default,
	// and what an empty value means, i.e. today's behaviour of negotiating 1.2 or
	// 1.3 per client) or "1.3". Set "1.3" only once every client of every host
	// that does not pin its own floor supports it.
	MinVersion string `json:"minVersion,omitempty" yaml:"minVersion,omitempty"`
}

func (t TLSFleetSettings) validate() error {
	switch t.MinVersion {
	case "", "1.2", "1.3":
	default:
		return fmt.Errorf(`tls.minVersion: must be "1.2" or "1.3", got %q`, t.MinVersion)
	}
	return nil
}

// Settings is the singleton app configuration, stored as config/settings.yaml.
type Settings struct {
	SchemaVersion int `json:"schemaVersion" yaml:"schemaVersion"`

	// AppName is the brand label shown in the admin nav and the login page.
	// Empty falls back to "Go Proxy Manager".
	AppName string `json:"appName,omitempty" yaml:"appName,omitempty"`

	// ExternalBaseURL is the canonical public URL of the admin panel. It is
	// configured explicitly so OIDC redirect_uri is never derived from
	// X-Forwarded-* headers (the port/scheme mistake that broke fork logins).
	ExternalBaseURL string `json:"externalBaseURL" yaml:"externalBaseURL"`

	AdminAuth AdminAuthSettings `json:"adminAuth,omitempty" yaml:"adminAuth,omitempty"`

	// TLS is the fleet-wide TLS floor applied to every HTTPS and
	// stream-terminate listener. The zero value is the 1.2 floor gpm has always
	// used, so an existing settings.yaml is unchanged; a host's own
	// tls.minTLSVersion overrides it either way (see TLSFleetSettings).
	TLS TLSFleetSettings `json:"tls,omitempty" yaml:"tls,omitempty"`

	// Webhooks are outbound lifecycle notifications fired after every config change.
	Webhooks []WebhookConfig `json:"webhooks,omitempty" yaml:"webhooks,omitempty"`

	// Notifications configures outbound alert targets (ntfy/Discord/generic) for
	// operational events - renewal failure, cert expiry, upstream health flaps,
	// ACME account errors, a frozen discovery reconciler, and (opt-in) config
	// changes. Empty (default) sends nothing; see internal/notify.
	Notifications NotificationsSettings `json:"notifications,omitempty" yaml:"notifications,omitempty"`

	// DNSSync configures the optional local/public DNS record reconcilers that
	// publish CNAMEs for proxy hosts opted in via their dns policy.
	DNSSync DNSSyncSettings `json:"dnsSync,omitempty" yaml:"dnsSync,omitempty"`

	// SavedFilters are the admin UI's named list filters (see SavedFilter).
	// They live in settings so a filter saved on one browser is offered on
	// every other; they change nothing about how requests are served.
	SavedFilters []SavedFilter `json:"savedFilters,omitempty" yaml:"savedFilters,omitempty"`

	// ProxyProtocol enables inbound PROXY protocol on the data-plane listeners
	// (see ProxyProtocolSettings). nil or disabled leaves them untouched.
	ProxyProtocol *ProxyProtocolSettings `json:"proxyProtocol,omitempty" yaml:"proxyProtocol,omitempty"`

	// TrustedProxies is the fleet-wide set of L7 reverse proxies (CIDRs or bare
	// IPs) whose X-Forwarded-For gpm believes. It is the SINGLE source of truth
	// for "what is the client IP": when the connection peer is inside this set,
	// the client IP is the rightmost X-Forwarded-For entry that is not itself a
	// trusted proxy; otherwise it is the peer address. That one derived value is
	// what every IP-comparing control uses - access-list rules and sources, geo,
	// rate limits, guard/auth-request/client-cert/bouncer allowFrom exemptions,
	// the basic-auth lockout key, the access log, and the X-Forwarded-For /
	// X-Real-IP gpm sends upstream.
	//
	// Empty (the default) trusts NOBODY: X-Forwarded-For is ignored entirely and
	// the connection peer is the client, which is the only safe default when gpm
	// is the internet-facing edge. A ProxyHost's own trustedProxies REPLACES this
	// list for that host.
	//
	// This is the L7 tier of a three-tier trust model and is deliberately
	// separate from the other two: proxyProtocol.trustedCIDRs is the L4 tier
	// (which peers may rewrite RemoteAddr itself, evaluated first), and
	// identityProvider.forwardAuth.trustedProxies is the identity tier (which
	// peers may assert Remote-User and friends). None of them substitutes for
	// another.
	TrustedProxies []string `json:"trustedProxies,omitempty" yaml:"trustedProxies,omitempty"`

	// ClientLimits bounds how many requests one client address may have in
	// progress at once on the HTTP and HTTPS listeners (see
	// ClientLimitsSettings). nil (the default) sets no limit.
	ClientLimits *ClientLimitsSettings `json:"clientLimits,omitempty" yaml:"clientLimits,omitempty"`

	// RequestLimits bounds the shape of a single request on the HTTP and HTTPS
	// listeners (see RequestLimitsSettings). nil (the default) adds no bound to
	// the listeners' own header limit.
	RequestLimits *RequestLimitsSettings `json:"requestLimits,omitempty" yaml:"requestLimits,omitempty"`

	// IngressDiscovery configures the optional read-only Kubernetes Ingress
	// reconciler that derives managed proxy hosts from annotated cluster
	// Ingresses, which then feed DNSSync above.
	IngressDiscovery IngressDiscoverySettings `json:"ingressDiscovery,omitempty" yaml:"ingressDiscovery,omitempty"`

	// DockerDiscovery configures the optional read-only Docker reconciler that
	// derives managed proxy hosts from labelled containers - the same machinery
	// as IngressDiscovery above (same template type, same profiles, same
	// ownership rules), pointed at the Engine API instead of a cluster.
	DockerDiscovery DockerDiscoverySettings `json:"dockerDiscovery,omitempty" yaml:"dockerDiscovery,omitempty"`

	// AccessListSync configures the fetcher that keeps AccessList sources (remote
	// IP feeds) up to date. The zero value is ENABLED: a list that declares no
	// source costs nothing, and a deployment that does declare one wants it
	// fetched without a second switch to find.
	AccessListSync AccessListSyncSettings `json:"accessListSync,omitempty" yaml:"accessListSync,omitempty"`

	// Maintenance is the fleet-wide downtime switch (see MaintenanceSettings)
	// and the Retry-After every maintenance response carries. The zero value is
	// off: each proxy host is governed by its own maintenance flag alone.
	Maintenance MaintenanceSettings `json:"maintenance,omitempty" yaml:"maintenance,omitempty"`

	// Analytics configures the traffic analytics collector behind the Analytics
	// view (see AnalyticsSettings). Off by default: nothing is aggregated and
	// GET /api/analytics reports enabled:false.
	Analytics AnalyticsSettings `json:"analytics,omitempty" yaml:"analytics,omitempty"`

	// AdminEdge serves the admin panel at the edge on externalBaseURL's host
	// (see AdminEdgeSettings): not a proxy host, never in fleet maintenance.
	AdminEdge AdminEdgeSettings `json:"adminEdge,omitempty" yaml:"adminEdge,omitempty"`

	// ErrorPages configures the default custom error pages for every host; a
	// ProxyHost's own errorPages overrides this. Zero value keeps today's plain
	// gpm error output.
	ErrorPages ErrorPagesConfig `json:"errorPages,omitempty" yaml:"errorPages,omitempty"`

	// SecurityHeaders is the fleet-default set of response headers gpm emits on
	// the responses IT generates - auth-gate denials, sign-in redirects, error
	// pages, path-rejection 400s, the no-such-host 404, parked/redirect hosts.
	// A ProxyHost's own securityHeaders merges over this per key (the host value
	// wins for a header it names; keys it omits fall through to this default).
	// Empty (the default) ships nothing, so an existing deployment is unchanged;
	// see RecommendedSecurityHeaders for a paste-ready set. Each header carries a
	// per-header scope (all / generated-only / proxied-only); the default (and an
	// old plain-string-map value) is "all". On a PROXIED upstream response an
	// applicable header is set-if-absent, so an app's own X-Frame-Options /
	// Referrer-Policy is never clobbered. Strict-Transport-Security is NOT
	// settable here - the per-host hsts setting owns it.
	SecurityHeaders map[string]SecurityHeaderValue `json:"securityHeaders,omitempty" yaml:"securityHeaders,omitempty"`

	// StripResponseHeaders is the fleet-default list of response headers removed
	// from what an UPSTREAM sends - the backend-identifying headers an app leaks
	// (Server, X-Powered-By, X-AspNet-Version, ...). Matching is
	// case-insensitive.
	//
	// The removal happens on the upstream response's own header map before those
	// headers are copied onto the client response, so it reaches exactly what the
	// backend sent and nothing gpm adds (securityHeaders, HSTS, X-Robots-Tag, a
	// forward-auth Set-Cookie refresh, gzip's Content-Encoding, a headers
	// middleware's setResponse). It covers 101 Upgrade responses too, so a
	// WebSocket handshake does not leak the fingerprint an ordinary response
	// hides. gpm's own generated responses (denials, redirects, error pages, the
	// 404, the upstream-unreachable 502/504) have no upstream response at all and
	// are untouched.
	//
	// A ProxyHost's own stripResponseHeaders is the UNION with this default (a
	// list has no per-key value to override, so a host can only ADD to the fleet
	// baseline - it cannot re-expose a header the fleet strips).
	//
	// Empty (the default) strips nothing.
	StripResponseHeaders []string `json:"stripResponseHeaders,omitempty" yaml:"stripResponseHeaders,omitempty"`

	// StripIdentityHeaders adds request header names to the built-in list of
	// identity headers a client may not assert (Remote-User, X-Forwarded-User,
	// ...), for a backend that trusts a name of its own. They are removed on
	// every proxy host under the same rule as the built-in ones: "_" spellings
	// included, before any gate runs, unless the peer is in the host's
	// identityProvider.forwardAuth.trustedProxies. A header a gate sets itself
	// still reaches the upstream. Empty (the default) adds nothing.
	StripIdentityHeaders []string `json:"stripIdentityHeaders,omitempty" yaml:"stripIdentityHeaders,omitempty"`

	// PathBlock is the fleet path block list: a request whose path matches is
	// refused on every proxy host that has not set pathBlock: off, ahead of the
	// host's access lists and authentication (see PathBlockMiddleware). nil (the
	// default) blocks nothing. The admin edge host (settings.adminEdge) is
	// never covered, so a list that blocks too much cannot lock the edge panel
	// out; a hand-written proxy host in front of the panel is covered like any
	// other.
	PathBlock *PathBlockMiddleware `json:"pathBlock,omitempty" yaml:"pathBlock,omitempty"`
}

// ClientLimitsSettings is the per-client in-flight request limit of the
// data-plane listeners. The client address is the one every IP control
// compares (trustedProxies applies); IPv6 addresses count per /64.
type ClientLimitsSettings struct {
	// MaxInFlight is how many requests one client address may have in progress
	// at a time, across every host and both listeners. An open upgraded
	// connection (WebSocket) counts as one for as long as it is open. A request
	// over the limit is refused with 429. 0 sets no limit.
	MaxInFlight int `json:"maxInFlight,omitempty" yaml:"maxInFlight,omitempty"`
	// AllowFrom lists CIDRs or bare IPs that are not limited.
	AllowFrom []string `json:"allowFrom,omitempty" yaml:"allowFrom,omitempty"`
}

// MaxClientInFlightLimit is the largest maxInFlight accepted.
const MaxClientInFlightLimit = 1 << 20

func (c *ClientLimitsSettings) validate() error {
	if c == nil {
		return nil
	}
	if c.MaxInFlight < 0 || c.MaxInFlight > MaxClientInFlightLimit {
		return fmt.Errorf("clientLimits.maxInFlight: must be between 0 and %d, got %d", MaxClientInFlightLimit, c.MaxInFlight)
	}
	return ValidateTrustedProxies("clientLimits.allowFrom", c.AllowFrom)
}

// RequestLimitsSettings bounds what one request to the data-plane listeners may
// look like, whoever sends it.
type RequestLimitsSettings struct {
	// MaxTargetBytes is the longest request target (path plus query string, as
	// sent) accepted; a longer one is answered with 414 before routing. 0 (the
	// default) leaves the target bounded by the request header limit alone.
	MaxTargetBytes int `json:"maxTargetBytes,omitempty" yaml:"maxTargetBytes,omitempty"`
}

// Bounds of requestLimits.maxTargetBytes. The floor keeps a typo (a value meant
// as KiB, a missing digit) from refusing ordinary URLs, sign-in callbacks that
// carry a code and a state included; the ceiling is the largest request header
// limit gpm accepts, above which the value could never apply.
const (
	MinMaxTargetBytes = 4 << 10
	MaxMaxTargetBytes = 1 << 20
)

func (l *RequestLimitsSettings) validate() error {
	if l == nil || l.MaxTargetBytes == 0 {
		return nil
	}
	if l.MaxTargetBytes < MinMaxTargetBytes || l.MaxTargetBytes > MaxMaxTargetBytes {
		return fmt.Errorf("requestLimits.maxTargetBytes: must be 0 (off) or between %d and %d, got %d", MinMaxTargetBytes, MaxMaxTargetBytes, l.MaxTargetBytes)
	}
	return nil
}

// Access-list source fetch-loop defaults. PollInterval is only how often the
// loop asks whether any source is DUE; each source's own interval (default 24h)
// decides whether it is actually fetched, so polling often is cheap.
const (
	DefaultAccessListSyncPollInterval = 15 * time.Minute
	MinAccessListSyncPollInterval     = time.Minute
)

// AccessListSyncSettings governs the remote access-list source fetcher
// (internal/accesssync).
type AccessListSyncSettings struct {
	// Enabled is a pointer so "absent" is distinguishable from "false": the
	// default is ON, and an operator who has never heard of this block must not
	// have their sources silently frozen by a zero value.
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// PollInterval is a Go duration string; empty means 15m, and anything below
	// 1m is refused.
	PollInterval string `json:"pollInterval,omitempty" yaml:"pollInterval,omitempty"`
}

// IsEnabled reports whether the fetcher runs. An unset enabled means yes.
func (a AccessListSyncSettings) IsEnabled() bool { return a.Enabled == nil || *a.Enabled }

// Poll is the configured loop interval, or the 15m default.
func (a AccessListSyncSettings) Poll() time.Duration {
	if a.PollInterval == "" {
		return DefaultAccessListSyncPollInterval
	}
	d, err := time.ParseDuration(a.PollInterval)
	if err != nil || d < MinAccessListSyncPollInterval {
		return DefaultAccessListSyncPollInterval
	}
	return d
}

func (a AccessListSyncSettings) Validate() error {
	if a.PollInterval == "" {
		return nil
	}
	d, err := time.ParseDuration(a.PollInterval)
	if err != nil {
		return fmt.Errorf("accessListSync.pollInterval: must be a Go duration (e.g. \"15m\"), got %q: %w", a.PollInterval, err)
	}
	if d < MinAccessListSyncPollInterval {
		return fmt.Errorf("accessListSync.pollInterval: must be at least %s, got %q", MinAccessListSyncPollInterval, a.PollInterval)
	}
	return nil
}

func (s Settings) Kind() string { return "Settings" }

// SavedFilter is one named filter query for an admin UI list. The UI defines
// the list ids (hosts, certificates, logs, history, tokens, the other object
// lists) and the query grammar (words, field:value terms, a leading "-" to
// exclude, commas for alternatives); gpm stores and bounds it, nothing more.
type SavedFilter struct {
	Name  string `json:"name" yaml:"name"`
	List  string `json:"list" yaml:"list"`
	Query string `json:"query" yaml:"query"`
}

const (
	maxSavedFilters      = 200
	maxSavedFilterName   = 64
	maxSavedFilterQuery  = 1024
	maxSavedFilterListID = 32
)

var savedFilterListRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// ValidateSavedFilters bounds the list: every entry names a list and carries a
// one-line query, and a name is unique within its list (case-insensitively, so
// two presets cannot differ only by case in a menu).
func ValidateSavedFilters(filters []SavedFilter) error {
	if len(filters) > maxSavedFilters {
		return fmt.Errorf("savedFilters: at most %d entries, got %d", maxSavedFilters, len(filters))
	}
	seen := map[string]struct{}{}
	for i, f := range filters {
		name := strings.TrimSpace(f.Name)
		switch {
		case name == "":
			return fmt.Errorf("savedFilters[%d]: name is required", i)
		case len(name) > maxSavedFilterName:
			return fmt.Errorf("savedFilters[%d]: name is longer than %d characters", i, maxSavedFilterName)
		case strings.ContainsAny(name, "\r\n\t"):
			return fmt.Errorf("savedFilters[%d]: name must be one line", i)
		}
		if len(f.List) > maxSavedFilterListID || !savedFilterListRe.MatchString(f.List) {
			return fmt.Errorf("savedFilters[%d] (%s): list must be a short lower-case id such as \"logs\", got %q", i, name, f.List)
		}
		q := strings.TrimSpace(f.Query)
		switch {
		case q == "":
			return fmt.Errorf("savedFilters[%d] (%s): query is required", i, name)
		case len(q) > maxSavedFilterQuery:
			return fmt.Errorf("savedFilters[%d] (%s): query is longer than %d characters", i, name, maxSavedFilterQuery)
		case strings.ContainsAny(q, "\r\n"):
			return fmt.Errorf("savedFilters[%d] (%s): query must be one line", i, name)
		}
		key := f.List + "/" + strings.ToLower(name)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("savedFilters[%d]: duplicate name %q for list %q", i, name, f.List)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (s Settings) Validate() error {
	if err := ValidateSavedFilters(s.SavedFilters); err != nil {
		return err
	}
	if err := s.Analytics.validate(); err != nil {
		return err
	}
	if s.ExternalBaseURL != "" {
		u, err := url.Parse(s.ExternalBaseURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("externalBaseURL: must be an absolute URL, got %q", RedactURL(s.ExternalBaseURL))
		}
	}
	if s.AdminAuth.SSOOnly && len(s.AdminAuth.Providers) == 0 {
		return fmt.Errorf("ssoOnly: requires at least one adminAuth.providers entry")
	}
	// Anti-lockout: at least one admin login method must remain. Without local
	// login AND without any SSO provider there is no way into the panel; reject the
	// commit instead of silently locking the operator out (recoverable only by a
	// redeploy). ssoOnly+providers and localLoginEnabled each satisfy this.
	if !s.AdminAuth.LocalLoginEnabled && len(s.AdminAuth.Providers) == 0 {
		return fmt.Errorf("adminAuth.localLoginEnabled: no admin login method configured (enable it or add adminAuth.providers)")
	}
	seen := map[string]struct{}{}
	for i, w := range s.Webhooks {
		if err := ValidateName(w.Name); err != nil {
			return fmt.Errorf("webhooks: entry %d: %w", i, err)
		}
		if _, dup := seen[w.Name]; dup {
			return fmt.Errorf("webhooks: duplicate webhook name %q", w.Name)
		}
		seen[w.Name] = struct{}{}
		if Secret(w.URL).IsPlaceholder() {
			continue // shape-checked once resolved, at send time (ResolveURL)
		}
		u, err := url.Parse(w.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("webhooks: webhook %q url must be an absolute http(s) URL, got %q", w.Name, RedactURL(w.URL))
		}
	}
	if err := s.TLS.validate(); err != nil {
		return err
	}
	if err := s.ProxyProtocol.validate(); err != nil {
		return err
	}
	if err := ValidateTrustedProxies("settings.trustedProxies", s.TrustedProxies); err != nil {
		return err
	}
	if err := s.ClientLimits.validate(); err != nil {
		return err
	}
	if err := s.RequestLimits.validate(); err != nil {
		return err
	}
	if err := s.DNSSync.Validate(); err != nil {
		return err
	}
	if err := s.IngressDiscovery.Validate(); err != nil {
		return err
	}
	// Docker derives every host's upstream from its own container, so a
	// template pin would be accepted and then never stamped: refused instead.
	// Only the blocks dockerDiscovery defines itself are checked; profiles it
	// inherits belong to ingressDiscovery, where pins are stamped.
	if d := s.DockerDiscovery; d.Enabled {
		pinned := func(path string, t IngressHostTemplate) error {
			if t.Upstream.TLS.IsZero() {
				return nil
			}
			return fmt.Errorf("dockerDiscovery.%s.upstream.tls.pinnedCertSHA256: certificate pins are not supported on Docker discovery templates (every container has its own address and certificate); pin the upstream on a hand-written proxy host instead", path)
		}
		if err := pinned("template", d.Template); err != nil {
			return err
		}
		for _, name := range d.ProfileNames() {
			if err := pinned("profiles."+name, d.Profiles[name]); err != nil {
				return err
			}
		}
	}
	// Validated through the resolver, so the profile set it inherits from
	// ingressDiscovery is held to the same standard as one it defines itself.
	if err := s.DockerDiscoveryResolved().Validate(); err != nil {
		return err
	}
	if err := s.AccessListSync.Validate(); err != nil {
		return err
	}
	if err := s.Notifications.validate(); err != nil {
		return err
	}
	if err := s.ErrorPages.validate(); err != nil {
		return err
	}
	if err := s.Maintenance.validate(); err != nil {
		return err
	}
	if err := s.AdminEdge.validate(s.ExternalBaseURL); err != nil {
		return err
	}
	if err := validateSecurityHeaders(s.SecurityHeaders); err != nil {
		return err
	}
	if err := validateStripResponseHeaders(s.StripResponseHeaders); err != nil {
		return err
	}
	if err := validateStripIdentityHeaders(s.StripIdentityHeaders); err != nil {
		return err
	}
	if s.PathBlock != nil {
		if err := s.PathBlock.validate("pathBlock."); err != nil {
			return err
		}
	}
	return nil
}

// CheckAnnotationPrefixMigration refuses a settings write whose annotation
// prefix would orphan the hosts an enabled discovery block manages (see
// checkAnnotationPrefixMigration). It guards the change itself, so unlike the
// reference checks only a settings write runs it.
func (s Settings) CheckAnnotationPrefixMigration(cfg Config) error {
	if s.IngressDiscovery.Enabled {
		if err := s.IngressDiscovery.checkAnnotationPrefixMigration(cfg); err != nil {
			return err
		}
	}
	if d := s.DockerDiscoveryResolved(); d.Enabled {
		return d.checkPrefixMigration(cfg)
	}
	return nil
}

// ValidatePathBlockRefs cross-checks the access lists settings.pathBlock names
// in allowFrom against cfg. Settings.Validate can only check the shape of a
// reference; a name that does not resolve exempts nobody, so it is refused on
// the write that creates it (a settings write naming a missing list, or a
// config write removing a named one).
func (s Settings) ValidatePathBlockRefs(cfg Config) error {
	if s.PathBlock == nil {
		return nil
	}
	have := map[string]bool{}
	for _, a := range cfg.AccessLists {
		have[a.Name] = true
	}
	var errs []error
	for _, name := range s.PathBlock.AccessListRefs() {
		if !have[name] {
			errs = append(errs, refError("", "pathBlock", "allowFrom", name, "references unknown accessList %q", name))
		}
	}
	return errors.Join(errs...)
}

// DefaultSettings returns a safe starting configuration.
func DefaultSettings() Settings {
	return Settings{
		SchemaVersion: SchemaVersion,
		AppName:       "Go Proxy Manager",
		AdminAuth:     AdminAuthSettings{LocalLoginEnabled: true},
	}
}

// AnalyticsSettings switches the traffic analytics collector on and bounds
// what it keeps. The collector hands every finished request to a background
// worker (one non-blocking queue send on the request path) that resolves the
// client's country, classifies the request against the observe-only signature
// catalogue and increments bounded in-memory aggregates; closed hours are
// rolled up into a small SQLite file next to the session database.
type AnalyticsSettings struct {
	// Enabled turns the collector on. Off (the default) costs nothing per
	// request and GET /api/analytics answers enabled:false.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// RetentionDays is how many days of hourly rollups are kept on disk
	// (1-365). 0 selects DefaultAnalyticsRetentionDays. The in-memory 24 h
	// window is unaffected.
	RetentionDays int `json:"retentionDays,omitempty" yaml:"retentionDays,omitempty"`
	// TopClients controls the per-address table: "persist" (the default when
	// empty) keeps a bounded top list in memory and in the hourly rollups,
	// "memory" keeps it for the in-memory window only, "off" never records
	// client addresses in analytics at all.
	TopClients string `json:"topClients,omitempty" yaml:"topClients,omitempty"`
	// InternalNetworks are CIDRs (a bare address counts as one host) whose
	// clients are reported as internal traffic in addition to the private
	// (RFC 1918, ULA), loopback and link-local ranges, which always are. The
	// Analytics view filters on the result (all, external or internal); the
	// classification is made once per request as it is aggregated.
	InternalNetworks []string `json:"internalNetworks,omitempty" yaml:"internalNetworks,omitempty"`
}

// MaxAnalyticsInternalNetworks bounds analytics.internalNetworks.
const MaxAnalyticsInternalNetworks = 64

// DefaultAnalyticsRetentionDays is the rollup retention when unset.
const DefaultAnalyticsRetentionDays = 7

// Analytics top-clients modes.
const (
	AnalyticsClientsPersist = "persist"
	AnalyticsClientsMemory  = "memory"
	AnalyticsClientsOff     = "off"
)

// Retention returns the configured retention in days, or the default.
func (a AnalyticsSettings) Retention() int {
	if a.RetentionDays <= 0 {
		return DefaultAnalyticsRetentionDays
	}
	return a.RetentionDays
}

// ClientsMode returns the top-clients mode, or the default.
func (a AnalyticsSettings) ClientsMode() string {
	if a.TopClients == "" {
		return AnalyticsClientsPersist
	}
	return a.TopClients
}

func (a AnalyticsSettings) validate() error {
	if a.RetentionDays < 0 || a.RetentionDays > 365 {
		return fmt.Errorf("analytics.retentionDays: must be 1-365 (0 = default %d), got %d", DefaultAnalyticsRetentionDays, a.RetentionDays)
	}
	switch a.TopClients {
	case "", AnalyticsClientsPersist, AnalyticsClientsMemory, AnalyticsClientsOff:
	default:
		return fmt.Errorf("analytics.topClients: must be %q, %q or %q, got %q", AnalyticsClientsPersist, AnalyticsClientsMemory, AnalyticsClientsOff, a.TopClients)
	}
	if len(a.InternalNetworks) > MaxAnalyticsInternalNetworks {
		return fmt.Errorf("analytics.internalNetworks: at most %d entries, got %d", MaxAnalyticsInternalNetworks, len(a.InternalNetworks))
	}
	for i, n := range a.InternalNetworks {
		if _, err := netip.ParsePrefix(n); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(n); err != nil {
			return fmt.Errorf("analytics.internalNetworks[%d]: %q is not a CIDR or an IP address", i, n)
		}
	}
	return nil
}
