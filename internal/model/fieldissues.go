package model

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// FieldIssue is a value that a config may still hold, because a release
// without the syntax rule accepted it, but that a write may not add: a backend
// host that is neither a hostname nor an IP address, an ACME contact that is
// not a bare email address. It is a load warning (Config.Warnings and the
// store's load), never a load error, so a stored config keeps loading.
type FieldIssue struct {
	Owner string // `proxy host "app"`, or settingsOwner
	Field string // dotted path inside the owner, e.g. "upstream.host"
	Value string
	Want  string // what the value must be

	// text replaces the rendering for a value that must not be echoed (a URL
	// that may hold a credential); stored replaces the end of the load warning.
	text, stored string
}

func (i FieldIssue) String() string {
	if i.text != "" {
		return i.text
	}
	return fmt.Sprintf("%s: %s: %q must be %s", i.Owner, i.Field, i.Value, i.Want)
}

const (
	settingsOwner = "settings"

	wantHost     = "a hostname or an IP address (no scheme, port, path or brackets)"
	wantName     = "a hostname (no scheme, port or path)"
	wantRedirect = "a hostname or an IP address, optionally followed by :port and a path"
	wantEmail    = "a bare email address such as admin@example.com"
)

// The lengths of DNS, past which no resolver looks a name up.
const (
	maxHostName  = 253 // without a trailing dot
	maxHostLabel = 63
)

// wantASCIIName is added for a name outside ASCII. net/http dials such a name
// in its xn-- form, so it can work, but it can also hold characters that are
// invisible or look like others, and a stream host cannot dial it at all.
const wantASCIIName = `; write an internationalised name in its "xn--" form`

var ipZoneRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// isHostName reports whether h has only characters a hostname, a container name
// or a service name is made of (ASCII letters and digits, "-", "_" and "."), at
// least one of them a letter or digit, within the lengths of DNS. It is not a
// check that h is well-formed DNS: "app-" is a container name.
func isHostName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) > maxHostName {
		return false
	}
	named := false
	for label := range strings.SplitSeq(h, ".") {
		if len(label) > maxHostLabel {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
				named = true
			case r != '-' && r != '_':
				return false
			}
		}
	}
	return named
}

// isURLTailRune reports whether r may stand in a redirect's path: printable, no
// white space and no markup. A character that shows as nothing (a default
// ignorable one or a variation selector) is refused although Go calls some of
// them printable; the bidi controls are not printable to begin with.
func isURLTailRune(r rune) bool {
	return unicode.IsPrint(r) && !strings.ContainsRune(` <>"`, r) &&
		!unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector, unicode.Bidi_Control)
}

// isHostOrIP reports whether h is a hostname or an unbracketed IP literal by
// syntax. netip accepts any text as an IPv6 zone, so the zone is checked too.
func isHostOrIP(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" || ipZoneRe.MatchString(a.Zone())
	}
	return isHostName(h)
}

// isRedirectTarget reports whether t can follow "scheme://" in a Location
// header: a host, an optional port and an optional path.
func isRedirectTarget(t string) bool {
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		if strings.ContainsFunc(t[i:], func(r rune) bool { return !isURLTailRune(r) }) {
			return false
		}
		t = t[:i]
	}
	if ap, err := netip.ParseAddrPort(t); err == nil {
		return ap.Addr().Zone() == "" // [2001:db8::1]:8443, 192.0.2.1:8443
	}
	if inner, ok := strings.CutPrefix(t, "["); ok {
		a, err := netip.ParseAddr(strings.TrimSuffix(inner, "]"))
		return err == nil && a.Is6() && a.Zone() == "" && strings.HasSuffix(t, "]")
	}
	if host, port, ok := strings.Cut(t, ":"); ok {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
		t = host
	}
	return isHostName(t)
}

// isBareEmail reports whether e is an address on its own: no display name,
// comment, quoting or surrounding space, only printable ASCII (net/mail accepts
// any UTF-8, control and bidi characters included) and a domain that is a
// hostname.
func isBareEmail(e string) bool {
	if strings.ContainsFunc(e, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Name != "" || a.Address != e {
		return false
	}
	return IsDomainName(e[strings.LastIndexByte(e, '@')+1:], false)
}

// fieldIssues collects the issues of one owner.
type fieldIssues []FieldIssue

func (f *fieldIssues) check(ok func(string) bool, owner, field, value, want string) {
	// An empty value is Validate's business: required here, optional there.
	if value != "" && !ok(value) {
		host := value
		if i := strings.IndexAny(value, "/?#"); i >= 0 {
			host = value[:i]
		}
		if want != wantEmail && strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
			want += wantASCIIName
		}
		*f = append(*f, FieldIssue{Owner: owner, Field: field, Value: value, Want: want})
	}
}

func (f *fieldIssues) locations(owner, prefix string, locs []Location) {
	for _, l := range locs {
		if l.Upstream != nil {
			f.check(isHostOrIP, owner, fmt.Sprintf("%slocations: location %q: upstream.host", prefix, l.Path), l.Upstream.Host, wantHost)
		}
	}
}

// FieldIssues lists every value in the config's objects that a write may not
// add. Disabled objects are included.
func (c Config) FieldIssues() []FieldIssue {
	var out fieldIssues
	for _, h := range c.ProxyHosts {
		owner := fmt.Sprintf("proxy host %q", h.Name)
		out.check(isHostOrIP, owner, "upstream.host", h.Upstream.Host, wantHost)
		out.locations(owner, "", h.Locations)
	}
	for _, h := range c.RedirectHosts {
		out.check(isRedirectTarget, fmt.Sprintf("redirect host %q", h.Name), "targetDomain", h.TargetDomain, wantRedirect)
	}
	for _, h := range c.StreamHosts {
		out.check(isHostOrIP, fmt.Sprintf("stream host %q", h.Name), "target.host", h.Target.Host, wantHost)
	}
	for _, g := range c.UpstreamGroups {
		for i, u := range g.Upstreams {
			out.check(isHostOrIP, fmt.Sprintf("upstream group %q", g.Name), fmt.Sprintf("upstreams[%d].host", i), u.Host, wantHost)
		}
	}
	for _, ct := range c.Certificates {
		if ct.ACME != nil {
			out.check(isBareEmail, fmt.Sprintf("certificate %q", ct.Name), "acme.email", ct.ACME.Email, wantEmail)
		}
	}
	for _, p := range c.DNSProviders {
		out = append(out, p.urlIssues()...)
	}
	return out
}

// FieldIssues is Config.FieldIssues for settings: the backends discovery
// stamps on derived hosts and the DNS sync targets. A disabled block is not
// checked, as in Validate, so a draft can sit in settings.
func (s Settings) FieldIssues() []FieldIssue {
	var out fieldIssues
	if d := s.IngressDiscovery; d.Enabled {
		template := func(path string, t IngressHostTemplate) {
			out.check(isHostOrIP, settingsOwner, path+"upstream.host", t.Upstream.Host, wantHost)
			out.locations(settingsOwner, path, t.Locations)
		}
		template("ingressDiscovery.template.", d.Template)
		for _, name := range d.ProfileNames() {
			template("ingressDiscovery.profiles."+name+".", d.Profiles[name])
		}
	}
	if d := s.DockerDiscoveryResolved(); d.Enabled {
		// The template's own upstream is ignored by the Docker derive.
		out.locations(settingsOwner, "dockerDiscovery.template.", d.Template.Locations)
		for _, name := range d.ProfileNames() {
			out.locations(settingsOwner, "dockerDiscovery.profiles."+name+".", d.Profiles[name].Locations)
		}
		out.check(isHostOrIP, settingsOwner, "dockerDiscovery.publishedHost", d.PublishedHost, wantHost)
	}
	if d := s.DNSSync.Pihole; d.Enabled {
		out.check(isHostName, settingsOwner, "dnsSync.pihole.apexTarget", d.ApexTarget, wantName)
	}
	if d := s.DNSSync.Cloudflare; d.Enabled {
		out.check(isHostName, settingsOwner, "dnsSync.cloudflare.zoneName", d.ZoneName, wantName)
		out.check(isHostName, settingsOwner, "dnsSync.cloudflare.apexTarget", d.ApexTarget, wantName)
	}
	return out
}

// NewFieldIssuesError reports the issues in after that before does not hold,
// or nil. An issue counts as held when the same owner already stores the same
// value (in any field, so reordering a list adds nothing), which keeps an
// object with a stored offender editable. A value held by settings covers
// every owner: discovery stamps a template's values on the hosts it derives,
// and one refused host would fail its whole reconcile.
func NewFieldIssuesError(before, after []FieldIssue) error {
	type held struct{ owner, value string }
	have := map[held]bool{}
	for _, i := range before {
		have[held{i.Owner, i.Value}] = true
	}
	var errs []error
	for _, i := range after {
		if !have[held{i.Owner, i.Value}] && !have[held{settingsOwner, i.Value}] {
			errs = append(errs, errors.New(i.String()))
		}
	}
	return errors.Join(errs...)
}

// CheckNewObject runs the rules a write applies only to values it adds
// (InvalidDomains, FieldIssues) on obj as if nothing were stored, for a check
// that has no stored config to compare with.
func CheckNewObject(obj Object) error {
	var c Config
	switch o := obj.(type) {
	case ProxyHost:
		c.ProxyHosts = []ProxyHost{o}
	case RedirectHost:
		c.RedirectHosts = []RedirectHost{o}
	case StreamHost:
		c.StreamHosts = []StreamHost{o}
	case ParkedHost:
		c.ParkedHosts = []ParkedHost{o}
	case UpstreamGroup:
		c.UpstreamGroups = []UpstreamGroup{o}
	case Certificate:
		c.Certificates = []Certificate{o}
	case DNSProvider:
		c.DNSProviders = []DNSProvider{o}
	}
	if err := InvalidDomainsError(nil, c.InvalidDomains()); err != nil {
		return err
	}
	return NewFieldIssuesError(nil, c.FieldIssues())
}

// fieldIssueWarnings renders issues as load warnings, sorted.
func fieldIssueWarnings(issues []FieldIssue) []string {
	out := make([]string, len(issues))
	for i, is := range issues {
		stored := is.stored
		if stored == "" {
			stored = "edit the value (new writes that add such a value are refused)"
		}
		out[i] = is.String() + "; " + stored
	}
	sort.Strings(out)
	return out
}

// FieldIssueWarnings are the load warnings for the settings' FieldIssues.
func (s Settings) FieldIssueWarnings() []string { return fieldIssueWarnings(s.FieldIssues()) }
