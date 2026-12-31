package model

import (
	"strings"
	"testing"
)

func TestFieldSyntax(t *testing.T) {
	tests := []struct {
		name string
		ok   func(string) bool
		good []string
		bad  []string
	}{
		{"host or IP", isHostOrIP,
			[]string{"app", "app.example.com", "APP.example.com", "app.example.com.", "my_app", "_sip.example.com", "my-app_1", "10-0-0-5.example.com",
				// Docker names: [a-zA-Z0-9][a-zA-Z0-9_.-]+.
				"app-", "app_", "app.", "a..b", "project-app-1", "a_-.b",
				strings.Repeat("a", 63), strings.Repeat("a", 63) + ".example.com", "-app", "app-.example.com", "xn--bcher-kva.example.com",
				strings.Repeat("a.", 126) + "a", strings.Repeat("a.", 126) + "a.",
				"xn--caf-dma.example.com",
				"192.0.2.10", "2001:db8::1", "::1", "::ffff:192.0.2.1", "fe80::1%eth0", "fe80::1%br-lan.10"},
			[]string{"<img src=x onerror=alert(1)>", "app<b>", `app"x`, "app'x", "app`x", "app&lt;", "app example.com", " app", "app\n", "app\u00a0x", "app\u2028x",
				"app\u202ex", "app\u200bx", "app\u009bx", "app\x7fx", "app\x00", "http://app", "app:8080", "app/path", "app?x", "app#x", `app\x`,
				"user@app", "user:pw@app", "[2001:db8::1]", "fe80::1%<b>", ".", "-", "${ENV:HOST}",
				// Longer than DNS allows: 64 in a label, 254 in all.
				strings.Repeat("a", 64), "app." + strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 126) + "aa", strings.Repeat("a.", 126) + "aa.",
				// Outside ASCII: other scripts, look-alikes, marks and what shows as nothing.
				"caf\u00e9.example.com", "\u4f8b\u3048.example.com", "\u0939\u093f\u0928\u094d\u0926\u0940.example.com", "\u0430pp.example.com", "\uff41pp", "\u0661",
				"db.exa\u034fmple.com", "db.example\ufe0f.com", "\u3164.example.com", "\u115f.example.com", "\u05d0.example.com"}},
		{"redirect target", isRedirectTarget,
			[]string{"www.example.com", "www.example.com:8443", "www.example.com/new/path", "www.example.com:8443/a?b=c&d=%20#e", "192.0.2.10", "192.0.2.10:8080",
				"[2001:db8::1]", "[2001:db8::1]:8443/x", "www.example.com?x=1", "www.example.com/a|b", "www.example.com/{id}/x", "www.example.com/caf\u00e9",
				"www.example.com/~user/it's(1),2;v=1/@me", "www.example.com/#/route?a[]=1", "app-/x", "xn--bcher-kva.example.com/x", "www.example.com/\u4f8b?q=\u00fc"},
			[]string{"<b>", "www.example.com/<script>", `www.example.com/"x`, "www.example.com/a b", "www.example.com/a\r\nX: y", "www.example.com/a\u202eb",
				"www.example.com/a\u2028b", "www.example.com/a\u009bb", "www.example.com/a\u00a0b", "user@www.example.com", "user:pw@www.example.com/x",
				"www.example.com:", "www.example.com:0", "www.example.com:99999", "www.example.com:http", "/only/a/path", "https://www.example.com",
				"2001:db8::1", "[2001:db8::1", "[192.0.2.1]", "www.example.com\\x", "b\u00fccher.example.com/x", "caf\u00e9.example.com", "www.exa\u034fmple.com:8443",
				"www.example.com/a\u034fb", "www.example.com/a\ufe0fb", "www.example.com/a\U000e0100b", "www.example.com/a\u3164b", "www.example.com/a\u115fb",
				"www.example.com/a\u2066b", "www.example.com/a\u200fb", "www.example.com/a\u061cb", "www.example.com/a\u00adb",
				strings.Repeat("a", 64) + ".example.com/x", strings.Repeat("a.", 126) + "aa:8443"}},
		{"bare email", isBareEmail,
			[]string{"admin@example.com", "a@b.c", "first.last+tag@mail.example.com", "root@localhost"},
			[]string{"<img src=x>", "admin", "admin@", "@example.com", "Admin <admin@example.com>", "<admin@example.com>", `"<b>"@example.com`,
				"admin@example.com, b@example.com", " admin@example.com", "admin@example.com (x)", "admin@exa<b>mple.com", "admin@[192.0.2.1]", "admin@-x.com",
				"a\u009b31m@example.com", "a\u202e@example.com", "a\u2028@example.com", "a\u0085@example.com", "\u00e9@example.com", "a\x7f@example.com", "a\x1b@example.com"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range tc.good {
				if !tc.ok(v) {
					t.Errorf("%q refused, want accepted", v)
				}
			}
			for _, v := range tc.bad {
				if tc.ok(v) {
					t.Errorf("%q accepted, want refused", v)
				}
			}
		})
	}
}

// Every free-text address field is covered, the config that holds the values
// still validates, and each value is a load warning.
func TestFieldIssuesCoverEveryAddressField(t *testing.T) {
	const bad = "<b>x</b>"
	up := Upstream{Scheme: "http", Host: bad, Port: 80}
	c := Config{
		DNSProviders: []DNSProvider{},
		ProxyHosts: []ProxyHost{{ObjectMeta: ObjectMeta{Name: "app", Disabled: true}, Domains: []string{"app.example.com"}, Upstream: up,
			Locations: []Location{{Path: "/api", Upstream: &up}}}},
		RedirectHosts:  []RedirectHost{{ObjectMeta: ObjectMeta{Name: "old"}, Domains: []string{"old.example.com"}, TargetDomain: bad}},
		StreamHosts:    []StreamHost{{ObjectMeta: ObjectMeta{Name: "db"}, ListenPort: 5432, Protocol: "tcp", Target: StreamTarget{Host: bad, Port: 5432}}},
		UpstreamGroups: []UpstreamGroup{{ObjectMeta: ObjectMeta{Name: "pool"}, Upstreams: []GroupUpstream{{Upstream: Upstream{Scheme: "http", Host: "192.0.2.10", Port: 80}}, {Upstream: up}}}},
		Certificates: []Certificate{{ObjectMeta: ObjectMeta{Name: "web"}, Type: CertTypeACME, Domains: []string{"app.example.com"},
			ACME: &ACMESpec{Email: bad, Challenge: ChallengeHTTP01}}},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a stored config holding such a value must still load: %v", err)
	}
	tmpl := IngressHostTemplate{Upstream: up, TLS: TLSSettings{CertificateRef: "web"}, Locations: []Location{{Path: "/api", Upstream: &up}}}
	s := DefaultSettings()
	s.IngressDiscovery = IngressDiscoverySettings{Enabled: true, AllowedDomainSuffixes: []string{"example.com"}, Template: tmpl, Profiles: map[string]IngressHostTemplate{"p": tmpl}}
	s.DockerDiscovery = DockerDiscoverySettings{Enabled: true, AllowedDomainSuffixes: []string{"example.com"}, UsePublishedPorts: true, PublishedHost: "<b>",
		Template: IngressHostTemplate{TLS: TLSSettings{CertificateRef: "web"}}}
	s.DNSSync.Pihole = PiholeDNSSync{Enabled: true, URL: "http://pihole.example.com", ApexTarget: bad}
	s.DNSSync.Cloudflare = CloudflareDNSSync{Enabled: true, DNSProviderRef: "cf", ZoneName: bad, ApexTarget: "192.0.2.1:80"}
	if err := s.Validate(); err != nil {
		t.Fatalf("stored settings holding such a value must still load: %v", err)
	}

	warnings := strings.Join(append(c.Warnings(), s.FieldIssueWarnings()...), "\n")
	for _, want := range []string{
		`proxy host "app": upstream.host: `,
		`proxy host "app": locations: location "/api": upstream.host: `,
		`redirect host "old": targetDomain: `,
		`stream host "db": target.host: `,
		`upstream group "pool": upstreams[1].host: `,
		`certificate "web": acme.email: `,
		`settings: ingressDiscovery.template.upstream.host: `,
		`settings: ingressDiscovery.template.locations: location "/api": upstream.host: `,
		`settings: ingressDiscovery.profiles.p.upstream.host: `,
		`settings: dockerDiscovery.profiles.p.locations: location "/api": upstream.host: `,
		`settings: dockerDiscovery.publishedHost: `,
		`settings: dnsSync.pihole.apexTarget: `,
		`settings: dnsSync.cloudflare.zoneName: `,
		`settings: dnsSync.cloudflare.apexTarget: `,
	} {
		if !strings.Contains(warnings, want) {
			t.Errorf("no warning for %q in:\n%s", want, warnings)
		}
	}
	if strings.Contains(warnings, "upstreams[0]") {
		t.Errorf("a valid group member is reported:\n%s", warnings)
	}

	// A disabled block is a draft and is not checked.
	s.IngressDiscovery.Enabled, s.DockerDiscovery.Enabled, s.DNSSync.Pihole.Enabled, s.DNSSync.Cloudflare.Enabled = false, false, false, false
	if got := s.FieldIssues(); len(got) != 0 {
		t.Errorf("disabled blocks: %v", got)
	}
}

func TestNewFieldIssuesError(t *testing.T) {
	is := func(owner, field, value string) FieldIssue {
		return FieldIssue{Owner: owner, Field: field, Value: value, Want: wantHost}
	}
	tests := []struct {
		name          string
		before, after []FieldIssue
		want          string // "" = accepted
	}{
		{"none", nil, nil, ""},
		{"new", nil, []FieldIssue{is("a", "f", "<x>")}, `a: f: "<x>"`},
		{"unchanged", []FieldIssue{is("a", "f", "<x>")}, []FieldIssue{is("a", "f", "<x>")}, ""},
		{"list reordered", []FieldIssue{is("a", "u[1].host", "<x>")}, []FieldIssue{is("a", "u[0].host", "<x>")}, ""},
		{"value changed to another bad one", []FieldIssue{is("a", "f", "<x>")}, []FieldIssue{is("a", "f", "<y>")}, `"<y>"`},
		{"same value on another object", []FieldIssue{is("a", "f", "<x>")}, []FieldIssue{is("a", "f", "<x>"), is("b", "f", "<x>")}, `b: f`},
		{"held by a settings template", []FieldIssue{is(settingsOwner, "f", "<x>")}, []FieldIssue{is("b", "f", "<x>")}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := NewFieldIssuesError(tc.before, tc.after)
			if (err != nil) != (tc.want != "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A name outside ASCII is refused with the form to write instead; the hint does
// not appear where the name is not the problem.
func TestFieldIssueNamesTheXNForm(t *testing.T) {
	host := func(h string) string {
		return NewFieldIssuesError(nil, Config{ProxyHosts: []ProxyHost{{ObjectMeta: ObjectMeta{Name: "app"}, Upstream: Upstream{Host: h}}}}.FieldIssues()).Error()
	}
	if got, want := host("b\u00fccher.example.com"), "proxy host \"app\": upstream.host: \"b\u00fccher.example.com\" must be a hostname or an IP address (no scheme, port, path or brackets); write an internationalised name in its \"xn--\" form"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := host("app:8080"); strings.Contains(got, "xn--") {
		t.Errorf("an ASCII value gets the hint: %s", got)
	}
	for target, hint := range map[string]bool{"caf\u00e9.example.com/x": true, "example.com:x/caf\u00e9": false} {
		err := NewFieldIssuesError(nil, Config{RedirectHosts: []RedirectHost{{ObjectMeta: ObjectMeta{Name: "r"}, TargetDomain: target}}}.FieldIssues())
		if err == nil || strings.Contains(err.Error(), "xn--") != hint {
			t.Errorf("redirect target %q: %v, want the hint: %v", target, err, hint)
		}
	}
}
