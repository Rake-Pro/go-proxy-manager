package model

import (
	"encoding/json"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func acmeDNSProvider(base, allowLocal string) DNSProvider {
	p := DNSProvider{ObjectMeta: ObjectMeta{Name: "dns"}, Provider: DNSProviderACMEDNS, Config: map[string]Secret{
		"baseURL": Secret(base), "username": "${ENV:U}", "password": "${ENV:P}", "subdomain": "s"}}
	if allowLocal != "" {
		p.Config["allowInsecureLocal"] = Secret(allowLocal)
	}
	return p
}

func webhookProvider(raw, allowLocal string) DNSProvider {
	p := DNSProvider{ObjectMeta: ObjectMeta{Name: "dns"}, Provider: DNSProviderWebhook, Config: map[string]Secret{
		"url": Secret(raw), "token": "${ENV:T}"}}
	if allowLocal != "" {
		p.Config["allowInsecureLocal"] = Secret(allowLocal)
	}
	return p
}

// A URL form that loaded before the rule existed still loads, with a warning,
// while a write that adds it is refused; neither text holds the URL's
// credentials. ValidateResolvedOutboundURL (the solver) refuses only the forms
// marked unusable.
func TestDNSProviderURLRefusedOnWriteWarnedWhenStored(t *testing.T) {
	const (
		fails = "every DNS-01 challenge through this provider fails until it is changed"
		works = "the stored value still works, but this form is deprecated and will be refused"
	)
	for _, tc := range []struct {
		name, raw, allow string
		want             string // part of the refusal, "" = accepted
		tail             string
	}{
		{"hostless", "http://:8080/", "", "names no host", fails},
		{"hostless https", "https://:8443", "", "names no host", fails},
		{"hostless with the opt-in", "http://:8080/", "true", "", ""},
		{"hostless with a placeholder opt-in", "http://:8080/", "${ENV:LOCAL}", "", ""},
		{"NAT64 link-local", "http://[64:ff9b::a9fe:a9fe]/", "", "embeds a link-local", fails},
		{"6to4 link-local", "http://[2002:a9fe:a9fe::1]/", "", "embeds a link-local", fails},
		{"IPv4-compatible link-local", "http://[::a9fe:a9fe]/", "", "embeds a link-local", fails},
		{"localhost", "http://localhost:8080", "", "points at localhost", works},
		{"LOCALHOST.", "http://LOCALHOST.:8080", "", "points at localhost", works},
		{"localhost with the opt-in", "http://localhost:8080", "true", "", ""},
		{"a name below localhost", "http://localhost.example.com", "", "", ""},
		{"public name", "https://dns.example.com", "", "", ""},
		{"private address", "http://10.0.0.5:8080", "", "", ""},
		{"NAT64 of a public address", "http://[64:ff9b::192.0.2.10]/", "", "", ""},
		{"placeholder", "${ENV:DNS_URL}", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, p := range []DNSProvider{acmeDNSProvider(tc.raw, tc.allow), webhookProvider(tc.raw, tc.allow)} {
				cfg := Config{DNSProviders: []DNSProvider{p}}
				if err := cfg.Validate(); err != nil {
					t.Fatalf("%s: a stored config must still load: %v", p.Provider, err)
				}
				err := CheckNewObject(p)
				warnings := strings.Join(cfg.Warnings(), "\n")
				if tc.want == "" {
					if err != nil || warnings != "" {
						t.Fatalf("%s: write %v, warnings %q; want neither", p.Provider, err, warnings)
					}
					continue
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `dns provider "dns": config.`+p.urlConfigKey()) {
					t.Fatalf("%s: write = %v, want a refusal naming the field and %q", p.Provider, err, tc.want)
				}
				if warnings != err.Error()+"; "+tc.tail {
					t.Fatalf("%s: warnings = %q, want the refusal and %q", p.Provider, warnings, tc.tail)
				}
				if err := ValidateResolvedOutboundURL("f", tc.raw, false); (err != nil) != (tc.tail == fails) {
					t.Fatalf("%s: at the point of use: %v", p.Provider, err)
				}
			}
		})
	}
}

// User info in an acme-dns baseURL: refused on write without echoing it, a
// stored one loads with a warning, and an unchanged stored one does not block
// another edit of the provider.
func TestACMEDNSUserInfo(t *testing.T) {
	const raw = "https://basicusr:pa55@acme-dns.example.com"
	stored := acmeDNSProvider(raw, "")
	cfg := Config{DNSProviders: []DNSProvider{stored}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a stored config must still load: %v", err)
	}
	const want = `dns provider "dns": config.baseURL: must not contain user info (user:password@); the acme-dns account goes in config.username and config.password`
	if err := CheckNewObject(stored); err == nil || err.Error() != want {
		t.Fatalf("write = %v, want %q", err, want)
	}
	if got := cfg.Warnings(); len(got) != 1 || got[0] != want+"; the stored value still works, but this form is deprecated and will be refused" {
		t.Fatalf("warnings = %q", got)
	}
	check := func(p DNSProvider) error {
		return NewFieldIssuesError(cfg.FieldIssues(), Config{DNSProviders: []DNSProvider{p}}.FieldIssues())
	}
	edited := acmeDNSProvider(raw, "")
	edited.Config["subdomain"] = "other"
	if err := check(edited); err != nil {
		t.Fatalf("an edit that keeps the stored URL: %v", err)
	}
	if err := check(acmeDNSProvider("https://basicusr:other@acme-dns.example.com", "")); err == nil || strings.Contains(err.Error(), "other") {
		t.Fatalf("a changed URL with user info: %v, want refused without the value", err)
	}
	if err := check(acmeDNSProvider("https://acme-dns.example.com", "")); err != nil {
		t.Fatalf("removing the user info: %v", err)
	}
	// Turning the opt-in off gives an unchanged URL a problem it did not have.
	cfg = Config{DNSProviders: []DNSProvider{acmeDNSProvider("http://u:p@localhost:8080", "true")}}
	if err := check(acmeDNSProvider("http://u:p@localhost:8080", "")); err == nil || !strings.Contains(err.Error(), "points at localhost") {
		t.Fatalf("dropping allowInsecureLocal: %v, want refused", err)
	}
}

// dnsSync.pihole.tls takes the format and rules of an upstream's pins, needs an
// https url, and is left out when unset.
func TestPiholePinValidation(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		disabled  bool
		pins      []string
		want      string
	}{
		{"no pin", "http://192.0.2.10", false, nil, ""},
		{"https with a pin", "https://192.0.2.10", false, []string{pinLower}, ""},
		{"openssl form", "https://192.0.2.10", false, []string{pinColon}, ""},
		{"four pins", "https://192.0.2.10", false, []string{pinLower, pinOther, strings.Repeat("a", 64), strings.Repeat("b", 64)}, ""},
		{"five pins", "https://192.0.2.10", false, []string{pinLower, pinOther, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}, "dnsSync.pihole.tls.pinnedCertSHA256: at most 4"},
		{"malformed", "https://192.0.2.10", false, []string{"3A:7F"}, `dnsSync.pihole.tls.pinnedCertSHA256[0]: "3A:7F" is not a SHA-256 fingerprint`},
		{"duplicate", "https://192.0.2.10", false, []string{pinLower, pinUpper}, "duplicate fingerprint"},
		{"http", "http://192.0.2.10", false, []string{pinLower}, `dnsSync.pihole.tls.pinnedCertSHA256: a certificate pin needs an https url, got "http://192.0.2.10"`},
		{"http while disabled", "http://192.0.2.10", true, []string{pinLower}, "needs an https url"},
		{"no url yet while disabled", "", true, []string{pinLower}, ""},
		{"malformed while disabled", "", true, []string{"x"}, "is not a SHA-256 fingerprint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DNSSyncSettings{Pihole: PiholeDNSSync{Enabled: !tc.disabled, URL: tc.url, ApexTarget: "edge.example.com", TLS: UpstreamTLS{PinnedCertSHA256: tc.pins}}}
			err := d.Validate()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}

	in := "dnsSync:\n  pihole:\n    url: https://192.0.2.10\n    tls:\n      pinnedCertSHA256: [\"" + pinColon + "\"]\n"
	var s Settings
	if err := yaml.Unmarshal([]byte(in), &s); err != nil {
		t.Fatal(err)
	}
	if got := s.DNSSync.Pihole.TLS.PinnedCertSHA256; len(got) != 1 || got[0] != pinLower {
		t.Fatalf("pins = %v, want the canonical form", got)
	}
	if unknown := UnknownYAMLKeys([]byte(in), &Settings{}); len(unknown) != 0 {
		t.Fatalf("unknown keys %v", unknown)
	}
	y, err := yaml.Marshal(PiholeDNSSync{URL: "https://192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(PiholeDNSSync{URL: "https://192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(y), "tls") || strings.Contains(string(j), "tls") {
		t.Fatalf("an unset tls is written: %s / %s", y, j)
	}
}
