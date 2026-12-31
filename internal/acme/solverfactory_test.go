package acme

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// defaultNewSolver is the only place a DNSProvider config becomes a solver, so
// every provider type has to survive the round trip from the config map.
func TestDefaultNewSolverEveryKnownProvider(t *testing.T) {
	t.Setenv("GPM_TEST_DNS_TOKEN", "token-value")
	configs := map[string]map[string]model.Secret{
		model.DNSProviderCloudflare:   {"apiToken": "${ENV:GPM_TEST_DNS_TOKEN}"},
		model.DNSProviderDigitalOcean: {"apiToken": "${ENV:GPM_TEST_DNS_TOKEN}"},
		model.DNSProviderHetzner:      {"apiToken": "${ENV:GPM_TEST_DNS_TOKEN}"},
		model.DNSProviderDesec:        {"apiToken": "${ENV:GPM_TEST_DNS_TOKEN}"},
		model.DNSProviderRFC2136: {
			"server":      "ns1.example.com",
			"zone":        "example.com",
			"tsigKeyName": "gpm-key",
			"tsigSecret":  model.Secret(testTSIGSecret),
		},
		model.DNSProviderACMEDNS: {
			"baseURL":   "https://acme-dns.example.com",
			"username":  "user",
			"password":  "pass",
			"subdomain": "sub",
		},
		model.DNSProviderWebhook: {
			"url":   "https://dns-hook.example.com/acme",
			"token": "${ENV:GPM_TEST_DNS_TOKEN}",
		},
	}
	for _, name := range model.KnownDNSProviders {
		t.Run(name, func(t *testing.T) {
			cfg, ok := configs[name]
			if !ok {
				t.Fatalf("no test config for provider %q; add one when a provider is added", name)
			}
			p := model.DNSProvider{ObjectMeta: model.ObjectMeta{Name: "dns"}, Provider: name, Config: cfg}
			if err := p.Validate(); err != nil {
				t.Fatalf("the test config does not validate: %v", err)
			}
			s, err := defaultNewSolver(p)
			if err != nil {
				t.Fatalf("defaultNewSolver() = %v", err)
			}
			if s == nil {
				t.Fatal("defaultNewSolver() returned a nil solver")
			}
		})
	}
}

func TestDefaultNewSolverRFC2136Options(t *testing.T) {
	p := model.DNSProvider{
		ObjectMeta: model.ObjectMeta{Name: "dns"},
		Provider:   model.DNSProviderRFC2136,
		Config: map[string]model.Secret{
			"server":        "192.0.2.53:5353",
			"zone":          "example.com",
			"tsigKeyName":   "gpm-key",
			"tsigSecret":    model.Secret(testTSIGSecret),
			"tsigAlgorithm": "hmac-sha512",
			"ttl":           "120",
			"transport":     "udp",
			"timeout":       "45s",
		},
	}
	s, err := defaultNewSolver(p)
	if err != nil {
		t.Fatalf("defaultNewSolver() = %v", err)
	}
	got := s.(*RFC2136Solver)
	if got.server != "192.0.2.53:5353" || got.zone != "example.com" {
		t.Errorf("server/zone = %q/%q, want 192.0.2.53:5353/example.com", got.server, got.zone)
	}
	if got.alg.wire != "hmac-sha512." || got.ttl != 120 || got.transport != "udp" || got.timeout != 45*time.Second {
		t.Errorf("alg/ttl/transport/timeout = %s/%d/%s/%s, want hmac-sha512./120/udp/45s", got.alg.wire, got.ttl, got.transport, got.timeout)
	}
}

func TestDefaultNewSolverErrors(t *testing.T) {
	cases := []struct {
		name    string
		p       model.DNSProvider
		wantErr string
	}{
		{
			name:    "unknown provider",
			p:       model.DNSProvider{Provider: "route53", Config: map[string]model.Secret{"apiToken": "t"}},
			wantErr: "unsupported dns provider",
		},
		{
			name: "rfc2136 bad ttl",
			p: model.DNSProvider{Provider: model.DNSProviderRFC2136, Config: map[string]model.Secret{
				"server": "ns1.example.com", "zone": "example.com", "tsigKeyName": "k",
				"tsigSecret": model.Secret(testTSIGSecret), "ttl": "soon",
			}},
			wantErr: "rfc2136 ttl",
		},
		{
			name: "rfc2136 bad timeout",
			p: model.DNSProvider{Provider: model.DNSProviderRFC2136, Config: map[string]model.Secret{
				"server": "ns1.example.com", "zone": "example.com", "tsigKeyName": "k",
				"tsigSecret": model.Secret(testTSIGSecret), "timeout": "a while",
			}},
			wantErr: "rfc2136 timeout",
		},
		{
			name:    "acme-dns missing subdomain",
			p:       model.DNSProvider{Provider: model.DNSProviderACMEDNS, Config: map[string]model.Secret{"baseURL": "https://acme-dns.example.com", "username": "u", "password": "p"}},
			wantErr: "subdomain is required",
		},
		{
			name:    "webhook missing token",
			p:       model.DNSProvider{Provider: model.DNSProviderWebhook, Config: map[string]model.Secret{"url": "https://dns-hook.example.com/acme"}},
			wantErr: "webhook: token is required",
		},
		{
			name:    "webhook token placeholder unresolved",
			p:       model.DNSProvider{Provider: model.DNSProviderWebhook, Config: map[string]model.Secret{"url": "https://dns-hook.example.com/acme", "token": "${ENV:GPM_TEST_UNSET_WEBHOOK_TOKEN}"}},
			wantErr: "webhook token",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := defaultNewSolver(tc.p)
			if err == nil {
				t.Fatalf("defaultNewSolver() = nil, want an error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("defaultNewSolver() = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestAllowInsecureLocalPlaceholder: every DNS provider config value is a
// Secret and an API write refuses a literal one, so allowInsecureLocal has to
// work as a placeholder: resolving to "true" turns it on, anything else does
// not, and a literal in a hand-edited file keeps working.
func TestAllowInsecureLocalPlaceholder(t *testing.T) {
	providers := map[string]map[string]model.Secret{
		model.DNSProviderACMEDNS: {"baseURL": "http://127.0.0.1:8053", "username": "u", "password": "p", "subdomain": "s"},
		model.DNSProviderWebhook: {"url": "http://127.0.0.1:8053/hook", "token": "t"},
	}
	cases := []struct {
		name, flag, env string
		want            string // empty: accepted
	}{
		{"placeholder resolving to true", "${ENV:GPM_TEST_ALLOW_LOCAL}", "true", ""},
		{"placeholder resolving to yes", "${ENV:GPM_TEST_ALLOW_LOCAL}", "yes", ""},
		{"placeholder resolving to false", "${ENV:GPM_TEST_ALLOW_LOCAL}", "false", "points at a loopback address"},
		{"placeholder resolving to junk", "${ENV:GPM_TEST_ALLOW_LOCAL}", "sure", "points at a loopback address"},
		{"placeholder not set", "${ENV:GPM_TEST_ALLOW_LOCAL_UNSET}", "", `allowInsecureLocal: secret env var "GPM_TEST_ALLOW_LOCAL_UNSET" is not set`},
		{"literal true", "true", "", ""},
		{"absent", "", "", "points at a loopback address"},
	}
	for provider, base := range providers {
		for _, tc := range cases {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				t.Setenv("GPM_TEST_ALLOW_LOCAL", tc.env)
				cfg := map[string]model.Secret{}
				for k, v := range base {
					cfg[k] = v
				}
				if tc.flag != "" {
					cfg["allowInsecureLocal"] = model.Secret(tc.flag)
				}
				_, err := defaultNewSolver(model.DNSProvider{Provider: provider, Config: cfg})
				if tc.want == "" {
					if err != nil {
						t.Errorf("defaultNewSolver() = %v, want accepted", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("defaultNewSolver() = %v, want %q", err, tc.want)
				}
			})
		}
	}
}

// A stored acme-dns baseURL with user info keeps working for now: the request
// still carries it as HTTP basic auth, and a warning names the provider and
// never the credentials. The same holds for a placeholder that resolves to one.
func TestACMEDNSStoredUserInfoStillSentAndWarned(t *testing.T) {
	var user, pass, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ = r.BasicAuth()
		key = r.Header.Get("X-Api-Key")
	}))
	defer srv.Close()
	base := strings.Replace(srv.URL, "://", "://basicusr:pa55@", 1)
	t.Setenv("GPM_TEST_ACMEDNS_URL", base)
	for _, value := range []model.Secret{model.Secret(base), "${ENV:GPM_TEST_ACMEDNS_URL}"} {
		user, pass, key = "", "", ""
		logged := captureLog(t)
		s, err := defaultNewSolver(model.DNSProvider{ObjectMeta: model.ObjectMeta{Name: "my-dns"}, Provider: model.DNSProviderACMEDNS, Config: map[string]model.Secret{
			"baseURL": value, "username": "u", "password": "p", "subdomain": "sub", "allowInsecureLocal": "true"}})
		if err != nil {
			t.Fatalf("a stored baseURL with user info must still build a solver: %v", err)
		}
		s.(*ACMEDNSSolver).resolver = &stubCNAME{target: "sub.acme-dns.example.com."}
		if err := s.Present(context.Background(), "_acme-challenge.example.com", "v"); err != nil {
			t.Fatal(err)
		}
		if user != "basicusr" || pass != "pa55" || key != "p" {
			t.Fatalf("basic auth %q:%q, X-Api-Key %q; want both credentials sent as before", user, pass, key)
		}
		out := logged.String()
		if !strings.Contains(out, `"dnsProvider":"my-dns"`) || !strings.Contains(out, "deprecated and will be refused") {
			t.Fatalf("log = %s, want the deprecation naming the provider", out)
		}
		if strings.Contains(out, "pa55") || strings.Contains(out, "basicusr") {
			t.Fatalf("the credentials are logged: %s", out)
		}
	}
}

// At the point of use a hostless URL and a literal embedding a link-local
// address are refused without allowInsecureLocal; localhost still builds a
// solver, with a warning.
func TestSolverURLLocalForms(t *testing.T) {
	for _, tc := range []struct{ raw, allow, wantErr, wantLog string }{
		{"http://:8080/", "", "names no host", ""},
		{"http://:8080/", "true", "", ""},
		{"http://[64:ff9b::a9fe:a9fe]/", "", "embeds a link-local", ""},
		{"http://LOCALHOST.:8080", "", "", "points at localhost without config.allowInsecureLocal"},
		{"http://localhost:8080", "true", "", ""},
	} {
		for provider, cfg := range map[string]map[string]model.Secret{
			model.DNSProviderWebhook: {"url": "${ENV:GPM_TEST_LOCAL_URL}", "token": "t"},
			model.DNSProviderACMEDNS: {"baseURL": "${ENV:GPM_TEST_LOCAL_URL}", "username": "u", "password": "p", "subdomain": "s"},
		} {
			t.Setenv("GPM_TEST_LOCAL_URL", tc.raw)
			cfg["allowInsecureLocal"] = model.Secret(tc.allow)
			logged := captureLog(t)
			_, err := defaultNewSolver(model.DNSProvider{ObjectMeta: model.ObjectMeta{Name: "dns"}, Provider: provider, Config: cfg})
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("%s %s allow=%q: err = %v, want %q", provider, tc.raw, tc.allow, err, tc.wantErr)
			}
			if out := logged.String(); !strings.Contains(out, tc.wantLog) || tc.wantLog == "" && out != "" {
				t.Errorf("%s %s allow=%q: log = %q, want %q", provider, tc.raw, tc.allow, out, tc.wantLog)
			}
		}
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })
	return &buf
}
