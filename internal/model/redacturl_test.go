package model

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	const hidden = "(redacted URL)"
	for raw, want := range map[string]string{
		"":                                    "",
		"  ":                                  "",
		"http://192.0.2.10":                   "http://192.0.2.10",
		"http://192.0.2.10/":                  "http://192.0.2.10/",
		" https://dns.example.com ":           "https://dns.example.com",
		"tcp://socket_proxy:2375":             "tcp://socket_proxy:2375",
		"https://[2001:db8::1]:8443":          "https://[2001:db8::1]:8443",
		"https://[2001:db8::1]/x":             "https://[2001:db8::1]/(redacted)",
		"https://dns.example.com?t=pw":        "https://dns.example.com/(redacted)",
		"https://dns.example.com#pw":          "https://dns.example.com/(redacted)",
		"http://usr:pw@192.0.2.10":            "http://(redacted)@192.0.2.10",
		"http://usr:p%40w%2F@192.0.2.10:81/a": "http://(redacted)@192.0.2.10:81/(redacted)",
		"https://pw@[2001:db8::1]/":           "https://(redacted)@[2001:db8::1]/",
		"http://a@b:pw@dns.example.com":       "http://(redacted)@dns.example.com", // Go ends the user info at the last "@"

		"https://admin:S3CRET%40pihole.lan/": hidden,
		"http://admin:S3CRET":                hidden,
		"https://user:p@S3CRET/q@host/x":     hidden,
		"https://user:p@S3CRET/q%40host/x":   hidden,
		"https://user:p@S3CRET/q%2540host/x": hidden,
		"https://user:p@S3CRET?q@host":       hidden,
		"https://user:p@S3CRET#q@host":       hidden,
		"http://usr:S3/CRET@dns.example.com": hidden,
		"https://dns.example.com/@scope/x":   hidden,
		"https://S3CRET%40dns.example.com/":  hidden,
		"dns.example.com":                    hidden,
		"dns.example.com/hooks/S3CRET":       hidden,
		"//usr:S3CRET@dns.example.com":       hidden,
		"usr:S3CRET":                         hidden,
		"usr://S3CRET":                       hidden,
		"htps://dns.example.com/x":           hidden,
		"usr:S3CRET@dns.example.com":         hidden,
		"mailto:S3CRET@example.com":          hidden,
		"https:S3CRET":                       hidden,
		"https:///S3CRET":                    hidden,
		"https://:S3CRET@":                   hidden,
		"https://[fe80::1%25S3CRET]/":        hidden,
		"https://[S3CRET]/":                  hidden,
		"https://S3CRET:80:90/":              hidden,
		"https://dns.example.com:123456/":    hidden,
		"https://dns example.com/":           hidden,
		"https://usr:S3\nCRET@example.com":   hidden,
		"https://usr:S3\x00CRET@example.com": hidden,
		"https://usr:S3\\CRET@example.com":   hidden,
		"https://dns.example.com/%zz":        hidden,
	} {
		if got := RedactURL(raw); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Whatever a URL looks like, neither RedactURL nor RedactURLError of the errors
// a parse and a request with it give shows a secret from its user info, path,
// query or fragment. The dialer fails like a real one, naming the host Go read.
func TestRedactURLNeverShowsASecret(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	pick := func(s ...string) string { return s[rnd.IntN(len(s))] }
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
		},
	}}
	const noise = "ab9-._~!$&'()*+,;=:@/?#%[]\\ \"<>|^`{}\x01"
	shown := 0
	for range 40000 {
		secret := fmt.Sprintf("Zq%07dX", rnd.IntN(1e7))
		// The secret stands in a password, a path or a query, between up to
		// three characters that may or may not be escaped as they should be.
		junk := func() string {
			var b strings.Builder
			for range rnd.IntN(4) {
				c := noise[rnd.IntN(len(noise))]
				if rnd.IntN(3) == 0 {
					fmt.Fprintf(&b, "%%%02X", c)
				} else {
					b.WriteByte(c)
				}
			}
			return b.String()
		}
		dirty := junk() + secret + junk()
		host := pick("dns.example.com", "192.0.2.10", "[2001:db8::1]", "dns") + pick("", ":8443")
		scheme := pick("https://", "http://", "htps://", "HTTPS://", "tcp://", "//", "", "https:", "https:/")
		var raw string
		switch rnd.IntN(6) {
		case 0:
			raw = scheme + "usr:" + dirty + "@" + host + pick("", "/", "/x", "/x@y", "?a=b")
		case 1:
			raw = scheme + "usr:" + dirty + pick("%40", "%2540") + host + pick("", "/")
		case 2:
			raw = scheme + pick("", "usr@", "usr:pw@") + host + "/" + dirty
		case 3:
			raw = scheme + pick("", "usr@", "usr:pw@") + host + pick("?", "/?t=", "/x?a=b&t=", "#") + dirty
		case 4:
			raw = scheme + "usr:" + junk() + "@" + junk() + "/" + secret + "@" + host
		case 5:
			raw = "usr:" + dirty + pick("", "@"+host)
		}
		check := func(what, text string) {
			if strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
				t.Fatalf("%s of %q shows the secret: %s", what, raw, text)
			}
		}
		out := RedactURL(raw)
		check("RedactURL", out)
		if strings.Contains(out, "://") {
			shown++
		}
		if _, err := url.Parse(raw); err != nil {
			check("the parse error", RedactURLError(err).Error())
		}
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			check("the request error", RedactURLError(err).Error())
			continue
		}
		if _, err := client.Do(req); err == nil {
			t.Fatalf("%q: the request succeeded", raw)
		} else {
			check("the transport error", RedactURLError(err).Error())
			check("the wrapped transport error", RedactURLError(fmt.Errorf("wrapped: %w", err)).Error())
		}
	}
	if shown < 4000 {
		t.Fatalf("only %d of the URLs kept their host, the test no longer covers that case", shown)
	}
}

func TestRedactURLError(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	get := func(u string, cause error) error { return &url.Error{Op: "Get", URL: u, Err: cause} }
	_, parseErr := url.Parse(strings.Join([]string{"https://admin", "S3CRET%40ca.example"}, ":"))
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"cause kept", get("https://pw@ca.example.com/dir", refused), `Get "https://(redacted)@ca.example.com/(redacted)": dial tcp: connection refused`},
		{"text around it dropped", fmt.Errorf("x https://S3CRET@h: %w", get("https://ca.example.com/", refused)), `Get "https://ca.example.com/": dial tcp: connection refused`},
		{"parse error", parseErr, `parse "(redacted URL)": not a valid URL`},
		{"host uncertain", get("https://user:p@S3CRET/q@host", &net.DNSError{Err: "no such host", Name: "S3CRET"}), `Get "(redacted URL)": request failed (cause withheld, it may repeat a part of the URL)`},
		{"host uncertain, timeout", get("https://user:p@S3CRET/q@host", context.DeadlineExceeded), `Get "(redacted URL)": timed out`},
		{"scheme", get("usr:S3CRET", errors.New(`unsupported protocol scheme "usr"`)), `Get "(redacted URL)": unsupported protocol scheme`},
		{"redirect location", get("https://ca.example.com/", errors.New(`failed to parse Location header "https://S3CRET": x`)), `Get "https://ca.example.com/": the redirect location is not a valid URL`},
		{"environment proxy", get("https://ca.example.com/", errors.New(`invalid proxy address "http://usr:S3CRET": x`)), `Get "https://ca.example.com/": the proxy address in the environment is not a valid URL`},
		{"refused relative redirect", get("/other", errors.New("redirect refused")), `Get "(redacted URL)": redirect refused`},
		{"nested", get("https://ca.example.com/", parseErr), `Get "https://ca.example.com/": parse "(redacted URL)": not a valid URL`},
		{"not a URL error", io.EOF, "EOF"},
	} {
		if got := RedactURLError(tc.err).Error(); got != tc.want {
			t.Errorf("%s: %s\nwant %s", tc.name, got, tc.want)
		}
	}
	if RedactURLError(nil) != nil {
		t.Error("RedactURLError(nil) is not nil")
	}
	if !errors.Is(RedactURLError(get("https://user:p@S3CRET/q@host", context.DeadlineExceeded)), context.DeadlineExceeded) {
		t.Error("the withheld cause is no longer reachable with errors.Is")
	}
}

// No validation error repeats the credentials of the URL it refuses: the same
// errors reach the startup log when a stored config holds the value.
func TestValidationErrorsHoldNoURLCredentials(t *testing.T) {
	const cred = "usr:pa55@"
	meta := ObjectMeta{Name: "x"}
	pihole := func(d PiholeDNSSync) error { return DNSSyncSettings{Pihole: d}.Validate() }
	settings := func(s Settings) error { s.AdminAuth.LocalLoginEnabled = true; return s.Validate() }
	for name, err := range map[string]error{
		"pihole pin on http":    pihole(PiholeDNSSync{URL: "http://" + cred + "192.0.2.10", TLS: UpstreamTLS{PinnedCertSHA256: []string{pinLower}}}),
		"pihole url":            pihole(PiholeDNSSync{Enabled: true, URL: "ftp://" + cred + "192.0.2.10"}),
		"acme-dns baseURL":      acmeDNSProvider("ftp://"+cred+"dns.example.com", "").Validate(),
		"webhook solver url":    webhookProvider("ftp://"+cred+"dns.example.com", "").Validate(),
		"misread password":      settings(Settings{Webhooks: []WebhookConfig{{Name: "w", URL: "//usr:pa55%40hook.example.com/"}}}),
		"access list source":    AccessList{ObjectMeta: meta, Sources: []AccessListSource{{Name: "feed", URL: "http://" + cred + "feed.example.com"}}}.Validate(),
		"auth-request outpost":  IdentityProvider{ObjectMeta: meta, Type: IdPTypeAuthRequest, AuthRequest: &AuthRequestSpec{OutpostURL: "ftp://" + cred + "idp.example.com"}}.Validate(),
		"docker host":           DockerDiscoverySettings{Enabled: true, Host: "ftp://" + cred + "docker.example.com"}.Validate(),
		"docker plaintext host": DockerDiscoverySettings{Enabled: true, Host: "tcp://" + cred + "docker.example.com:2375", TLSCert: "/c", TLSKey: "/k"}.Validate(),
		"kubernetes apiURL":     IngressDiscoverySettings{Enabled: true, APIURL: "http://" + cred + "k8s.example.com"}.Validate(),
		"bouncer scheme":        Middleware{ObjectMeta: meta, Type: MWTypeBouncer, Bouncer: &BouncerMiddleware{URL: "ftp://" + cred + "lapi.example.com"}}.Validate(),
		"bouncer unparseable":   Middleware{ObjectMeta: meta, Type: MWTypeBouncer, Bouncer: &BouncerMiddleware{URL: "http://" + cred + "lapi.example.com:x"}}.Validate(),
		"external base url":     settings(Settings{ExternalBaseURL: "//" + cred + "gpm.example.com"}),
		"webhook target":        settings(Settings{Webhooks: []WebhookConfig{{Name: "w", URL: "ftp://" + cred + "hook.example.com"}}}),
		"notification target":   settings(Settings{Notifications: NotificationsSettings{Targets: []NotificationTarget{{Name: "n", Type: NotificationTypeGeneric, URL: "ftp://" + cred + "hook.example.com"}}}}),
	} {
		if err == nil || !strings.Contains(err.Error(), "(redacted") {
			t.Errorf("%s: err = %v, want the URL refused in its redacted form", name, err)
			continue
		}
		if strings.Contains(err.Error(), "pa55") || strings.Contains(err.Error(), "usr") {
			t.Errorf("%s: the error repeats the credentials: %v", name, err)
		}
	}
}
