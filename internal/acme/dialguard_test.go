package acme

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// The Cloudflare solver, the RFC 2136 solver and the ACME CA client (with and
// without a caBundle) refuse a link-local destination when they dial. The guard
// runs before the connect call, so no packet is sent. That loopback still
// connects is what every other test of these clients relies on.
func TestSolversAndCAClientRefuseLinkLocalAtConnect(t *testing.T) {
	const name = "_acme-challenge.example.com"
	_, rootPEM := testServerCert(t)
	caGet := func(bundle string) func(string) error {
		return func(host string) error {
			c, err := acmeHTTPClientFor(&model.ACMESpec{CABundle: bundle})
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.Get("http://" + host + "/directory")
			if err == nil {
				res.Body.Close()
			}
			return err
		}
	}
	rfc2136 := func(transport string) func(string) error {
		return func(host string) error {
			cfg := testRFC2136Config(host + ":53")
			cfg.Transport, cfg.Timeout = transport, 5*time.Second
			s, err := NewRFC2136Solver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			return s.Present(context.Background(), name, "v")
		}
	}
	for _, tc := range []struct {
		client string
		call   func(host string) error
	}{
		{"cloudflare", func(host string) error {
			s, err := NewCloudflareSolver("t", WithBaseURL("http://"+host))
			if err != nil {
				t.Fatal(err)
			}
			return s.Present(context.Background(), name, "v")
		}},
		{"rfc2136 tcp", rfc2136("tcp")},
		{"rfc2136 udp", rfc2136("udp")},
		{"ca", caGet("")},
		{"ca with caBundle", caGet(rootPEM)},
	} {
		for _, host := range []string{"169.254.169.254", "[::ffff:169.254.169.254]"} {
			err := tc.call(host)
			if err == nil || !strings.Contains(err.Error(), "link-local destination 169.254.169.254 refused") {
				t.Errorf("%s to %s: err = %v, want the link-local destination refused", tc.client, host, err)
			}
		}
	}
}

// The guarded transport still honours the proxy settings of the environment,
// as the default transport it replaces does.
func TestGuardedTransportKeepsProxySettings(t *testing.T) {
	if guardedTransport.Proxy == nil {
		t.Fatal("guardedTransport ignores HTTPS_PROXY")
	}
	if guardedTransport == http.DefaultTransport.(*http.Transport) {
		t.Fatal("guardedTransport is the shared default transport, whose dialer has no guard")
	}
}

// Neither the account registration nor the renewal-information fetch repeats
// credentials written into acme.directoryURL when the CA cannot be reached.
func TestCAErrorsHoldNoURLCredentials(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	dir := strings.Replace(srv.URL, "://", "://usr:pa55@", 1) + "/directory"
	srv.Close()
	_, register := newClient(context.Background(), t.TempDir(), dir, "admin@example.com", nil, acmeHTTPClient)
	_, ari := fetchRenewalInfoURL(context.Background(), acmeHTTPClient, dir)
	for name, err := range map[string]error{"register": register, "renewal information": ari} {
		if err == nil || !strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "usr") || strings.Contains(err.Error(), "pa55") {
			t.Errorf("%s: err = %v, want the cause without the URL's credentials", name, err)
		}
	}
}

// acme.directoryURL is not validated, so a value that does not parse gets as far
// as the request; its parse error quotes the value.
func TestUnparseableDirectoryURLIsNotRepeated(t *testing.T) {
	const dir = "https://admin:S3CRET%40ca.example"
	_, register := newClient(context.Background(), t.TempDir(), dir, "admin@example.com", nil, acmeHTTPClient)
	_, ari := fetchRenewalInfoURL(context.Background(), acmeHTTPClient, dir)
	_, poll := pollRenewalInfo(context.Background(), acmeHTTPClient, dir, "id", ARIState{}, nil, time.Now())
	for name, err := range map[string]error{"register": register, "directory": ari, "poll": poll} {
		if err == nil || !strings.Contains(err.Error(), "not a valid URL") || strings.Contains(err.Error(), "S3CRET") || strings.Contains(err.Error(), "admin:") {
			t.Errorf("%s: err = %v, want a parse failure without the value", name, err)
		}
	}
}
