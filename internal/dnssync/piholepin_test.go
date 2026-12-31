package dnssync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

func certFingerprint(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func pinnedSyncer(t *testing.T, url string, pins ...string) *Syncer {
	t.Helper()
	t.Setenv("GPM_PIHOLE_PW", "secret")
	return New(func(context.Context) (model.Config, model.Settings, error) {
		return model.Config{ProxyHosts: []model.ProxyHost{lanHost("app", "app.example.com")}}, model.Settings{
			DNSSync: model.DNSSyncSettings{Pihole: model.PiholeDNSSync{
				Enabled:     true,
				URL:         url,
				TLS:         model.UpstreamTLS{PinnedCertSHA256: pins},
				AppPassword: "${ENV:GPM_PIHOLE_PW}",
				ApexTarget:  "edge.example.com",
			}},
		}, nil
	}, &memLedger{})
}

// Against a Pi-hole with a self-signed certificate the right pin reconciles, a
// wrong pin and no pin both fail before a single request (so before the
// application password) is sent.
func TestPiholePinnedCertificate(t *testing.T) {
	other := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name    string
		pins    func(right string) []string
		wantErr string // "" = reconciles
	}{
		{"right pin", func(r string) []string { return []string{r} }, ""},
		{"right pin next to another", func(r string) []string { return []string{other, r} }, ""},
		{"wrong pin", func(string) []string { return []string{other} }, "does not match any pinned fingerprint"},
		{"only a pin that does not decode", func(string) []string { return []string{"3A:7F"} }, "does not match any pinned fingerprint"},
		{"no pin", func(string) []string { return nil }, "tls: failed to verify certificate: x509"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePihole{password: "secret"}
			var requests atomic.Int32
			h := fake.handler()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				h.ServeHTTP(w, r)
			}))
			var closed atomic.Int32
			srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
				if st == http.StateClosed {
					closed.Add(1)
				}
			}
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			defer srv.Close()

			s := pinnedSyncer(t, srv.URL, tc.pins(certFingerprint(srv))...)
			if err := s.Reconcile(context.Background()); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			st := s.Status().Pihole
			if tc.wantErr != "" {
				if st.OK || !strings.Contains(st.Error, tc.wantErr) {
					t.Fatalf("status = %+v, want an error containing %q", st, tc.wantErr)
				}
				if n := requests.Load(); n != 0 {
					t.Fatalf("%d request(s) reached the server, want none", n)
				}
				return
			}
			if !st.OK || st.Created != 1 {
				t.Fatalf("status = %+v, want one create", st)
			}
			if got := strings.Join(fake.snapshot(), "|"); got != "app.example.com,edge.example.com" {
				t.Fatalf("records = %q", got)
			}
			// The run's own client leaves no idle connection behind.
			for deadline := time.Now().Add(5 * time.Second); closed.Load() == 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the pinned connection is still open after the run")
				}
			}
			if p, err := s.Plan(context.Background()); err != nil || p.Pihole.Error != "" {
				t.Fatalf("plan with the right pin: %+v, %v", p.Pihole, err)
			}
		})
	}
}

// A redirect, to another host or to plain http, is never followed: neither the
// application password nor the session id reaches its target. 307 is the case
// that would replay the login body.
func TestPiholeRedirectNotFollowed(t *testing.T) {
	for _, pinned := range []bool{true, false} {
		for _, at := range []string{"login", "after login"} {
			for _, targetTLS := range []bool{true, false} {
				var leaked atomic.Int32
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					leaked.Add(1)
					_, _ = io.WriteString(w, `{"session":{"valid":true,"sid":"stolen"}}`)
				}))
				if targetTLS {
					target.StartTLS()
				} else {
					target.Start()
				}
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if at == "after login" && r.URL.Path == "/api/auth" {
						_, _ = io.WriteString(w, `{"session":{"valid":true,"sid":"sid-123"}}`)
						return
					}
					http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
				})
				var srv *httptest.Server
				var pins []string
				if pinned {
					srv = httptest.NewTLSServer(h)
					pins = []string{certFingerprint(srv)}
				} else {
					srv = httptest.NewServer(h)
				}
				s := pinnedSyncer(t, srv.URL, pins...)
				if err := s.Reconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
				if st := s.Status().Pihole; st.OK || !strings.Contains(st.Error, "unexpected status 307") {
					t.Errorf("pinned=%v at=%s tls=%v: status = %+v, want the 307 reported", pinned, at, targetTLS, st)
				}
				if n := leaked.Load(); n != 0 {
					t.Errorf("pinned=%v at=%s tls=%v: %d request(s) reached the redirect target", pinned, at, targetTLS, n)
				}
				srv.Close()
				target.Close()
			}
		}
	}
}

// The pinned client keeps the link-local guard of the default one.
func TestPiholePinnedClientRefusesLinkLocal(t *testing.T) {
	s := pinnedSyncer(t, "https://169.254.169.254", strings.Repeat("ab", 32))
	if err := s.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := s.Status().Pihole; !strings.Contains(st.Error, "link-local destination") {
		t.Fatalf("status = %+v, want the link-local destination refused", st)
	}
}

// A transport error reaches the sync status and the log, so it does not repeat
// credentials written into the URL.
func TestPiholeTransportErrorHoldsNoURLCredentials(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	raw := strings.Replace(srv.URL, "://", "://usr:pa55@", 1)
	srv.Close()
	s := pinnedSyncer(t, raw)
	if err := s.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := s.Status().Pihole
	if !strings.Contains(st.Error, "connection refused") || strings.Contains(st.Error, "usr") || strings.Contains(st.Error, "pa55") {
		t.Fatalf("error = %q, want the cause without the URL's credentials", st.Error)
	}
}
