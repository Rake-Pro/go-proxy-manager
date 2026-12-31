package dataplane

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// withGlobalStripIdentityHeaders installs settings.stripIdentityHeaders for one
// test and restores the previous list.
func withGlobalStripIdentityHeaders(t *testing.T, names ...string) {
	t.Helper()
	prev := globalStripIdentityHeaders.Load()
	SetStripIdentityHeaders(names)
	t.Cleanup(func() { globalStripIdentityHeaders.Store(prev) })
}

// headerRecorder keeps the headers of the last request it served.
type headerRecorder struct {
	mu   sync.Mutex
	seen http.Header
}

func (h *headerRecorder) record(r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seen = r.Header.Clone()
}

func (h *headerRecorder) take() http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.seen
	h.seen = nil
	return s
}

// TestIdentityHeadersNeverReachUpstream sends every built-in identity header
// and two settings.stripIdentityHeaders names in canonical, lower-case and
// underscore form, over a real connection, and checks that none of them
// arrives: on a public host, on an SSO host after the gate admitted the
// request, and on the gate's pass-through path (whose upstream is the outpost).
// The headers the gate sets itself do arrive, with the gate's value, also when
// the name is an extra one and when the client names them in Connection.
func TestIdentityHeadersNeverReachUpstream(t *testing.T) {
	withGlobalStripIdentityHeaders(t, "x-tenant-user", "X_Backend_User")
	names := append(slices.Clone(baselineIdentityHeaders), "X-Auth-Request-User", "X-Authentik-Username", "X-Tenant-User", "X-Backend-User")
	for _, n := range []string{
		"X-Remote-User", "X-Remote-Groups", "X-Authenticated-User", "X-Auth-User", "X-Proxy-User", "X-Forwarded-Login",
		"X-Grafana-User", "X-Ms-Client-Principal-Name", "X-Goog-Authenticated-User-Email", "Cf-Access-Authenticated-User-Email",
	} {
		if !slices.Contains(names, n) {
			t.Errorf("%s is not in the built-in list", n)
		}
	}

	var upstream, outpost headerRecorder
	up, closeFn := backendUpstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream.record(r) }))
	defer closeFn()
	gateSets := map[string]string{"X-Remote-User": "gate-remote", "X-Tenant-User": "gate-tenant"}
	op := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != defaultOutpostPrefix+"/auth/nginx" {
			outpost.record(r)
			return
		}
		for k, v := range gateSets {
			w.Header().Set(k, v)
		}
	}))
	defer op.Close()

	rt, err := buildRouter(model.Config{
		IdentityProviders: []model.IdentityProvider{{ObjectMeta: model.ObjectMeta{Name: "ar"}, Type: model.IdPTypeAuthRequest,
			AuthRequest: &model.AuthRequestSpec{OutpostURL: op.URL, CopyHeaders: []string{"X-Remote-User", "X-Tenant-User"}}}},
		ProxyHosts: []model.ProxyHost{
			{ObjectMeta: model.ObjectMeta{Name: "public"}, Domains: []string{"public.example.com"}, Upstream: up},
			{ObjectMeta: model.ObjectMeta{Name: "sso"}, Domains: []string{"sso.example.com"}, Upstream: up,
				Auth: &model.AuthMiddleware{IdentityProvider: "ar", Mode: model.AuthModeAuthRequest}},
		},
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := listenWithPolicy(t, http.HandlerFunc(rt.serveHTTP))

	forms := map[string]func(string) string{
		"canonical":  func(n string) string { return n },
		"lower case": strings.ToLower,
		"underscore": func(n string) string { return strings.ReplaceAll(n, "-", "_") },
		"mixed":      func(n string) string { return strings.Replace(strings.ToLower(n), "-", "_", 1) },
	}
	routes := []struct {
		name, host, path string
		dest             *headerRecorder
		set              map[string]string
	}{
		{"public host", "public.example.com", "/", &upstream, nil},
		{"SSO host, admitted", "sso.example.com", "/", &upstream, gateSets},
		{"pass-through path", "sso.example.com", defaultOutpostPrefix + "/start", &outpost, nil},
	}
	for _, rc := range routes {
		for form, spell := range forms {
			for _, connection := range []string{"close", "close, X-Remote-User, X-Tenant-User"} {
				t.Run(rc.name+", "+form+", Connection: "+connection, func(t *testing.T) {
					var b strings.Builder
					b.WriteString("GET " + rc.path + " HTTP/1.1\r\nHost: " + rc.host + "\r\nConnection: " + connection + "\r\nX-Custom: kept\r\n")
					for _, n := range names {
						b.WriteString(spell(n) + ": forged\r\n")
					}
					b.WriteString("\r\n")
					c, err := net.Dial("tcp", addr)
					if err != nil {
						t.Fatal(err)
					}
					if code, _ := rawExchange(t, c, b.String()); code != http.StatusOK {
						t.Fatalf("status %d", code)
					}
					seen := rc.dest.take()
					if seen.Get("X-Custom") != "kept" {
						t.Fatalf("the request did not arrive: %v", seen)
					}
					for k, v := range seen {
						if slices.Contains(v, "forged") {
							t.Errorf("a forged %s arrived", k)
						}
					}
					for k, v := range rc.set {
						if got := seen.Values(k); len(got) != 1 || got[0] != v {
							t.Errorf("%s = %q, want the gate's %q", k, got, v)
						}
					}
				})
			}
		}
	}
}

// TestStripListsAreCanonical: the strip lists are compared with received header
// keys, which net/http stores in canonical form, so an entry in any other
// spelling never matches an underscore variant.
func TestStripListsAreCanonical(t *testing.T) {
	for _, list := range [][]string{baselineIdentityHeaders, baselineOverrideHeaders, clientAddressHeaders, proxyWrittenHeaders, baselineIdentityPrefixes} {
		for _, n := range list {
			if c := textproto.CanonicalMIMEHeaderKey(n); c != n {
				t.Errorf("%q is not canonical, want %q", n, c)
			}
		}
	}
}

// TestStripIdentityHeadersTrustedPeer: an extra name follows the identity trust
// tier of the built-in ones, so a proxy the host's provider trusts to assert
// identities may carry it, and settings.trustedProxies alone does not grant that.
func TestStripIdentityHeadersTrustedPeer(t *testing.T) {
	withGlobalStripIdentityHeaders(t, "X-Tenant-User")
	withGlobalTrustedProxies(t, "192.0.2.0/24")
	hh := forwardAuthHost(t) // identity trust: 10.0.0.0/8
	for remote, want := range map[string]string{"10.1.2.3:4000": "alice", "192.0.2.10:4000": "", "203.0.113.9:4000": ""} {
		r := httptest.NewRequest(http.MethodGet, "http://app2.example.com/", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Tenant-User", "alice")
		hh.stripUntrustedIdentity(r)
		if got := r.Header.Get("X-Tenant-User"); got != want {
			t.Errorf("from %s: X-Tenant-User = %q, want %q", remote, got, want)
		}
	}
}

// TestExtraIdentityHeaderSurvivesConnectionPurge: an extra name behaves like a
// built-in one when the request names it in Connection, which makes the
// reverse proxy drop the header. Behind a forward-auth gate the trusted proxy's
// value still arrives; on a host that does not trust that peer nothing does. No
// provider names X-Tenant-User here, so only the settings list
// puts it among the headers gpm restores (assertedIdentityHeaders).
func TestExtraIdentityHeaderSurvivesConnectionPurge(t *testing.T) {
	withGlobalStripIdentityHeaders(t, "X-Tenant-User")
	var upstream headerRecorder
	up, closeFn := backendUpstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream.record(r) }))
	defer closeFn()
	rt, err := buildRouter(model.Config{
		IdentityProviders: []model.IdentityProvider{{ObjectMeta: model.ObjectMeta{Name: "fa"}, Type: model.IdPTypeForwardAuth,
			ForwardAuth: &model.ForwardAuthSpec{TrustedProxies: []string{"10.0.0.0/8"}, UserHeader: "X-Gate-User"},
			RoleMapping: &model.RoleMapping{DefaultRole: "user"}}},
		ProxyHosts: []model.ProxyHost{
			{ObjectMeta: model.ObjectMeta{Name: "gated"}, Domains: []string{"gated.example.com"}, Upstream: up,
				Auth: &model.AuthMiddleware{IdentityProvider: "fa", Mode: model.AuthModeForwardAuth}},
			{ObjectMeta: model.ObjectMeta{Name: "public"}, Domains: []string{"public.example.com"}, Upstream: up},
		},
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host, remote string
		want               []string
	}{
		{"trusted proxy through the gate", "gated.example.com", "10.1.2.3:4000", []string{"alice"}},
		{"same address on a host that does not trust it", "public.example.com", "10.1.2.3:4000", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
			r.RemoteAddr = tc.remote
			r.Header.Set("X-Gate-User", "alice") // the gate reads it, nothing lists it on the public host
			r.Header.Set("X-Tenant-User", "alice")
			r.Header.Set("Remote-User", "alice")
			r.Header.Set("Connection", "X-Tenant-User, X-Gate-User, Remote-User")
			rec := httptest.NewRecorder()
			rt.serveHTTP(rec, r)
			seen := upstream.take()
			if rec.Code != http.StatusOK || seen == nil {
				t.Fatalf("got %d, upstream saw %v", rec.Code, seen)
			}
			for _, n := range []string{"X-Tenant-User", "X-Gate-User", "Remote-User"} {
				if got := seen.Values(n); !slices.Equal(got, tc.want) {
					t.Errorf("%s = %q, want %q", n, got, tc.want)
				}
			}
		})
	}
}

// TestSetStripIdentityHeadersDropsRefusedNames: a list that skipped validation
// cannot strip a header proxying or gpm itself needs.
func TestSetStripIdentityHeadersDropsRefusedNames(t *testing.T) {
	withGlobalStripIdentityHeaders(t, "Cookie", "content_type", "X-Forwarded-For", "x-tenant-user", "X_Tenant_User", "")
	if got := currentStripIdentityHeaders(); !slices.Equal(got, []string{"X-Tenant-User"}) {
		t.Fatalf("compiled list = %q", got)
	}
}
