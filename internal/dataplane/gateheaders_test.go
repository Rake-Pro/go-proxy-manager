package dataplane

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// TestGateHeadersSurviveConnectionPurge: a signed-in client that names an
// identity header in Connection, in any spelling, cannot take the gate's value
// away from the upstream, and cannot put its own in its place. The reverse
// proxy drops every header Connection names, so gpm restores the ones it set;
// that must hold for each gate mode and for every way a gate gets onto a route.
func TestGateHeadersSurviveConnectionPurge(t *testing.T) {
	var upstream headerRecorder
	up, closeFn := backendUpstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream.record(r) }))
	defer closeFn()
	stub := &outpostStub{authStatus: http.StatusOK, authHeaders: map[string]string{
		"X-authentik-username": "alice", "X-authentik-groups": "staff",
	}}
	outpost := httptest.NewServer(stub.handler())
	defer outpost.Close()

	gates := []struct {
		name    string
		auth    model.AuthMiddleware
		want    map[string]string
		prepare func(r *http.Request, host string) // what makes the client signed in
		// trustedPeer: the identity comes in with the request from a proxy the
		// provider trusts, so there is no client copy to forge.
		trustedPeer bool
	}{
		{"auth-request", model.AuthMiddleware{IdentityProvider: "ar", Mode: model.AuthModeAuthRequest},
			map[string]string{"X-Authentik-Username": "alice", "X-Authentik-Groups": "staff"},
			func(*http.Request, string) {}, false},
		{"oidc", model.AuthMiddleware{IdentityProvider: "oidc", Mode: model.AuthModeOIDC},
			map[string]string{"X-Forwarded-User": "alice@example.com", "X-Forwarded-Email": "alice@example.com", "X-Forwarded-Groups": "staff"},
			func(r *http.Request, host string) {
				rec := httptest.NewRecorder()
				setSignedCookie(rec, oidcSessionCookie, macLabelSSOSession, oidcSession{
					Sub: "u", Email: "alice@example.com", Groups: []string{"staff"}, Host: host, IdP: "oidc",
					Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(),
				}, oidcSessionTTL)
				r.AddCookie(cookieByName(rec.Result(), oidcSessionCookie))
			}, false},
		{"forward-auth", model.AuthMiddleware{IdentityProvider: "fa", Mode: model.AuthModeForwardAuth},
			map[string]string{"X-Gate-User": "alice", "X-Gate-Groups": "staff"},
			func(r *http.Request, _ string) {
				r.RemoteAddr = "10.1.2.3:4000"
				r.Header.Set("X-Gate-User", "alice")
				r.Header.Set("X-Gate-Groups", "staff")
			}, true},
	}

	// Each way returns the host that carries the gate, inline as auth or as the
	// middleware "sso", and the path it applies to.
	base := func() model.ProxyHost {
		return model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: up}
	}
	// derived copies a discovery template's chain fields onto a host the way
	// both discovery sources do. A template has no auth key of its own, so an
	// inline gate reaches a derived host only through its locations.
	derived := func(tmpl model.IngressHostTemplate) model.ProxyHost {
		h := base()
		h.Middlewares = append([]string(nil), tmpl.Middlewares...)
		h.Locations = model.CloneLocations(tmpl.Locations)
		return h
	}
	ways := []struct {
		name  string
		path  string
		build func(auth *model.AuthMiddleware) model.ProxyHost
	}{
		{"host inline", "/x", func(a *model.AuthMiddleware) model.ProxyHost { h := base(); h.Auth = a; return h }},
		{"host middleware", "/x", func(*model.AuthMiddleware) model.ProxyHost { h := base(); h.Middlewares = []string{"sso"}; return h }},
		{"location inline", "/admin/x", func(a *model.AuthMiddleware) model.ProxyHost {
			h := base()
			h.Locations = []model.Location{{Path: "/admin", Auth: a}}
			return h
		}},
		{"location inline, own upstream, beside another location", "/admin/x", func(a *model.AuthMiddleware) model.ProxyHost {
			h := base()
			h.Locations = []model.Location{{Path: "/"}, {Path: "/admin", Auth: a, Upstream: &up}}
			return h
		}},
		{"location middleware", "/admin/x", func(*model.AuthMiddleware) model.ProxyHost {
			h := base()
			h.Locations = []model.Location{{Path: "/admin", Middlewares: []string{"sso"}}}
			return h
		}},
		{"host inline, reached through a location", "/open/x", func(a *model.AuthMiddleware) model.ProxyHost {
			h := base()
			h.Auth = a
			h.Locations = []model.Location{{Path: "/open"}}
			return h
		}},
		{"discovery template, middleware", "/x", func(*model.AuthMiddleware) model.ProxyHost {
			return derived(model.IngressHostTemplate{Middlewares: []string{"sso"}})
		}},
		{"discovery profile, location inline", "/admin/x", func(a *model.AuthMiddleware) model.ProxyHost {
			return derived(model.IngressHostTemplate{Locations: []model.Location{{Path: "/admin", Auth: a}}})
		}},
		{"discovery profile, location middleware", "/admin/x", func(*model.AuthMiddleware) model.ProxyHost {
			return derived(model.IngressHostTemplate{Locations: []model.Location{{Path: "/admin", Middlewares: []string{"sso"}}}})
		}},
		{"admin front door", "/x", func(*model.AuthMiddleware) model.ProxyHost {
			return model.AdminEdgeSettings{Enabled: true, Middlewares: []string{"sso"}}.Host("app.example.com", up)
		}},
	}
	spellings := map[string]func(string) string{
		"none":       nil,
		"canonical":  func(n string) string { return n },
		"lower case": strings.ToLower,
		"underscore": func(n string) string { return strings.ReplaceAll(n, "-", "_") },
	}

	for _, g := range gates {
		for _, way := range ways {
			auth := g.auth
			host := way.build(&auth)
			rt, err := buildRouter(model.Config{
				IdentityProviders: []model.IdentityProvider{
					{ObjectMeta: model.ObjectMeta{Name: "ar"}, Type: model.IdPTypeAuthRequest, AuthRequest: &model.AuthRequestSpec{OutpostURL: outpost.URL}},
					{ObjectMeta: model.ObjectMeta{Name: "oidc"}, Type: model.IdPTypeOIDC, OIDC: &model.OIDCSpec{IssuerURL: "https://idp.example.com", ClientID: "gpm"}},
					{ObjectMeta: model.ObjectMeta{Name: "fa"}, Type: model.IdPTypeForwardAuth, RoleMapping: &model.RoleMapping{DefaultRole: "user"},
						ForwardAuth: &model.ForwardAuthSpec{TrustedProxies: []string{"10.0.0.0/8"}, UserHeader: "X-Gate-User", GroupsHeader: "X-Gate-Groups"}},
				},
				Middlewares: []model.Middleware{{ObjectMeta: model.ObjectMeta{Name: "sso"}, Type: model.MWTypeAuth, Auth: &g.auth}},
				ProxyHosts:  []model.ProxyHost{host},
			}, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			for spelling, spell := range spellings {
				t.Run(g.name+"/"+way.name+"/Connection "+spelling, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodGet, "http://app.example.com"+way.path, nil)
					r.RemoteAddr = "203.0.113.9:4000"
					var named []string
					for n := range g.want {
						if !g.trustedPeer {
							r.Header.Set(n, "forged")
							r.Header.Set(strings.ReplaceAll(n, "-", "_"), "forged")
						}
						if spell != nil {
							named = append(named, spell(n))
						}
					}
					if len(named) > 0 {
						r.Header.Set("Connection", strings.Join(named, ", "))
					}
					g.prepare(r, host.Name)
					rec := httptest.NewRecorder()
					rt.serveHTTP(rec, r)
					seen := upstream.take()
					if rec.Code != http.StatusOK || seen == nil {
						t.Fatalf("got %d, the upstream saw %v", rec.Code, seen)
					}
					for n, v := range g.want {
						if got := seen.Values(n); !slices.Equal(got, []string{v}) {
							t.Errorf("%s = %q, want the gate's %q", n, got, v)
						}
					}
					for n, v := range seen {
						if slices.Contains(v, "forged") {
							t.Errorf("the client's own %s arrived", n)
						}
					}
				})
			}
		}
	}
}
