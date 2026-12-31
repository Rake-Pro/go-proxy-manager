package dataplane

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

const logoutURL = "https://" + ptDomain + oidcLogoutPath

// logoutHost is an oidc-gated host against issuer, gated on the host or only on
// its /admin location.
func logoutHost(t *testing.T, issuer string, onLocation bool) *hostHandler {
	t.Helper()
	host, _, _ := ptLocationHost(t, ptOIDC)
	if !onLocation {
		host.Auth, host.Locations = ptOIDC, nil
	}
	return ptBuild(t, ptConfig(t, "http://127.0.0.1:1", issuer), host)
}

// ssoCookie is a session cookie the gate of logoutHost accepts.
func ssoCookie(t *testing.T) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	setSignedCookie(rec, oidcSessionCookie, macLabelSSOSession, oidcSession{
		Sub: "u", Host: "app", IdP: "oidc", Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(),
	}, oidcSessionTTL)
	return cookieByName(rec.Result(), oidcSessionCookie)
}

func logoutReq(t *testing.T, method, target string, headers map[string]string, cookie *http.Cookie) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = ptWAN
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

// TestOIDCLogout: a POST to the sign-out path clears both gate cookies with the
// attributes they were set with and shows the signed-out page (the provider
// here publishes no end-session endpoint). It needs no session, works for a
// gate on a location, and nothing on the path ever reaches the upstream.
func TestOIDCLogout(t *testing.T) {
	idp := newMockIdP(t)
	for _, onLocation := range []bool{false, true} {
		t.Run(map[bool]string{false: "host gate", true: "location gate"}[onLocation], func(t *testing.T) {
			h := routed(logoutHost(t, idp.server.URL, onLocation))
			set := ssoCookie(t)
			for _, cookie := range []*http.Cookie{set, nil} {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, logoutReq(t, http.MethodPost, logoutURL, map[string]string{"Sec-Fetch-Site": "same-origin"}, cookie))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "You are signed out") {
					t.Fatalf("POST: got %d %q, want the signed-out page", rec.Code, rec.Body.String())
				}
				for _, name := range []string{oidcSessionCookie, oidcStateCookie} {
					c := cookieByName(rec.Result(), name)
					if c == nil || c.MaxAge >= 0 || c.Value != "" {
						t.Fatalf("%s is not cleared: %v", name, c)
					}
					if c.Path != set.Path || c.Domain != set.Domain || c.Secure != set.Secure || c.HttpOnly != set.HttpOnly || c.SameSite != set.SameSite {
						t.Fatalf("%s cleared with other attributes than it was set with: %v, set as %v", name, c, set)
					}
				}
			}
			// Any other method changes nothing and never reaches the upstream.
			for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodOptions} {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, logoutReq(t, m, logoutURL, nil, ssoCookie(t)))
				if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" || len(rec.Result().Cookies()) != 0 {
					t.Fatalf("%s: got %d %v, want 405 and no cookie", m, rec.Code, rec.Header())
				}
			}
		})
	}
}

// TestOIDCLogoutCrossSite: another site cannot sign a visitor out. A GET (a
// link, an image, a frame) changes nothing whoever sends it, and a cross-site
// or sibling-subdomain POST is refused with the cookie left alone.
func TestOIDCLogoutCrossSite(t *testing.T) {
	idp := newMockIdP(t)
	h := routed(logoutHost(t, idp.server.URL, true))
	cases := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
		clears  bool
	}{
		{"cross-site GET", http.MethodGet, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusOK, false},
		{"same-origin GET", http.MethodGet, map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusOK, false},
		{"HEAD", http.MethodHead, nil, http.StatusOK, false},
		{"cross-site POST", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://other.example"}, http.StatusForbidden, false},
		{"same-site POST", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://sibling.example.com"}, http.StatusForbidden, false},
		{"POST with a foreign Origin only", http.MethodPost, map[string]string{"Origin": "https://other.example"}, http.StatusForbidden, false},
		{"POST with an opaque Origin", http.MethodPost, map[string]string{"Origin": "null"}, http.StatusForbidden, false},
		{"same-origin POST", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://" + ptDomain}, http.StatusOK, true},
		{"POST with our own Origin only", http.MethodPost, map[string]string{"Origin": "https://" + ptDomain}, http.StatusOK, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, logoutReq(t, tc.method, logoutURL, tc.headers, ssoCookie(t)))
			if rec.Code != tc.want {
				t.Fatalf("got %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if got := cookieByName(rec.Result(), oidcSessionCookie) != nil; got != tc.clears {
				t.Fatalf("cleared the session = %v, want %v", got, tc.clears)
			}
			if tc.method != http.MethodPost && (rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")) {
				t.Fatalf("the sign-out page can be framed: %v", rec.Header())
			}
		})
	}
	// With a session the page offers the button, without one it says so.
	for cookie, want := range map[*http.Cookie]string{ssoCookie(t): `<form method="post" action="` + oidcLogoutPath + `">`, nil: "You are signed out"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, logoutReq(t, http.MethodGet, logoutURL, nil, cookie))
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("GET: body %q, want %q in it", rec.Body.String(), want)
		}
	}
}

// TestOIDCLogoutRedirectTarget: with an end-session endpoint the browser goes
// there, and nothing the request carries steers the target: the return URL
// names the request's own configured domain without a port.
func TestOIDCLogoutRedirectTarget(t *testing.T) {
	op := newTestOP(t)
	h := routed(logoutHost(t, op.Issuer, true))
	for _, target := range []string{
		logoutURL,
		logoutURL + "?rd=https://evil.example/&post_logout_redirect_uri=https://evil.example/&client_id=evil&state=x",
		"https://APP.example.com:8443" + oidcLogoutPath,
	} {
		r := logoutReq(t, http.MethodPost, target, map[string]string{
			"X-Forwarded-Host": "evil.example", "Referer": "https://evil.example/", "Sec-Fetch-Site": "same-origin",
		}, ssoCookie(t))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusSeeOther || err != nil {
			t.Fatalf("%s: got %d %q", target, rec.Code, rec.Header().Get("Location"))
		}
		q := loc.Query()
		if loc.Scheme+"://"+loc.Host+loc.Path != op.Issuer+"/logout" || len(q) != 2 ||
			q.Get("client_id") != "gpm-client" || q.Get("post_logout_redirect_uri") != logoutURL {
			t.Fatalf("%s: redirected to %s", target, loc)
		}
		if c := cookieByName(rec.Result(), oidcSessionCookie); c == nil || c.MaxAge >= 0 {
			t.Fatalf("%s: the redirect did not clear the session", target)
		}
	}
	// A Host the gate does not serve gets no redirect at all.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, logoutReq(t, http.MethodPost, "https://evil.example"+oidcLogoutPath, nil, nil))
	if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
		t.Fatalf("foreign Host: got %d %q, want 404", rec.Code, rec.Header().Get("Location"))
	}
}

// TestOIDCLogoutProviderDown: the local sign-out stands when discovery fails.
func TestOIDCLogoutProviderDown(t *testing.T) {
	op := newTestOP(t)
	op.set(func(o *testOP) { o.down = true })
	rec := httptest.NewRecorder()
	routed(logoutHost(t, op.Issuer, false)).ServeHTTP(rec, logoutReq(t, http.MethodPost, logoutURL, nil, ssoCookie(t)))
	if c := cookieByName(rec.Result(), oidcSessionCookie); rec.Code != http.StatusOK || c == nil || c.MaxAge >= 0 {
		t.Fatalf("got %d, cookies %v", rec.Code, rec.Result().Cookies())
	}
}

// TestOIDCLogoutProviderHangs: a provider that accepts the connection and never
// answers does not hold the sign-out back, neither for the request that starts
// the discovery nor for one that finds it running.
func TestOIDCLogoutProviderHangs(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		started.Add(1)
		<-release
	}))
	defer srv.Close()
	defer close(release)
	h := routed(logoutHost(t, srv.URL, true))
	for _, name := range []string{"starts the discovery", "finds it running"} {
		rec := httptest.NewRecorder()
		begin := time.Now()
		h.ServeHTTP(rec, logoutReq(t, http.MethodPost, logoutURL, nil, ssoCookie(t)))
		if took := time.Since(begin); took > oidcLogoutDiscoveryWait+3*time.Second {
			t.Fatalf("%s: the sign-out took %s, want about %s", name, took, oidcLogoutDiscoveryWait)
		}
		if c := cookieByName(rec.Result(), oidcSessionCookie); rec.Code != http.StatusOK || c == nil || c.MaxAge >= 0 || !strings.Contains(rec.Body.String(), "You are signed out") {
			t.Fatalf("%s: got %d %q, cookies %v", name, rec.Code, rec.Body.String(), rec.Result().Cookies())
		}
	}
	if n := started.Load(); n != 1 {
		t.Fatalf("%d discoveries reached the provider, want 1", n)
	}
}

// TestOIDCLogoutSecurityHeaders: the pages go out through the router's
// dispatch writer, so settings.securityHeaders reaches them, and a configured
// policy does not replace the page's own.
func TestOIDCLogoutSecurityHeaders(t *testing.T) {
	prev := globalSecurityHeaders.Load()
	SetSecurityHeaders(map[string]model.SecurityHeaderValue{
		"Referrer-Policy":         {Value: "no-referrer", Scope: model.SecurityScopeGenerated},
		"Content-Security-Policy": {Value: "form-action 'self'", Scope: model.SecurityScopeGenerated},
	})
	t.Cleanup(func() { globalSecurityHeaders.Store(prev) })
	idp := newMockIdP(t)
	host, _, _ := ptLocationHost(t, ptOIDC)
	cfg := ptConfig(t, "http://127.0.0.1:1", idp.server.URL)
	cfg.ProxyHosts = []model.ProxyHost{host}
	rt, err := buildRouter(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rt.serveHTTPS(rec, logoutReq(t, http.MethodGet, logoutURL, nil, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
	if csp := rec.Header().Values("Content-Security-Policy"); len(csp) != 1 || !strings.HasPrefix(csp[0], "default-src 'none'") {
		t.Fatalf("Content-Security-Policy = %q", csp)
	}
}
