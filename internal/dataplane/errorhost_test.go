package dataplane

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// errorHostServe serves one request for host through the observed HTTPS
// dispatch of a Server loaded with cfg.
func errorHostServe(t *testing.T, cfg model.Config, host, path string) *httptest.ResponseRecorder {
	t.Helper()
	s := New(Config{})
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://app.example.com"+path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	s.dataHandler(s.dispatchHTTPS).ServeHTTP(rec, req)
	return rec
}

// An error page's .Host is the host name the client asked for, normalised as
// the router matched it, never the proxy host's object name (for a discovered
// host that name encodes where the backend lives). The object name stays in
// the log line. It holds for the generated 502 (also when the upstream is sent
// another Host), an intercepted upstream status, a gate refusal, and for a host
// override as well as the settings-level pages.
func TestErrorPageHostIsTheRequestHost(t *testing.T) {
	const object = "ingress-default-web-8443"
	page := map[string]string{"default": "<p>{{.Status}} {{.Host}}</p>"}
	status503, closeUp := backendUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream says no", http.StatusServiceUnavailable)
	}))
	t.Cleanup(closeUp)
	status503.HostHeader = "backend.example.net"
	dead := deadUpstream(t)
	dead.HostHeader = model.UpstreamHostHeaderUpstream
	gate := basicMW(t, "u", "pw", "")

	cases := []struct {
		name     string
		host     model.ProxyHost
		path     string
		want     string
		settings bool // the page comes from the settings-level pages
	}{
		{"generated 502, host page", model.ProxyHost{Upstream: dead}, "/", "<p>502 app.example.com</p>", false},
		{"generated 502, settings page", model.ProxyHost{Upstream: dead}, "/", "<p>502 app.example.com</p>", true},
		{"intercepted upstream 503", model.ProxyHost{Upstream: status503}, "/", "<p>503 app.example.com</p>", false},
		{"gate refusal 401", model.ProxyHost{Upstream: dead, Auth: &gate}, "/", "<p>401 app.example.com</p>", false},
		{"location upstream 502", model.ProxyHost{Upstream: status503, Locations: []model.Location{{Path: "/loc", Upstream: &dead}}}, "/loc/x", "<p>502 app.example.com</p>", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			pages := &model.ErrorPagesConfig{Inline: page, InterceptUpstream: []int{http.StatusServiceUnavailable}}
			h := tc.host
			h.ObjectMeta = model.ObjectMeta{Name: object}
			h.Domains = []string{"app.example.com"}
			if tc.settings {
				if err := SetErrorPages(*pages, ""); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = SetErrorPages(model.ErrorPagesConfig{}, "") })
			} else {
				h.ErrorPages = pages
			}
			// Mixed case and a port: the page prints the routed form.
			rec := errorHostServe(t, model.Config{ProxyHosts: []model.ProxyHost{h}}, "App.Example.COM:8443", tc.path)
			body, _ := io.ReadAll(rec.Body)
			if string(body) != tc.want {
				t.Fatalf("body = %q, want %q", body, tc.want)
			}
			if strings.Contains(string(body), object) {
				t.Fatalf("the page leaks the object name: %q", body)
			}
			if strings.Contains(logs.String(), "upstream error") && !strings.Contains(logs.String(), `"host":"`+object+`"`) {
				t.Fatalf("the upstream error line must keep the object name:\n%s", logs)
			}
		})
	}
}

// A parked host's page (the settings-level pages) prints the request host
// too, not the parked host's object name.
func TestErrorPageHostOnParkedHost(t *testing.T) {
	if err := SetErrorPages(model.ErrorPagesConfig{Inline: map[string]string{"default": "<p>{{.Status}} {{.Host}}</p>"}}, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetErrorPages(model.ErrorPagesConfig{}, "") })
	cfg := model.Config{ParkedHosts: []model.ParkedHost{{
		ObjectMeta: model.ObjectMeta{Name: "parked-legacy-site"},
		Domains:    []string{"old.example.com"},
		StatusCode: http.StatusGone,
	}}}
	rec := errorHostServe(t, cfg, "Old.Example.com:443", "/")
	if got := rec.Body.String(); rec.Code != http.StatusGone || got != "<p>410 old.example.com</p>" {
		t.Fatalf("parked page = %d %q, want 410 %q", rec.Code, got, "<p>410 old.example.com</p>")
	}
}

// An IPv6 literal is routed by a truncated key, so a literal that is not one
// of the host's domains reaches the host: the page prints no IPv6 literal at
// all rather than one the client made up.
func TestErrorPageHostOmitsIPv6Literal(t *testing.T) {
	dead := deadUpstream(t)
	cfg := model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "v6"},
		Domains:    []string{"[2001:db8::1]"},
		Upstream:   dead,
		ErrorPages: &model.ErrorPagesConfig{Inline: map[string]string{"502": "<p>{{.Host}}</p>"}},
	}}}
	for _, host := range []string{"[2001:db8::1]", "[2001:db8::bad]:8443"} {
		rec := errorHostServe(t, cfg, host, "/")
		if got := rec.Body.String(); rec.Code != http.StatusBadGateway || got != "<p></p>" {
			t.Fatalf("Host %s: %d %q, want 502 %q", host, rec.Code, got, "<p></p>")
		}
	}
}

// The request host is client input: it is printed only when it is a Host the
// router accepts, at most a DNS name long, lower-cased and without its port;
// anything else renders as the empty string.
func TestErrorPageHostSanitised(t *testing.T) {
	for in, want := range map[string]string{
		"app.example.com":                     "app.example.com",
		"APP.example.com:443":                 "app.example.com",
		"[2001:db8::1]:8443":                  "",
		"[2001:db8::1]":                       "",
		"192.0.2.7":                           "192.0.2.7",
		"":                                    "",
		"app.example.com/x":                   "",
		"user@app.example.com":                "",
		"app.example.com:99999":               "",
		"app example.com":                     "",
		"app.example.com\r\nX-Injected: 1":    "",
		strings.Repeat("a", 254):              "",
		strings.Repeat("a", maxErrorPageHost): strings.Repeat("a", maxErrorPageHost),
	} {
		if got := errorPageHost(hostReq(in)); got != want {
			t.Errorf("errorPageHost(%q) = %q, want %q", in, got, want)
		}
	}
	if got := errorPageHost(nil); got != "" {
		t.Errorf("errorPageHost(nil) = %q", got)
	}
}
