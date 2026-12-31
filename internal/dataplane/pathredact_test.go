package dataplane

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/analytics"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

func TestPathRedactorApply(t *testing.T) {
	pr := compilePathRedactor(model.ProxyHost{AccessLog: &model.HostAccessLog{RedactPaths: []string{"/s/private/", "/api/webhook/", "/s", "/app2/x/y/"}},
		Locations: []model.Location{{Path: "/app/", StripPrefix: true}, {Path: "/kept"}, {Path: "/", StripPrefix: true},
			{Path: "/app/raw"}, {Path: "/app2", StripPrefix: true}}})
	for _, tc := range []struct{ in, want string }{
		{"/api/webhook/abc123", "/api/webhook/<redacted>"},
		{"/api/webhook/abc/def/", "/api/webhook/<redacted>"},
		{"/api/webhook/", "/api/webhook/"},
		{"/api/webhook", "/api/webhook"},
		{"/api/webhooks/abc", "/api/webhooks/abc"},
		{"/api/webhook-abc", "/api/webhook-abc"},
		{"/API/Webhook/abc", "/API/Webhook/<redacted>"},
		{"//api/./webhook//abc", "/api/webhook/<redacted>"},
		{"/x/../api/webhook/abc", "/api/webhook/<redacted>"},
		{"/api/webhook/abc/../../other", "/api/other"},
		{"/s/private/abc", "/s/<redacted>"}, // the entry that hides more wins
		{"/other/api/webhook/abc", "/other/api/webhook/abc"},
		{"/app/api/webhook/abc", "/app/api/webhook/<redacted>"}, // behind a stripPrefix location
		{"/kept/api/webhook/abc", "/kept/api/webhook/abc"},      // its path reaches the upstream as is
		{"/APP/api/webhook/abc", "/APP/api/webhook/<redacted>"},
		{"/app/raw/api/webhook/abc", "/app/raw/api/webhook/abc"}, // the longer location takes it and strips nothing
		{"/application/api/webhook/abc", "/application/api/webhook/abc"},
		{"/app/app/api/webhook/abc", "/app/app/api/webhook/abc"}, // one location, one prefix
		{"/app2/x/y/abc", "/app2/x/y/<redacted>"},                // an entry in the client's form below the location
		{"/app2/s/x/abc", "/app2/s/<redacted>"},
		{"/app", "/app"},
		{"*", "*"},
		{"", ""},
	} {
		if got, _ := pr.apply(tc.in, true); got != tc.want {
			t.Errorf("apply(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got, ok := compilePathRedactor(model.ProxyHost{AccessLog: &model.HostAccessLog{RedactPaths: []string{"/"}}}).apply("/abc", true); got != "/<redacted>" || !ok {
		t.Errorf(`prefix "/": got %q`, got)
	}
	for _, a := range []*model.HostAccessLog{nil, {}} {
		if compilePathRedactor(model.ProxyHost{AccessLog: a}) != nil {
			t.Errorf("compilePathRedactor(%+v) must be nil: nothing to redact", a)
		}
	}
}

// Every place a request path is kept (the access-log buffer, the log lines of
// the observer and of the chain, the analytics event) sees the redacted path,
// also when a location prefix or a rewrite changed the path on the way, on
// both listeners, and for a request gpm refuses itself. The upstream still
// gets the real path, and a host without redactPaths is unchanged.
func TestRedactPathsReachesEveryRecord(t *testing.T) {
	const secret = "tok3n-value"
	seen := make(chan string, 4)
	up, stop := backendUpstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.URL.Path }))
	defer stop()
	dead := deadUpstream(t)
	deadBased := dead
	deadBased.Path = "/base"
	hook := deadUpstream(t)
	host := func(mut func(*model.ProxyHost)) model.ProxyHost {
		h := model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: up,
			AccessLog: &model.HostAccessLog{RedactPaths: []string{"/api/webhook/"}}}
		if mut != nil {
			mut(&h)
		}
		return h
	}
	mws := []model.Middleware{
		{ObjectMeta: model.ObjectMeta{Name: "move"}, Type: model.MWTypeRewrite, Rewrite: &model.RewriteMiddleware{
			PrefixRules: []model.RewriteRule{{From: "/api/webhook", To: "/in"}}}},
		{ObjectMeta: model.ObjectMeta{Name: "ask"}, Type: model.MWTypeBouncer, Bouncer: &model.BouncerMiddleware{
			Provider: model.BouncerProviderHTTP, URL: fmt.Sprintf("http://%s:%d/check", hook.Host, hook.Port)}},
		// A target validation refuses, so the refusal at request time shows.
		{ObjectMeta: model.ObjectMeta{Name: "bad-target"}, Type: model.MWTypeRewrite, Rewrite: &model.RewriteMiddleware{
			PrefixRules: []model.RewriteRule{{From: "/api/webhook", To: "/in;x"}}}},
	}
	lists := []model.AccessList{
		{ObjectMeta: model.ObjectMeta{Name: "office"}, Rules: []model.IPRule{{Action: "allow", CIDR: "198.51.100.0/24"}}},
		{ObjectMeta: model.ObjectMeta{Name: "vpn"}, Rules: []model.IPRule{{Action: "allow", CIDR: "203.0.113.0/24"}}},
	}
	idps := []model.IdentityProvider{{ObjectMeta: model.ObjectMeta{Name: "ar"}, Type: model.IdPTypeAuthRequest,
		AuthRequest: &model.AuthRequestSpec{OutpostURL: fmt.Sprintf("http://%s:%d", dead.Host, dead.Port)}}}
	for _, tc := range []struct {
		name     string
		host     model.ProxyHost
		path     string
		plain    bool // through the HTTP listener
		slow     bool // access log off, slow-request line on
		invalid  bool // the config is one validation refuses
		upstream string
		want     string
		logged   string // a chain log line this case must produce
	}{
		{name: "host route", host: host(nil), path: "/api/webhook/" + secret, upstream: "/api/webhook/" + secret, want: "/api/webhook/<redacted>"},
		{name: "slow-request line", host: host(nil), path: "/api/webhook/" + secret, slow: true, upstream: "/api/webhook/" + secret, want: "/api/webhook/<redacted>"},
		{name: "rewrite", host: host(func(h *model.ProxyHost) { h.Middlewares = []string{"move"} }),
			path: "/api/webhook/" + secret, upstream: "/in/" + secret, want: "/api/webhook/<redacted>"},
		{name: "strip prefix, entry names the client path", host: host(func(h *model.ProxyHost) {
			h.Locations = []model.Location{{Path: "/api/webhook", StripPrefix: true}}
		}), path: "/api/webhook/" + secret, upstream: "/" + secret, want: "/api/webhook/<redacted>"},
		{name: "strip prefix, entry names the stripped path", host: host(func(h *model.ProxyHost) {
			h.Locations = []model.Location{{Path: "/app", StripPrefix: true}}
		}), path: "/app/api/webhook/" + secret, upstream: "/api/webhook/" + secret, want: "/app/api/webhook/<redacted>"},
		{name: "the same, refused before the strip", host: host(func(h *model.ProxyHost) {
			h.Locations = []model.Location{{Path: "/app", StripPrefix: true}}
			h.AccessLists = []string{"office"}
		}), path: "/app/api/webhook/" + secret, want: "/app/api/webhook/<redacted>"},
		{name: "the same, then a rewrite", host: host(func(h *model.ProxyHost) {
			h.Locations = []model.Location{{Path: "/app", StripPrefix: true, Middlewares: []string{"move"}}}
		}), path: "/app/api/webhook/" + secret, upstream: "/in/" + secret, want: "/app/api/webhook/<redacted>"},
		{name: "the same, upstream error below a base path", host: host(func(h *model.ProxyHost) {
			h.Locations = []model.Location{{Path: "/app", StripPrefix: true, Upstream: &deadBased}}
		}), path: "/app/api/webhook/" + secret, want: "/app/api/webhook/<redacted>", logged: "upstream error"},
		{name: "entry names the rewrite target, upstream error below a base path", host: host(func(h *model.ProxyHost) {
			h.Upstream, h.Middlewares = deadBased, []string{"move"}
			h.AccessLog.RedactPaths = []string{"/in/"}
		}), path: "/api/webhook/" + secret, want: "/in/<redacted>", logged: "upstream error"},
		{name: "upstream error, HTTP listener", host: host(func(h *model.ProxyHost) { h.Upstream = dead }), plain: true,
			path: "/api/webhook/" + secret, want: "/api/webhook/<redacted>", logged: "upstream error"},
		{name: "upstream base path with an empty segment", host: host(func(h *model.ProxyHost) { h.Upstream.Path = "/a//b" }),
			path: "/api/webhook/" + secret, upstream: "/a//b/", want: "/api/webhook/<redacted>", logged: "escaped the upstream base path"},
		{name: "any-mode access lists", host: host(func(h *model.ProxyHost) {
			h.AccessLists, h.AccessListsMode = []string{"office", "vpn"}, model.AccessListsModeAny
		}), path: "/api/webhook/" + secret, want: "/api/webhook/<redacted>", logged: "no access list in the group allowed the request"},
		{name: "auth outpost error", host: host(func(h *model.ProxyHost) {
			h.Auth = &model.AuthMiddleware{IdentityProvider: "ar", Mode: model.AuthModeAuthRequest}
			h.AccessLog.RedactPaths = []string{defaultOutpostPrefix + "/"}
		}), path: defaultOutpostPrefix + "/" + secret, want: defaultOutpostPrefix + "/<redacted>", logged: "auth outpost proxy error"},
		{name: "rewrite refused", host: host(func(h *model.ProxyHost) { h.Middlewares = []string{"bad-target"} }), invalid: true,
			path: "/api/webhook/" + secret, want: "/api/webhook/<redacted>", logged: "refusing the request"},
		{name: "upstream error", host: host(func(h *model.ProxyHost) { h.Upstream = dead }),
			path: "/api/webhook/" + secret, want: "/api/webhook/<redacted>", logged: "upstream error"},
		{name: "bouncer error", host: host(func(h *model.ProxyHost) { h.Middlewares = []string{"ask"} }),
			path: "/api/webhook/" + secret, upstream: "/api/webhook/" + secret, want: "/api/webhook/<redacted>", logged: "bouncer: verdict unavailable"},
		{name: "force-SSL redirect", host: host(func(h *model.ProxyHost) { h.TLS.ForceSSL = true }), plain: true,
			path: "/api/webhook/" + secret, want: "/api/webhook/<redacted>"},
		{name: "path outside the prefix", host: host(nil), path: "/public/page", upstream: "/public/page", want: "/public/page"},
		{name: "no redactPaths", host: host(func(h *model.ProxyHost) { h.AccessLog = nil }),
			path: "/api/webhook/x", upstream: "/api/webhook/x", want: "/api/webhook/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLockedLog(t)
			sink := &fakeSink{active: true}
			SetAnalyticsSink(sink)
			t.Cleanup(func() { SetAnalyticsSink(nil) })
			conf := Config{AccessLog: true}
			if tc.slow {
				conf = Config{SlowRequestThreshold: time.Nanosecond}
			}
			s := New(conf)
			cfg := model.Config{ProxyHosts: []model.ProxyHost{tc.host}, Middlewares: mws, AccessLists: lists, IdentityProviders: idps}
			if !tc.invalid {
				cfg.Middlewares = mws[:len(mws)-1]
				if err := cfg.Validate(); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Reload(cfg); err != nil {
				t.Fatal(err)
			}
			dispatch := s.dispatchHTTPS
			if tc.plain {
				dispatch = s.dispatchHTTP
			}
			rec := httptest.NewRecorder()
			s.dataHandler(dispatch).ServeHTTP(rec, httptest.NewRequest("GET", "http://app.example.com"+tc.path+"?k=v", nil))

			if tc.upstream != "" {
				if got := <-seen; got != tc.upstream {
					t.Errorf("upstream saw %q, want %q", got, tc.upstream)
				}
			}
			if !tc.slow {
				if e := waitEntries(t, s); e.Path != tc.want {
					t.Errorf("access entry path = %q, want %q", e.Path, tc.want)
				}
			}
			sink.mu.Lock()
			evs := append([]analytics.Event(nil), sink.events...)
			sink.mu.Unlock()
			if len(evs) != 1 || strings.Contains(evs[0].Path, secret) || (tc.upstream == tc.path && evs[0].Path != tc.want) {
				t.Errorf("analytics events = %+v, want one with path %q", evs, tc.want)
			}
			out := logs.String()
			if strings.Contains(out, secret) || !strings.Contains(out, `"path":"`+tc.want+`"`) || !strings.Contains(out, tc.logged) {
				t.Errorf("log lines must name %q (and %q), never the secret:\n%s", tc.want, tc.logged, out)
			}
		})
	}
}

// The debug line for a client that left before the upstream answered names the
// redacted path too.
func TestRedactPathsClientClosedLine(t *testing.T) {
	logs := captureLockedLog(t)
	hold := newHoldUpstream(t)
	s := New(Config{AccessLog: true})
	if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: hold.up,
		AccessLog: &model.HostAccessLog{RedactPaths: []string{"/hook/"}},
	}}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", listenWithPolicy(t, s.dataHandler(s.dispatchHTTP)))
	if err != nil {
		t.Fatal(err)
	}
	h1Abort(t, c, "app.example.com", "/hook/tok3n-value", false, hold)
	if e := waitEntries(t, s); e.Status != statusClientClosed || e.Path != "/hook/<redacted>" {
		t.Fatalf("access entry = %+v, want a 499 with the redacted path", e)
	}
	out := logs.String()
	if !strings.Contains(out, "client closed the request before the upstream responded") || strings.Contains(out, "tok3n-value") {
		t.Fatalf("want the client-closed line without the secret:\n%s", out)
	}
}

// Redaction does not depend on gpm routing the request: a disabled host's
// clients keep calling, and a fully qualified Host with its trailing dot is
// answered with a 404, both recorded. An enabled host decides for its names.
func TestRedactPathsWhenTheHostIsNotRouted(t *testing.T) {
	const path = "/hook/tok3n-value"
	up, stop := backendUpstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer stop()
	host := func(name, domain string, disabled bool, entries ...string) model.ProxyHost {
		h := model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: name, Disabled: disabled}, Domains: []string{domain}, Upstream: up}
		if entries != nil {
			h.AccessLog = &model.HostAccessLog{RedactPaths: entries}
		}
		return h
	}
	cfg := model.Config{
		ProxyHosts: []model.ProxyHost{
			host("live", "live.example.com", false, "/hook/"),
			host("off", "off.example.com", true, "/hook/"),
			host("off-too", "off.example.com", true, "/other/"),
			host("moved-old", "moved.example.com", true, "/hook/"),
			host("moved-new", "moved.example.com", false),
			host("off-parked", "parked.example.com", true, "/hook/"),
			// Only an older config can hold a domain with a trailing dot.
			host("dotted", "dotted.example.com.", false, "/hook/"),
			host("twin-dotted", "twin.example.com.", false, "/hook/"),
			host("twin", "twin.example.com", false),
		},
		ParkedHosts: []model.ParkedHost{{ObjectMeta: model.ObjectMeta{Name: "p"}, Domains: []string{"parked.example.com"}}},
	}
	s := New(Config{AccessLog: true})
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, path string
		status     int
		redacted   bool
	}{
		{"live.example.com", path, http.StatusOK, true},
		{"live.example.com.", path, http.StatusNotFound, true},
		{"LIVE.example.com.:8443", path, http.StatusNotFound, true},
		{"off.example.com", path, http.StatusNotFound, true},
		{"Off.Example.com", path, http.StatusNotFound, true},
		{"off.example.com.", path, http.StatusNotFound, true},
		{"off.example.com", "/other/tok3n-value", http.StatusNotFound, true},
		{"off.example.com", "/public/page", http.StatusNotFound, false},
		{"parked.example.com", path, http.StatusNotFound, true},
		{"moved.example.com", path, http.StatusOK, false},
		{"dotted.example.com.", path, http.StatusOK, true},
		{"dotted.example.com", path, http.StatusNotFound, true},
		{"twin.example.com.", path, http.StatusOK, true},
		{"twin.example.com", path, http.StatusOK, false},
		{"unknown.example.com", path, http.StatusNotFound, false},
	} {
		for name, dispatch := range map[string]http.HandlerFunc{"HTTPS": s.dispatchHTTPS, "HTTP": s.dispatchHTTP} {
			s.ClearLogs()
			req := httptest.NewRequest("GET", "http://app.example.com"+tc.path, nil)
			req.Host = tc.host
			s.dataHandler(dispatch).ServeHTTP(httptest.NewRecorder(), req)
			want := tc.path
			if tc.redacted {
				want = strings.TrimSuffix(tc.path, "tok3n-value") + "<redacted>"
			}
			if e := waitEntries(t, s); e.Path != want || e.Status != tc.status {
				t.Errorf("%s, Host %q: recorded %d %q, want %d %q", name, tc.host, e.Status, e.Path, tc.status, want)
			}
		}
	}
}

// maxRedactHost is a host with the given number of the longest valid entries
// and stripPrefix locations, and a path below the last location tried that no
// entry covers, although it shares all but the last byte with each: the most
// work one match can be.
func maxRedactHost(entries, locations int) (model.ProxyHost, string) {
	long := "/" + strings.Repeat("e", model.MaxRedactPathLen-7)
	h := model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"},
		Upstream: model.Upstream{Scheme: "http", Host: "192.0.2.10", Port: 80}, AccessLog: &model.HostAccessLog{}}
	for i := range entries {
		h.AccessLog.RedactPaths = append(h.AccessLog.RedactPaths, fmt.Sprintf("%s%05d/", long, i))
	}
	for i := range locations {
		h.Locations = append(h.Locations, model.Location{Path: fmt.Sprintf("/location/%05d", i), StripPrefix: true})
	}
	return h, fmt.Sprintf("/location/%05d%s99999/tok3n", locations-1, long)
}

// Entries and stripPrefix locations are never multiplied out: what a host with
// the most entries validation accepts and thousands of locations keeps, and
// what one match costs, stay near the sum of the two.
func TestPathRedactorIsBounded(t *testing.T) {
	const locations = 2000
	h, path := maxRedactHost(model.MaxRedactPaths, locations)
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	var pr pathRedactor
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pr = compilePathRedactor(h)
		}
	})
	// The product would be 128,000 strings, over 2 MiB of headers alone.
	if got := res.AllocedBytesPerOp(); got > 1<<20 {
		t.Errorf("compiling %d entries and %d locations allocates %d bytes, want at most 1 MiB", model.MaxRedactPaths, locations, got)
	}
	if n := len(pr[0].entries) + len(pr[0].locations); n != model.MaxRedactPaths+locations {
		t.Errorf("the redactor holds %d prefixes, want one per entry and location", n)
	}
	if got, ok := pr.recorded(path, path); ok || got != path {
		t.Fatalf("fixture: %q must be covered by no entry", path)
	}
	res = testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			pr.recorded(path, path)
		}
	})
	// Tens of microseconds; the bound leaves room for a loaded machine and
	// the race detector.
	if d := time.Duration(res.NsPerOp()); d > 2*time.Millisecond {
		t.Errorf("one match takes %s, want at most 2ms", d)
	}
}

// BenchmarkPathRedactor also shows a config far over the limits validation
// sets, for the shape of the growth.
func BenchmarkPathRedactor(b *testing.B) {
	for _, n := range []struct{ entries, locations int }{{model.MaxRedactPaths, 0}, {model.MaxRedactPaths, 2000}, {10000, 2000}} {
		h, path := maxRedactHost(n.entries, n.locations)
		if n.locations == 0 {
			path = strings.TrimPrefix(path, "/location/-0001")
		}
		b.Run(fmt.Sprintf("compile/%dx%d", n.entries, n.locations), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				compilePathRedactor(h)
			}
		})
		pr := compilePathRedactor(h)
		b.Run(fmt.Sprintf("match/%dx%d", n.entries, n.locations), func(b *testing.B) {
			for b.Loop() {
				pr.recorded(path, path)
			}
		})
	}
}
