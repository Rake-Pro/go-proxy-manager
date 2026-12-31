package dataplane

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// TestGuardPathMatchModes drives request spellings through the real router for
// every pathMatch mode, with and without caseInsensitive. The path the upstream
// receives is checked too: whatever a mode lets through is forwarded in exactly
// the form the guard compared.
func TestGuardPathMatchModes(t *testing.T) {
	var got string
	up, closeFn := backendUpstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.URL.EscapedPath() }))
	defer closeFn()

	const (
		exact = 1 << iota
		slash
		prefix
		foldOnly // the bits above hold only with caseInsensitive
	)
	cases := []struct {
		target  string
		denied  int
		forward string // the path the upstream sees when the guard lets it pass
	}{
		{"/login", exact | slash | prefix, "/login"},
		{"/login/", slash | prefix, "/login/"},
		{"/login//", slash | prefix, "/login/"},
		{"/login/x", prefix, "/login/x"},
		{"/loginx", 0, "/loginx"},
		{"/login-old/x", 0, "/login-old/x"},
		{"/other", 0, "/other"},
		// An encoded slash is decoded before matching and forwarded decoded.
		{"/login%2F", slash | prefix, "/login/"},
		{"/login%2Fx", prefix, "/login/x"},
		{"/%6Cogin", exact | slash | prefix, "/login"},
		// A doubly encoded slash is data, to the guard and to the upstream.
		{"/login%252Fx", 0, "/login%252Fx"},
		// Dot segments are resolved before matching.
		{"/login/.", exact | slash | prefix, "/login"},
		{"/x/../login", exact | slash | prefix, "/login"},
		{"/x/%2e%2e/login/", slash | prefix, "/login/"},
		{"/login/../other", 0, "/other"},
		{"/LOGIN", foldOnly | exact | slash | prefix, "/LOGIN"},
		{"/Login/", foldOnly | slash | prefix, "/Login/"},
		{"/LOGIN/x", foldOnly | prefix, "/LOGIN/x"},
		{"/LOG%C4%B1N", foldOnly | exact | slash | prefix, "/LOG%C4%B1N"}, // dotless i upper-cases to I
	}
	modes := []struct {
		name string
		bit  int
	}{
		{"", exact},
		{model.GuardPathExact, exact},
		{model.GuardPathTrailingSlash, slash},
		{model.GuardPathPrefix, prefix},
	}
	for _, mode := range modes {
		for _, fold := range []bool{false, true} {
			name := mode.name
			if name == "" {
				name = "unset"
			}
			if fold {
				name += " caseInsensitive"
			}
			t.Run(name, func(t *testing.T) {
				mw := model.Middleware{ObjectMeta: model.ObjectMeta{Name: "g"}, Type: model.MWTypeGuard, Guard: &model.GuardMiddleware{
					Triggers: []model.GuardTrigger{{Paths: []string{"/login"}, PathMatch: mode.name, CaseInsensitive: fold}},
				}}
				if err := mw.Validate(); err != nil {
					t.Fatal(err)
				}
				rt, err := buildRouter(model.Config{Middlewares: []model.Middleware{mw}, ProxyHosts: []model.ProxyHost{{
					ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: up, Middlewares: []string{"g"},
				}}}, "", nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, tc := range cases {
					want := http.StatusOK
					if tc.denied&mode.bit != 0 && (fold || tc.denied&foldOnly == 0) {
						want = http.StatusForbidden
					}
					got = ""
					rec := httptest.NewRecorder()
					rt.serveHTTP(rec, httptest.NewRequest(http.MethodPost, "http://app.example.com"+tc.target, nil))
					if rec.Code != want {
						t.Errorf("%s: got %d, want %d", tc.target, rec.Code, want)
					}
					if want == http.StatusOK && got != tc.forward {
						t.Errorf("%s: the upstream saw %q, want %q", tc.target, got, tc.forward)
					}
				}
			})
		}
	}
}

// TestGuardPathMatchTriggerSpellings: the trigger's own spelling. A trailing
// slash on a trailing-slash or prefix entry does not narrow it, an upper-case
// entry folds like the request, "/" as a prefix covers everything, and a trigger
// without the new keys keeps comparing byte for byte whatever its paths.
func TestGuardPathMatchTriggerSpellings(t *testing.T) {
	cases := []struct {
		name    string
		trigger model.GuardTrigger
		match   []string
		not     []string
	}{
		{"exact keeps a trailing slash significant", model.GuardTrigger{Paths: []string{"/login/"}}, []string{"/login/"}, []string{"/login", "/login/x"}},
		{"exact, entry without a leading slash", model.GuardTrigger{Paths: []string{"login"}}, []string{"/login"}, []string{"/", "/login/"}},
		{"exact root is the root only", model.GuardTrigger{Paths: []string{"/"}}, []string{"/"}, []string{"/x"}},
		{"no paths covers every path", model.GuardTrigger{}, []string{"/", "/x/y"}, nil},
		{"trailing-slash entry with a slash", model.GuardTrigger{Paths: []string{"/login/"}, PathMatch: model.GuardPathTrailingSlash}, []string{"/login", "/login/"}, []string{"/login/x", "/"}},
		{"trailing-slash root", model.GuardTrigger{Paths: []string{"/"}, PathMatch: model.GuardPathTrailingSlash}, []string{"/"}, []string{"/x"}},
		{"prefix entry with a slash", model.GuardTrigger{Paths: []string{"/a/"}, PathMatch: model.GuardPathPrefix}, []string{"/a", "/a/", "/a/b"}, []string{"/ab", "/"}},
		{"prefix root", model.GuardTrigger{Paths: []string{"/"}, PathMatch: model.GuardPathPrefix}, []string{"/", "/x"}, nil},
		{"several entries", model.GuardTrigger{Paths: []string{"/a", "/b"}, PathMatch: model.GuardPathPrefix}, []string{"/a/1", "/b/2"}, []string{"/c"}},
		{"upper-case entry folds", model.GuardTrigger{Paths: []string{"/Admin"}, CaseInsensitive: true}, []string{"/admin", "/ADMIN"}, []string{"/admin/"}},
		{"upper-case entry without folding", model.GuardTrigger{Paths: []string{"/Admin"}}, []string{"/Admin"}, []string{"/admin"}},
		// Validation refuses an unknown mode; one that got past it must not
		// match less than the mode it was meant to be.
		{"unknown mode takes the widest one", model.GuardTrigger{Paths: []string{"/a"}, PathMatch: "bogus"}, []string{"/a", "/a/b"}, []string{"/ab"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := compileGuard(model.GuardMiddleware{Triggers: []model.GuardTrigger{tc.trigger}})
			for _, p := range tc.match {
				if !g.triggers[0].matchesPath(p) {
					t.Errorf("%q does not match", p)
				}
			}
			for _, p := range tc.not {
				if g.triggers[0].matchesPath(p) {
					t.Errorf("%q matches", p)
				}
			}
		})
	}
}
