package model

import (
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestGuardTriggerPathMatchValidation: the opt-in keys are checked, and a
// trigger without them is not, whatever its paths, so a stored one keeps
// loading and marshals without the new keys.
func TestGuardTriggerPathMatchValidation(t *testing.T) {
	cases := []struct {
		name    string
		trigger GuardTrigger
		want    string // "" = valid
	}{
		{"exact", GuardTrigger{Paths: []string{"/login"}, PathMatch: GuardPathExact}, ""},
		{"trailing-slash", GuardTrigger{Paths: []string{"/login"}, PathMatch: GuardPathTrailingSlash}, ""},
		{"prefix, case-insensitive", GuardTrigger{Paths: []string{"/login"}, PathMatch: GuardPathPrefix, CaseInsensitive: true}, ""},
		{"case-insensitive alone", GuardTrigger{Paths: []string{"/login"}, CaseInsensitive: true}, ""},
		{"stored: relative and empty paths", GuardTrigger{Paths: []string{"login", ""}}, ""},
		{"stored: no field", GuardTrigger{}, ""},
		{"unknown mode", GuardTrigger{Paths: []string{"/login"}, PathMatch: "Prefix"}, `middleware "g": guard.triggers[1].pathMatch: must be exact|trailing-slash|prefix, got "Prefix"`},
		{"mode without paths", GuardTrigger{PathMatch: GuardPathPrefix}, `middleware "g": guard.triggers[1].pathMatch: requires paths (without them the trigger covers every path)`},
		{"case-insensitive without paths", GuardTrigger{CaseInsensitive: true}, `middleware "g": guard.triggers[1].caseInsensitive: requires paths (without them the trigger covers every path)`},
		{"mode with a relative path", GuardTrigger{Paths: []string{"/a", ""}, PathMatch: GuardPathPrefix}, `middleware "g": guard.triggers[1].paths[1]: "" must start with "/" when pathMatch or caseInsensitive is set`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Middleware{ObjectMeta: ObjectMeta{Name: "g"}, Type: MWTypeGuard, Guard: &GuardMiddleware{Triggers: []GuardTrigger{{Methods: []string{"PUT"}}, tc.trigger}}}
			err := m.Validate()
			if got := fmt.Sprint(err); (err == nil) != (tc.want == "") || (err != nil && got != tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	j, _ := json.Marshal(GuardTrigger{Paths: []string{"/login"}})
	y, _ := yaml.Marshal(GuardTrigger{Paths: []string{"/login"}})
	if string(j) != `{"paths":["/login"]}` || strings.Contains(string(y), "pathMatch") || strings.Contains(string(y), "caseInsensitive") {
		t.Fatalf("an unset key was written: %s %s", j, y)
	}
}

// TestStripIdentityHeadersValidation: names whose removal breaks proxying or
// that gpm itself reads or writes are refused in either spelling, and so are
// malformed and repeated names.
func TestStripIdentityHeadersValidation(t *testing.T) {
	long := make([]string, MaxStripIdentityHeaders+1)
	for i := range long {
		long[i] = fmt.Sprintf("X-Tenant-%d", i)
	}
	refused := func(n string) string {
		return fmt.Sprintf("stripIdentityHeaders: %q cannot be stripped (proxying, or gpm itself, needs it)", n)
	}
	cases := map[string]struct {
		names []string
		want  string
	}{
		"unset":                   {nil, ""},
		"own names":               {[]string{"X-Tenant-User", "x_backend_groups"}, ""},
		"already built in":        {[]string{"Remote-User", "X-Forwarded-User"}, ""},
		"at the cap":              {long[:MaxStripIdentityHeaders], ""},
		"over the cap":            {long, "stripIdentityHeaders: has 65 entries, at most 64 are allowed"},
		"empty name":              {[]string{""}, `stripIdentityHeaders: "" is not a valid header name`},
		"separator in name":       {[]string{"X User"}, `stripIdentityHeaders: "X User" is not a valid header name`},
		"line break in name":      {[]string{"X-User\r\n"}, `stripIdentityHeaders: "X-User\r\n" is not a valid header name`},
		"duplicate":               {[]string{"X-Tenant-User", "x-tenant-user"}, `stripIdentityHeaders: duplicate header "x-tenant-user" (names are case-insensitive, and _ counts as -)`},
		"duplicate by underscore": {[]string{"X-Tenant-User", "X_Tenant_User"}, `stripIdentityHeaders: duplicate header "X_Tenant_User" (names are case-insensitive, and _ counts as -)`},
	}
	for _, n := range []string{
		"Host", "Cookie", "Authorization", "Content-Length", "Content-Type", "Content-Encoding", "content_type",
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
		"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X_Forwarded_For", "X-Real-IP",
		"Accept", "Accept-Encoding", "Expect", "Origin", "Range", "If-Match", "Sec-WebSocket-Key", "Sec-Fetch-Site", "X-CSRF-Token", "X-authentik-CSRF",
	} {
		cases["refused "+n] = struct {
			names []string
			want  string
		}{[]string{n}, refused(n)}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := DefaultSettings()
			s.StripIdentityHeaders = tc.names
			err := s.Validate()
			if (err == nil) != (tc.want == "") || (err != nil && err.Error() != tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	if y, err := yaml.Marshal(DefaultSettings()); err != nil || strings.Contains(string(y), "stripIdentityHeaders") {
		t.Fatalf("an unset key was written: %v\n%s", err, y)
	}
}

// An oidc gate without requiredRoles admits any signed-in user when its
// provider has no roleMapping, and only a user with a role when it has one. A
// roleMapping that maps nothing therefore refuses everyone: warned, never
// refused at load.
func TestConfigWarningsOIDCWithEmptyRoleMapping(t *testing.T) {
	oidc := func(name string, rm *RoleMapping) IdentityProvider {
		return IdentityProvider{ObjectMeta: ObjectMeta{Name: name}, Type: IdPTypeOIDC, RoleMapping: rm,
			OIDC: &OIDCSpec{IssuerURL: "https://idp.example.com", ClientID: "gpm"}}
	}
	gate := func(name, idp, mode string) Middleware {
		return Middleware{ObjectMeta: ObjectMeta{Name: name}, Type: MWTypeAuth, Auth: &AuthMiddleware{IdentityProvider: idp, Mode: mode}}
	}
	cfg := Config{
		IdentityProviders: []IdentityProvider{
			oidc("empty", &RoleMapping{}),
			oidc("claim-only", &RoleMapping{GroupsClaim: "roles"}),
			oidc("none", nil),
			oidc("groups", &RoleMapping{UserGroups: []string{"staff"}}),
			oidc("default", &RoleMapping{DefaultRole: "user"}),
			{ObjectMeta: ObjectMeta{Name: "edge"}, Type: IdPTypeAuthRequest, RoleMapping: &RoleMapping{}, AuthRequest: &AuthRequestSpec{OutpostURL: "http://outpost.example.com"}},
		},
		Middlewares: []Middleware{
			gate("empty", "empty", AuthModeOIDC),
			gate("ok-none", "none", AuthModeOIDC),
			gate("ok-groups", "groups", AuthModeOIDC),
			gate("ok-default", "default", ""),
			gate("ok-other-mode", "edge", ""),
		},
		ProxyHosts: []ProxyHost{
			// Mode left unset: oidc comes from the provider type.
			proxyHost("inline", func(h *ProxyHost) { h.Auth = &AuthMiddleware{IdentityProvider: "claim-only"} }),
			proxyHost("scoped", func(h *ProxyHost) {
				h.Locations = []Location{{Path: "/admin", Auth: &AuthMiddleware{IdentityProvider: "empty", Mode: AuthModeOIDC}}}
			}),
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the config must still load: %v", err)
	}
	const tail = ` is set but gives no user a role, so an oidc gate refuses every user; map groups to roles on the provider (roleMapping.adminGroups, userGroups or defaultRole), or remove roleMapping to admit any signed-in user`
	want := []string{
		`middleware "empty": auth: the roleMapping of identity provider "empty"` + tail,
		`proxy host "inline": auth: the roleMapping of identity provider "claim-only"` + tail,
		`proxy host "scoped": location "/admin": auth: the roleMapping of identity provider "empty"` + tail,
	}
	if got := cfg.Warnings(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestClientCertRoleKeyDead: every key that is the text of some subject is
// left alone, and one that no subject can be written as is reported.
func TestClientCertRoleKeyDead(t *testing.T) {
	for _, n := range []pkix.Name{
		{CommonName: "ops"},
		{CommonName: "ops", Organization: []string{"Example"}},
		{CommonName: "a=b", Organization: []string{"Example"}},
		{CommonName: `x,y+z"<>;\`, Organization: []string{" lead", "trail ", "#hash"}},
		{CommonName: "ops", SerialNumber: "7", Country: []string{"US"}, Province: []string{"ST"}, Locality: []string{"City"},
			StreetAddress: []string{"1 Main St"}, PostalCode: []string{"00000"}, Organization: []string{"Example"}, OrganizationalUnit: []string{"a", "b"}},
		{CommonName: "caf\u00e9", Organization: []string{"Example"}},
	} {
		if key := n.String(); clientCertRoleKeyDead(key) {
			t.Errorf("the subject %q is reported as matching nothing", key)
		}
	}
	for key, want := range map[string]bool{
		"ops":                 false, // a bare common name
		"ops, spare":          false,
		"a=b":                 true,
		"=x":                  true,
		"CN=":                 true,
		"cn=ops,o=Example":    true,
		"CN=ops, O=Example":   true, // OpenSSL's spelling
		"O=Example,CN=ops":    true, // attribute order gpm never writes
		"CN=ops,OU=a,OU=b":    true, // repeated attributes are joined with "+"
		"CN=ops,OU=a+OU=b":    false,
		"CN=ops,O=Example,":   true,
		"/O=Example/CN=ops":   true,
		"emailAddress=a,CN=b": true,
		"CN=ops,O=Example,1.2.840.113549.1.9.1=ops@example.com": false, // an OID is not judged
	} {
		if got := clientCertRoleKeyDead(key); got != want {
			t.Errorf("%q: dead = %v, want %v", key, got, want)
		}
	}
}

// The dead keys surface as config warnings wherever the gate is written, and
// never fail the load.
func TestConfigWarningsClientCertRoles(t *testing.T) {
	gate := func(keys ...string) *AuthMiddleware {
		a := &AuthMiddleware{Mode: AuthModeClientCert, ClientCertRoles: map[string]string{}}
		for _, k := range keys {
			a.ClientCertRoles[k] = "admin"
		}
		return a
	}
	cfg := Config{Middlewares: []Middleware{{ObjectMeta: ObjectMeta{Name: "certs"}, Type: MWTypeAuth, Auth: gate("b=c", "a=b", "ops", "CN=ops,O=Example")}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.ProxyHosts = []ProxyHost{{ObjectMeta: ObjectMeta{Name: "app"}, Auth: gate("a=b"), Locations: []Location{{Path: "/x", Auth: gate("a=b")}}}}
	var got []string
	for _, w := range cfg.Warnings() {
		if head, _, ok := strings.Cut(w, " can match no certificate"); ok {
			got = append(got, head)
		}
	}
	want := []string{
		`middleware "certs": auth.clientCertRoles: key "a=b"`,
		`middleware "certs": auth.clientCertRoles: key "b=c"`,
		`proxy host "app": auth.clientCertRoles: key "a=b"`,
		`proxy host "app": location "/x": auth.clientCertRoles: key "a=b"`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
