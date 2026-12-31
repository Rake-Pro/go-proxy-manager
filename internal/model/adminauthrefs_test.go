package model

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// oidcIdP builds an OIDC identity provider that signs admins in.
func oidcIdP(name string) IdentityProvider {
	return IdentityProvider{
		ObjectMeta:  ObjectMeta{Name: name},
		Type:        IdPTypeOIDC,
		OIDC:        &OIDCSpec{IssuerURL: "https://idp.example.com", ClientID: "gpm"},
		RoleMapping: &RoleMapping{AdminGroups: []string{"admins"}},
	}
}

func forwardAuthIdP(name string) IdentityProvider {
	return IdentityProvider{
		ObjectMeta:  ObjectMeta{Name: name},
		Type:        IdPTypeForwardAuth,
		ForwardAuth: &ForwardAuthSpec{TrustedProxies: []string{"192.0.2.0/24"}, UserHeader: "X-User"},
	}
}

func TestAdminLoginIssues(t *testing.T) {
	const base = "https://gpm.example.com"
	noRole, defaultAdmin, userOnly, emptyMapping := oidcIdP("idp"), oidcIdP("idp"), oidcIdP("idp"), oidcIdP("idp")
	noRole.RoleMapping = nil
	defaultAdmin.RoleMapping = &RoleMapping{DefaultRole: "admin", AllowDefaultAdmin: true}
	userOnly.RoleMapping = &RoleMapping{UserGroups: []string{"staff"}}
	emptyMapping.RoleMapping = &RoleMapping{GroupsClaim: "groups"}
	sso := func(names ...string) AdminAuthSettings { return AdminAuthSettings{Providers: names, SSOOnly: true} }
	tests := []struct {
		name       string
		auth       AdminAuthSettings
		noBase     bool
		idps       []IdentityProvider
		unresolved []string // provider names
		lockout    []string // fragments; nil = no lockout
	}{
		{name: "local form on: never checked", auth: AdminAuthSettings{Providers: []string{"typo"}, LocalLoginEnabled: true}, noBase: true},
		{name: "working provider", auth: sso("idp"), idps: []IdentityProvider{oidcIdP("idp")}},
		{name: "several working providers", auth: sso("a", "b"), idps: []IdentityProvider{oidcIdP("a"), oidcIdP("b")}},
		{name: "a default role that grants admin works", auth: sso("idp"), idps: []IdentityProvider{defaultAdmin}},
		{name: "a user role signs in too", auth: sso("idp"), idps: []IdentityProvider{userOnly}},
		{name: "local form off without ssoOnly is the same door", auth: AdminAuthSettings{Providers: []string{"idp"}},
			unresolved: []string{"idp"}, lockout: []string{`adminAuth.providers: names identityProvider "idp", which does not exist`, "localLoginEnabled off", "turn localLoginEnabled on"}},
		{name: "typo", auth: sso("authentik"), idps: []IdentityProvider{oidcIdP("authentik-oidc")},
			unresolved: []string{"authentik"}, lockout: []string{`adminAuth.providers: names identityProvider "authentik", which does not exist`, "ssoOnly"}},
		{name: "forward-auth provider", auth: sso("proxy"), idps: []IdentityProvider{forwardAuthIdP("proxy")},
			unresolved: []string{"proxy"}, lockout: []string{`"proxy", whose type is "forward-auth"`}},
		{name: "every bad provider is named", auth: sso("gone", "proxy"), idps: []IdentityProvider{forwardAuthIdP("proxy")},
			unresolved: []string{"gone", "proxy"}, lockout: []string{`"gone"`, `"proxy"`}},
		{name: "one missing beside a working one is no lockout", auth: sso("gone", "idp"), idps: []IdentityProvider{oidcIdP("idp")}, unresolved: []string{"gone"}},
		{name: "one missing beside one that maps no role", auth: sso("gone", "idp"), idps: []IdentityProvider{noRole},
			unresolved: []string{"gone"}, lockout: []string{`"gone", which does not exist`, `"idp", but its roleMapping gives no user a role`}},
		{name: "no roleMapping", auth: sso("idp"), idps: []IdentityProvider{noRole}, lockout: []string{"gives no user a role"}},
		{name: "a roleMapping that maps nothing", auth: sso("idp"), idps: []IdentityProvider{emptyMapping}, lockout: []string{"gives no user a role"}},
		{name: "no externalBaseURL", auth: sso("idp"), noBase: true, idps: []IdentityProvider{oidcIdP("idp")}, lockout: []string{"externalBaseURL must be configured"}},
		{name: "no providers at all", auth: sso(), lockout: []string{"no identityProvider"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := Settings{AdminAuth: tc.auth, ExternalBaseURL: base}
			if tc.noBase {
				s.ExternalBaseURL = ""
			}
			got := s.AdminLoginIssues(Config{IdentityProviders: tc.idps})
			var names []string
			for _, err := range got.Unresolved {
				var ref *RefError
				if !errors.As(err, &ref) || ref.Field != "adminAuth.providers" {
					t.Fatalf("unresolved error %v carries no reference", err)
				}
				names = append(names, ref.Object)
			}
			if !slices.Equal(names, tc.unresolved) {
				t.Errorf("unresolved = %v, want %v", names, tc.unresolved)
			}
			if (got.Lockout != nil) != (tc.lockout != nil) {
				t.Fatalf("lockout = %v, want %v", got.Lockout, tc.lockout)
			}
			for _, want := range tc.lockout {
				if !strings.Contains(got.Lockout.Error(), want) {
					t.Errorf("lockout = %q, want it to mention %q", got.Lockout, want)
				}
			}
		})
	}
}

// TestAdminLoginProviderTypesMatchesLoginOptions pins the list this package uses
// to decide which provider can log an admin in. internal/auth.LoginOptions emits
// a button only for IdPTypeOIDC; if that ever widens, this must widen with it or
// the guard starts refusing a config that would actually work.
func TestAdminLoginProviderTypesMatchesLoginOptions(t *testing.T) {
	if len(AdminLoginProviderTypes) != 1 || AdminLoginProviderTypes[0] != IdPTypeOIDC {
		t.Fatalf("AdminLoginProviderTypes = %v; update internal/auth.LoginOptions and this test together", AdminLoginProviderTypes)
	}
	for _, tc := range []struct {
		typ  string
		want bool
	}{
		{IdPTypeOIDC, true},
		{IdPTypeForwardAuth, false},
		{IdPTypeAuthRequest, false},
		{"", false},
	} {
		if got := adminLoginCapable(tc.typ); got != tc.want {
			t.Errorf("adminLoginCapable(%q) = %v, want %v", tc.typ, got, tc.want)
		}
	}
}

func TestConfigWarningsCertificateRefCoverage(t *testing.T) {
	certs := []Certificate{
		{ObjectMeta: ObjectMeta{Name: "wildcard"}, Domains: []string{"*.example.com"}},
		{ObjectMeta: ObjectMeta{Name: "apex"}, Domains: []string{"example.com"}},
		{ObjectMeta: ObjectMeta{Name: "other"}, Domains: []string{"*.example.net"}},
	}
	tests := []struct {
		name     string
		cfg      Config
		wantWarn bool
		contains []string
	}{
		{
			name: "wildcard covers a one-label child",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "app"},
				Domains:    []string{"app.example.com"},
				TLS:        TLSSettings{CertificateRef: "wildcard"},
			}}},
		},
		{
			name: "exact match",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "root"},
				Domains:    []string{"example.com"},
				TLS:        TLSSettings{CertificateRef: "apex"},
			}}},
		},
		{
			name: "one of several domains covered is enough",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "app"},
				Domains:    []string{"nope.example.org", "app.example.com"},
				TLS:        TLSSettings{CertificateRef: "wildcard"},
			}}},
		},
		{
			name: "no certificateRef is never a warning",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "app"},
				Domains:    []string{"app.example.com"},
			}}},
		},
		{
			name: "dangling ref is left to Validate, not warned about twice",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "app"},
				Domains:    []string{"app.example.com"},
				TLS:        TLSSettings{CertificateRef: "missing"},
			}}},
		},
		{
			name: "proxy host pointed at a certificate for another zone",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "app"},
				Domains:    []string{"app.example.com"},
				TLS:        TLSSettings{CertificateRef: "other"},
			}}},
			wantWarn: true,
			contains: []string{"proxy host", `"app"`, `"other"`, "app.example.com", "SNI"},
		},
		{
			name: "wildcard does not cover a two-label child",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "deep"},
				Domains:    []string{"a.b.example.com"},
				TLS:        TLSSettings{CertificateRef: "wildcard"},
			}}},
			wantWarn: true,
			contains: []string{"a.b.example.com"},
		},
		{
			name: "wildcard does not cover its own apex",
			cfg: Config{Certificates: certs, ProxyHosts: []ProxyHost{{
				ObjectMeta: ObjectMeta{Name: "root"},
				Domains:    []string{"example.com"},
				TLS:        TLSSettings{CertificateRef: "wildcard"},
			}}},
			wantWarn: true,
		},
		{
			name: "redirect host is checked too",
			cfg: Config{Certificates: certs, RedirectHosts: []RedirectHost{{
				ObjectMeta: ObjectMeta{Name: "old"},
				Domains:    []string{"old.example.net"},
				TLS:        TLSSettings{CertificateRef: "apex"},
			}}},
			wantWarn: true,
			contains: []string{"redirect host"},
		},
		{
			name: "parked host is checked too",
			cfg: Config{Certificates: certs, ParkedHosts: []ParkedHost{{
				ObjectMeta: ObjectMeta{Name: "parked"},
				Domains:    []string{"parked.example.net"},
				TLS:        TLSSettings{CertificateRef: "apex"},
			}}},
			wantWarn: true,
			contains: []string{"parked host"},
		},
		{
			name: "case and surrounding space do not defeat the match",
			cfg: Config{
				Certificates: []Certificate{{ObjectMeta: ObjectMeta{Name: "c"}, Domains: []string{" *.EXAMPLE.com "}}},
				ProxyHosts: []ProxyHost{{
					ObjectMeta: ObjectMeta{Name: "app"},
					Domains:    []string{"App.Example.COM"},
					TLS:        TLSSettings{CertificateRef: "c"},
				}},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cfg.Warnings()
			if tc.wantWarn != (len(got) > 0) {
				t.Fatalf("Warnings() = %v, wantWarn %v", got, tc.wantWarn)
			}
			if len(got) == 0 {
				return
			}
			joined := strings.Join(got, "\n")
			for _, want := range tc.contains {
				if !strings.Contains(joined, want) {
					t.Errorf("Warnings() = %q, want it to mention %q", joined, want)
				}
			}
		})
	}
}
