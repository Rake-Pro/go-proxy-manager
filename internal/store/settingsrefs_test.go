package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

func adminOIDC(name string) model.IdentityProvider {
	return model.IdentityProvider{
		ObjectMeta:  model.ObjectMeta{Name: name},
		Type:        model.IdPTypeOIDC,
		OIDC:        &model.OIDCSpec{IssuerURL: "https://idp.example.com", ClientID: "gpm"},
		RoleMapping: &model.RoleMapping{AdminGroups: []string{"admins"}},
	}
}

func adminForwardAuth(name string) model.IdentityProvider {
	return model.IdentityProvider{
		ObjectMeta:  model.ObjectMeta{Name: name},
		Type:        model.IdPTypeForwardAuth,
		ForwardAuth: &model.ForwardAuthSpec{TrustedProxies: []string{"192.0.2.0/24"}, UserHeader: "X-User"},
	}
}

func allowList(name string) model.AccessList {
	return model.AccessList{ObjectMeta: model.ObjectMeta{Name: name}, DefaultAction: model.ActionDeny,
		Rules: []model.IPRule{{CIDR: "192.0.2.0/24", Action: model.ActionAllow}}}
}

func editSettings(t *testing.T, st *Store, mutate func(*model.Settings)) string {
	t.Helper()
	_, sha, err := st.UpdateSettings(context.Background(), func(s *model.Settings) error {
		s.ExternalBaseURL = "https://gpm.example.com"
		mutate(s)
		return nil
	}, Author{})
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	return sha
}

// commitOutOfBand changes the config repo the way a hand edit or a git pull
// does, past every write check. remove lists files relative to the config dir.
func commitOutOfBand(t *testing.T, st *Store, remove ...string) string {
	t.Helper()
	for _, rel := range remove {
		if err := os.Remove(filepath.Join(st.Dir(), filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	sha, err := st.git.CommitAll(context.Background(), "out of band", Author{})
	if err != nil || sha == "" {
		t.Fatalf("commit out of band: %q %v", sha, err)
	}
	return sha
}

// With local login off, the providers adminAuth names are the only way into
// the admin panel. The settings write checks that they resolve; every other
// write path must refuse a result in which one is gone or no longer renders a
// sign-in button.
func TestEveryWritePathKeepsTheAdminLoginProvider(t *testing.T) {
	ctx := context.Background()
	policies := map[string]model.AdminAuthSettings{
		"ssoOnly":         {Providers: []string{"idp"}, SSOOnly: true},
		"local login off": {Providers: []string{"idp"}},
	}
	tests := []struct {
		name     string
		op       func(st *Store, beforeIdP, retyped string, archive []byte) error
		want     string
		dangling bool
	}{
		{"delete", func(st *Store, _, _ string, _ []byte) error {
			_, err := st.Delete(ctx, "IdentityProvider", "idp", Author{})
			return err
		}, "does not exist", true},
		{"save retypes it", func(st *Store, _, _ string, _ []byte) error {
			_, err := st.Save(ctx, adminForwardAuth("idp"), Author{})
			return err
		}, model.IdPTypeForwardAuth, false},
		{"dry run retypes it", func(st *Store, _, _ string, _ []byte) error {
			_, _, _, err := st.DryRun(ctx, adminForwardAuth("idp"))
			return err
		}, model.IdPTypeForwardAuth, false},
		{"batch retypes it", func(st *Store, _, _ string, _ []byte) error {
			_, err := st.SaveBatch(ctx, []model.Object{adminForwardAuth("idp")}, "", Author{})
			return err
		}, model.IdPTypeForwardAuth, false},
		{"apply batch retypes it", func(st *Store, _, _ string, _ []byte) error {
			_, err := st.ApplyBatch(ctx, []model.Object{adminForwardAuth("idp")}, nil, "", Author{}, nil)
			return err
		}, model.IdPTypeForwardAuth, false},
		{"save drops its roleMapping", func(st *Store, _, _ string, _ []byte) error {
			p := adminOIDC("idp")
			p.RoleMapping = nil
			_, err := st.Save(ctx, p, Author{})
			return err
		}, "roleMapping gives no user a role", false},
		{"apply batch deletes it", func(st *Store, _, _ string, _ []byte) error {
			_, err := st.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "IdentityProvider", Name: "idp"}}, "", Author{}, nil)
			return err
		}, "does not exist", false},
		{"object revert to another type", func(st *Store, _, retyped string, _ []byte) error {
			_, err := st.RevertObject(ctx, "IdentityProvider", "idp", retyped, Author{})
			return err
		}, model.IdPTypeForwardAuth, false},
		{"whole revert to a tree with the policy and no provider", func(st *Store, broken, _ string, _ []byte) error {
			_, err := st.Revert(ctx, broken, Author{})
			return err
		}, "does not exist", false},
		{"restore of an archive with the policy and no provider", func(st *Store, _, _ string, archive []byte) error {
			_, err := st.Restore(ctx, archive, Author{})
			return err
		}, "does not exist", false},
	}
	for policy, auth := range policies {
		for _, tc := range tests {
			t.Run(policy+"/"+tc.name, func(t *testing.T) {
				st := newTestStore(t)
				retyped, err := st.Save(ctx, adminForwardAuth("idp"), Author{})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Save(ctx, adminOIDC("idp"), Author{}); err != nil {
					t.Fatal(err)
				}
				editSettings(t, st, func(s *model.Settings) { s.AdminAuth = auth })
				broken := commitOutOfBand(t, st, "identity-providers/idp.yaml")
				archive, err := st.Export(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Save(ctx, adminOIDC("idp"), Author{}); err != nil {
					t.Fatalf("putting the provider back must be possible: %v", err)
				}
				head := headOf(t, st)

				err = tc.op(st, broken, retyped, archive)
				if err == nil || !strings.Contains(err.Error(), "adminAuth.providers") || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want a refusal naming adminAuth.providers and %q", err, tc.want)
				}
				if tc.dangling && !errors.Is(err, ErrDanglingRef) {
					t.Fatalf("err = %v, want ErrDanglingRef", err)
				}
				if headOf(t, st) != head {
					t.Fatal("a refused write moved HEAD")
				}
				if clean, err := st.git.IsClean(ctx); err != nil || !clean {
					t.Fatalf("a refused write left the tree dirty (%v)", err)
				}
				cfg, s, err := st.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.AdminLoginIssues(cfg).Lockout; err != nil {
					t.Fatalf("the stored admin login is broken: %v", err)
				}
			})
		}
	}
}

// The check follows the login policy: with the local form on, or once the
// settings stop naming the provider, it can be removed.
func TestAdminLoginProviderCanGoOnceItIsNotTheOnlyWayIn(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, n := range []string{"idp", "next"} {
		if _, err := st.Save(ctx, adminOIDC(n), Author{}); err != nil {
			t.Fatal(err)
		}
	}
	editSettings(t, st, func(s *model.Settings) {
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"idp"}, LocalLoginEnabled: true}
	})
	if _, err := st.Delete(ctx, "IdentityProvider", "idp", Author{}); err != nil {
		t.Fatalf("local login is on: %v", err)
	}
	editSettings(t, st, func(s *model.Settings) {
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"next"}, SSOOnly: true}
	})
	// An edit that keeps the type, and an unrelated write, pass.
	if _, err := st.Save(ctx, adminOIDC("idp"), Author{}); err != nil {
		t.Fatal(err)
	}
	renamed := adminOIDC("next")
	renamed.DisplayName = "Company login"
	if _, err := st.Save(ctx, renamed, Author{}); err != nil {
		t.Fatalf("an edit that keeps the type: %v", err)
	}
	if _, err := st.Delete(ctx, "IdentityProvider", "idp", Author{}); err != nil {
		t.Fatalf("a provider the settings do not name: %v", err)
	}
}

// A stored config whose admin login is already broken (made so out of band or
// by a version without the check) still loads, says so, and takes unrelated
// writes; it may not be broken further.
func TestStoredBrokenAdminLoginLoadsAndCanBeRepaired(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, n := range []string{"one", "two"} {
		if _, err := st.Save(ctx, adminOIDC(n), Author{}); err != nil {
			t.Fatal(err)
		}
	}
	editSettings(t, st, func(s *model.Settings) {
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"one", "two"}, SSOOnly: true}
	})
	commitOutOfBand(t, st, "identity-providers/one.yaml")

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("must still load: %v", err)
	}
	if got := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(got, `adminAuth.providers: names identityProvider "one"`) {
		t.Fatalf("warnings = %q, want the broken admin login named", got)
	}
	if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
		t.Fatalf("an unrelated write: %v", err)
	}
	if _, err := st.Delete(ctx, "IdentityProvider", "two", Author{}); err == nil || !strings.Contains(err.Error(), "nobody could sign in") {
		t.Fatalf("err = %v, want removing the last working provider refused", err)
	}
	if _, err := st.Save(ctx, adminOIDC("one"), Author{}); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if cfg, _, err = st.Load(ctx); err != nil || len(cfg.ConfigWarnings) != 0 {
		t.Fatalf("after the repair: %v %q", err, cfg.ConfigWarnings)
	}
}

// One missing provider beside a working one locks nobody out. Older releases
// let an operator delete it, so such trees are in real histories: every way to
// change objects or go back to such a tree passes, with a config warning.
func TestOneMissingLoginProviderBlocksNoRollback(t *testing.T) {
	ctx := context.Background()
	for _, broken := range []bool{false, true} {
		name := map[bool]string{false: "stored config healthy", true: "stored config does not load"}[broken]
		t.Run(name, func(t *testing.T) {
			st := newTestStore(t)
			for _, n := range []string{"one", "two"} {
				if _, err := st.Save(ctx, adminOIDC(n), Author{}); err != nil {
					t.Fatal(err)
				}
			}
			editSettings(t, st, func(s *model.Settings) {
				s.AdminAuth = model.AdminAuthSettings{Providers: []string{"one", "two"}, SSOOnly: true}
			})
			running, err := st.Delete(ctx, "IdentityProvider", "one", Author{})
			if err != nil {
				t.Fatalf("deleting one of two providers: %v", err)
			}
			cfg, _, err := st.Load(ctx)
			if err != nil || !containsString(cfg.ConfigWarnings, `adminAuth.providers: names identityProvider "one", which does not exist (correct the name or remove it)`) {
				t.Fatalf("load: %v, warnings %q", err, cfg.ConfigWarnings)
			}
			archive, err := st.Export(ctx)
			if err != nil {
				t.Fatal(err)
			}
			leave := func() {
				t.Helper()
				if !broken {
					if _, err := st.Save(ctx, adminOIDC("one"), Author{}); err != nil {
						t.Fatal(err)
					}
					return
				}
				if err := os.MkdirAll(filepath.Join(st.Dir(), "proxy-hosts"), 0o750); err != nil { // a rollback drops empty ones
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "bad.yaml"), []byte("name: bad\n"), 0o640); err != nil {
					t.Fatal(err)
				}
				commitOutOfBand(t, st)
			}
			leave()
			if _, err := st.Revert(ctx, running, Author{}); err != nil {
				t.Fatalf("revert to a tree in which provider two works: %v", err)
			}
			leave()
			if _, err := st.Restore(ctx, archive, Author{}); err != nil {
				t.Fatalf("restore of a tree in which provider two works: %v", err)
			}
		})
	}
}

// When the config on disk does not load there is nothing to compare with: a
// revert still may not bring back a broken admin login, but a discovery
// reference that does not resolve does not block it.
func TestRevertFromAnUnloadableConfig(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if _, err := st.Save(ctx, adminOIDC("idp"), Author{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(ctx, allowList("office"), Author{}); err != nil {
		t.Fatal(err)
	}
	editSettings(t, st, func(s *model.Settings) {
		s.PathBlock = &model.PathBlockMiddleware{Extensions: []string{".php"}, AllowFrom: []string{"@office"}}
	})
	danglingList := commitOutOfBand(t, st, "access-lists/office.yaml")
	if _, err := st.Save(ctx, allowList("office"), Author{}); err != nil {
		t.Fatal(err)
	}
	editSettings(t, st, func(s *model.Settings) {
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"idp"}, SSOOnly: true}
	})
	noLogin := commitOutOfBand(t, st, "identity-providers/idp.yaml")
	if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "bad.yaml"), []byte("name: bad\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	commitOutOfBand(t, st)
	if _, _, err := st.Load(ctx); err == nil {
		t.Fatal("fixture: the config must not load")
	}
	if _, err := st.Revert(ctx, noLogin, Author{}); err == nil || !strings.Contains(err.Error(), "adminAuth.providers") {
		t.Fatalf("err = %v, want the revert to a broken admin login refused", err)
	}
	if _, err := st.Revert(ctx, danglingList, Author{}); err != nil {
		t.Fatalf("the way out of a config that does not load: %v", err)
	}
}

// A stored config with a dangling settings reference takes writes, so it can be
// repaired, but a write may not add a second one.
func TestWritesMayNotAddASettingsRefError(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) *Store {
		t.Helper()
		st := newTestStore(t)
		for _, n := range []string{"gone", "office", "lan"} {
			if _, err := st.Save(ctx, allowList(n), Author{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.Save(ctx, sampleCert("wildcard"), Author{}); err != nil {
			t.Fatal(err)
		}
		editSettings(t, st, func(s *model.Settings) {
			s.PathBlock = &model.PathBlockMiddleware{Extensions: []string{".php"}, AllowFrom: []string{"@gone", "@office"}}
			s.IngressDiscovery = model.IngressDiscoverySettings{Enabled: true, AllowedDomainSuffixes: []string{"example.com"},
				Template: model.IngressHostTemplate{
					Upstream:    model.Upstream{Scheme: "http", Host: "192.0.2.40", Port: 80},
					TLS:         model.TLSSettings{CertificateRef: "wildcard"},
					AccessLists: []string{"gone", "lan"},
				}}
		})
		commitOutOfBand(t, st, "access-lists/gone.yaml")
		return st
	}
	refused := []struct {
		name string
		op   func(st *Store) error
		want string
	}{
		{"delete a second pathBlock list", func(st *Store) error {
			_, err := st.Delete(ctx, "AccessList", "office", Author{})
			return err
		}, `pathBlock.allowFrom: references unknown accessList "office"`},
		{"delete a second template list", func(st *Store) error {
			_, err := st.Delete(ctx, "AccessList", "lan", Author{})
			return err
		}, `ingressDiscovery.template.accessLists: references unknown accessList "lan"`},
		{"apply batch deletes a second list", func(st *Store) error {
			_, err := st.ApplyBatch(ctx, []model.Object{sampleHost("app")}, []ObjectRef{{Kind: "AccessList", Name: "lan"}}, "", Author{}, nil)
			return err
		}, `"lan"`},
		{"apply batch fixes one and adds one", func(st *Store) error {
			_, err := st.ApplyBatch(ctx, []model.Object{allowList("gone")}, []ObjectRef{{Kind: "AccessList", Name: "lan"}}, "", Author{}, nil)
			return err
		}, `"lan"`},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			st := setup(t)
			head := headOf(t, st)
			err := tc.op(st)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal containing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), `"gone"`) {
				t.Fatalf("err = %v names the reference that was already broken", err)
			}
			if headOf(t, st) != head {
				t.Fatal("a refused write moved HEAD")
			}
		})
	}
	t.Run("unchanged and smaller sets pass", func(t *testing.T) {
		st := setup(t)
		if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
			t.Fatalf("an unrelated save: %v", err)
		}
		if _, err := st.SaveBatch(ctx, []model.Object{sampleHost("app2")}, "", Author{}); err != nil {
			t.Fatalf("an unrelated batch: %v", err)
		}
		if _, err := st.Delete(ctx, "ProxyHost", "app", Author{}); err != nil {
			t.Fatalf("an unrelated delete: %v", err)
		}
		if _, err := st.Save(ctx, allowList("gone"), Author{}); err != nil {
			t.Fatalf("the repair: %v", err)
		}
		if cfg, _, err := st.Load(ctx); err != nil || len(cfg.ConfigWarnings) != 0 {
			t.Fatalf("after the repair: %v %q", err, cfg.ConfigWarnings)
		}
	})
}

// A write that fails after it touched the tree puts every file back with the
// permissions it had, not with the mode new config files get.
func TestRollbackKeepsFileModes(t *testing.T) {
	ctx := context.Background()
	changed := func(name string) model.ProxyHost {
		h := sampleHost(name)
		h.Domains = []string{name + "-changed.example.com"}
		return h
	}
	for _, mode := range []os.FileMode{0o600, 0o644, 0o400} {
		ops := map[string]func(st *Store) error{
			"save": func(st *Store) error { _, err := st.Save(ctx, changed("app"), Author{}); return err },
			"batch": func(st *Store) error {
				_, err := st.SaveBatch(ctx, []model.Object{changed("app")}, "", Author{})
				return err
			},
			"apply batch": func(st *Store) error {
				_, err := st.ApplyBatch(ctx, []model.Object{changed("app")}, nil, "", Author{}, nil)
				return err
			},
			"delete": func(st *Store) error { _, err := st.Delete(ctx, "ProxyHost", "app", Author{}); return err },
			"settings": func(st *Store) error {
				s := model.DefaultSettings()
				s.AppName = "Other"
				_, err := st.SaveSettings(ctx, s, Author{})
				return err
			},
		}
		for name, op := range ops {
			t.Run(mode.String()+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				git := &failingCommitGit{GitRepo: NewExecGit(dir)}
				st := New(dir, git)
				if err := st.Init(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
					t.Fatal(err)
				}
				files := []string{filepath.Join(dir, "proxy-hosts", "app.yaml"), filepath.Join(dir, settingsFile)}
				before := map[string]string{}
				for _, f := range files {
					if err := os.Chmod(f, mode); err != nil {
						t.Fatal(err)
					}
					b, err := os.ReadFile(f)
					if err != nil {
						t.Fatal(err)
					}
					before[f] = string(b)
				}
				git.fail = true
				if err := op(st); err == nil {
					t.Fatal("the commit must fail")
				}
				for _, f := range files {
					fi, err := os.Stat(f)
					if err != nil {
						t.Fatal(err)
					}
					if fi.Mode().Perm() != mode {
						t.Errorf("%s: mode %v after the rollback, want %v", filepath.Base(f), fi.Mode().Perm(), mode)
					}
					if b, err := os.ReadFile(f); err != nil || string(b) != before[f] {
						t.Errorf("%s: content not restored (%v)", filepath.Base(f), err)
					}
				}
				left, err := filepath.Glob(filepath.Join(dir, "*", ".tmp-*"))
				if err != nil || len(left) != 0 {
					t.Errorf("temporary files left behind: %v %v", left, err)
				}
			})
		}
	}
}

// The live API token files a revert or restore carries over keep their
// permissions, also when the replaced tree had no such file.
func TestPreservedTokenFilesKeepTheirMode(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := headOf(t, st)
	archive, err := st.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(ctx, sampleToken("ci", strings.Repeat("a", 64)), Author{}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(st.Dir(), "api-tokens", "ci.yaml")
	ops := []struct {
		name string
		op   func() error
	}{
		{"revert", func() error { _, err := st.Revert(ctx, base, Author{}); return err }},
		{"restore", func() error { _, err := st.Restore(ctx, archive, Author{}); return err }},
	}
	for _, tc := range ops {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(file, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
			}
		})
	}
}

// An inline error-page template outside the allow-list that was accepted when
// it was written (before the check) never blocks a rollback to a tree that
// holds it. Such a template is not executed: the data plane skips it.
func TestRollbackKeepsStoredErrorPageTemplate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	const loop = "{{range 1000000}}x{{end}}"
	raw := "name: app\ndomains: [app.example.com]\nupstream: {scheme: http, host: 192.0.2.10, port: 80}\nerrorPages:\n  inline:\n    \"503\": \"" + loop + "\"\n"
	if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "app.yaml"), []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	old := commitOutOfBand(t, st)
	archive, err := st.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ops := map[string]func() error{
		"revert":        func() error { _, err := st.Revert(ctx, old, Author{}); return err },
		"object revert": func() error { _, err := st.RevertObject(ctx, "ProxyHost", "app", old, Author{}); return err },
		"restore":       func() error { _, err := st.Restore(ctx, archive, Author{}); return err },
	}
	for name, op := range ops {
		if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
			t.Fatal(err)
		}
		if err := op(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cfg, _, err := st.Load(ctx)
		if err != nil || cfg.ProxyHosts[0].ErrorPages == nil || cfg.ProxyHosts[0].ErrorPages.Inline["503"] != loop {
			t.Fatalf("%s: the stored template did not come back (%v)", name, err)
		}
	}
}

// The same broken reference may read differently after a write: that is not a
// second error.
func TestSameReferenceWithAnotherReasonIsNotNew(t *testing.T) {
	ctx := context.Background()
	t.Run("one of two reasons repaired", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.Save(ctx, sampleCert("wildcard"), Author{}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(ctx, allowList("lan"), Author{}); err != nil {
			t.Fatal(err)
		}
		editSettings(t, st, func(s *model.Settings) {
			s.IngressDiscovery = model.IngressDiscoverySettings{Enabled: true, AllowedDomainSuffixes: []string{"example.com"},
				Template: model.IngressHostTemplate{
					Upstream:        model.Upstream{Scheme: "http", Host: "192.0.2.40", Port: 80},
					TLS:             model.TLSSettings{CertificateRef: "wildcard"},
					AccessLists:     []string{"lan"},
					AccessListsMode: model.AccessListsModeAny,
				}}
		})
		both := allowList("lan")
		both.DefaultAction = model.ActionAllow
		both.Geo = &model.AccessListGeo{CountryDeny: []string{"DE"}}
		b, err := yaml.Marshal(both)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir(), "access-lists", "lan.yaml"), b, 0o640); err != nil {
			t.Fatal(err)
		}
		commitOutOfBand(t, st)
		both.DefaultAction = model.ActionDeny
		if _, err := st.Save(ctx, both, Author{}); err != nil {
			t.Fatalf("removing the first of two reasons: %v", err)
		}
		if _, err := st.Save(ctx, allowList("lan"), Author{}); err != nil {
			t.Fatalf("removing the second: %v", err)
		}
		if cfg, _, err := st.Load(ctx); err != nil || len(cfg.ConfigWarnings) != 0 {
			t.Fatalf("after the repair: %v %q", err, cfg.ConfigWarnings)
		}
	})
	t.Run("only the login policy differs", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.Save(ctx, adminOIDC("idp"), Author{}); err != nil {
			t.Fatal(err)
		}
		editSettings(t, st, func(s *model.Settings) {
			s.AdminAuth = model.AdminAuthSettings{Providers: []string{"idp"}}
		})
		old := commitOutOfBand(t, st, "identity-providers/idp.yaml")
		editSettings(t, st, func(s *model.Settings) { s.AdminAuth.SSOOnly = true })
		if _, err := st.Revert(ctx, old, Author{}); err != nil {
			t.Fatalf("revert between two states with the same lockout: %v", err)
		}
	})
}

// A settings write may repair one of several stored reference errors.
func TestSettingsWriteRepairsInSteps(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, n := range []string{"a", "b"} {
		if _, err := st.Save(ctx, allowList(n), Author{}); err != nil {
			t.Fatal(err)
		}
	}
	editSettings(t, st, func(s *model.Settings) {
		s.PathBlock = &model.PathBlockMiddleware{Extensions: []string{".php"}, AllowFrom: []string{"@a", "@b"}}
	})
	commitOutOfBand(t, st, "access-lists/a.yaml", "access-lists/b.yaml")
	editSettings(t, st, func(s *model.Settings) { s.PathBlock.AllowFrom = []string{"@b"} })
}

// Delete checks the object it is asked for and removes the file of that name:
// when a hand edit swapped two files they are different objects, and the check
// said nothing about the one that would go.
func TestDeleteRefusesAFileHoldingAnotherObject(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, n := range []string{"a", "b"} {
		if _, err := st.Save(ctx, adminOIDC(n), Author{}); err != nil {
			t.Fatal(err)
		}
	}
	editSettings(t, st, func(s *model.Settings) {
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"b"}, SSOOnly: true}
	})
	file := func(n string) string { return filepath.Join(st.Dir(), "identity-providers", n+".yaml") }
	for _, mv := range [][2]string{{file("a"), file("tmp")}, {file("b"), file("a")}, {file("tmp"), file("b")}} {
		if err := os.Rename(mv[0], mv[1]); err != nil {
			t.Fatal(err)
		}
	}
	head := commitOutOfBand(t, st)
	if _, err := st.Delete(ctx, "IdentityProvider", "a", Author{}); !errors.Is(err, ErrFileMismatch) || !strings.Contains(err.Error(), `identity-providers/a.yaml`) {
		t.Fatalf("delete: err = %v, want ErrFileMismatch naming the file", err)
	}
	if sha, err := st.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "IdentityProvider", Name: "a"}}, "", Author{}, nil); err != nil || sha != "" {
		t.Fatalf("batch delete: sha %q err %v, want the delete skipped", sha, err)
	}
	if headOf(t, st) != head {
		t.Fatal("HEAD moved")
	}
	cfg, s, err := st.Load(ctx)
	if err != nil || len(cfg.IdentityProviders) != 2 || s.AdminLoginIssues(cfg).Lockout != nil {
		t.Fatalf("load: %v, providers %d", err, len(cfg.IdentityProviders))
	}
}
