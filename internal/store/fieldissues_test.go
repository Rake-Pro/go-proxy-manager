package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

const markup = "<img src=x>"

func acmeCert(name, email string) model.Certificate {
	return model.Certificate{ObjectMeta: model.ObjectMeta{Name: name}, Type: model.CertTypeACME, Domains: []string{name + ".example.com"},
		ACME: &model.ACMESpec{Email: email, Challenge: model.ChallengeHTTP01}}
}

// A backend host that is not a hostname or IP address, and an ACME contact
// that is not a bare address, are refused by every write that adds them.
func TestWritesRefuseNewFieldIssues(t *testing.T) {
	ctx := context.Background()
	host := sampleHost("app")
	host.Upstream.Host = markup
	objs := []struct {
		obj  model.Object
		want string
	}{
		{host, `proxy host "app": upstream.host: "<img src=x>" must be`},
		{model.UpstreamGroup{ObjectMeta: model.ObjectMeta{Name: "pool"}, Upstreams: []model.GroupUpstream{{Upstream: host.Upstream}}}, `upstream group "pool": upstreams[0].host`},
		{model.StreamHost{ObjectMeta: model.ObjectMeta{Name: "db"}, ListenPort: 5432, Protocol: "tcp", Target: model.StreamTarget{Host: markup, Port: 5432}}, `stream host "db": target.host`},
		{model.RedirectHost{ObjectMeta: model.ObjectMeta{Name: "old"}, Domains: []string{"old.example.com"}, TargetDomain: markup}, `redirect host "old": targetDomain`},
		{acmeCert("web", "Admin <admin@example.com>"), `certificate "web": acme.email`},
	}
	for _, tc := range objs {
		t.Run(tc.obj.Kind(), func(t *testing.T) {
			st := newTestStore(t)
			ops := map[string]func() error{
				"save":    func() error { _, err := st.Save(ctx, tc.obj, Author{}); return err },
				"dry run": func() error { _, _, _, err := st.DryRun(ctx, tc.obj); return err },
				"batch":   func() error { _, err := st.SaveBatch(ctx, []model.Object{tc.obj}, "", Author{}); return err },
				"apply":   func() error { _, err := st.ApplyBatch(ctx, []model.Object{tc.obj}, nil, "", Author{}, nil); return err },
			}
			for name, op := range ops {
				if err := op(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: err = %v, want %q", name, err, tc.want)
				}
			}
		})
	}
}

// A stored offender loads with a warning, its object stays editable, and a
// revert, scoped revert and restore of a tree holding it pass.
func TestStoredFieldIssueLoadsAndRollsBack(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	odd := sampleHost("odd")
	odd.Upstream.Host = markup
	b, err := yaml.Marshal(odd)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "odd.yaml"), b, 0o640); err != nil {
		t.Fatal(err)
	}
	old := commitOutOfBand(t, st)
	archive, err := st.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("must still load: %v", err)
	}
	if got := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(got, `proxy host "odd": upstream.host: "<img src=x>" must be`) {
		t.Fatalf("warnings = %q", got)
	}
	odd.Upstream.Port = 9090
	if _, err := st.Save(ctx, odd, Author{}); err != nil {
		t.Fatalf("an unrelated edit of the host: %v", err)
	}
	odd.Upstream.Host = "<b>"
	if _, err := st.Save(ctx, odd, Author{}); err == nil {
		t.Fatal("a different invalid host must be refused")
	}
	for name, op := range map[string]func() error{
		"revert":        func() error { _, err := st.Revert(ctx, old, Author{}); return err },
		"object revert": func() error { _, err := st.RevertObject(ctx, "ProxyHost", "odd", old, Author{}); return err },
		"restore":       func() error { _, err := st.Restore(ctx, archive, Author{}); return err },
	} {
		if _, err := st.Save(ctx, sampleHost("odd"), Author{}); err != nil {
			t.Fatalf("the fix: %v", err)
		}
		if err := op(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A non-ASCII backend name worked for a proxy host (net/http dials its xn--
// form), so a stored one keeps loading and its host stays editable; a new one
// is refused with the form to write.
func TestStoredNonASCIIHostStaysEditable(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	const name = "b\u00fccher.example.com"
	h := sampleHost("books")
	h.Upstream.Host = name
	b, err := yaml.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "books.yaml"), b, 0o640); err != nil {
		t.Fatal(err)
	}
	commitOutOfBand(t, st)
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("must still load: %v", err)
	}
	if got := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(got, `upstream.host: "`+name+`" must be`) || !strings.Contains(got, `"xn--" form`) {
		t.Fatalf("warnings = %q", got)
	}
	h.DisplayName, h.Upstream.Port = "Books", 9090
	if _, err := st.Save(ctx, h, Author{}); err != nil {
		t.Fatalf("an edit of other fields: %v", err)
	}
	cfg, _, err = st.Load(ctx)
	if err != nil || len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].Upstream.Host != name || cfg.ProxyHosts[0].DisplayName != "Books" {
		t.Fatalf("after the edit: %+v, %v", cfg.ProxyHosts, err)
	}
	other := sampleHost("other")
	other.Upstream.Host = name
	if _, err := st.Save(ctx, other, Author{}); err == nil || !strings.Contains(err.Error(), `"xn--" form`) {
		t.Fatalf("a new write of the name: err = %v, want a refusal naming the xn-- form", err)
	}
	h.Upstream.Host = "xn--bcher-kva.example.com"
	if _, err := st.Save(ctx, h, Author{}); err != nil {
		t.Fatalf("the xn-- form: %v", err)
	}
}

// The settings side: a new offender is refused, a stored one is a warning that
// blocks neither an unrelated settings write nor the hosts discovery derives
// from the template holding it.
func TestSettingsFieldIssues(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if _, err := st.Save(ctx, sampleCert("wildcard"), Author{}); err != nil {
		t.Fatal(err)
	}
	s := model.DefaultSettings()
	s.IngressDiscovery = model.IngressDiscoverySettings{Enabled: true, AllowedDomainSuffixes: []string{"example.com"},
		Template: model.IngressHostTemplate{Upstream: model.Upstream{Scheme: "http", Host: markup, Port: 80}, TLS: model.TLSSettings{CertificateRef: "wildcard"}}}
	if _, err := st.SaveSettings(ctx, s, Author{}); err == nil || !strings.Contains(err.Error(), "ingressDiscovery.template.upstream.host") {
		t.Fatalf("err = %v, want the new template host refused", err)
	}
	b, err := yaml.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), settingsFile), b, 0o640); err != nil {
		t.Fatal(err)
	}
	commitOutOfBand(t, st)
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("must still load: %v", err)
	}
	if got := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(got, "settings: ingressDiscovery.template.upstream.host") {
		t.Fatalf("warnings = %q", got)
	}
	editSettings(t, st, func(s *model.Settings) { s.AppName = "Edge" })
	derived := sampleHost("derived")
	derived.Upstream = s.IngressDiscovery.Template.Upstream
	if _, err := st.ApplyBatch(ctx, []model.Object{derived}, nil, "", Author{}, nil); err != nil {
		t.Fatalf("a host derived from the stored template: %v", err)
	}
	other := sampleHost("other")
	other.Upstream.Host = markup
	if _, err := st.Save(ctx, other, Author{}); err == nil {
		t.Fatal("a hand-written host must not borrow the template's stored value")
	}
}
