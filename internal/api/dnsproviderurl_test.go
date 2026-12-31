package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/api"
	"github.com/Rake-Pro/go-proxy-manager/internal/store"
)

// User info in an acme-dns baseURL is refused by a PUT, a dry run and _parse,
// and the refusal does not repeat it.
func TestACMEDNSUserInfoRefusedByTheAPI(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir, store.NewExecGit(dir))
	if err := st.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	admin := api.New(api.Deps{Store: st, OnChange: func() error { return nil }})
	const (
		body = `{"name":"adns","provider":"acme-dns","config":{"baseURL":"https://basicusr:pa55@acme-dns.example.com","subdomain":"s","username":"${ENV:U}","password":"${ENV:P}"}}`
		want = "config.baseURL: must not contain user info"
	)
	for _, path := range []string{"/dns-providers/adns", "/dns-providers/adns?dryRun=true"} {
		w := do(t, admin, "PUT", path, body)
		if out := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(out, want) || strings.Contains(out, "pa55") {
			t.Errorf("PUT %s = %d %s, want 400 without the credentials", path, w.Code, out)
		}
	}
	out := httpDoYAML(t, admin, "/dns-providers/_parse", "name: adns\nprovider: acme-dns\nconfig:\n  baseURL: https://basicusr:pa55@acme-dns.example.com\n  subdomain: s\n  username: ${ENV:U}\n  password: ${ENV:P}\n")
	if !strings.Contains(out, `"valid": false`) || !strings.Contains(out, want) {
		t.Errorf("_parse = %s, want invalid", out)
	}
}
