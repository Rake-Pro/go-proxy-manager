package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// An acme-dns baseURL with user info is refused by a save, a batch and a dry
// run without echoing the credentials; one already in the config repo loads
// with a warning and does not block an edit that leaves it alone.
func TestACMEDNSUserInfoRefusedOnWriteOnly(t *testing.T) {
	ctx := context.Background()
	provider := func(sub string) model.DNSProvider {
		return model.DNSProvider{ObjectMeta: model.ObjectMeta{Name: "dns"}, Provider: model.DNSProviderACMEDNS, Config: map[string]model.Secret{
			"baseURL": "https://basicusr:pa55@acme-dns.example.com", "username": "${ENV:U}", "password": "${ENV:P}", "subdomain": model.Secret(sub)}}
	}
	st := newTestStore(t)
	for name, write := range map[string]func() error{
		"save":    func() error { _, err := st.Save(ctx, provider("s"), Author{}); return err },
		"batch":   func() error { _, err := st.SaveBatch(ctx, []model.Object{provider("s")}, "", Author{}); return err },
		"dry run": func() error { _, _, _, err := st.DryRun(ctx, provider("s")); return err },
	} {
		err := write()
		if err == nil || !strings.Contains(err.Error(), `dns provider "dns": config.baseURL: must not contain user info`) {
			t.Fatalf("%s = %v, want the user info refused", name, err)
		}
		if strings.Contains(err.Error(), "pa55") || strings.Contains(err.Error(), "basicusr") {
			t.Fatalf("%s echoes the credentials: %v", name, err)
		}
	}

	dir := filepath.Join(st.Dir(), "dns-providers")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	y := "name: dns\nprovider: acme-dns\nconfig:\n  baseURL: https://basicusr:pa55@acme-dns.example.com\n  username: ${ENV:U}\n  password: ${ENV:P}\n  subdomain: s\n"
	if err := os.WriteFile(filepath.Join(dir, "dns.yaml"), []byte(y), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("a stored config with user info must load: %v", err)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	if !strings.Contains(warnings, "must not contain user info") || strings.Contains(warnings, "pa55") {
		t.Fatalf("warnings = %q, want the user info reported without its value", warnings)
	}
	if _, err := st.Save(ctx, provider("other"), Author{}); err != nil {
		t.Fatalf("an edit that keeps the stored baseURL: %v", err)
	}
}
