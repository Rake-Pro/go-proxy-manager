package api_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Rake-Pro/go-proxy-manager/internal/api"
	"github.com/Rake-Pro/go-proxy-manager/internal/docker"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/Rake-Pro/go-proxy-manager/internal/store"
	"github.com/Rake-Pro/go-proxy-manager/internal/webhook"
)

// viewerHandler builds the API with a scope gate that grants everything except
// the admin scope - the read-only `user` role, which holds "*:read" and
// therefore "settings:read".
func viewerHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir, store.NewExecGit(dir))
	if err := st.Init(context.Background()); err != nil {
		t.Fatalf("store init: %v", err)
	}
	return api.New(api.Deps{
		Store: st,
		Runtime: api.RuntimeConfig{
			ConfigDir:       "/data/config",
			CertDir:         "/data/certs",
			SessionDB:       "/data/sessions.db",
			SecretFileRoots: []string{"/run/secrets"},
		},
		RequireScope: func(_ *http.Request, required string) error {
			if required == model.ScopeAdmin {
				return errors.New("the \"user\" role is read-only")
			}
			return nil
		},
		WebhookStatus: func() any {
			return []webhook.Delivery{{Name: "ci", URL: "https://discord.example.com/api/webhooks/123/s3cr3t-token"}}
		},
		NotificationStatus: func() any {
			return []webhook.Delivery{{Name: "phone", URL: "https://ntfy.example.com/my-private-topic"}}
		},
	})
}

// TestViewerDoesNotSeeDeploymentPaths: GET /runtime rides "settings:read", which
// the read-only viewer role holds. The filesystem layout is admin data, so it is
// omitted for a caller without the admin scope.
func TestViewerDoesNotSeeDeploymentPaths(t *testing.T) {
	h := viewerHandler(t)
	body := do(t, h, "GET", "/runtime", "").Body.String()
	for _, want := range []string{"/data/config", "/data/certs", "/data/sessions.db", "/run/secrets"} {
		if strings.Contains(body, want) {
			t.Fatalf("GET /runtime disclosed %q to a non-admin caller: %s", want, body)
		}
	}
	if !strings.Contains(body, `"secretFileRoots": []`) {
		t.Fatalf("secretFileRoots must stay an empty list rather than vanish: %s", body)
	}
}

// TestViewerDoesNotSeeWebhookURLs: for a Discord, Slack or ntfy receiver the URL
// path IS the credential, so the status routes keep scheme and host and redact
// the rest for a caller without the admin scope.
func TestViewerDoesNotSeeWebhookURLs(t *testing.T) {
	h := viewerHandler(t)
	tests := []struct {
		route  string
		secret string
		host   string
	}{
		{"/webhooks/status", "s3cr3t-token", "discord.example.com"},
		{"/notifications/status", "my-private-topic", "ntfy.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.route, func(t *testing.T) {
			body := do(t, h, "GET", tc.route, "").Body.String()
			if strings.Contains(body, tc.secret) {
				t.Fatalf("%s disclosed the target URL credential: %s", tc.route, body)
			}
			if !strings.Contains(body, tc.host) {
				t.Fatalf("%s should still name the target host: %s", tc.route, body)
			}
		})
	}
}

// A password with an unescaped "/" ends the authority early, so a plain parse
// takes a part of it for the host. No reader below admin may see any of it, on
// any route that shows a configured URL.
func TestViewerSeesNoPartOfAURLPassword(t *testing.T) {
	const good = "ops.example.com"
	urls := map[string]bool{ // value: its host can be shown
		"https://bot:s3cr3tA/s3cr3tB@" + good + "/hook":                false,
		"https://bot:12345/s3cr3tB@" + good + "/hook":                  false,
		"https://s3cr3tA/s3cr3tB@" + good + "/hook":                    false,
		"https://bot:s3cr3tA@s3cr3tB@" + good + "/hook":                true, // the last "@" ends the login
		"https://bot:s3cr3tA/s3cr3tB%40" + good + "/hook":              false,
		"https://bot:s3cr3tA%40s3cr3tB@" + good + "/hook":              true,
		"https://bot:s3cr3tA/x@y%40s3cr3tB@" + good + "/s3cr3tC":       false,
		"https://bot:s3cr3tA%2Fs3cr3tB@" + good + "/s3cr3tC?q=s3cr3tD": true,
	}
	for raw, shown := range urls {
		t.Run(raw, func(t *testing.T) {
			deliveries := func() any { return []webhook.Delivery{{Name: "t", URL: raw}} }
			dir := t.TempDir()
			st := store.New(dir, store.NewExecGit(dir))
			if err := st.Init(context.Background()); err != nil {
				t.Fatal(err)
			}
			// Written past the API: some of these forms are refused there, and a
			// stored one is what a reader can meet.
			s := model.DefaultSettings()
			s.Webhooks = []model.WebhookConfig{{Name: "t", URL: raw}}
			s.Notifications.Targets = []model.NotificationTarget{{Name: "t", Type: model.NotificationTypeNtfy, URL: raw}}
			s.DNSSync.Pihole.URL = raw
			s.IngressDiscovery.APIURL = raw
			s.DockerDiscovery.Host = raw
			b, err := yaml.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "settings.yaml"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			h := api.New(api.Deps{Store: st, WebhookStatus: deliveries, NotificationStatus: deliveries,
				DockerDiscoveryStatus: func() any { return docker.Status{Endpoint: raw} },
				RequireScope: func(_ *http.Request, required string) error {
					if required == model.ScopeAdmin {
						return errors.New("admin only")
					}
					return nil
				}})
			for _, route := range []string{"/webhooks/status", "/notifications/status", "/settings", "/docker-discovery/status"} {
				w := do(t, h, "GET", route, "")
				body := w.Body.String()
				// Settings holding a value that is no URL at all do not load; the
				// error must not repeat it either.
				refused := route == "/settings" && w.Code == http.StatusInternalServerError
				if w.Code != http.StatusOK && !refused {
					t.Fatalf("%s: %d %s", route, w.Code, body)
				}
				for _, part := range []string{"s3cr3t", "12345", "bot"} {
					if strings.Contains(body, part) {
						t.Errorf("%s shows %q: %s", route, part, body)
					}
				}
				if refused {
					continue
				}
				want := `"https://` + good + `/(redacted)"`
				if route == "/docker-discovery/status" {
					want = `"https://(redacted)@` + good + `/(redacted)"` // names the host, says there was a login
				}
				if got := strings.Contains(body, want); got != shown {
					t.Errorf("%s: host shown = %v, want %v: %s", route, got, shown, body)
				}
			}
		})
	}
}

// Service URLs without a login stay readable for a viewer.
func TestViewerStillSeesPlainServiceURLs(t *testing.T) {
	st := sharedStore(t)
	admin := scopedHandlerOn(t, st, model.ScopeAdmin)
	body := `{"externalBaseURL":"https://gpm.example.com","adminAuth":{"localLoginEnabled":true},"dnsSync":{"pihole":{"url":"http://pihole.example.com:8080"}},` +
		`"ingressDiscovery":{"apiURL":"https://k8s.example.com:6443/base"},"dockerDiscovery":{"host":"tcp://socket-proxy:2375"}}`
	if w := do(t, admin, "PUT", "/settings", body); w.Code != http.StatusOK {
		t.Fatalf("seed: %d %s", w.Code, w.Body.String())
	}
	got := do(t, scopedHandlerOn(t, st, "settings:read"), "GET", "/settings", "").Body.String()
	for _, want := range []string{"https://gpm.example.com", "http://pihole.example.com:8080", "https://k8s.example.com:6443/base", "tcp://socket-proxy:2375"} {
		if !strings.Contains(got, `"`+want+`"`) {
			t.Errorf("%s is hidden: %s", want, got)
		}
	}
}

func TestDockerStatusKeepsAPlainEndpoint(t *testing.T) {
	for _, endpoint := range []string{"/var/run/docker.sock", "tcp://socket-proxy:2375", "https://docker.example.com:2376"} {
		h := api.New(api.Deps{Store: sharedStore(t), DockerDiscoveryStatus: func() any { return docker.Status{Endpoint: endpoint} }})
		if body := do(t, h, "GET", "/docker-discovery/status", "").Body.String(); !strings.Contains(body, `"`+endpoint+`"`) {
			t.Errorf("%s is hidden: %s", endpoint, body)
		}
	}
}
