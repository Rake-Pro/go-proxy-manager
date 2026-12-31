package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/api"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/Rake-Pro/go-proxy-manager/internal/store"
)

// PUT /settings replaces the whole object, so a key it does not know is a
// setting the caller believes is stored and is not. It is refused by its full
// path, at any depth, and nothing is written.
func TestPutSettingsRefusesUnknownKeys(t *testing.T) {
	body := func(extra string) string {
		return `{"appName":"Edge","externalBaseURL":"","adminAuth":{"localLoginEnabled":true}` + extra + `}`
	}
	tests := []struct {
		name string
		body string
		want string // "" = accepted
	}{
		{"known keys only", body(``), ""},
		{"key case is folded, as when decoding", `{"AppName":"Edge","adminauth":{"LocalLoginEnabled":true}}`, ""},
		{"map keys are data", body(`,"securityHeaders":{"X-Frame-Options":"DENY","Referrer-Policy":{"value":"no-referrer","scope":"all"}},"ingressDiscovery":{"profiles":{"public":{"robotsNoIndex":true}}}`), ""},
		{"null block", body(`,"proxyProtocol":null,"webhooks":null`), ""},
		{"top level", body(`,"wibble":1`), "wibble: unknown field"},
		{"template auth", body(`,"ingressDiscovery":{"template":{"auth":{"mode":"oidc"}}}`), "ingressDiscovery.template.auth: unknown field"},
		{"inside a profile", body(`,"ingressDiscovery":{"profiles":{"public":{"tls":{"forceSSl2":true}}}}`), "ingressDiscovery.profiles.public.tls.forceSSl2: unknown field"},
		{"inside a list", body(`,"webhooks":[{"name":"a","url":"https://hooks.example.com"},{"name":"b","url":"https://hooks.example.com","method":"PUT"}]`), "webhooks[1].method: unknown field"},
		{"inside a type that decodes itself", body(`,"ingressDiscovery":{"template":{"upstream":{"tls":{"insecureSkipVerify":true}}}}`), "ingressDiscovery.template.upstream.tls.insecureSkipVerify: unknown field"},
		{"inside a scoped header", body(`,"securityHeaders":{"X-Frame-Options":{"value":"DENY","scop":"all"}}`), "securityHeaders.X-Frame-Options.scop: unknown field"},
		{"in the first of two duplicate blocks", body(`,"tls":{"min":"1.3"},"tls":{"minVersion":"1.3"}`), "tls.min: unknown field"},
		{"every unknown key is named", body(`,"wibble":1,"tls":{"min":"1.3"}`), "wibble, tls.min: unknown fields"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, changed := newHandler(t)
			before := do(t, h, "GET", "/settings", "").Body.String()
			w := do(t, h, "PUT", "/settings", tc.body)
			if tc.want == "" {
				if w.Code != http.StatusOK {
					t.Fatalf("want 200, got %d %s", w.Code, w.Body.String())
				}
				return
			}
			var er map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &er); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusBadRequest || er["error"] != tc.want {
				t.Fatalf("got %d %q, want 400 %q", w.Code, er["error"], tc.want)
			}
			if *changed != 0 || do(t, h, "GET", "/settings", "").Body.String() != before {
				t.Fatal("a refused write changed the settings")
			}
		})
	}
}

// fill sets every exported field reachable from v to a non-zero value, so a
// marshalled settings object names every key the struct has today.
func fill(v reflect.Value, depth int) {
	if depth > 12 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				fill(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), depth+1)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		e := reflect.New(v.Type().Elem()).Elem()
		fill(e, depth+1)
		v.SetMapIndex(reflect.ValueOf("key").Convert(v.Type().Key()), e)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	}
}

// Clients read, change and write settings back whole, so no key a marshalled
// Settings can hold may count as unknown. Derived from the struct: a field
// added later is covered without touching this test.
func TestEverySettingsKeyIsKnown(t *testing.T) {
	var s model.Settings
	fill(reflect.ValueOf(&s).Elem(), 0)
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"pinnedCertSHA256"`, `"savedFilters"`, `"defaultDNS"`, `"clientAuth"`, `"scope"`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("fixture: the filled settings lack %s", key)
		}
	}
	if got := model.UnknownJSONKeys(b, &s); len(got) != 0 {
		t.Fatalf("keys gpm itself writes are reported as unknown: %v", got)
	}
}

// A GET /settings reply sent back unchanged is accepted, for an admin and with
// every optional block the store can hold here.
func TestSettingsReadModifyWrite(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir, store.NewExecGit(dir))
	if err := st.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := api.New(api.Deps{Store: st, OnChange: func() error { return nil }})
	if w := do(t, h, "PUT", "/certificates/wild", validCert); w.Code != http.StatusOK {
		t.Fatalf("seed: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "PUT", "/settings", uiSettingsBody); w.Code != http.StatusOK {
		t.Fatalf("the keys the admin UI sends: %d %s", w.Code, w.Body.String())
	}
	got := do(t, h, "GET", "/settings", "").Body.String()
	w := do(t, h, "PUT", "/settings", got)
	if w.Code != http.StatusOK || w.Header().Get("X-Config-Commit") != "" {
		t.Fatalf("GET then PUT: %d commit %q %s", w.Code, w.Header().Get("X-Config-Commit"), w.Body.String())
	}
}

// uiSettingsBody holds every settings key internal/ui/static/app.js builds
// itself (the General, Integrations and Error pages forms and the setup
// wizard; everything else it sends is carried over from GET /settings).
const uiSettingsBody = `{
  "schemaVersion": 1, "appName": "Edge", "externalBaseURL": "https://gpm.example.com",
  "adminAuth": {"localLoginEnabled": true, "ssoOnly": false},
  "trustedProxies": ["192.0.2.0/24"],
  "tls": {"minVersion": "1.3"},
  "maintenance": {"enabled": false, "retryAfterSeconds": 60},
  "adminEdge": {"enabled": true, "accessLists": [], "accessListsMode": "", "middlewares": [], "robotsNoIndex": true,
    "tls": {"forceSSL": true, "hsts": {"enabled": true, "maxAge": 31536000, "includeSubdomains": true}},
    "dns": {"lanDirect": false, "publicCname": false}},
  "analytics": {"enabled": true, "retentionDays": 30, "topClients": "memory", "internalNetworks": ["192.0.2.0/24"]},
  "proxyProtocol": {"enabled": true, "trustedCIDRs": ["192.0.2.0/24"], "timeout": "5s"},
  "securityHeaders": {"X-Frame-Options": "DENY", "Permissions-Policy": {"value": "camera=()", "scope": "generated-only"}},
  "stripResponseHeaders": ["Server"],
  "stripIdentityHeaders": ["X-App-User"],
  "requestLimits": {"maxTargetBytes": 8192},
  "pathBlock": {"extensions": [".php"], "names": [".git"], "globs": ["/*.bak"], "allowFrom": ["192.0.2.0/24"], "denyStatus": 404, "denyWith": "plain"},
  "errorPages": {"dir": "errorpages", "inline": {"502": "<h1>{{.Status}}</h1>"}, "interceptUpstream": [502]},
  "accessListSync": {"enabled": true, "pollInterval": "15m"},
  "webhooks": [{"name": "hook", "url": "https://hooks.example.com/x", "secret": "${ENV:HOOK}", "disabled": true}],
  "notifications": {"targets": [{"name": "ops", "type": "ntfy", "url": "https://ntfy.example.com/x", "secret": "${ENV:NTFY}", "disabled": true, "events": ["cert.expired"]}], "expiringThresholdDays": 21},
  "dnsSync": {"pihole": {"enabled": false, "url": "https://pihole.example.com", "appPassword": "", "apexTarget": "",
      "tls": {"pinnedCertSHA256": ["AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB"]}},
    "cloudflare": {"enabled": false, "dnsProviderRef": "", "zoneName": "", "apexTarget": "", "proxied": true}},
  "ingressDiscovery": {"enabled": true, "annotationPrefix": "", "annotationPrefixMigrate": true, "apiURL": "https://k8s.example.com", "tokenFile": "", "caFile": "",
    "namespace": "", "labelSelector": "", "pollInterval": "60s", "allowedDomainSuffixes": ["example.com"],
    "template": {"upstream": {"scheme": "http", "host": "192.0.2.40", "port": 80}, "tls": {"certificateRef": "wild", "forceSSL": true}, "robotsNoIndex": true,
      "timeouts": {"connectSeconds": 5, "readSeconds": 60}, "middlewares": [], "accessLists": [], "accessListsMode": "", "tags": ["k8s"], "pathBlock": "off",
      "accessLog": {"redactPaths": ["/api/webhook/"]},
      "trustedProxies": [], "allowedDomainSuffixes": ["example.com"], "defaultDNS": {"lanDirect": true, "publicCname": false}},
    "profiles": {"public": {"upstream": {"scheme": "http", "host": "192.0.2.40", "port": 80}, "tls": {"certificateRef": "wild", "forceSSL": true}, "robotsNoIndex": false,
      "middlewares": [], "accessLists": [], "tags": []}},
    "profileSelection": "rules-only", "profileRules": [{"namespace": "web", "matchLabels": {"tier": "edge"}, "profile": "public"}]},
  "dockerDiscovery": {"enabled": true, "host": "https://docker.example.com:2376", "tlsCert": "/run/secrets/c.pem", "tlsKey": "/run/secrets/k.pem", "tlsCA": "/run/secrets/ca.pem",
    "publishedHost": "192.0.2.50", "pollInterval": "60s", "allowedDomainSuffixes": ["example.com"], "usePublishedPorts": true, "includeStopped": true, "allowLinkLocal": true,
    "template": {"tls": {"certificateRef": "wild", "forceSSL": true}, "robotsNoIndex": false, "middlewares": [], "accessLists": [], "tags": []}},
  "savedFilters": [{"name": "Outside", "list": "logs", "query": "-status:2xx"}]
}`

// The identity provider an SSO-only admin login depends on cannot be deleted
// (409, like any object still referenced) or given a type that renders no
// sign-in button (400).
func TestAdminLoginProviderIsProtected(t *testing.T) {
	h, _ := newHandler(t)
	oidc := `{"type":"oidc","oidc":{"issuerURL":"https://idp.example.com","clientID":"gpm"},"roleMapping":{"adminGroups":["admins"]}}`
	if w := do(t, h, "PUT", "/identity-providers/idp", oidc); w.Code != http.StatusOK {
		t.Fatalf("seed: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "PUT", "/settings", `{"externalBaseURL":"https://gpm.example.com","adminAuth":{"providers":["idp"],"ssoOnly":true}}`); w.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "DELETE", "/identity-providers/idp", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "adminAuth.providers") {
		t.Fatalf("delete: %d %s, want 409 naming adminAuth.providers", w.Code, w.Body.String())
	}
	retyped := `{"type":"forward-auth","forwardAuth":{"trustedProxies":["192.0.2.0/24"],"userHeader":"X-User"}}`
	for _, q := range []string{"", "?dryRun=1"} {
		if w := do(t, h, "PUT", "/identity-providers/idp"+q, retyped); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "adminAuth.providers") {
			t.Fatalf("retype%s: %d %s, want 400 naming adminAuth.providers", q, w.Code, w.Body.String())
		}
	}
}
