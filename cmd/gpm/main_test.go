package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/auth"
	"github.com/Rake-Pro/go-proxy-manager/internal/clientip"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/Rake-Pro/go-proxy-manager/internal/session"
	"github.com/Rake-Pro/go-proxy-manager/internal/store"
)

// A request that never went through RequireRole carries no principal. api.Deps
// treats a nil RequireScope as "allow" (the unwired/test case), so the daemon's
// implementation is the only thing between such a request and every route: it
// has to fail CLOSED.
func TestRequireScopeDeniesWithoutPrincipal(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/proxy-hosts", nil)
	for _, required := range []string{"proxy-hosts:read", "*:read", model.ScopeAdmin} {
		if err := requireScope(r, required); err == nil {
			t.Fatalf("requireScope(%q) with no principal must deny", required)
		}
	}
}

// With a real principal attached by the real middleware, the gate behaves as
// documented: sessions are unconstrained, tokens are held to their scopes.
func TestRequireScopeWithPrincipal(t *testing.T) {
	sessStore, err := session.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessStore.Close() })

	secret, hash, err := auth.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticator(auth.Options{Store: sessStore})
	authn.SetTokenSource(func() []model.APIToken {
		return []model.APIToken{{
			ObjectMeta: model.ObjectMeta{Name: "ci"},
			TokenHash:  hash,
			Scopes:     []string{"proxy-hosts:write"},
		}}
	})

	tests := []struct {
		name     string
		required string
		wantErr  bool
	}{
		{"granted scope passes", "proxy-hosts:read", false},
		{"write implies read", "proxy-hosts:write", false},
		{"other resource is refused", "certificates:read", true},
		{"admin endpoints are refused", model.ScopeAdmin, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			var reached bool
			h := authn.RequireRole(auth.RoleAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				got = requireScope(r, tc.required)
			}))
			r := httptest.NewRequest("GET", "/api/proxy-hosts", nil)
			r.Header.Set("Authorization", "Bearer "+secret)
			h.ServeHTTP(httptest.NewRecorder(), r)
			if !reached {
				t.Fatal("the token did not authenticate")
			}
			if (got != nil) != tc.wantErr {
				t.Fatalf("requireScope(%q) = %v, wantErr %v", tc.required, got, tc.wantErr)
			}
		})
	}
}

// A reconcile can be driven by an HTTP request, and the client hanging up cancels
// that request's context. SaveDNSLedger writes the ledger file and THEN commits
// it, so a cancellation reaching git leaves the file on disk and out of history,
// to be swept into whatever unrelated commit lands next. The adapter therefore
// detaches the write from the caller's context.
func TestDNSLedgerSaveCommitsDespiteACancelledContext(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir, store.NewExecGit(dir))
	if err := st.Init(context.Background()); err != nil {
		t.Fatalf("init: %v", err)
	}
	head, err := st.Head(context.Background())
	if err != nil {
		t.Fatalf("head: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the caller has already gone away
	adapter := dnsLedgerStore{st: st}
	if err := adapter.Save(ctx, model.DNSLedger{
		Pihole: []model.DNSLedgerEntry{{Domain: "app.example.com", Target: "edge.example.com"}},
	}, ""); err != nil {
		t.Fatalf("save with a cancelled context: %v", err)
	}

	after, err := st.Head(context.Background())
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	if after == head {
		t.Fatal("REGRESSION: the ledger was written but never committed, leaving it to be swept into an unrelated commit")
	}
	if _, err := os.Stat(filepath.Join(dir, "dns-ledger.yaml")); err != nil {
		t.Fatalf("ledger file: %v", err)
	}
}

// A set but unreadable <KEY>_FILE is an error, never an empty value, and an
// unreadable TOTP secret refuses local login rather than dropping to the
// password alone.
func TestUnreadableSecretFileFailsClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")

	t.Run("totp secret file", func(t *testing.T) {
		t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH", "$2a$10$example")
		t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE", "")
		t.Setenv("GPM_LOCAL_ADMIN_TOTP_SECRET_FILE", missing)
		if _, err := secretFromEnv("GPM_LOCAL_ADMIN_TOTP_SECRET"); err == nil {
			t.Fatal("an unreadable _FILE must be reported as an error")
		}
		hash, totp := localAdminSecrets()
		if hash != "" || totp != "" {
			t.Fatalf("localAdminSecrets() = (%q, %q), want both empty so local login is refused", hash, totp)
		}
		st, err := session.Open(filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		authn := auth.NewAuthenticator(auth.Options{Store: st, LocalUser: "admin", LocalHash: hash, LocalTOTPSecret: totp})
		authn.Configure(model.Config{}, model.Settings{AdminAuth: model.AdminAuthSettings{LocalLoginEnabled: true}})
		if _, _, err := authn.LocalLogin(context.Background(), "admin", "pw"); err == nil {
			t.Fatal("local login must be refused while the TOTP secret file is unreadable")
		}
	})

	t.Run("password hash file", func(t *testing.T) {
		t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE", missing)
		t.Setenv("GPM_LOCAL_ADMIN_TOTP_SECRET_FILE", "")
		t.Setenv("GPM_LOCAL_ADMIN_TOTP_SECRET", "")
		if hash, _ := localAdminSecrets(); hash != "" {
			t.Fatalf("hash = %q, want empty", hash)
		}
	})
}

// A named secret file that holds only whitespace is an error like an unreadable
// one, so an empty TOTP file refuses local login instead of dropping the second
// factor.
func TestEmptySecretFileFailsClosed(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH", "$2a$10$example")
	t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE", "")
	t.Setenv("GPM_LOCAL_ADMIN_TOTP_SECRET_FILE", empty)
	if _, err := secretFromEnv("GPM_LOCAL_ADMIN_TOTP_SECRET"); err == nil {
		t.Fatal("an empty _FILE must be reported as an error")
	}
	if hash, totp := localAdminSecrets(); hash != "" || totp != "" {
		t.Fatalf("localAdminSecrets() = (%q, %q), want both empty so local login is refused", hash, totp)
	}

	t.Setenv("GPM_LOCAL_ADMIN_TOTP_SECRET_FILE", "")
	t.Setenv("GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE", empty)
	if hash, _ := localAdminSecrets(); hash != "" {
		t.Fatalf("an empty hash file must leave no usable hash, got %q", hash)
	}
}

// The startup warning fires only for an enabled admin edge whose loopback hop
// is not a trusted proxy.
func TestAdminEdgeHopUntrusted(t *testing.T) {
	t.Cleanup(func() { clientip.SetTrusted(nil) })
	on := model.Settings{AdminEdge: model.AdminEdgeSettings{Enabled: true}}

	clientip.SetTrusted(nil)
	if !adminEdgeHopUntrusted(on, ":8081") {
		t.Fatal("enabled edge with no trusted proxies must be reported")
	}
	if adminEdgeHopUntrusted(model.Settings{}, ":8081") {
		t.Fatal("a disabled edge must not be reported")
	}
	clientip.SetTrusted([]string{"127.0.0.1/32", "::1/128"})
	if adminEdgeHopUntrusted(on, ":8081") {
		t.Fatal("a trusted loopback hop must not be reported")
	}
}

// GPM_SSO_SIGNING_KEY_FILE follows the other _FILE secrets: a named file that
// cannot be read or holds only whitespace is a startup error, never a silent
// fall back to a generated key; a readable file wins over the plain variable;
// and with neither set an empty key is handed over, which leaves the data
// plane's own resolution in charge.
func TestSSOSigningKeyFileFailsStartup(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	good := filepath.Join(dir, "key")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, []byte("k3y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, plain string
		wantErr     bool
		want        string
	}{
		{"", "", false, ""},
		{"", "pl4in", false, "pl4in"},
		{filepath.Join(dir, "missing"), "pl4in", true, ""},
		{empty, "pl4in", true, ""},
		{good, "", false, "k3y"},
		{good, "pl4in", false, "k3y"},
	} {
		t.Setenv("GPM_SSO_SIGNING_KEY_FILE", tc.file)
		t.Setenv("GPM_SSO_SIGNING_KEY", tc.plain)
		got, called := "", false
		err := applySSOSigningKey(func(k string) { got, called = k, true })
		if (err != nil) != tc.wantErr {
			t.Fatalf("file=%q plain=%q: err = %v, wantErr %v", tc.file, tc.plain, err, tc.wantErr)
		}
		if err != nil {
			if !strings.Contains(err.Error(), "GPM_SSO_SIGNING_KEY_FILE") {
				t.Fatalf("error %q does not name GPM_SSO_SIGNING_KEY_FILE", err)
			}
			if called {
				t.Fatalf("file=%q: a key was handed over despite the error", tc.file)
			}
			continue
		}
		if !called || got != tc.want {
			t.Fatalf("file=%q plain=%q: handed over %q (called %v), want %q", tc.file, tc.plain, got, called, tc.want)
		}
	}
}

// main stops at startup, with the SSO key message, when the key file is
// unreadable. The child runs main itself; -ha-role is invalid so that a main
// which did not check the key fails at the next fatal check instead of
// starting listeners.
func TestMainRefusesUnreadableSSOKeyFile(t *testing.T) {
	if os.Getenv("GPM_TEST_RUN_MAIN") == "1" {
		os.Args = []string{"gpm", "-ha-role", "not-a-role"}
		main()
		return
	}
	for _, tc := range []struct {
		file, want string
	}{
		{filepath.Join(t.TempDir(), "missing"), "SSO signing key file is unreadable or empty"},
		{"", "invalid HA role"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainRefusesUnreadableSSOKeyFile$")
		// Only the GPM_ variables this test sets: the caller's own (a log
		// level, a TOTP secret, a _FILE naming a FIFO) must not decide it.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "GPM_") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "GPM_TEST_RUN_MAIN=1", "GPM_SSO_SIGNING_KEY_FILE="+tc.file)
		out, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("file=%q: main did not exit with an error (err %v):\n%s", tc.file, err, out)
		}
		if !strings.Contains(string(out), tc.want) {
			t.Fatalf("file=%q: output lacks %q:\n%s", tc.file, tc.want, out)
		}
		if tc.file != "" && strings.Contains(string(out), "invalid HA role") {
			t.Fatalf("main went past the SSO key check:\n%s", out)
		}
	}
}

// -max-header-bytes / GPM_MAX_HEADER_BYTES: a value outside 4096-1048576 stops
// startup with a message naming both, the flag wins over the env var, and an
// accepted value lets main run on. The child runs main itself with an invalid
// -ha-role, so an accepted value fails at that next fatal check instead of
// starting listeners.
func TestMainMaxHeaderBytesBounds(t *testing.T) {
	if os.Getenv("GPM_TEST_RUN_MAIN") == "1" {
		os.Args = append([]string{"gpm", "-ha-role", "not-a-role"}, strings.Fields(os.Getenv("GPM_TEST_ARGS"))...)
		main()
		return
	}
	const refused = "invalid -max-header-bytes / GPM_MAX_HEADER_BYTES"
	for _, tc := range []struct {
		env, args string
		ok        bool
	}{
		{"", "", true},
		{"4096", "", true},
		{"1048576", "", true},
		{"4095", "", false},
		{"1048577", "", false},
		{"", "-max-header-bytes 4095", false},
		{"", "-max-header-bytes 2000000", false},
		{"", "-max-header-bytes 8192", true},
		{"100", "-max-header-bytes 65536", true}, // the flag wins
		{"65536", "-max-header-bytes 100", false},
		{"lots", "", true}, // not a number: ignored, the default applies
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainMaxHeaderBytesBounds$")
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "GPM_") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "GPM_TEST_RUN_MAIN=1", "GPM_TEST_ARGS="+tc.args)
		if tc.env != "" {
			cmd.Env = append(cmd.Env, "GPM_MAX_HEADER_BYTES="+tc.env)
		}
		out, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("env=%q args=%q: main did not exit with an error (err %v):\n%s", tc.env, tc.args, err, out)
		}
		gotRefused := strings.Contains(string(out), refused)
		if gotRefused == tc.ok {
			t.Fatalf("env=%q args=%q: refused=%v, want %v:\n%s", tc.env, tc.args, gotRefused, !tc.ok, out)
		}
		if tc.ok && !strings.Contains(string(out), "invalid HA role") {
			t.Fatalf("env=%q args=%q: main stopped before the HA role check:\n%s", tc.env, tc.args, out)
		}
	}
}

// settings.requestLimits and settings.stripIdentityHeaders reach the data plane
// both at startup and through a settings write on the running process. The
// child runs main itself on a prepared config directory; the test talks to its
// listeners.
func TestMainAppliesRequestSettings(t *testing.T) {
	if os.Getenv("GPM_TEST_RUN_MAIN") == "1" {
		os.Args = append([]string{"gpm"}, strings.Fields(os.Getenv("GPM_TEST_ARGS"))...)
		main()
		return
	}
	got := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header.Clone() }))
	defer up.Close()
	upHost, upPort, err := net.SplitHostPort(up.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(upPort)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	conf := filepath.Join(dir, "config")
	if err := os.Mkdir(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st := store.New(conf, store.NewExecGit(conf))
	if err := st.Init(ctx); err != nil {
		t.Fatal(err)
	}
	secret, hash, err := auth.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	who := store.Author{Name: "test", Email: "test@example.com"}
	for _, obj := range []model.Object{
		model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"},
			Upstream: model.Upstream{Scheme: "http", Host: upHost, Port: port}},
		model.APIToken{ObjectMeta: model.ObjectMeta{Name: "admin"}, TokenHash: hash, Scopes: []string{model.ScopeAdmin}},
	} {
		if _, err := st.Save(ctx, obj, who); err != nil {
			t.Fatal(err)
		}
	}
	settings := model.DefaultSettings()
	settings.RequestLimits = &model.RequestLimitsSettings{MaxTargetBytes: 4096}
	settings.StripIdentityHeaders = []string{"X-App-User"}
	if _, err := st.SaveSettings(ctx, settings, who); err != nil {
		t.Fatal(err)
	}

	var lns [3]net.Listener
	var addrs [3]string
	for i := range addrs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		lns[i], addrs[i] = ln, ln.Addr().String()
	}
	for _, ln := range lns { // held together until now, so the three differ
		_ = ln.Close()
	}
	admin, plain, secure := addrs[0], addrs[1], addrs[2]
	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, os.Args[0], "-test.run=^TestMainAppliesRequestSettings$")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GPM_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GPM_TEST_RUN_MAIN=1", "GPM_TEST_ARGS="+strings.Join([]string{
		"-config-dir", conf, "-cert-dir", filepath.Join(dir, "certs"),
		"-session-db", filepath.Join(dir, "session.db"), "-analytics-db", filepath.Join(dir, "analytics.db"),
		"-admin-addr", admin, "-http-addr", plain, "-https-addr", secure,
	}, " "))
	logFile, err := os.Create(filepath.Join(dir, "out.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			out, _ := os.ReadFile(logFile.Name())
			t.Logf("gpm output:\n%s", out)
		}
	}()

	client := &http.Client{Timeout: 10 * time.Second}
	// get sends a request with a target of n bytes and both identity headers,
	// and returns the status and what the upstream received (nil: nothing).
	get := func(n int) (int, http.Header, error) {
		req, err := http.NewRequest("GET", "http://"+plain+"/?"+strings.Repeat("q", n-2), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "app.example.com"
		req.Header.Set("X-App-User", "root")
		req.Header.Set("X-Other-User", "root")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		_ = resp.Body.Close()
		select {
		case h := <-got:
			return resp.StatusCode, h, nil
		default:
			return resp.StatusCode, nil, nil
		}
	}
	check := func(when string, over, within int, stripped, kept string) {
		t.Helper()
		if code, h, err := get(over); err != nil || code != http.StatusRequestURITooLong || h != nil {
			t.Fatalf("%s: a target of %d bytes: status %d, err %v, reached the upstream %v; want 414", when, over, code, err, h != nil)
		}
		code, h, err := get(within)
		if err != nil || code != http.StatusOK || h == nil {
			t.Fatalf("%s: a target of %d bytes: status %d, err %v; want it served", when, within, code, err)
		}
		if h.Get(stripped) != "" || h.Get(kept) != "root" {
			t.Fatalf("%s: upstream got %s %q and %s %q; want the first stripped", when, stripped, h.Get(stripped), kept, h.Get(kept))
		}
	}

	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, _, err := get(10); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("gpm did not start: %v", err)
		}
	}
	check("at startup", 4097, 4096, "X-App-User", "X-Other-User")

	settings.RequestLimits.MaxTargetBytes = 6000
	settings.StripIdentityHeaders = []string{"X-Other-User"}
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("PUT", "http://"+admin+"/api/settings", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/settings: %d %s", resp.StatusCode, out)
	}
	check("after a settings write", 6001, 6000, "X-Other-User", "X-App-User")
}
