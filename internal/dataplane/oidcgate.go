package dataplane

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/auth"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/Rake-Pro/go-proxy-manager/internal/oidc"
	"github.com/rs/zerolog/log"
)

// Data-plane OIDC relying-party gating. A proxied host with auth mode "oidc"
// becomes its own OIDC client: unauthenticated requests are redirected to the
// IdP, the callback exchanges the code and issues a stateless signed session
// cookie, and subsequent requests are admitted (subject to role policy) without
// an upstream auth subrequest. This is distinct from forward-auth/auth-request,
// which delegate to an external authenticator.
const (
	// oidcCallbackPath is the reserved path gpm handles for the OIDC redirect.
	// The IdP must list https://<host>/__gpm/oidc/callback as a redirect URI.
	oidcCallbackPath = "/__gpm/oidc/callback"
	// oidcLogoutPath is the reserved sign-out path (see handleLogout).
	oidcLogoutPath = "/__gpm/oidc/logout"
	// The __Host- prefix makes the browser enforce what these cookies already set
	// themselves - Secure, host-locked (no Domain), Path=/ - so a sibling subdomain
	// cannot plant a same-named Domain-scoped shadow cookie. The data plane is
	// always HTTPS (setSignedCookie sets Secure unconditionally), so the prefix's
	// Secure requirement always holds.
	oidcSessionCookie = "__Host-gpm_sso"
	oidcStateCookie   = "__Host-gpm_sso_state"
	// oidcSessionTTL is an ABSOLUTE cap, not a sliding window: the cookie is not
	// re-issued on activity, so it expires 1h after login regardless of use. On
	// expiry the gate falls through to beginLogin, which round-trips the IdP again
	// (silent when the IdP session is still alive) and re-checks group membership
	// on the callback. That bounds the offboarding window - a deprivileged or
	// disabled user loses data-plane access within 1h - without server-side
	// session state. See the session note in
	// docs/how-to/per-host-sso.md.
	oidcSessionTTL = 1 * time.Hour
	oidcStateTTL   = 10 * time.Minute
)

// oidcOwnedPaths are the paths an OIDC gate answers itself.
var oidcOwnedPaths = []string{oidcCallbackPath, oidcLogoutPath}

// ssoKeyFile is the name of the persisted SSO signing key under the state dir.
const ssoKeyFile = "sso_signing.key"

// ssoKeyDir, set once at startup via SetSSOKeyDir, is the directory used to
// persist an auto-generated SSO signing key when GPM_SSO_SIGNING_KEY is unset.
// Empty means "do not persist" (ephemeral per-process key).
var ssoKeyDir atomic.Pointer[string]

// SetSSOKeyDir configures where a generated data-plane SSO signing key is
// persisted (so sessions survive restarts) when GPM_SSO_SIGNING_KEY is not set.
// Call once at startup before serving; the env var always takes precedence.
func SetSSOKeyDir(dir string) { ssoKeyDir.Store(&dir) }

// ssoKeyOverride, set once at startup via SetSSOSigningKey, is the SSO signing
// key the process read from GPM_SSO_SIGNING_KEY_FILE or GPM_SSO_SIGNING_KEY.
var ssoKeyOverride atomic.Pointer[string]

// SetSSOSigningKey supplies the SSO signing key read at startup (cmd/gpm reads
// GPM_SSO_SIGNING_KEY_FILE, else GPM_SSO_SIGNING_KEY). Call once before
// serving; a blank key leaves the resolution below unchanged.
func SetSSOSigningKey(key string) { ssoKeyOverride.Store(&key) }

// ssoSigningKey is the process-wide HMAC key for data-plane SSO cookies. It is
// the key given to SetSSOSigningKey, else GPM_SSO_SIGNING_KEY when set;
// otherwise, if a state dir was configured (SetSSOKeyDir), it is loaded from
// (or generated into) a persisted key file so sessions survive restarts;
// failing both it falls back to a random per-process key. Resolved once,
// lazily, so a deployment without any OIDC-gated host never touches the key
// file or logs the ephemeral-key notice.
var ssoSigningKey = sync.OnceValue(resolveSSOSigningKey)

func resolveSSOSigningKey() []byte {
	if k := ssoKeyOverride.Load(); k != nil {
		if v := strings.TrimSpace(*k); v != "" {
			return []byte(v)
		}
	}
	if v := strings.TrimSpace(os.Getenv("GPM_SSO_SIGNING_KEY")); v != "" {
		return []byte(v)
	}
	if d := ssoKeyDir.Load(); d != nil && *d != "" {
		if k, err := loadOrCreateSSOKey(*d); err == nil {
			return k
		} else {
			log.Warn().Err(err).Msg("data-plane OIDC: cannot persist SSO signing key; using an ephemeral key for this process")
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("dataplane: cannot generate SSO signing key: " + err.Error())
	}
	log.Warn().Msg("data-plane OIDC: using an ephemeral SSO signing key; set GPM_SSO_SIGNING_KEY to persist sessions across restarts")
	return k
}

// loadOrCreateSSOKey reads the persisted 32-byte SSO signing key (hex-encoded)
// from dir, generating and atomically writing it on first use. The file is 0600
// inside a 0700 dir, mirroring internal/acme/store.go's key handling.
func loadOrCreateSSOKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, ssoKeyFile)
	if b, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: state dir plus the constant ssoKeyFile
		k, derr := hex.DecodeString(strings.TrimSpace(string(b)))
		if derr == nil && len(k) == 32 {
			return k, nil
		}
		// The file exists but is corrupt (bad hex or wrong length). Self-heal:
		// quarantine it and fall through to generate a fresh key. Refusing here
		// would fall back to an ephemeral per-process key that silently
		// invalidates every SSO session on each restart, since the bad file would
		// never be replaced. Clients re-authenticate once. A rename failure is a
		// genuine I/O error: refuse without deleting anything.
		if rerr := os.Rename(path, path+".corrupt"); rerr != nil {
			return nil, fmt.Errorf("malformed SSO signing key at %s could not be quarantined: %w", path, rerr)
		}
		log.Error().Str("path", path).Msg("data-plane OIDC: malformed SSO signing key quarantined to .corrupt; generating a new key, clients will re-authenticate once")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, []byte(hex.EncodeToString(k)), 0o600); err != nil {
		return nil, err
	}
	log.Info().Str("path", path).Msg("data-plane OIDC: generated persistent SSO signing key")
	return k, nil
}

// writeFileAtomic writes data to a temp file in the target dir and renames it
// into place, so a concurrent reader never sees a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ssoNotBeforeFile persists the revocation watermark next to the signing key.
const ssoNotBeforeFile = "sso_not_before"

// ssoNotBefore is the SSO revocation watermark: sessions issued strictly
// before it are invalid. Loaded lazily from the state dir; 0 = never revoked.
var (
	ssoNotBefore     atomic.Int64
	ssoNotBeforeOnce sync.Once
)

// ssoRevokedAt returns the current revocation watermark (unix seconds).
func ssoRevokedAt() int64 {
	ssoNotBeforeOnce.Do(func() {
		d := ssoKeyDir.Load()
		if d == nil || *d == "" {
			return
		}
		b, err := os.ReadFile(filepath.Join(*d, ssoNotBeforeFile)) //nolint:gosec // G304: state dir plus the constant ssoNotBeforeFile
		if err != nil {
			return // absent (or unreadable) = no revocation on record
		}
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			ssoNotBefore.Store(v)
		}
	})
	return ssoNotBefore.Load()
}

// defaultSSOWatermarkInterval is how often the persisted revocation watermark is
// re-read when WatchSSOWatermark is started without an explicit interval.
const defaultSSOWatermarkInterval = 30 * time.Second

// WatchSSOWatermark re-reads the persisted revocation watermark on a ticker and
// advances the in-memory value, so a revocation issued elsewhere - by an HA peer
// writing the shared file, or an out-of-band edit - is honored within one
// interval instead of at the next restart. It blocks until ctx is done; run it
// in a goroutine. interval <= 0 uses defaultSSOWatermarkInterval.
func WatchSSOWatermark(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultSSOWatermarkInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refreshSSOWatermark()
		}
	}
}

// refreshSSOWatermark reconciles the in-memory watermark with the persisted one.
// It only ever moves the watermark FORWARD: a peer whose file is stale (rsync
// lag) or whose clock is behind must never weaken a revocation already in force
// here, matching the guard in RevokeAllSSOSessions.
func refreshSSOWatermark() {
	// Force the lazy one-shot load first, so it cannot fire later and overwrite
	// the value stored below.
	cur := ssoRevokedAt()
	d := ssoKeyDir.Load()
	if d == nil || *d == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(*d, ssoNotBeforeFile)) //nolint:gosec // G304: state dir plus the constant ssoNotBeforeFile
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warn().Err(err).Msg("data-plane SSO: cannot re-read the revocation watermark")
		}
		return
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		log.Warn().Err(err).Msg("data-plane SSO: malformed revocation watermark on disk; keeping the in-memory value")
		return
	}
	for v > cur {
		if ssoNotBefore.CompareAndSwap(cur, v) {
			recheckTunnels()
			log.Info().Int64("notBefore", v).Msg("data-plane SSO: revocation watermark advanced from disk")
			return
		}
		cur = ssoNotBefore.Load()
	}
}

// RevokeAllSSOSessions invalidates every outstanding data-plane SSO session by
// moving the revocation watermark to now: a session issued strictly before it
// fails the gate and the user re-authenticates at the IdP (sessions minted in
// the same second survive, so a login racing the revocation cannot loop).
// The watermark is persisted next to the signing key so revocation survives
// restarts; without a state dir it is process-local, matching the ephemeral
// signing key's semantics.
func RevokeAllSSOSessions() error {
	now := time.Now().Unix()
	// Force the lazy load so the store below cannot be overwritten, and never
	// move the watermark backwards (clock skew across restarts must not weaken
	// a prior revocation).
	if cur := ssoRevokedAt(); cur > now {
		now = cur
	}
	ssoNotBefore.Store(now)
	recheckTunnels()
	log.Info().Int64("notBefore", now).Msg("data-plane SSO: all sessions revoked")
	d := ssoKeyDir.Load()
	if d == nil || *d == "" {
		return nil
	}
	if err := os.MkdirAll(*d, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(*d, ssoNotBeforeFile), []byte(strconv.FormatInt(now, 10)), 0o600)
}

// Domain-separation labels mixed into the MAC input. One process-wide HMAC key
// signs three unrelated cookie types (the SSO session, the short-lived login
// state, and the upstream-group affinity cookie); without a per-type label their
// MACs live in one namespace, so a payload accepted by one verifier is a valid
// signature for any other whose parser happens to accept the same bytes. Mixing
// the label in binds every MAC to exactly one cookie type. The "-v1" suffix
// leaves room to rotate a single type's namespace later.
const (
	macLabelSSOSession = "gpm-sso-v1|"
	macLabelSSOState   = "gpm-sso-state-v1|"
	macLabelSticky     = "gpm-sticky-v1|"
)

// signToken returns payload as base64url(payload).base64url(HMAC-SHA256(label ||
// payload)). label names the cookie type (see the macLabel* constants) so a MAC
// minted for one type never verifies as another.
func signToken(label string, payload []byte) string {
	mac := hmac.New(sha256.New, ssoSigningKey())
	mac.Write([]byte(label))
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyToken checks the HMAC for label and returns the payload bytes, or
// ok=false. A token signed under a different label fails here.
func verifyToken(label, tok string) ([]byte, bool) {
	i := strings.IndexByte(tok, '.')
	if i < 0 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(tok[:i])
	if err != nil {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(tok[i+1:])
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, ssoSigningKey())
	mac.Write([]byte(label))
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, false
	}
	return payload, true
}

// oidcSession is the signed end-user session cookie payload. Host binds the
// cookie to the gate that issued it: the HMAC key is process-wide across every
// OIDC-gated host, so without this a valid cookie from host A (or an IdP that
// host A trusts) could be replayed to host B and re-evaluated against B's role
// mapping using A's groups. The gate rejects a cookie whose Host is not its own.
type oidcSession struct {
	Sub    string   `json:"sub"`
	Email  string   `json:"email,omitempty"`
	Name   string   `json:"name,omitempty"`
	Groups []string `json:"groups,omitempty"`
	Host   string   `json:"host"`
	// IdP names the identity provider whose callback minted the session. A gate
	// accepts only a session from its own provider: with two OIDC gates on one
	// host (host plus location, or two middlewares) a login at provider A
	// would otherwise pass provider B's gate and role mapping.
	IdP string `json:"idp,omitempty"`
	Exp int64  `json:"exp"`
	// Iat is the issue time, checked against the revocation watermark (see
	// RevokeAllSSOSessions). Pre-watermark sessions - including legacy cookies
	// without the field - are rejected once a revocation is on record.
	Iat int64 `json:"iat,omitempty"`
	// EmailVerified records the provider's email_verified claim at sign-in. A
	// gate whose provider sets requireVerifiedEmail accepts only a session that
	// carries it, so one minted before the option was turned on (or by an older
	// build, which lacks the field) goes back through sign-in.
	EmailVerified bool `json:"ev,omitempty"`
}

// oidcLoginState is the signed, short-lived state cookie binding a login to this
// browser: it carries the OAuth2 state, the OIDC nonce, the PKCE verifier, and
// the URL to return to after login.
type oidcLoginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Return   string `json:"r"`
	Exp      int64  `json:"exp"`
}

func setSignedCookie(w http.ResponseWriter, name, label string, v any, ttl time.Duration) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    signToken(label, b),
		Path:     "/",
		HttpOnly: true,
		Secure:   true, // the data plane terminates TLS; SSO is HTTPS-only
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

func clearSignedCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

func readSignedCookie(r *http.Request, name, label string, v any) bool {
	c, err := r.Cookie(name)
	if err != nil {
		return false
	}
	payload, ok := verifyToken(label, c.Value)
	if !ok {
		return false
	}
	return json.Unmarshal(payload, v) == nil
}

// maxOIDCClients hard-caps the per-gate discovery cache. The cache is already
// bounded by the host's configured domain count (an unknown Host is refused
// before it is consulted), so this only ever fires for a host configured with an
// implausible number of domains - it exists so the map can never be grown by
// request traffic, whatever the config says.
const maxOIDCClients = 64

// errOIDCHostNotConfigured is returned by client() for a request Host that is
// not one of the gated host's configured domains. The gate answers 404 rather
// than starting a login for a name it does not serve.
var errOIDCHostNotConfigured = errors.New("request host is not a configured domain of this host")

// oidcDiscoveryTimeout bounds one shared OIDC discovery.
const oidcDiscoveryTimeout = 30 * time.Second

// oidcLogoutDiscoveryWait is the longest a sign-out waits for a discovery that
// is not cached. The answer that clears the cookies goes out only after it, so
// a provider that does not answer must not hold it back.
const oidcLogoutDiscoveryWait = 2 * time.Second

// oidcClientEntry is one cache slot. ready is closed when discovery for this key
// has finished; concurrent callers wait on it instead of repeating the discovery
// (singleflight, without the extra dependency) and, crucially, without holding
// the gate's mutex across the network round trip.
type oidcClientEntry struct {
	ready  chan struct{}
	client *oidc.Client
	err    error
}

// dataOIDC gates a proxied host as an OIDC relying party.
type dataOIDC struct {
	cfgTmpl     oidc.Config // RedirectURL is filled per request host
	roleMapping *model.RoleMapping
	required    []string
	hostName    string
	idpName     string
	// domains is the hostKey-normalized set of domains this host serves. The
	// per-request-Host discovery cache is keyed and ADMITTED by it: a Host header
	// that is not in this set never reaches the cache, so neither the map nor the
	// IdP discovery it triggers can be driven by attacker-chosen names.
	domains map[string]struct{}

	// ep is the gated host's resolved error pages, used for every TERMINAL
	// refusal this gate writes (403, and the callback's 4xx/5xx). Redirects into
	// the IdP and back are flows, not errors, and never render a page.
	ep *compiledErrorPages

	mu      sync.Mutex
	clients map[string]*oidcClientEntry // discovery result cached per configured domain
}

// compileDataOIDC builds the gate from an OIDC IdP. The client secret is resolved
// now (env/file), but OIDC discovery is deferred to the first request so a build
// never blocks on the network. domains are the gated host's configured domains;
// a request whose Host is not among them is refused without any discovery.
func compileDataOIDC(idp model.IdentityProvider, required []string, hostName string, domains []string) (*dataOIDC, error) {
	secret, err := idp.OIDC.ClientSecret.Resolve()
	if err != nil {
		return nil, err
	}
	usePKCE := idp.OIDC.UsePKCE == nil || *idp.OIDC.UsePKCE
	groups := "groups"
	if idp.RoleMapping != nil && idp.RoleMapping.GroupsClaim != "" {
		groups = idp.RoleMapping.GroupsClaim
	}
	dom := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if k := hostKey(d); k != "" {
			dom[k] = struct{}{}
		}
	}
	return &dataOIDC{
		cfgTmpl: oidc.Config{
			IssuerURL:            idp.OIDC.IssuerURL,
			ClientID:             idp.OIDC.ClientID,
			ClientSecret:         secret,
			Scopes:               idp.OIDC.Scopes,
			UsePKCE:              usePKCE,
			RequireVerifiedEmail: idp.OIDC.RequireVerifiedEmail,
			GroupsClaim:          groups,
		},
		roleMapping: idp.RoleMapping,
		required:    required,
		hostName:    hostName,
		idpName:     idp.Name,
		domains:     dom,
		clients:     map[string]*oidcClientEntry{},
	}, nil
}

// client returns the discovered OIDC client for a request host, building (and
// caching) it with that host's redirect URI on first use.
//
// Three properties matter here, all of them security properties rather than
// performance ones:
//
//   - host is validated against the host's CONFIGURED domains first. A Host
//     header gpm does not serve is refused (errOIDCHostNotConfigured) before the
//     cache is touched, so an attacker cannot mint cache keys - nor make gpm
//     perform an IdP discovery - by varying the Host header.
//   - discovery runs WITHOUT the gate's mutex held. It is a live network call to
//     the IdP; holding d.mu across it stalls every other request on this gate
//     (and every other domain of it) behind one slow or hanging IdP.
//   - concurrent callers for the same key share one discovery via the entry's
//     ready channel, so a burst of first requests does not fan out into a burst
//     of discovery requests at the IdP.
//
// A failed discovery is evicted so the next request retries rather than caching
// the failure for the process lifetime.
func (d *dataOIDC) client(ctx context.Context, host string) (*oidc.Client, error) {
	key := hostKey(host)
	if _, ok := d.domains[key]; !ok {
		return nil, errOIDCHostNotConfigured
	}
	d.mu.Lock()
	e, cached := d.clients[key]
	if !cached {
		if len(d.clients) >= maxOIDCClients {
			d.mu.Unlock()
			return nil, fmt.Errorf("oidc client cache is full (%d entries)", maxOIDCClients)
		}
		e = &oidcClientEntry{ready: make(chan struct{})}
		d.clients[key] = e
	}
	d.mu.Unlock()

	if !cached {
		cfg := d.cfgTmpl
		cfg.RedirectURL = "https://" + key + oidcCallbackPath
		// Detached from the first caller: waiters share this result, so that
		// caller hanging up must not fail it for them. The timeout bounds it.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oidcDiscoveryTimeout)
		e.client, e.err = oidc.New(dctx, cfg)
		cancel()
		close(e.ready)
		if e.err != nil {
			d.mu.Lock()
			if d.clients[key] == e {
				delete(d.clients, key)
			}
			d.mu.Unlock()
		}
		return e.client, e.err
	}

	select {
	case <-e.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return e.client, e.err
}

// clientWithin is client with a bound on the wait. client runs a discovery that
// is not cached in the calling goroutine, for up to oidcDiscoveryTimeout, so it
// gets a goroutine of its own here: past the wait the discovery goes on and
// fills the cache, and a caller that only waits for another one's gives up
// with the context, so at most one goroutine per domain outlives its request.
func (d *dataOIDC) clientWithin(r *http.Request, wait time.Duration) (*oidc.Client, error) {
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	type result struct {
		client *oidc.Client
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.client(ctx, r.Host)
		ch <- result{c, err}
	}()
	select {
	case res := <-ch:
		return res.client, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// authorized applies the role policy. With neither a role mapping nor required
// roles, the gate means "require a valid SSO login" and any authenticated user
// passes; otherwise the mapped role must satisfy the requirement.
func (d *dataOIDC) authorized(groups []string) bool {
	if d.roleMapping == nil && len(d.required) == 0 {
		return true
	}
	return roleAllowed(auth.MapRole(groups, d.roleMapping), d.required)
}

func (d *dataOIDC) handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Refuse a Host this gate does not serve before anything else runs: no
		// cache lookup, no discovery, no cookie parsing, no callback handling.
		// The router already dispatches by configured domain, so this only ever
		// fires for a request that reached the gate some other way - and it is
		// what makes the per-Host client cache bounded by the config.
		if _, ok := d.domains[hostKey(r.Host)]; !ok {
			log.Warn().Str("host", d.hostName).Str("requestHost", clipLog(r.Host, logHostMax)).
				Msg("oidc: request host is not a configured domain of this host")
			refuse(w, r, http.StatusNotFound, d.ep, d.hostName, "no such host")
			return
		}
		switch r.URL.Path {
		case oidcCallbackPath:
			d.handleCallback(w, r)
			return
		case oidcLogoutPath:
			d.handleLogout(w, r)
			return
		}
		var sess oidcSession
		if readSignedCookie(r, oidcSessionCookie, macLabelSSOSession, &sess) && sess.Exp > time.Now().Unix() && sess.Host == d.hostName &&
			sess.IdP == d.idpName && sess.Iat >= ssoRevokedAt() && (sess.EmailVerified || !d.cfgTmpl.RequireVerifiedEmail) {
			if !d.authorized(sess.Groups) {
				countDenial(r, "auth-oidc")
				refuse(w, r, http.StatusForbidden, d.ep, d.hostName, "forbidden")
				return
			}
			injectSSOIdentity(r, sess)
			noteTunnelSession(r, sess.Exp, sess.Iat)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ssoGateAdmittedKey{}, true)))
			return
		}
		d.beginLogin(w, r)
	})
}

// owns reports whether path is one of the gate's own pass-through paths, the
// callback and the sign-out path.
func (d *dataOIDC) owns(path string) bool { return slices.Contains(oidcOwnedPaths, path) }

func (d *dataOIDC) beginLogin(w http.ResponseWriter, r *http.Request) {
	client, err := d.client(r.Context(), r.Host)
	if err != nil {
		if errors.Is(err, errOIDCHostNotConfigured) {
			log.Warn().Str("host", d.hostName).Str("requestHost", clipLog(r.Host, logHostMax)).Msg("oidc: refusing login for an unconfigured request host")
			refuse(w, r, http.StatusNotFound, d.ep, d.hostName, "no such host")
			return
		}
		log.Warn().Str("host", d.hostName).Err(err).Msg("oidc discovery failed")
		refuse(w, r, http.StatusBadGateway, d.ep, d.hostName, "authentication unavailable")
		return
	}
	state, err := oidc.NewState()
	if err != nil {
		refuse(w, r, http.StatusInternalServerError, d.ep, d.hostName, "authentication unavailable")
		return
	}
	nonce, err := oidc.NewNonce()
	if err != nil {
		refuse(w, r, http.StatusInternalServerError, d.ep, d.hostName, "authentication unavailable")
		return
	}
	verifier := oidc.GenerateVerifier()
	setSignedCookie(w, oidcStateCookie, macLabelSSOState, oidcLoginState{
		State: state, Nonce: nonce, Verifier: verifier,
		Return: sanitizeSSOReturn(r.URL.RequestURI()),
		Exp:    time.Now().Add(oidcStateTTL).Unix(),
	}, oidcStateTTL)
	http.Redirect(w, r, client.AuthCodeURL(state, nonce, verifier), http.StatusFound)
}

func (d *dataOIDC) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// The error text comes from the query string, so it is logged, not
		// echoed in the response.
		log.Warn().Str("host", d.hostName).Str("error", clipLog(e, 200)).Msg("oidc: identity provider returned a login error")
		refuse(w, r, http.StatusUnauthorized, d.ep, d.hostName, "login failed")
		return
	}
	code, state := q.Get("code"), q.Get("state")
	var st oidcLoginState
	ok := readSignedCookie(r, oidcStateCookie, macLabelSSOState, &st)
	clearSignedCookie(w, oidcStateCookie)
	if !ok || st.Exp < time.Now().Unix() || state == "" ||
		subtle.ConstantTimeCompare([]byte(st.State), []byte(state)) != 1 {
		refuse(w, r, http.StatusBadRequest, d.ep, d.hostName, "invalid login state")
		return
	}
	client, err := d.client(r.Context(), r.Host)
	if err != nil {
		if errors.Is(err, errOIDCHostNotConfigured) {
			refuse(w, r, http.StatusNotFound, d.ep, d.hostName, "no such host")
			return
		}
		refuse(w, r, http.StatusBadGateway, d.ep, d.hostName, "authentication unavailable")
		return
	}
	claims, err := client.Exchange(r.Context(), code, st.Verifier, st.Nonce)
	if err != nil {
		log.Warn().Str("host", d.hostName).Err(err).Msg("oidc exchange failed")
		countDenial(r, "auth-oidc")
		if errors.Is(err, oidc.ErrEmailNotVerified) {
			// The provider's requireVerifiedEmail is set: an unverified email is
			// never asserted upstream as X-Forwarded-User / X-Forwarded-Email.
			refuse(w, r, http.StatusUnauthorized, d.ep, d.hostName, "sign-in refused: the identity provider has not verified the email address of this account")
			return
		}
		refuse(w, r, http.StatusUnauthorized, d.ep, d.hostName, "authentication failed")
		return
	}
	if !d.authorized(claims.Groups) {
		countDenial(r, "auth-oidc")
		refuse(w, r, http.StatusForbidden, d.ep, d.hostName, "forbidden")
		return
	}
	setSignedCookie(w, oidcSessionCookie, macLabelSSOSession, oidcSession{
		Sub: claims.Subject, Email: claims.Email, Name: claims.Name,
		Groups: claims.Groups, Host: d.hostName, IdP: d.idpName,
		Exp: time.Now().Add(oidcSessionTTL).Unix(),
		Iat: time.Now().Unix(), EmailVerified: claims.EmailVerified,
	}, oidcSessionTTL)
	http.Redirect(w, r, sanitizeSSOReturn(st.Return), http.StatusFound)
}

// signOutCSRF refuses a cross-site sign-out POST: a browser names the origin of
// a form post in Sec-Fetch-Site or, over plain HTTP and in older browsers, in
// Origin. A request with neither header is not a browser's.
var signOutCSRF = http.NewCrossOriginProtection()

// handleLogout serves the sign-out path. It works without a valid session, so
// signing out twice is harmless.
//
// Only a POST signs out, and only one that is not cross-site: a link or an
// image on another site can at most show the page. A GET changes nothing; it
// answers a page with the sign-out button while the browser holds a session
// cookie, and the "signed out" page otherwise, which is also where a provider
// sends the browser back to.
//
// The sign-out clears the cookies in this browser and hands the browser to the
// provider's end-session endpoint when discovery names one. The redirect is
// built from that endpoint and the request host, which handler has checked
// against the configured domains; nothing else in the request reaches it. The
// session cookie is stateless, so a copy of it stays valid until it expires or
// RevokeAllSSOSessions runs.
func (d *dataOIDC) handleLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if _, err := r.Cookie(oidcSessionCookie); err == nil {
			writeSignOutPage(w, "Sign out", `<form method="post" action="`+oidcLogoutPath+`"><button type="submit">Sign out</button></form>`)
			return
		}
		writeSignOutPage(w, "Signed out", signedOutBody)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		refuse(w, r, http.StatusMethodNotAllowed, d.ep, d.hostName, "method not allowed")
		return
	}
	if err := signOutCSRF.Check(r); err != nil {
		countDenial(r, "auth-oidc")
		refuse(w, r, http.StatusForbidden, d.ep, d.hostName, "cross-site sign-out refused")
		return
	}
	clearSignedCookie(w, oidcSessionCookie)
	clearSignedCookie(w, oidcStateCookie)
	client, err := d.clientWithin(r, oidcLogoutDiscoveryWait)
	if err != nil {
		// The provider cannot be reached: the local sign-out stands.
		log.Warn().Str("host", d.hostName).Err(err).Msg("oidc: sign-out without the provider, discovery failed")
	} else if u, ok := client.EndSessionURL("https://" + hostKey(r.Host) + oidcLogoutPath); ok {
		http.Redirect(w, r, u, http.StatusSeeOther)
		return
	}
	writeSignOutPage(w, "Signed out", signedOutBody)
}

const signedOutBody = `<p>You are signed out of this site.</p><p><a href="/">Sign in again</a></p>`

// writeSignOutPage writes one of the gate's own sign-out pages. title and body
// are constants. The page may not be framed, so another site cannot trick a
// visitor into pressing its button.
func writeSignOutPage(w http.ResponseWriter, title, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	_, _ = io.WriteString(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>`+title+`</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0f1115;color:#e6e8ee;font:16px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:32rem;padding:2rem;text-align:center}
h1{font-size:1.5rem;margin:0 0 .5rem}
p{margin:0 0 .5rem;color:#9aa3b2}
a{color:#e6e8ee}
button{font:inherit;padding:.4rem 1.2rem;cursor:pointer}
</style>
</head>
<body><main>
<h1>`+title+`</h1>
`+body+`
</main></body>
</html>
`)
}

// injectSSOIdentity sets authoritative identity headers for the upstream after a
// successful gate. The router already stripped client-forged identity headers
// from the (untrusted) browser, so these values are gpm's own.
func injectSSOIdentity(r *http.Request, s oidcSession) {
	user := s.Email
	if user == "" {
		user = s.Sub
	}
	r.Header.Set("X-Forwarded-User", user)
	if s.Email != "" {
		r.Header.Set("X-Forwarded-Email", s.Email)
	}
	if len(s.Groups) > 0 {
		r.Header.Set("X-Forwarded-Groups", strings.Join(s.Groups, ","))
	}
}

// ssoGateAdmittedKey marks a request this gpm's SSO gate admitted on its own
// session cookie (see dropGateCookies).
type ssoGateAdmittedKey struct{}

// dropGateCookies removes the SSO gate's own cookies from an outbound request
// that the gate admitted: the upstream has no use for them, and the session
// cookie is a bearer credential for this host. The gates read the
// inbound request, and auth subrequests copy the inbound Cookie header, so
// neither is affected. The header is rewritten only when a cookie was removed.
func dropGateCookies(in *http.Request, out http.Header) {
	if admitted, _ := in.Context().Value(ssoGateAdmittedKey{}).(bool); !admitted {
		return
	}
	vals := out["Cookie"]
	var kept []string
	dropped := false
	for _, v := range vals {
		var parts []string
		for _, part := range strings.Split(v, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if name == oidcSessionCookie || name == oidcStateCookie {
				dropped = true
				continue
			}
			parts = append(parts, strings.TrimSpace(part))
		}
		if len(parts) > 0 {
			kept = append(kept, strings.Join(parts, "; "))
		}
	}
	if !dropped {
		return
	}
	if len(kept) == 0 {
		out.Del("Cookie")
		return
	}
	out["Cookie"] = kept
}

// sanitizeSSOReturn keeps the post-login redirect on this site: only a rooted,
// non-protocol-relative, control-char-free path is allowed.
func sanitizeSSOReturn(p string) string {
	if p == "" || p[0] != '/' || strings.HasPrefix(p, "//") ||
		strings.ContainsAny(p, "\\\r\n\x00") {
		return "/"
	}
	return p
}
