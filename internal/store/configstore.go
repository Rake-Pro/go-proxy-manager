package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
	"go.yaml.in/yaml/v3"
)

// kindDir maps an object Kind() to its subdirectory under the config repo.
var kindDir = map[string]string{
	"ProxyHost":        "proxy-hosts",
	"RedirectHost":     "redirect-hosts",
	"StreamHost":       "stream-hosts",
	"ParkedHost":       "parked-hosts",
	"Certificate":      "certificates",
	"ClientCA":         "client-cas",
	"DNSProvider":      "dns-providers",
	"IdentityProvider": "identity-providers",
	"UpstreamGroup":    "upstream-groups",
	"AccessList":       "access-lists",
	"Middleware":       "middlewares",
	"APIToken":         "api-tokens",
}

// legacyKindDirs maps a retired kind subdirectory to the one that replaced it.
// A tree still carrying the old directory is REFUSED rather than migrated: the
// config store is a git working tree, and silently renaming a directory under
// the operator would produce a commit they never authored (and a diff their
// GitOps source of truth does not have). See checkLegacyKindDirs.
var legacyKindDirs = map[string]string{
	"dead-hosts": "parked-hosts",
}

// checkLegacyKindDirs refuses to load a config tree that still holds objects in
// a retired kind directory while its replacement holds none, naming the exact
// git commands that fix it. Callers hold s.mu.
func (s *Store) checkLegacyKindDirs() error {
	for old, current := range legacyKindDirs {
		if countYAML(filepath.Join(s.dir, old)) == 0 {
			continue
		}
		if countYAML(filepath.Join(s.dir, current)) > 0 {
			continue
		}
		return fmt.Errorf("config/%s/ holds objects but config/%s/ is empty: that kind was renamed and gpm will not rewrite a git-backed tree for you. Fix it in the config repo (%s) and restart:\n"+
			"    git mv config/%s config/%s\n"+
			"    git commit -m \"Rename config/%s to config/%s\"", old, current, s.dir, old, current, old, current)
	}
	return nil
}

// countYAML returns how many .yaml files sit directly in dir (0 if absent).
func countYAML(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".yaml" {
			n++
		}
	}
	return n
}

const settingsFile = "settings.yaml"

// dnsLedgerFile is the DNS record-ownership ledger singleton (see
// model.DNSLedger). It is deliberately NOT part of Config/Settings: the DNS
// reconciler rewrites it whenever it creates, adopts or drops a record, and
// folding that into settings.yaml would make every reconcile rewrite the
// operator's settings - which in turn triggers another reconcile.
const dnsLedgerFile = "dns-ledger.yaml"

// accessListSourcesFile is the fetched-set ledger for AccessList sources (see
// model.AccessListSourceLedger). It is separate from the AccessList objects for
// the same reason dnsLedgerFile is separate from settings.yaml: a routine
// re-fetch must never rewrite a file the operator owns.
const accessListSourcesFile = "access-list-sources.yaml"

// Sentinel errors so callers can branch on outcome without matching message text.
var (
	// ErrNotFound is returned when an object does not exist.
	ErrNotFound = errors.New("object not found")
	// ErrExists is returned by Create when an object of that kind and name is
	// already stored: a create-only write must never turn into an update.
	ErrExists = errors.New("object already exists")
	// ErrDanglingRef is returned when a delete would leave a dangling reference.
	ErrDanglingRef = errors.New("delete would leave a dangling reference")
	// ErrGeoDBUnavailable is returned by a write that would commit an AccessList
	// with geo rules while no GeoIP database is loaded to evaluate them. Rejecting
	// at the write boundary keeps such a rule out of git entirely (fail closed),
	// rather than committing a config that can only be served as deny-all.
	ErrGeoDBUnavailable = errors.New("geo rules configured but no GeoIP database is loaded")
	// ErrFileMismatch is returned when the file a delete would remove holds an
	// object of another name: that object was not the one checked.
	ErrFileMismatch = errors.New("the file holds a different object")
	// ErrNotRevertible is returned when the object kind must never be restored
	// from history. APIToken is the only one: its file carries a tokenHash, so
	// restoring an older revision would silently revive a secret the operator
	// rotated (or deleted) away. Rotation has to mean revocation, so the whole
	// revert path refuses instead - and a whole-tree Revert leaves api-tokens
	// exactly as they are (see Revert).
	ErrNotRevertible = errors.New("object kind cannot be reverted")
)

// preservedOnRevert lists the config subdirectories a whole-tree Revert must not
// roll back, for the ErrNotRevertible reason above.
var preservedOnRevert = []string{"api-tokens"}

// Store reads and writes the typed config objects as per-object YAML files in a
// git repo. It is safe for concurrent use.
type Store struct {
	dir string
	git GitRepo
	mu  sync.RWMutex

	// geoLoaded reports whether a GeoIP database is currently loaded. It is the
	// only coupling between the store and the geo subsystem: a plain predicate
	// injected from main (geoResolver.Loaded), never a dataplane import. When nil
	// (e.g. a CLI subcommand, or a test) the geo-availability gate is skipped, so
	// the store stays usable without a geo wiring.
	geoLoaded func() bool

	// adminEdgeUpstream is the admin listener's loopback address for the
	// synthetic admin edge host (see LoadCompiled). Zero = not set.
	adminEdgeUpstream model.Upstream

	// compileCheck builds a candidate config the way the data plane would and
	// discards the result (see SetCompileCheck). nil = no check (CLI, tests).
	compileCheck func(model.Config, model.Settings) error
}

// ErrNotCompilable is returned by a write whose resulting config passes
// validation but cannot be built by the data plane, so it would be committed
// and then fail every reload and the next start.
var ErrNotCompilable = errors.New("the data plane cannot build the resulting config")

// SetCompileCheck injects the data plane's dry-run build. Every write path that
// can introduce an object (Save, Create, DryRun, SaveBatch, ApplyBatch,
// SaveSettings, Revert, RevertObject, Restore) runs it on the resulting config
// before committing. Passing nil disables the check.
func (s *Store) SetCompileCheck(check func(model.Config, model.Settings) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.compileCheck = check
}

// checkCompilesLocked refuses a candidate config the data plane cannot build.
// When the config currently stored already fails to build, the write is let
// through with a warning: it may be the edit that repairs it, and refusing
// every write would leave a hand edit of the repo as the only way out. A
// delete is never checked, so removing the object that fails is always
// possible. current loads the stored config; it is only called when the
// candidate fails. Callers hold s.mu.
func (s *Store) checkCompilesLocked(cand model.Config, candSettings model.Settings, current func() (model.Config, model.Settings, error)) error {
	if s.compileCheck == nil {
		return nil
	}
	err := s.compileCheck(s.withAdminEdge(cand, candSettings), candSettings)
	if err == nil {
		return nil
	}
	if cur, curSettings, lerr := current(); lerr == nil && s.compileCheck(s.withAdminEdge(cur, curSettings), curSettings) == nil {
		return fmt.Errorf("%w: %v", ErrNotCompilable, err)
	}
	log.Warn().Err(err).Msg("config store: the stored config already fails to compile; accepting the write so it can be repaired")
	return nil
}

// checkDomainKeysLocked refuses a write whose result has a router-key domain
// collision (model.Config.DomainKeyCollisions) that the stored config does not
// already have, or that gained a host claiming it. before is the stored
// config's domainKeyOwners. An edit that keeps or shrinks an existing collision
// (a host disabled, a colliding domain removed, an unrelated field changed) is
// allowed, so a stored collision can be repaired one step at a time. settings
// are the ones the write leaves in place (see withAdminEdgeClaim).
func checkDomainKeysLocked(before map[string]map[string]bool, merged model.Config, settings model.Settings) error {
	merged = withAdminEdgeClaim(merged, settings)
	after := merged.DomainKeyOwners()
	keys := make([]string, 0, len(after))
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for owner := range after[k] {
			if !before[k][owner] {
				return errors.New(merged.DomainKeyCollisions()[k])
			}
		}
	}
	return nil
}

// domainKeyOwners is DomainKeyOwners of cfg with the admin front door's
// hostname counted as claimed (withAdminEdgeClaim).
func domainKeyOwners(cfg model.Config, settings model.Settings) map[string]map[string]bool {
	return withAdminEdgeClaim(cfg, settings).DomainKeyOwners()
}

// withAdminEdgeClaim returns cfg with a host named after the admin edge that
// claims the panel's hostname when settings.adminEdge is on, so a stored host
// that spells that hostname with a port counts as a domain-key collision: a
// write may not add one, and one already stored is a load warning. The host
// list is copied, so cfg's backing array is never written.
func withAdminEdgeClaim(cfg model.Config, settings model.Settings) model.Config {
	name := model.AdminEdgeHostname(settings.ExternalBaseURL)
	if !settings.AdminEdge.Enabled || name == "" {
		return cfg
	}
	hosts := append([]model.ProxyHost{}, cfg.ProxyHosts...)
	cfg.ProxyHosts = append(hosts, model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: model.AdminEdgeHostName}, Domains: []string{name}})
	return cfg
}

// loadedCollisions is domainKeyOwners of the stored config, or nil when it
// does not load (then every collision in the candidate counts as new).
func loadedCollisions(cfg model.Config, settings model.Settings, err error) map[string]map[string]bool {
	if err != nil {
		return nil
	}
	return domainKeyOwners(cfg, settings)
}

// checkRestoredLocked runs the domain-key, settings-reference and compile
// checks for a write that replaced files on disk (Revert, RevertObject,
// Restore): restored is the new
// tree, cur the config loaded before the tree changed. An invalid domain the
// restored tree carries is logged, not refused: it was stored once, a config
// holding it loads, and refusing it would block the rollback. Callers hold
// s.mu.
func (s *Store) checkRestoredLocked(restored model.Config, restoredSettings model.Settings, cur model.Config, curSettings model.Settings, curErr error) error {
	if err := checkDomainKeysLocked(loadedCollisions(cur, curSettings, curErr), restored, restoredSettings); err != nil {
		return err
	}
	var invalid map[string][]string
	if curErr == nil {
		invalid = cur.InvalidDomains()
	}
	if err := model.InvalidDomainsError(invalid, restored.InvalidDomains()); err != nil {
		log.Warn().Err(err).Msg("config store: the restored config holds a domain that is not a hostname; it loads with a config warning, edit the domain")
	}
	var refs refErrorSet
	var issues []model.FieldIssue
	if curErr == nil {
		refs = settingsRefErrors(cur, curSettings)
		issues = append(cur.FieldIssues(), curSettings.FieldIssues()...)
	}
	if err := checkSettingsRefs(refs, restored, restoredSettings, false); err != nil {
		return err
	}
	// Same as an invalid domain: stored once, loads, never blocks a rollback.
	if err := model.NewFieldIssuesError(issues, append(restored.FieldIssues(), restoredSettings.FieldIssues()...)); err != nil {
		log.Warn().Err(err).Msg("config store: the restored config holds a value that new writes refuse; it loads with a config warning, edit the value")
	}
	// CheckNewErrorPageTemplates is not run here on purpose. An object write runs
	// it to tell the author at once that a template is outside the allow-list;
	// the data plane never executes such a template either way (it skips it with
	// a warning and serves the next fallback page), so nothing depends on the
	// check to stay safe. A template written before the check existed is in
	// history and was accepted then, and it cannot be told apart from any other
	// here, so the check would block a rollback to a state that was valid.
	return s.checkCompilesLocked(restored, restoredSettings, func() (model.Config, model.Settings, error) {
		return cur, curSettings, curErr
	})
}

// New returns a Store rooted at dir using the given GitRepo.
func New(dir string, git GitRepo) *Store {
	return &Store{dir: dir, git: git}
}

// SetGeoAvailability injects the predicate the store consults to reject a write
// that configures geo rules while no GeoIP database is loaded (fail closed at
// the write boundary). Passing nil disables the gate.
func (s *Store) SetGeoAvailability(loaded func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.geoLoaded = loaded
}

// checkGeoAvailable rejects cfg when it configures geo rules but no GeoIP
// database is loaded, so such a config is never committed. With no predicate
// wired the gate is a no-op. Callers hold s.mu.
func (s *Store) checkGeoAvailable(cfg model.Config) error {
	if s.geoLoaded == nil || s.geoLoaded() {
		return nil
	}
	for _, a := range cfg.AccessLists {
		if a.Geo.HasRules() {
			return fmt.Errorf("access list %q: %w (set GPM_GEOIP_DB)", a.Name, ErrGeoDBUnavailable)
		}
	}
	return nil
}

// Dir returns the config repo root.
func (s *Store) Dir() string { return s.dir }

// SetAdminEdgeUpstream tells the store where the admin listener is reachable
// from the data plane (a loopback address), so LoadCompiled can build the
// admin edge host. Set once at startup by the process that owns the listener.
func (s *Store) SetAdminEdgeUpstream(up model.Upstream) { s.adminEdgeUpstream = up }

// LoadCompiled is Load plus the synthetic objects settings compile to: today
// the admin edge host, appended to ProxyHosts when settings.adminEdge is on.
// It is what the data plane, DNS sync and discovery read, so every consumer
// that routes, publishes or claims domains sees the panel's hostname; the
// object API keeps Load, so the synthetic host is never listed or editable.
func (s *Store) LoadCompiled(ctx context.Context) (model.Config, model.Settings, error) {
	cfg, settings, err := s.Load(ctx)
	if err != nil {
		return cfg, settings, err
	}
	if settings.AdminEdge.Enabled {
		// Every write path refuses a collision, so one here arrived out of band
		// (a git pull, a hand edit). The stored host keeps serving and the
		// front door stays off until the operator resolves it, rather than two
		// hosts fighting over the TLS and routing maps.
		if err := checkAdminEdge(cfg, settings); err != nil {
			log.Error().Err(err).Msg("config store: admin front door skipped at compile; fix the collision and the next reload enables it")
			return cfg, settings, nil
		}
	}
	return s.withAdminEdge(cfg, settings), settings, nil
}

// withAdminEdge returns cfg with the synthetic admin edge host appended when
// settings.adminEdge is on and does not collide (LoadCompiled's rule). The
// host list is copied, so cfg's backing array is never written.
func (s *Store) withAdminEdge(cfg model.Config, settings model.Settings) model.Config {
	if !settings.AdminEdge.Enabled || checkAdminEdge(cfg, settings) != nil {
		return cfg
	}
	if name := model.AdminEdgeHostname(settings.ExternalBaseURL); name != "" && s.adminEdgeUpstream.Port > 0 {
		hosts := append([]model.ProxyHost{}, cfg.ProxyHosts...)
		cfg.ProxyHosts = append(hosts, settings.AdminEdge.Host(name, s.adminEdgeUpstream))
	}
	return cfg
}

// checkAdminEdge refuses a config write that would collide with the admin
// edge: a stored host claiming the panel's hostname or its reserved name, or
// (on a settings write) a middleware or access list the block names that does
// not exist. Both sides of every write path call it, so the collision can be
// created from neither.
func checkAdminEdge(cfg model.Config, settings model.Settings) error {
	return settings.AdminEdge.ValidateRefs(cfg, settings.ExternalBaseURL)
}

// discoveryRefs is the reference half of the check a settings write runs on
// the ingress and docker discovery blocks: every certificate, upstream group,
// middleware, access list and client CA a template or profile names must be
// usable in cfg. The prefix-migration half is left to the settings write (the
// migrate flags are set on a copy to skip it): it guards a settings change,
// and a host carrying an old prefix's label wedges nothing.
//
// It also covers the one other settings block that names config objects and
// takes the same treatment: the access lists settings.pathBlock exempts.
func discoveryRefs(cfg model.Config, settings model.Settings) error {
	settings.IngressDiscovery.AnnotationPrefixMigrate = true
	return errors.Join(
		settings.IngressDiscovery.ValidateRefs(cfg),
		settings.DockerDiscoveryResolved().ValidateRefs(cfg),
		settings.ValidatePathBlockRefs(cfg),
	)
}

// refErrorSet is the settings reference errors a config has, by refKey. nil
// means there is no config to compare with (the stored one does not load).
type refErrorSet map[string]bool

// refKey identifies a reference error by where the reference is and what it
// names, not by its text: the same broken reference reads differently once one
// of two reasons is repaired.
func refKey(err error) string {
	var ref *model.RefError
	if errors.As(err, &ref) {
		return ref.Field + "\x00" + ref.Object
	}
	return err.Error()
}

// settingsRefErrors returns the reference errors of settings against cfg: the
// discovery templates and the path block exemption (discoveryRefs), and the
// identity providers the admin login depends on.
func settingsRefErrors(cfg model.Config, settings model.Settings) refErrorSet {
	login := settings.AdminLoginIssues(cfg)
	set := refErrorSet{}
	for _, err := range append(splitErrors(discoveryRefs(cfg, settings)), login.Unresolved...) {
		set[refKey(err)] = true
	}
	if login.Lockout != nil {
		set[refKey(login.Lockout)] = true
	}
	return set
}

// splitErrors flattens an errors.Join tree into its single errors, in order.
func splitErrors(err error) []error {
	if err == nil {
		return nil
	}
	j, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return []error{err}
	}
	var out []error
	for _, e := range j.Unwrap() {
		out = append(out, splitErrors(e)...)
	}
	return out
}

// checkSettingsRefs refuses a write whose result has a settings reference
// error the stored config (before) does not have. A discovery template
// reference that no longer resolves fails the next derived host's batch, and
// with it that source's whole reconcile on every poll; an access list
// settings.pathBlock exempts would stop exempting anyone; and when no listed
// identity provider can sign anyone in, an SSO-only admin login has no way in.
// A write that leaves the errors as they are or removes some passes, so a
// stored config that already fails (a hand edit, a git pull, an older gpm) can
// be repaired one write at a time.
//
// A single admin login provider that does not resolve beside a working one
// locks nobody out: only a settings write that adds the name is refused, so a
// typo lands on its author. Every other write is let through with a warning, a
// revert or restore above all: it is never refused for a state in which someone
// can still sign in.
//
// With no stored config to compare with, the write is the way out of a config
// that does not load: a discovery or path block error is then only logged, but
// a total lockout is still refused, because nothing in the panel could repair
// it afterwards.
func checkSettingsRefs(before refErrorSet, result model.Config, settings model.Settings, settingsWrite bool) error {
	var added, kept []error
	sortOut := func(errs []error, tolerate bool) {
		for _, err := range errs {
			if tolerate || before[refKey(err)] {
				kept = append(kept, err)
			} else {
				added = append(added, err)
			}
		}
	}
	sortOut(splitErrors(discoveryRefs(result, settings)), before == nil)
	login := settings.AdminLoginIssues(result)
	newLockout := login.Lockout != nil && !before[refKey(login.Lockout)]
	if login.Lockout != nil {
		sortOut([]error{login.Lockout}, false)
	}
	// A new lockout's message names the unresolved providers already.
	sortOut(login.Unresolved, !settingsWrite || newLockout)
	if len(added) > 0 {
		return errors.Join(added...)
	}
	if len(kept) > 0 {
		log.Warn().Err(errors.Join(kept...)).Msg("config store: the resulting config fails the settings reference check (discovery templates, pathBlock, adminAuth) in a way that does not block this write; repair the references named")
	}
	return nil
}

// Init creates the directory tree, initialises the git repo, seeds default
// settings, and makes an initial commit if the repo is empty.
func (s *Store) Init(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkLegacyKindDirs(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx) // see startWrite
	// A crash of the previous process can have left a lock. Only a first start
	// commits below, so a lock that cannot be removed does not stop this one.
	if err := s.git.ClearLocks(ctx, true); err != nil {
		log.Warn().Err(err).Msg("config store: a git lock is in the way of config writes")
	}
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return err
	}
	for _, d := range kindDir {
		if err := os.MkdirAll(filepath.Join(s.dir, d), 0o750); err != nil {
			return err
		}
	}
	if err := s.git.EnsureRepo(ctx); err != nil {
		return err
	}
	// Lstat: a settings.yaml link that does not resolve is left for Load to
	// refuse, not replaced with defaults.
	if _, err := os.Lstat(filepath.Join(s.dir, settingsFile)); os.IsNotExist(err) {
		if err := writeYAML(s.dir, filepath.Join(s.dir, settingsFile), model.DefaultSettings()); err != nil {
			return err
		}
	}
	if head, err := s.git.Head(ctx); err == nil && head == "" {
		if _, err := s.commitLocked(ctx, "Initialise go-proxy-manager config", Author{}); err != nil {
			return err
		}
	}
	return nil
}

// Load assembles the full Config and Settings from disk and validates them
// (per-object plus whole-config referential integrity). A validation failure is
// returned so a bad on-disk state is surfaced, not silently compiled.
func (s *Store) Load(ctx context.Context) (model.Config, model.Settings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() (model.Config, model.Settings, error) {
	var cfg model.Config
	cfg.SchemaVersion = model.SchemaVersion
	var err error
	// unknownKeys collects every file's unknown-key set found while loading, so
	// ONE warning per file can be logged and surfaced through Config.Warnings()
	// once loading has otherwise succeeded. See loadDir and unknownKeysWarning.
	unknownKeys := map[string][]string{}
	var w map[string][]string
	// misnamed collects one warning per file whose object name differs from
	// its file name (see loadDir).
	var misnamed []string

	if err = s.checkLegacyKindDirs(); err != nil {
		return cfg, model.Settings{}, err
	}

	if cfg.ProxyHosts, w, err = loadDir[model.ProxyHost](s.dir, "proxy-hosts", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.RedirectHosts, w, err = loadDir[model.RedirectHost](s.dir, "redirect-hosts", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.StreamHosts, w, err = loadDir[model.StreamHost](s.dir, "stream-hosts", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.ParkedHosts, w, err = loadDir[model.ParkedHost](s.dir, "parked-hosts", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.Certificates, w, err = loadDir[model.Certificate](s.dir, "certificates", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.ClientCAs, w, err = loadDir[model.ClientCA](s.dir, "client-cas", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.DNSProviders, w, err = loadDir[model.DNSProvider](s.dir, "dns-providers", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.IdentityProviders, w, err = loadDir[model.IdentityProvider](s.dir, "identity-providers", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.UpstreamGroups, w, err = loadDir[model.UpstreamGroup](s.dir, "upstream-groups", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.AccessLists, w, err = loadDir[model.AccessList](s.dir, "access-lists", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.Middlewares, w, err = loadDir[model.Middleware](s.dir, "middlewares", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)
	if cfg.APITokens, w, err = loadDir[model.APIToken](s.dir, "api-tokens", &misnamed); err != nil {
		return cfg, model.Settings{}, err
	}
	mergeUnknownKeyWarnings(unknownKeys, w)

	settings := model.DefaultSettings()
	sp := filepath.Join(s.dir, settingsFile)
	data, rerr := readInDir(s.dir, sp)
	if rerr != nil && !os.IsNotExist(rerr) {
		return cfg, settings, fmt.Errorf("%s: %w", settingsFile, rerr)
	}
	if rerr == nil {
		if err = yaml.Unmarshal(data, &settings); err != nil {
			return cfg, settings, fmt.Errorf("%s: %w", settingsFile, err)
		}
		if keys := model.UnknownYAMLKeys(data, &settings); len(keys) > 0 {
			unknownKeys[settingsFile] = keys
		}
	}

	if err = cfg.Validate(); err != nil {
		return cfg, settings, fmt.Errorf("config validation failed: %w", err)
	}
	if err = settings.Validate(); err != nil {
		return cfg, settings, fmt.Errorf("settings validation failed: %w", err)
	}

	// Load succeeded: collect one warning per file with unknown keys, rather
	// than failing the load over it - a key an older gpm silently dropped is
	// exactly the situation that must still start (see
	// docs/operations/upgrading.md#rollback), just loudly. cfg.Warnings()
	// (internal/model/validate.go) is what actually logs these - the same
	// startup/reload path that already logs every other config warning - so
	// nothing here re-logs on every read-only Load (GET /health and friends
	// would otherwise repeat the same WARN on every poll).
	paths := make([]string, 0, len(unknownKeys))
	for path := range unknownKeys {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		cfg.ConfigWarnings = append(cfg.ConfigWarnings, unknownKeysWarning(path, unknownKeys[path]))
	}
	cfg.ConfigWarnings = append(cfg.ConfigWarnings, misnamed...)
	// A stored host that spells the admin panel's hostname with a port routes
	// under the same key as the front door. Reported here, where the settings
	// are known; Config.Warnings leaves out the compiled front door's key.
	if settings.AdminEdge.Enabled {
		key := model.DomainKey(model.AdminEdgeHostname(settings.ExternalBaseURL))
		if msg, ok := withAdminEdgeClaim(cfg, settings).DomainKeyCollisions()[key]; ok {
			cfg.ConfigWarnings = append(cfg.ConfigWarnings, msg+fmt.Sprintf(" (%q is the admin front door, settings.adminEdge); edit the other host's domains (new writes with such a collision are refused)", model.AdminEdgeHostName))
		}
	}
	// A discovery template or profile naming an object that is missing or not
	// usable is refused on every write path, so one here arrived out of band
	// (a hand edit, a git pull, or a write from before the check). It still
	// loads: refusing it would turn a stored config into a daemon that does not
	// start.
	if err := discoveryRefs(cfg, settings); err != nil {
		cfg.ConfigWarnings = append(cfg.ConfigWarnings, strings.ReplaceAll(err.Error(), "\n", "; ")+
			" (discovery reconcile fails for hosts derived from that template or profile until the reference is fixed)")
	}
	// The same for the admin login: a config that locks operators out still
	// serves traffic, so it is reported, not refused.
	login := settings.AdminLoginIssues(cfg)
	if login.Lockout != nil {
		cfg.ConfigWarnings = append(cfg.ConfigWarnings, login.Lockout.Error()) // names the unresolved ones too
	} else {
		for _, err := range login.Unresolved {
			cfg.ConfigWarnings = append(cfg.ConfigWarnings, err.Error())
		}
	}
	cfg.ConfigWarnings = append(cfg.ConfigWarnings, settings.FieldIssueWarnings()...)

	return cfg, settings, nil
}

// startWrite is called by every write right before it changes the first file. A
// request that is already cancelled, or a repository another git process holds,
// ends here with nothing touched. From here on the write runs on the returned
// context, which no request can cancel: a client that disconnects must not stop
// git half way through a tree change, or between a commit and the reply. Each
// git command has its own timeout (gitStepTimeout). Callers hold s.mu.
func (s *Store) startWrite(ctx context.Context) (context.Context, error) {
	if err := ctx.Err(); err != nil {
		return ctx, err
	}
	if err := s.git.ClearLocks(ctx, false); err != nil {
		return ctx, err
	}
	return context.WithoutCancel(ctx), nil
}

// commitLocked is git's CommitAll with an unambiguous result: an error means
// the change is not in HEAD and the index matches HEAD again, so the caller only
// has to put its files back. git can fail after it moved HEAD (killed while it
// was finishing up); undoing that write on disk would make the next commit
// revert it without a word, so it counts as the success it is. A moved HEAD
// alone does not prove that: a hook or an operator can have committed something
// else, which also makes git refuse this commit. Only a clean tree does, and
// without one the commit is tried once more on the new HEAD. ctx comes from
// startWrite. Callers hold s.mu.
func (s *Store) commitLocked(ctx context.Context, message string, author Author) (string, error) {
	before, err := s.git.Head(ctx)
	if err != nil {
		return "", err
	}
	sha, err := s.git.CommitAll(ctx, message, author)
	if err == nil {
		return sha, nil
	}
	if after, herr := s.git.Head(ctx); herr == nil && after != before {
		if clean, cerr := s.git.IsClean(ctx); cerr == nil && clean {
			log.Warn().Err(err).Str("commit", after).Msg("config store: git reported an error after it had committed; the change is stored")
			return after, nil
		}
		log.Warn().Err(err).Str("head", after).Msg("config store: another commit landed during this one; trying once more")
		if sha, err = s.git.CommitAll(ctx, message, author); err == nil {
			if sha == "" { // nothing left to commit: it was stored after all
				return after, nil
			}
			return sha, nil
		}
	}
	if rerr := s.git.ResetIndex(ctx); rerr != nil {
		log.Error().Err(rerr).Msg("config store: could not reset the git index after a failed commit")
	}
	return "", err
}

// Save validates obj, verifies the whole resulting config still has intact
// references, writes the object's YAML file, and commits. The commit is
// authored by the operator who made the change.
func (s *Store) Save(ctx context.Context, obj model.Object, author Author) (string, error) {
	return s.save(ctx, obj, author, false)
}

// Create is Save for a new object only: it refuses with ErrExists when an
// object of that kind and name is already stored. Save is an upsert, which is
// right for an editor but not for a "create" action, where a name collision
// would silently replace another object's whole file.
func (s *Store) Create(ctx context.Context, obj model.Object, author Author) (string, error) {
	return s.save(ctx, obj, author, true)
}

func (s *Store) save(ctx context.Context, obj model.Object, author Author, createOnly bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rel, out, exists, strays, err := s.prepareSaveLocked(obj, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if createOnly && exists {
		return "", fmt.Errorf("%s %q: %w", obj.Kind(), obj.GetMeta().Name, ErrExists)
	}
	path := filepath.Join(s.dir, rel)
	if exists && unchangedOnDisk(s.dir, path, out) {
		// Nothing but the timestamps would differ: write and commit nothing and
		// return no commit, the same "nothing to commit" signal CommitAll gives a
		// clean tree (the API sends it as an empty X-Config-Commit, which the UI
		// shows as "No changes"). Only on a clean tree: the file on disk is what
		// HEAD holds then. A dirty tree (a commit that failed after the write, a
		// hand edit) falls through, so the retry commits what is there.
		if clean, err := s.git.IsClean(ctx); err == nil && clean {
			return "", nil
		}
	}
	snaps := make([]fileState, 0, 1+len(strays))
	for _, p := range append([]string{path}, strays...) {
		snap, err := snapshotFile(s.dir, p)
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	// The object moves to its own file: its old, differently named file goes
	// in the same commit, so the object is never stored twice. Removed before
	// the write, as in SaveBatch, so a remove can never take the new file with
	// it.
	for _, p := range strays {
		if err := removeFile(p); err != nil && !os.IsNotExist(err) {
			restoreFiles(snaps)
			return "", err
		}
	}
	if err := writeYAML(s.dir, path, out); err != nil {
		restoreFiles(snaps)
		return "", err
	}
	msg := fmt.Sprintf("%s %q: update", obj.Kind(), obj.GetMeta().Name)
	sha, err := s.commitLocked(ctx, msg, author)
	if err != nil {
		// A write that is on disk but not committed would go live at the next
		// reload and be swept into the next writer's commit.
		restoreFiles(snaps)
		return "", err
	}
	return sha, nil
}

// unchangedOnDisk reports whether out serializes to the same document as the
// file already at path, ignoring createdAt and updatedAt. Any read or parse
// failure reports false, so the caller falls through to a normal write.
func unchangedOnDisk(root, path string, out any) bool {
	disk, err := readInDir(root, path)
	if err != nil {
		return false
	}
	want, err := yaml.Marshal(out)
	if err != nil {
		return false
	}
	a, ok := withoutTimes(disk)
	if !ok {
		return false
	}
	b, ok := withoutTimes(want)
	return ok && bytes.Equal(a, b)
}

// withoutTimes re-marshals a YAML document with its top-level createdAt and
// updatedAt dropped, giving a canonical form to compare.
func withoutTimes(b []byte) ([]byte, bool) {
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, false
	}
	delete(m, "createdAt")
	delete(m, "updatedAt")
	n, err := yaml.Marshal(m)
	return n, err == nil
}

// DryRun runs exactly the checks Save runs and returns the object's path
// relative to the config dir (slash-separated, e.g. "proxy-hosts/app.yaml") and
// the YAML bytes Save would write there. It writes and commits nothing.
func (s *Store) DryRun(ctx context.Context, obj model.Object) (string, []byte, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rel, out, exists, _, err := s.prepareSaveLocked(obj, time.Now().UTC())
	if err != nil {
		return "", nil, false, err
	}
	b, err := yaml.Marshal(out)
	if err != nil {
		return "", nil, false, err
	}
	return filepath.ToSlash(rel), b, exists, nil
}

// prepareSaveLocked is the validation Save and DryRun share, so a preview can
// never pass where the real write would fail. It returns the object's path
// relative to the config dir, the timestamp-stamped value to marshal and
// whether an object of that name is already stored (the write would be an
// update), and the object's other files to remove (see kindFiles.strays).
// Callers hold s.mu (read or write).
func (s *Store) prepareSaveLocked(obj model.Object, now time.Time) (string, any, bool, []string, error) {
	if err := obj.Validate(); err != nil {
		return "", nil, false, nil, err
	}
	dir, ok := kindDir[obj.Kind()]
	if !ok {
		return "", nil, false, nil, fmt.Errorf("unknown object kind %q", obj.Kind())
	}

	// Referential-integrity gate: apply this object to the current config and
	// validate the whole graph BEFORE writing, so no dangling reference is ever
	// committed.
	cfg, settings, err := s.loadLocked()
	if err != nil {
		return "", nil, false, nil, err
	}
	meta := obj.GetMeta()
	if settings.AdminEdge.Enabled && obj.Kind() == "ProxyHost" && meta.Name == model.AdminEdgeHostName {
		return "", nil, false, nil, fmt.Errorf("proxy host %q: the name is reserved for the admin edge while settings.adminEdge is on", meta.Name)
	}
	// Captured BEFORE withObject: upsert() below replaces a same-named element
	// of cfg's slice in place, and withObject's shallow copy of cfg shares that
	// slice's backing array, so cfg itself would otherwise be mutated to look
	// like the incoming (not-yet-stamped) object by the time it is consulted.
	existing, _ := findObject(cfg, obj.Kind(), meta.Name)
	collisions := domainKeyOwners(cfg, settings)
	storedPages := cfg.ErrorPagesByHost()
	invalid := cfg.InvalidDomains()
	refs := settingsRefErrors(cfg, settings)
	issues := cfg.FieldIssues()
	merged := withObject(&cfg, obj)
	if err := merged.Validate(); err != nil {
		return "", nil, false, nil, err
	}
	if err := checkAdminEdge(merged, settings); err != nil {
		return "", nil, false, nil, err
	}
	if err := checkSettingsRefs(refs, merged, settings, false); err != nil {
		return "", nil, false, nil, err
	}
	if err := s.checkGeoAvailable(merged); err != nil {
		return "", nil, false, nil, err
	}
	if lits := model.LiteralSecrets(merged); len(lits) > 0 {
		return "", nil, false, nil, fmt.Errorf("refusing to commit literal secret(s): %v; use ${ENV:...} or ${FILE:...} placeholders", lits)
	}
	if err := checkDomainKeysLocked(collisions, merged, settings); err != nil {
		return "", nil, false, nil, err
	}
	if err := model.InvalidDomainsError(invalid, merged.InvalidDomains()); err != nil {
		return "", nil, false, nil, err
	}
	if err := model.NewFieldIssuesError(issues, merged.FieldIssues()); err != nil {
		return "", nil, false, nil, err
	}
	if err := merged.CheckNewErrorPageTemplates(storedPages); err != nil {
		return "", nil, false, nil, err
	}
	// The disk still holds the stored config here, so loadLocked is "current".
	if err := s.checkCompilesLocked(merged, settings, s.loadLocked); err != nil {
		return "", nil, false, nil, err
	}
	strays, err := s.batchStraysLocked([]model.Object{obj})
	if err != nil {
		return "", nil, false, nil, err
	}
	return filepath.Join(dir, meta.Name+".yaml"), stampTimes(obj, existing, now), existing != nil, strays, nil
}

// Delete removes the named object of the given kind. It refuses the delete if
// doing so would leave a dangling reference (e.g. removing a certificate still
// used by a host), surfacing the referrers instead. On success it removes the
// YAML file and commits.
func (s *Store) Delete(ctx context.Context, kind, name string, author Author) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := model.ValidateName(name); err != nil {
		return "", err
	}
	dir, ok := kindDir[kind]
	if !ok {
		return "", fmt.Errorf("unknown object kind %q", kind)
	}
	path := filepath.Join(s.dir, dir, name+".yaml")
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("%s %q: %w", kind, name, ErrNotFound)
	}

	cfg, settings, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	// The checks below are about the object NAMED name, the removal is of the
	// file name.yaml: they must be the same object.
	if err := s.checkFileHolds(path, name); err != nil {
		return "", err
	}
	if err := withoutObject(&cfg, kind, name).Validate(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrDanglingRef, err)
	}
	if err := checkAdminEdge(withoutObject(&cfg, kind, name), settings); err != nil {
		return "", fmt.Errorf("%w: %v", ErrDanglingRef, err)
	}
	if err := checkSettingsRefs(settingsRefErrors(cfg, settings), withoutObject(&cfg, kind, name), settings, false); err != nil {
		return "", fmt.Errorf("%w: %v", ErrDanglingRef, err)
	}

	snap, err := snapshotFile(s.dir, path)
	if err != nil {
		return "", err
	}
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("%s %q: delete", kind, name)
	sha, err := s.commitLocked(ctx, msg, author)
	if err != nil {
		restoreFiles([]fileState{snap})
		return "", err
	}
	return sha, nil
}

// SaveBatch writes many objects in a single commit. It merges them onto the
// current config, validates the whole graph once, and only then writes every
// file and commits - so a bulk write lands atomically as one revision, or
// fails without writing a partial, invalid state.
func (s *Store) SaveBatch(ctx context.Context, objs []model.Object, message string, author Author) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, settings, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	// Captured BEFORE the merge loop below: upsert() replaces a same-named
	// element of a slice in place, and withObject's shallow copy shares that
	// slice's backing array with cfg, so cfg would otherwise be mutated to
	// look like the incoming (not-yet-stamped) objects by the time it is
	// consulted for CreatedAt preservation.
	existingByIndex := make([]model.Object, len(objs))
	for i, o := range objs {
		existingByIndex[i], _ = findObject(cfg, o.Kind(), o.GetMeta().Name)
	}
	collisions := domainKeyOwners(cfg, settings)
	storedPages := cfg.ErrorPagesByHost()
	invalid := cfg.InvalidDomains()
	refs := settingsRefErrors(cfg, settings)
	issues := cfg.FieldIssues()
	merged := cfg
	for _, o := range objs {
		merged = withObject(&merged, o)
	}
	if err := merged.Validate(); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := checkAdminEdge(merged, settings); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := checkSettingsRefs(refs, merged, settings, false); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := s.checkGeoAvailable(merged); err != nil {
		return "", err
	}
	if lits := model.LiteralSecrets(merged); len(lits) > 0 {
		return "", fmt.Errorf("refusing to commit literal secret(s): %v; use ${ENV:...} or ${FILE:...} placeholders", lits)
	}
	if err := checkDomainKeysLocked(collisions, merged, settings); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := merged.CheckNewErrorPageTemplates(storedPages); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := model.InvalidDomainsError(invalid, merged.InvalidDomains()); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := model.NewFieldIssuesError(issues, merged.FieldIssues()); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := s.checkCompilesLocked(merged, settings, s.loadLocked); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	strays, err := s.batchStraysLocked(objs)
	if err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}

	// Snapshot every path the batch touches, so a failure below puts the tree
	// back, the removed strays included.
	snaps := make([]fileState, 0, len(strays)+len(objs))
	for _, p := range strays {
		snap, err := snapshotFile(s.dir, p)
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}
	for _, o := range objs {
		snap, err := snapshotFile(s.dir, filepath.Join(s.dir, kindDir[o.Kind()], o.GetMeta().Name+".yaml"))
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	// Strays go first: a file one member leaves may be the file another member
	// is written to.
	wrote := len(strays) > 0
	for _, p := range strays {
		if err := removeFile(p); err != nil && !os.IsNotExist(err) {
			restoreFiles(snaps)
			return "", err
		}
	}
	now := time.Now().UTC()
	for i, o := range objs {
		path := filepath.Join(s.dir, kindDir[o.Kind()], o.GetMeta().Name+".yaml")
		out := stampTimes(o, existingByIndex[i], now)
		if existingByIndex[i] != nil && unchangedOnDisk(s.dir, path, out) {
			continue // leave the file and its updatedAt alone
		}
		wrote = true
		if err := writeYAML(s.dir, path, out); err != nil {
			restoreFiles(snaps)
			return "", err
		}
	}
	// Every member unchanged: no commit, as in save. Only on a clean tree, so a
	// dirty one (a failed earlier commit) is still swept in by the commit below.
	if !wrote {
		if clean, err := s.git.IsClean(ctx); err == nil && clean {
			return "", nil
		}
	}
	if message == "" {
		message = "Import configuration"
	}
	sha, err := s.commitLocked(ctx, message, author)
	if err != nil {
		restoreFiles(snaps)
		return "", err
	}
	return sha, nil
}

// ObjectRef names one object for ApplyBatch's delete list.
type ObjectRef struct {
	Kind string
	Name string
}

// ApplyGuard authorises ApplyBatch to touch one object that ALREADY exists in
// the config, and is consulted under the store lock against the freshly loaded
// state - not against whatever the caller planned from. Returning an error skips
// that single upsert or delete; it never fails the batch.
//
// It exists because a caller's plan is computed from a pre-network snapshot: the
// Ingress reconciler loads the config, spends seconds listing the cluster, and
// only then applies. An object created, deleted or relabelled inside that window
// would otherwise be written or removed on the strength of an ownership check
// made against state that no longer exists.
type ApplyGuard func(existing model.Object) error

// findObject returns the object of the given kind and name in cfg, if present.
func findObject(cfg model.Config, kind, name string) (model.Object, bool) {
	var list []model.Object
	switch kind {
	case "ProxyHost":
		for _, o := range cfg.ProxyHosts {
			list = append(list, o)
		}
	case "RedirectHost":
		for _, o := range cfg.RedirectHosts {
			list = append(list, o)
		}
	case "StreamHost":
		for _, o := range cfg.StreamHosts {
			list = append(list, o)
		}
	case "ParkedHost":
		for _, o := range cfg.ParkedHosts {
			list = append(list, o)
		}
	case "Certificate":
		for _, o := range cfg.Certificates {
			list = append(list, o)
		}
	case "ClientCA":
		for _, o := range cfg.ClientCAs {
			list = append(list, o)
		}
	case "DNSProvider":
		for _, o := range cfg.DNSProviders {
			list = append(list, o)
		}
	case "IdentityProvider":
		for _, o := range cfg.IdentityProviders {
			list = append(list, o)
		}
	case "UpstreamGroup":
		for _, o := range cfg.UpstreamGroups {
			list = append(list, o)
		}
	case "AccessList":
		for _, o := range cfg.AccessLists {
			list = append(list, o)
		}
	case "Middleware":
		for _, o := range cfg.Middlewares {
			list = append(list, o)
		}
	case "APIToken":
		for _, o := range cfg.APITokens {
			list = append(list, o)
		}
	}
	for _, o := range list {
		if o.GetMeta().Name == name {
			return o, true
		}
	}
	return nil, false
}

// fileState is one config file as it was before a batch touched it, so the batch
// can be undone if any later step fails.
type fileState struct {
	path   string
	data   []byte
	mode   os.FileMode // permission bits
	exists bool
	// link is the target of a symbolic link at path (a link inside the config
	// dir, see readInDir). A write replaces such a link and a delete removes
	// it, so the undo has to put the link back, not a copy of its file.
	link string
}

// snapshotFile captures a file's current contents (or its absence).
func snapshotFile(root, path string) (fileState, error) {
	b, err := readInDir(root, path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileState{path: path}, nil
		}
		return fileState{}, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fileState{}, err
	}
	f := fileState{path: path, data: b, mode: fi.Mode().Perm(), exists: true}
	if fi.Mode()&os.ModeSymlink != 0 {
		if f.link, err = os.Readlink(path); err != nil {
			return fileState{}, err
		}
	}
	return f, nil
}

// restoreFiles puts every snapshotted path back the way it was. It is a
// best-effort undo run on a failure path, so it reports rather than returns.
func restoreFiles(snaps []fileState) {
	for _, f := range snaps {
		var err error
		if f.link != "" {
			err = restoreLink(f)
		} else if f.exists {
			err = replaceFile(f.path, f.data, f.mode)
		} else if err = os.Remove(f.path); os.IsNotExist(err) {
			err = nil
		}
		if err != nil {
			log.Error().Err(err).Str("path", f.path).
				Msg("config store: could not roll back a failed batch; the working tree may hold uncommitted changes")
		}
	}
}

// replaceFile writes data to path with the given permission bits: a temporary
// file in the same directory, renamed over path, so the content is never
// readable under wider permissions and a read-only file can be put back.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // a no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// restoreLink puts the link f held back at f.path. The link's target was never
// written (writes replace the link), so only the link itself comes back. It is
// created under a temporary name in the same directory and renamed over what
// the write left at the path, so the path is never left empty: a gap there
// would be committed by the next writer as the object's deletion.
func restoreLink(f fileState) error {
	if cur, err := os.Readlink(f.path); err == nil && cur == f.link {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	tmp.Close()
	if err := os.Remove(name); err != nil {
		return err
	}
	if err := symlinkFile(f.link, name); err != nil {
		return err
	}
	if err := os.Rename(name, f.path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// ApplyBatch writes every object in upserts and removes every object named in
// deletes as ONE commit. It is SaveBatch plus removals: the whole merged graph
// (upserts applied, deletes removed) is validated once - including the
// dangling-reference check Delete performs per object - before anything touches
// the working tree, so a batch is all-or-nothing and never commits an
// intermediate state that never existed as a whole.
//
// It exists for the Ingress-discovery reconciler, whose unit of work is a whole
// reconcile: a poll that adds two hosts and removes one is a single revision an
// operator can read and revert, not four commits with a reload, webhook and DNS
// trigger apiece (see design/ingress-discovery.md section 2).
//
// An empty batch is a no-op: it returns ("", nil) without committing, so a
// steady-state reconcile produces no empty revisions. A delete naming an object
// that does not exist is skipped rather than failing the batch - the reconciler
// works from a snapshot, and an object removed underneath it is already in the
// desired end state.
//
// guard (may be nil) re-checks ownership of every object that already exists,
// under this lock and against the state just loaded, closing the window between
// the caller planning the batch and the batch landing. A guarded-away object is
// skipped, and a batch left with nothing to do returns ("", nil).
//
// Atomicity is enforced, not assumed: every file the batch touches is
// snapshotted first, and a failed write, removal or commit rolls the working
// tree back. Leaving it mutated but uncommitted would make the next Load see
// changes the caller was told had failed - and the following unrelated commit
// would sweep them in.
func (s *Store) ApplyBatch(ctx context.Context, upserts []model.Object, deletes []ObjectRef, message string, author Author, guard ApplyGuard) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, settings, err := s.loadLocked()
	if err != nil {
		return "", err
	}

	applied := make([]model.Object, 0, len(upserts))
	// appliedExisting is parallel to applied: the object on disk under the same
	// kind/name before this batch touched it, or nil if applied[i] is new.
	// Looked up and captured HERE, before withObject below mutates merged -
	// which shares cfg's slice backing arrays, so cfg itself would otherwise be
	// mutated to look like the incoming (not-yet-stamped) object by the time it
	// is consulted for CreatedAt preservation at write time.
	appliedExisting := make([]model.Object, 0, len(upserts))
	var removals []string
	files := map[string]kindFiles{}
	collisions := domainKeyOwners(cfg, settings)
	storedPages := cfg.ErrorPagesByHost()
	invalid := cfg.InvalidDomains()
	refs := settingsRefErrors(cfg, settings)
	// A value a stored discovery template holds is stamped on every host
	// derived from it, so it is not new here (see NewFieldIssuesError).
	issues := append(cfg.FieldIssues(), settings.FieldIssues()...)
	// The stored objects a delete names, captured for the guard before
	// withObject below can overwrite cfg's shared backing arrays.
	delExisting := map[ObjectRef]model.Object{}
	for _, ref := range deletes {
		if o, ok := findObject(cfg, ref.Kind, ref.Name); ok {
			delExisting[ref] = o
		}
	}
	merged := cfg
	for _, o := range upserts {
		if err := o.Validate(); err != nil {
			return "", err
		}
		if _, ok := kindDir[o.Kind()]; !ok {
			return "", fmt.Errorf("unknown object kind %q", o.Kind())
		}
		existing, existsOK := findObject(cfg, o.Kind(), o.GetMeta().Name)
		// ApplyBatch has exactly two callers, both automatic reconcilers (Ingress
		// and Docker discovery - see cmd/gpm/main.go): every write through here is
		// unattended, unlike Save/SaveBatch's explicit operator PUT. A file with
		// unknown keys was written by a newer gpm (see docs/operations/upgrading.md
		// #rollback); an unattended overwrite would silently finish dropping them
		// the moment this object is next read and re-marshalled. Skip it instead -
		// an operator's explicit PUT on the object is exempt from this check and
		// can still update it.
		if existsOK {
			refused := s.autoWriteRefusedLocked(existing)
			if !refused {
				// The same rule for a file the write would remove (an object stored
				// under another file name).
				dir := kindDir[o.Kind()]
				k, ok := files[dir]
				if !ok {
					if k, err = s.kindFilesLocked(dir); err != nil {
						return "", err
					}
					files[dir] = k
				}
				strays, _ := k.strays(o.GetMeta().Name)
				for _, p := range strays {
					refused = refused || unknownKeysAtPath(s.dir, p, existing)
				}
			}
			if refused {
				log.Warn().Str("kind", o.Kind()).Str("name", o.GetMeta().Name).
					Msg("config store: batch upsert skipped, the file on disk has unknown keys from a newer gpm; an automatic writer must not risk dropping them (use an explicit API write instead)")
				continue
			}
		}
		if existsOK && guard != nil {
			if err := guard(existing); err != nil {
				log.Warn().Err(err).Str("kind", o.Kind()).Str("name", o.GetMeta().Name).
					Msg("config store: batch upsert skipped, the object on disk is no longer one the caller owns")
				continue
			}
		}
		merged = withObject(&merged, o)
		applied = append(applied, o)
		appliedExisting = append(appliedExisting, existing)
	}
	for _, ref := range deletes {
		if err := model.ValidateName(ref.Name); err != nil {
			return "", err
		}
		dir, ok := kindDir[ref.Kind]
		if !ok {
			return "", fmt.Errorf("unknown object kind %q", ref.Kind)
		}
		path := filepath.Join(s.dir, dir, ref.Name+".yaml")
		if _, err := os.Stat(path); err != nil {
			continue // already gone; the desired end state is satisfied
		}
		if guard != nil {
			existing, ok := delExisting[ref]
			if !ok {
				continue // on disk but not in the loaded config: nothing to authorise
			}
			if err := guard(existing); err != nil {
				log.Warn().Err(err).Str("kind", ref.Kind).Str("name", ref.Name).
					Msg("config store: batch delete skipped, the object on disk is no longer one the caller owns")
				continue
			}
		}
		// Skipped like any object the caller may not touch, not failed: this
		// caller is a reconciler, and an error would stop it on every poll.
		if err := s.checkFileHolds(path, ref.Name); err != nil {
			log.Warn().Err(err).Str("kind", ref.Kind).Str("name", ref.Name).
				Msg("config store: batch delete skipped, the file does not hold the object to delete")
			continue
		}
		merged = withoutObject(&merged, ref.Kind, ref.Name)
		removals = append(removals, path)
	}
	if len(applied) == 0 && len(removals) == 0 {
		return "", nil
	}

	if err := merged.Validate(); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := checkAdminEdge(merged, settings); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := checkSettingsRefs(refs, merged, settings, false); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := s.checkGeoAvailable(merged); err != nil {
		return "", err
	}
	if lits := model.LiteralSecrets(merged); len(lits) > 0 {
		return "", fmt.Errorf("refusing to commit literal secret(s): %v; use ${ENV:...} or ${FILE:...} placeholders", lits)
	}
	if err := checkDomainKeysLocked(collisions, merged, settings); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := model.InvalidDomainsError(invalid, merged.InvalidDomains()); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := model.NewFieldIssuesError(issues, merged.FieldIssues()); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := merged.CheckNewErrorPageTemplates(storedPages); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	if err := s.checkCompilesLocked(merged, settings, s.loadLocked); err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}
	strays, err := s.batchStraysLocked(applied)
	if err != nil {
		return "", fmt.Errorf("batch validation failed: %w", err)
	}

	// Snapshot every path the batch will touch, so any failure below - including a
	// commit cancelled by shutdown - can be undone completely.
	snaps := make([]fileState, 0, len(applied)+len(strays)+len(removals))
	for _, path := range strays {
		snap, err := snapshotFile(s.dir, path)
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}
	for _, o := range applied {
		snap, err := snapshotFile(s.dir, filepath.Join(s.dir, kindDir[o.Kind()], o.GetMeta().Name+".yaml"))
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}
	for _, path := range removals {
		snap, err := snapshotFile(s.dir, path)
		if err != nil {
			return "", err
		}
		snaps = append(snaps, snap)
	}

	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	// Strays go before the writes, as in SaveBatch.
	for _, path := range strays {
		if err := removeFile(path); err != nil && !os.IsNotExist(err) {
			restoreFiles(snaps)
			return "", err
		}
	}
	now := time.Now().UTC()
	for i, o := range applied {
		path := filepath.Join(s.dir, kindDir[o.Kind()], o.GetMeta().Name+".yaml")
		if err := writeYAML(s.dir, path, stampTimes(o, appliedExisting[i], now)); err != nil {
			restoreFiles(snaps)
			return "", err
		}
	}
	for _, path := range removals {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			restoreFiles(snaps)
			return "", err
		}
	}
	if message == "" {
		message = "Apply configuration batch"
	}
	sha, err := s.commitLocked(ctx, message, author)
	if err != nil {
		restoreFiles(snaps)
		return "", err
	}
	return sha, nil
}

// Head returns the current config repo HEAD commit hash.
func (s *Store) Head(ctx context.Context) (string, error) {
	return s.git.Head(ctx)
}

// History returns the git history for one object's file.
func (s *Store) History(ctx context.Context, kind, name string, limit int) ([]Commit, error) {
	if err := model.ValidateName(name); err != nil {
		return nil, err
	}
	dir, ok := kindDir[kind]
	if !ok {
		return nil, fmt.Errorf("unknown object kind %q", kind)
	}
	rel := filepath.Join(dir, name+".yaml")
	return s.git.Log(ctx, rel, limit)
}

// RepoHistory returns the repo-wide config change history.
func (s *Store) RepoHistory(ctx context.Context, limit int) ([]Commit, error) {
	return s.git.Log(ctx, "", limit)
}

// DiffFile is one file's part of a Diff: its path under the config repo and
// the number of added and removed lines.
type DiffFile struct {
	Path      string `json:"path"`
	OldPath   string `json:"oldPath,omitempty"` // set when the file was renamed
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	// Status is "added", "deleted", "renamed" or "modified".
	Status string `json:"status"`
}

// Diff is what changed between two points of the config history.
type Diff struct {
	From      string     `json:"from"` // empty when To is shown against its parent
	To        string     `json:"to"`
	Files     []DiffFile `json:"files"`
	Patch     string     `json:"patch"`
	Truncated bool       `json:"truncated,omitempty"`
}

// Diff returns the config changes one commit introduced (from == "") or the
// changes between two commits, oldest first. Hashes are shape-checked here,
// exactly as Revert does, so a user-supplied value never reaches git as an
// option or a path.
func (s *Store) Diff(ctx context.Context, from, to string) (Diff, error) {
	if !commitHashRe.MatchString(to) {
		return Diff{}, fmt.Errorf("invalid commit hash %q", to)
	}
	if from != "" && !commitHashRe.MatchString(from) {
		return Diff{}, fmt.Errorf("invalid commit hash %q", from)
	}
	patch, err := s.git.Diff(ctx, from, to)
	if err != nil {
		return Diff{}, err
	}
	d := Diff{From: from, To: to, Files: parseDiffFiles(patch)}
	if d.Files == nil {
		d.Files = []DiffFile{}
	}
	// The git side stops reading at MaxDiffBytes; a patch that long was cut.
	// The file list was parsed from what arrived, so it is complete only when
	// the patch is.
	if len(patch) >= MaxDiffBytes {
		d.Truncated = true
	}
	d.Patch = patch
	return d, nil
}

// parseDiffFiles reads the per-file summary out of a unified diff: one entry
// per "diff --git" header, counting the +/- body lines that follow it.
func parseDiffFiles(patch string) []DiffFile {
	var files []DiffFile
	var cur *DiffFile
	for _, line := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			files = append(files, DiffFile{Status: "modified"})
			cur = &files[len(files)-1]
			// "diff --git a/<old> b/<new>"; paths with spaces are not produced
			// by the store (object names are validated), so a split suffices.
			parts := strings.SplitN(strings.TrimPrefix(line, "diff --git "), " b/", 2)
			if len(parts) == 2 {
				cur.OldPath = strings.TrimPrefix(parts[0], "a/")
				cur.Path = parts[1]
				if cur.OldPath == cur.Path {
					cur.OldPath = ""
				}
			}
		case cur == nil:
		case strings.HasPrefix(line, "new file mode"):
			cur.Status = "added"
		case strings.HasPrefix(line, "deleted file mode"):
			cur.Status = "deleted"
		case strings.HasPrefix(line, "rename from "):
			cur.Status = "renamed"
		case strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "--- "):
		case strings.HasPrefix(line, "+"):
			cur.Additions++
		case strings.HasPrefix(line, "-"):
			cur.Deletions++
		}
	}
	return files
}

// commitHashRe matches a git commit hash (short or full); used to keep an
// untrusted revert target from being interpreted as a git option/path.
var commitHashRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// Revert restores the entire config to the state at commit hash and records the
// result as a NEW commit, so forward history is preserved (a revert can itself be
// reverted). The restored config is validated before committing; if it does not
// load cleanly the working tree is rolled back to HEAD and an error is returned.
// Reverting to the current HEAD is a no-op ("" hash, nil error).
func (s *Store) Revert(ctx context.Context, hash string, author Author) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !commitHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid commit hash %q", hash)
	}
	head, err := s.git.Head(ctx)
	if err != nil {
		return "", err
	}
	// Checked while nothing has changed: undoing the failed restore of a hash
	// that does not exist would discard uncommitted hand edits for a typo.
	if err := s.git.HasCommit(ctx, hash); err != nil {
		return "", fmt.Errorf("revert: no commit %q: %w", hash, err)
	}

	// The stored config before the tree changes, for the domain-key and
	// compile checks below (a load error means there is no baseline).
	cur, curSettings, curErr := s.loadLocked()

	// Snapshot the never-reverted directories BEFORE the tree changes, and write
	// them back over the restored tree, so the revert cannot resurrect a rotated
	// or deleted API token digest (see ErrNotRevertible).
	preserved, err := s.snapshotDirs(preservedOnRevert)
	if err != nil {
		return "", fmt.Errorf("revert: snapshot %v: %w", preservedOnRevert, err)
	}
	modes := s.treeModes()
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	undo := func() { s.rollbackTree(ctx, head, preserved, modes) }

	if err := s.git.RestoreTree(ctx, hash); err != nil {
		undo()
		return "", fmt.Errorf("revert: restore tree %q: %w", hash, err)
	}
	if err := s.writeDirs(preserved); err != nil {
		undo()
		return "", fmt.Errorf("revert: preserve %v: %w", preservedOnRevert, err)
	}
	restored, restoredSettings, err := s.loadLocked()
	if err != nil {
		// The restored state is invalid (e.g. schema drift): undo and report.
		undo()
		return "", fmt.Errorf("revert refused, config at %q does not validate: %w", hash, err)
	}
	if err := s.checkGeoAvailable(restored); err != nil {
		// The target config would re-introduce a geo rule with no database to
		// evaluate it: undo the tree change and refuse, committing nothing.
		undo()
		return "", fmt.Errorf("revert refused, config at %q: %w", hash, err)
	}
	// The target config may hold a host that claims the admin front door's
	// hostname (or its reserved name), which the write paths refuse: refuse the
	// revert the same way rather than committing a collision.
	if err := checkAdminEdge(restored, restoredSettings); err != nil {
		undo()
		return "", fmt.Errorf("revert refused, config at %q: %w", hash, err)
	}
	// The write paths refuse a literal secret; a revert to a commit that
	// carried one (from before the rule, or hand-edited) must not bring it
	// back as live config.
	if lits := append(model.LiteralSecrets(restored), model.LiteralSecrets(restoredSettings)...); len(lits) > 0 {
		undo()
		return "", fmt.Errorf("revert refused, config at %q holds literal secret(s): %v", hash, lits)
	}
	if err := s.checkRestoredLocked(restored, restoredSettings, cur, curSettings, curErr); err != nil {
		undo()
		return "", fmt.Errorf("revert refused, config at %q: %w", hash, err)
	}

	s.applyModes(modes, true)
	short := hash
	if len(short) > 12 {
		short = short[:12]
	}
	sha, err := s.commitLocked(ctx, fmt.Sprintf("Revert config to %s", short), author)
	if err != nil {
		// Don't leave the restored-but-uncommitted tree behind: a later write's
		// commit would silently sweep it in.
		undo()
		return "", fmt.Errorf("revert to %q: commit: %w", hash, err)
	}
	return sha, nil
}

// RevertObject restores ONLY the named object's file to its state at commit hash
// and records the result as a NEW commit, leaving every other object untouched -
// unlike the whole-tree Revert, which resets the entire config. The object kind
// selects the managed subdirectory and the name is validated, so the restored
// path is derived from the trusted kind mapping, never from client input (no
// traversal, absolute path, or unknown kind can reach git). After restoring the
// single file the whole config is loaded and validated exactly like Revert; on
// any failure the working tree is rolled back to HEAD and nothing is committed.
// If the object does not exist at the target commit the revert is refused with a
// clear error (a scoped revert never recreates a deletion).
func (s *Store) RevertObject(ctx context.Context, kind, name, hash string, author Author) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !commitHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid commit hash %q", hash)
	}
	if err := model.ValidateName(name); err != nil {
		return "", err
	}
	dir, ok := kindDir[kind]
	if !ok {
		return "", fmt.Errorf("unknown object kind %q", kind)
	}
	for _, d := range preservedOnRevert {
		if d == dir {
			return "", fmt.Errorf("%s %q: %w - restoring an older revision would restore its stored token digest and revive a secret that was rotated or deleted away; create a replacement token instead", kind, name, ErrNotRevertible)
		}
	}
	rel := dir + "/" + name + ".yaml"

	head, err := s.git.Head(ctx)
	if err != nil {
		return "", err
	}
	if err := s.git.HasCommit(ctx, hash); err != nil {
		return "", fmt.Errorf("revert %s %q: no commit %q: %w", kind, name, hash, err)
	}
	cur, curSettings, curErr := s.loadLocked()
	preserved, err := s.snapshotDirs(preservedOnRevert)
	if err != nil {
		return "", fmt.Errorf("revert: snapshot %v: %w", preservedOnRevert, err)
	}
	modes := s.treeModes()
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	undo := func() { s.rollbackTree(ctx, head, preserved, modes) }

	if err := s.git.RestorePath(ctx, hash, rel); err != nil {
		if errors.Is(err, ErrPathNotInCommit) { // git changed nothing
			return "", fmt.Errorf("%s %q is not present at commit %s (a scoped revert cannot recreate a deletion): %w", kind, name, hash, err)
		}
		undo()
		return "", fmt.Errorf("revert %s %q: restore %q from %q: %w", kind, name, rel, hash, err)
	}

	restored, restoredSettings, err := s.loadLocked()
	if err != nil {
		// The single-file restore left the whole config invalid (e.g. it references
		// an object deleted since): undo the file change and refuse.
		undo()
		return "", fmt.Errorf("revert refused, config with %s %q at %q does not validate: %w", kind, name, hash, err)
	}
	if err := s.checkGeoAvailable(restored); err != nil {
		undo()
		return "", fmt.Errorf("revert refused, config at %q: %w", hash, err)
	}
	if err := checkAdminEdge(restored, restoredSettings); err != nil {
		undo()
		return "", fmt.Errorf("revert refused, config at %q: %w", hash, err)
	}
	if lits := append(model.LiteralSecrets(restored), model.LiteralSecrets(restoredSettings)...); len(lits) > 0 {
		undo()
		return "", fmt.Errorf("revert refused, config at %q holds literal secret(s): %v", hash, lits)
	}
	if err := s.checkRestoredLocked(restored, restoredSettings, cur, curSettings, curErr); err != nil {
		undo()
		return "", fmt.Errorf("revert refused, config with %s %q at %q: %w", kind, name, hash, err)
	}

	s.applyModes(modes, true)
	short := hash
	if len(short) > 12 {
		short = short[:12]
	}
	sha, err := s.commitLocked(ctx, fmt.Sprintf("Revert %s/%s to %s", kind, name, short), author)
	if err != nil {
		// Same as Revert: never leave the restored file uncommitted for a later
		// write's commit to sweep in.
		undo()
		return "", fmt.Errorf("revert %s %q to %q: commit: %w", kind, name, hash, err)
	}
	return sha, nil
}

// SaveSettings validates and writes the singleton settings object, then commits.
func (s *Store) SaveSettings(ctx context.Context, settings model.Settings, author Author) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSettingsLocked(ctx, settings, author)
}

// UpdateSettings loads the current settings, applies mutate to them and saves
// the result, all under the store lock, so a section written on its own (the
// saved filters) can never undo a whole-settings write that landed between a
// separate load and save.
func (s *Store) UpdateSettings(ctx context.Context, mutate func(*model.Settings) error, author Author) (model.Settings, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, settings, err := s.loadLocked()
	if err != nil {
		return model.Settings{}, "", err
	}
	if err := mutate(&settings); err != nil {
		return model.Settings{}, "", err
	}
	sha, err := s.saveSettingsLocked(ctx, settings, author)
	return settings, sha, err
}

func (s *Store) saveSettingsLocked(ctx context.Context, settings model.Settings, author Author) (string, error) {
	if err := settings.Validate(); err != nil {
		return "", err
	}
	cfg, curSettings, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	if err := settings.CheckAnnotationPrefixMigration(cfg); err != nil {
		return "", err
	}
	// Settings.Validate can only check the shape of the names settings carry;
	// whether they RESOLVE needs the rest of the config. A dangling
	// certificate/upstreamGroup/middleware/accessList ref in a discovery block is
	// stamped onto every derived host and rejects the whole reconcile batch on
	// every poll, dropping unrelated tenants' changes with it, and with the local
	// form off a provider name that does not resolve can be a total lockout.
	// Cross-check here so the error lands on this write. Like every other write,
	// one that adds no error passes, so a stored bad state can be repaired in
	// steps and does not block an unrelated setting.
	if err := checkSettingsRefs(settingsRefErrors(cfg, curSettings), cfg, settings, true); err != nil {
		return "", err
	}
	// Same again for the admin edge: its middlewares and access lists must
	// resolve, and no stored host may already own the panel's hostname.
	if err := checkAdminEdge(cfg, settings); err != nil {
		return "", err
	}
	// A settings write that turns the edge on or moves the panel's hostname
	// may not add a host spelling that hostname with a port either.
	if err := checkDomainKeysLocked(domainKeyOwners(cfg, curSettings), cfg, settings); err != nil {
		return "", err
	}
	if lits := model.LiteralSecrets(settings); len(lits) > 0 {
		return "", fmt.Errorf("refusing to commit literal secret(s): %v; use ${ENV:...} or ${FILE:...} placeholders", lits)
	}
	if err := settings.ErrorPages.CheckNewTemplates(&curSettings.ErrorPages); err != nil {
		return "", fmt.Errorf("settings: %w", err)
	}
	if err := model.NewFieldIssuesError(curSettings.FieldIssues(), settings.FieldIssues()); err != nil {
		return "", err
	}
	if err := s.checkCompilesLocked(cfg, settings, func() (model.Config, model.Settings, error) {
		return cfg, curSettings, nil
	}); err != nil {
		return "", err
	}
	if settings.SchemaVersion == 0 {
		settings.SchemaVersion = model.SchemaVersion
	}
	// Settings equal to the stored ones as loaded (defaults filled in) write and
	// commit nothing, so a GET then PUT of the same body is a no-op even when
	// settings.yaml leaves a defaulted key such as appName out. Only on a clean
	// tree, as in save.
	if a, err := yaml.Marshal(settings); err == nil {
		if b, err := yaml.Marshal(curSettings); err == nil && bytes.Equal(a, b) {
			if clean, err := s.git.IsClean(ctx); err == nil && clean {
				return "", nil
			}
		}
	}
	path := filepath.Join(s.dir, settingsFile)
	snap, err := snapshotFile(s.dir, path)
	if err != nil {
		return "", err
	}
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	if err := writeYAML(s.dir, path, settings); err != nil {
		return "", err
	}
	sha, err := s.commitLocked(ctx, "Settings: update", author)
	if err != nil {
		restoreFiles([]fileState{snap})
		return "", err
	}
	return sha, nil
}

// LoadDNSLedger reads the DNS record-ownership ledger, together with the config
// repo HEAD it was read at. A missing file is an EMPTY ledger, not an error: that
// is the state every deployment starts in, and it means "gpm owns nothing yet",
// which the reconciler treats as adopt-only - it can never be read as "everything
// is unowned, delete it".
//
// The HEAD is returned because a reconcile is a read-modify-write that spans
// minutes of backend I/O, while a Revert can rewrite the very same file in
// between. Handing that revision back to SaveDNSLedger is what turns a lost
// update into a refusal (see SaveDNSLedger).
func (s *Store) LoadDNSLedger(ctx context.Context) (model.DNSLedger, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	head, err := s.git.Head(ctx)
	if err != nil {
		return model.DNSLedger{}, "", err
	}
	var l model.DNSLedger
	if err := readYAML(s.dir, filepath.Join(s.dir, dnsLedgerFile), &l); err != nil {
		if os.IsNotExist(err) {
			return model.DNSLedger{SchemaVersion: model.SchemaVersion}, head, nil
		}
		return l, head, fmt.Errorf("%s: %w", dnsLedgerFile, err)
	}
	if err := l.Validate(); err != nil {
		return l, head, fmt.Errorf("%s: %w", dnsLedgerFile, err)
	}
	return l, head, nil
}

// ErrLedgerStale is returned by SaveDNSLedger when the config repo has moved on
// since the ledger was read, so writing would silently discard whatever the other
// writer did (in practice: a Revert withdrawing ownership claims). The caller is
// expected to re-read and decide, not to retry blindly.
var ErrLedgerStale = errors.New("dns ledger changed since it was read")

// SaveDNSLedger validates and writes the ledger singleton, then commits. Writing
// an unchanged ledger produces no commit (CommitAll is a no-op on a clean tree),
// so a steady-state reconcile leaves no history noise.
//
// baseHead is the repo HEAD the caller read the ledger at (see LoadDNSLedger).
// If HEAD has moved since, the write is refused with ErrLedgerStale rather than
// clobbering it: the ledger authorises DNS deletions, so re-establishing a claim
// a concurrent revert withdrew is not a lost update anybody can afford. Passing
// "" opts out of the check, for callers that have no revision to offer.
func (s *Store) SaveDNSLedger(ctx context.Context, l model.DNSLedger, author Author, baseHead string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := l.Validate(); err != nil {
		return "", err
	}
	if baseHead != "" {
		head, err := s.git.Head(ctx)
		if err != nil {
			return "", err
		}
		if head != baseHead {
			return "", fmt.Errorf("%w: read at %s, HEAD is now %s", ErrLedgerStale, baseHead, head)
		}
	}
	if l.SchemaVersion == 0 {
		l.SchemaVersion = model.SchemaVersion
	}
	ctx, err := s.startWrite(ctx)
	if err != nil {
		return "", err
	}
	// Unlike every other write, a commit that fails leaves the file in place: the
	// DNS records it lists already exist, a gpm that forgets it made them never
	// removes them, and the next commit of any kind carries the file.
	if err := writeYAML(s.dir, filepath.Join(s.dir, dnsLedgerFile), l); err != nil {
		return "", err
	}
	return s.commitLocked(ctx, "DNS sync ledger: update", author)
}

// LoadAccessListSourceLedger reads the fetched access-list source sets, together
// with the config repo HEAD they were read at. A missing file is an EMPTY ledger,
// not an error: that is the state every deployment starts in, and it means "no
// source has been fetched yet", which the data plane resolves to the empty set -
// a rule that matches nothing. For an allow rule that can never widen access;
// a deny rule on an unfetched feed denies no one, which GET /health reports.
//
// The HEAD is returned for the same reason LoadDNSLedger returns it: a reconcile
// is a read-modify-write spanning seconds of network I/O that a Revert can
// rewrite in between. See SaveAccessListSourceLedger.
func (s *Store) LoadAccessListSourceLedger(ctx context.Context) (model.AccessListSourceLedger, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	head, err := s.git.Head(ctx)
	if err != nil {
		return model.AccessListSourceLedger{}, "", err
	}
	var l model.AccessListSourceLedger
	if err := readYAML(s.dir, filepath.Join(s.dir, accessListSourcesFile), &l); err != nil {
		if os.IsNotExist(err) {
			return model.AccessListSourceLedger{SchemaVersion: model.SchemaVersion}, head, nil
		}
		return l, head, fmt.Errorf("%s: %w", accessListSourcesFile, err)
	}
	if err := l.Validate(); err != nil {
		return l, head, fmt.Errorf("%s: %w", accessListSourcesFile, err)
	}
	return l, head, nil
}

// ErrAccessListLedgerStale is the access-list analogue of ErrLedgerStale: the
// config repo moved on since the ledger was read, so writing would discard what
// the other writer did.
var ErrAccessListLedgerStale = errors.New("access-list source ledger changed since it was read")

// SaveAccessListSourceLedger validates and writes the ledger singleton, then
// commits. Writing an unchanged ledger produces no commit (CommitAll is a no-op
// on a clean tree), so a steady-state fetch leaves no history noise.
//
// baseHead is the repo HEAD the caller read the ledger at. If HEAD has moved
// since, the write is refused with ErrAccessListLedgerStale rather than
// clobbering it - the sets in this file decide who reaches a host, so silently
// re-establishing one a revert withdrew is not an acceptable lost update.
// Passing "" opts out of the check.
func (s *Store) SaveAccessListSourceLedger(ctx context.Context, l model.AccessListSourceLedger, author Author, baseHead string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := l.Validate(); err != nil {
		return "", err
	}
	if baseHead != "" {
		head, err := s.git.Head(ctx)
		if err != nil {
			return "", err
		}
		if head != baseHead {
			return "", fmt.Errorf("%w: read at %s, HEAD is now %s", ErrAccessListLedgerStale, baseHead, head)
		}
	}
	if l.SchemaVersion == 0 {
		l.SchemaVersion = model.SchemaVersion
	}
	path := filepath.Join(s.dir, accessListSourcesFile)
	snap, err := snapshotFile(s.dir, path)
	if err != nil {
		return "", err
	}
	if ctx, err = s.startWrite(ctx); err != nil {
		return "", err
	}
	if err := writeYAML(s.dir, path, l); err != nil {
		return "", err
	}
	sha, err := s.commitLocked(ctx, "Access-list source ledger: update", author)
	if err != nil {
		restoreFiles([]fileState{snap})
		return "", err
	}
	return sha, nil
}

// loadDir reads every object file in root/sub and, alongside them, the set of
// unknown YAML keys found in each (relative path -> keys), so a caller can
// warn about a key an older struct silently dropped without failing the load.
// See model.UnknownYAMLKeys and unknownKeysWarning. A file whose object name is
// not its file name is loaded (identity comes from the YAML name) and reported
// through misnamed, because delete, history and revert derive the file from
// the name and would miss it; a save moves it (see kindFiles.strays).
func loadDir[T any](root, sub string, misnamed *[]string) ([]T, map[string][]string, error) {
	dir := filepath.Join(root, sub)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// A kind dir that is a link to nothing is refused, not read as empty.
			if _, rerr := resolveInDir(root, dir); errors.Is(rerr, ErrSymlinkEscapes) {
				return nil, nil, fmt.Errorf("%s: %w", sub, rerr)
			}
			return nil, nil, nil
		}
		return nil, nil, err
	}
	// A kind dir linked outside is refused even when it holds no file to trip
	// over: the next write would go through it.
	if _, rerr := resolveInDir(root, dir); errors.Is(rerr, ErrSymlinkEscapes) {
		return nil, nil, fmt.Errorf("%s: %w", sub, rerr)
	}
	var out []T
	var warnings map[string][]string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		rel := sub + "/" + e.Name()
		data, err := readInDir(root, filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", rel, err)
		}
		var v T
		if err := yaml.Unmarshal(data, &v); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", rel, err)
		}
		if keys := model.UnknownYAMLKeys(data, &v); len(keys) > 0 {
			if warnings == nil {
				warnings = map[string][]string{}
			}
			warnings[rel] = keys
		}
		if o, ok := any(v).(model.Object); ok && o.GetMeta().Name+".yaml" != e.Name() {
			*misnamed = append(*misnamed, fmt.Sprintf("config: %s: object name %q does not match the file name; delete, history and revert use %s/%s.yaml, and the next save of the object moves it there", rel, o.GetMeta().Name, sub, o.GetMeta().Name))
		}
		out = append(out, v)
	}
	return out, warnings, nil
}

// kindFiles maps the object files of one kind dir to the object names they
// hold, for finding an object stored under a file name that is not its own
// (loadDir loads and warns about such a file).
type kindFiles struct {
	dir    string              // absolute kind dir
	byName map[string][]string // object name -> file names holding it
	byFile map[string]string   // file name -> object name
}

// kindFilesLocked reads every object file in sub. Callers hold s.mu.
func (s *Store) kindFilesLocked(sub string) (kindFiles, error) {
	k := kindFiles{dir: filepath.Join(s.dir, sub), byName: map[string][]string{}, byFile: map[string]string{}}
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return k, nil
		}
		return k, err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		data, err := readInDir(s.dir, filepath.Join(k.dir, e.Name()))
		if err != nil {
			return k, fmt.Errorf("%s/%s: %w", sub, e.Name(), err)
		}
		var meta model.ObjectMeta
		if err := yaml.Unmarshal(data, &meta); err != nil {
			return k, fmt.Errorf("%s/%s: %w", sub, e.Name(), err)
		}
		k.byName[meta.Name] = append(k.byName[meta.Name], e.Name())
		k.byFile[e.Name()] = meta.Name
	}
	return k, nil
}

// strays returns the paths of the files, other than name.yaml, that hold the
// object name, and the object name held by name.yaml when that file holds a
// different object (occupant). A write of the object removes the strays in
// the same commit, so the object never ends up in two files. When the name is
// held by more than one file, the copy that is current is not guessed: no
// stray is returned and a warning is logged.
func (k kindFiles) strays(name string) (strays []string, occupant string) {
	own := name + ".yaml"
	target := filepath.Join(k.dir, own)
	// A name that differs from own only in case is own when the file system
	// resolves both to one file (a case-insensitive one does): removing it
	// would remove the object's own file.
	isOwn := func(f string) bool {
		return f == own || strings.EqualFold(f, own) && sameFile(filepath.Join(k.dir, f), target)
	}
	for f, held := range k.byFile {
		if held != name && isOwn(f) {
			occupant = held
		}
	}
	files := k.byName[name]
	if len(files) > 1 {
		log.Warn().Str("dir", filepath.Base(k.dir)).Str("name", name).Strs("files", files).
			Msg("config store: more than one file holds this object name; none is removed, merge them by hand")
		return nil, occupant
	}
	for _, f := range files {
		if !isOwn(f) {
			strays = append(strays, filepath.Join(k.dir, f))
		}
	}
	return strays, occupant
}

// sameFile reports whether a and b name one file, as the file system says
// after a stat. removeFile removes a stray file. Both are variables so a test
// can stand in for a case-insensitive file system. symlinkFile creates the
// link restoreLink puts back, a variable so a test can make it fail.
var (
	sameFile = func(a, b string) bool {
		ai, err := os.Stat(a)
		if err != nil {
			return false
		}
		bi, err := os.Stat(b)
		return err == nil && os.SameFile(ai, bi)
	}
	removeFile  = os.Remove
	symlinkFile = os.Symlink
)

// batchStraysLocked collects the strays of every object a write stores. A file
// held by another object is refused unless that object is in the same batch:
// it moves out first, because strays are removed before any file is written.
// Callers hold s.mu.
func (s *Store) batchStraysLocked(objs []model.Object) ([]string, error) {
	inBatch := map[string]bool{}
	for _, o := range objs {
		inBatch[o.Kind()+"/"+o.GetMeta().Name] = true
	}
	byDir := map[string]kindFiles{}
	var all []string
	for _, o := range objs {
		dir, known := kindDir[o.Kind()]
		if !known {
			return nil, fmt.Errorf("unknown object kind %q", o.Kind())
		}
		k, ok := byDir[dir]
		if !ok {
			var err error
			if k, err = s.kindFilesLocked(dir); err != nil {
				return nil, err
			}
			byDir[dir] = k
		}
		strays, occupant := k.strays(o.GetMeta().Name)
		if occupant != "" && !inBatch[o.Kind()+"/"+occupant] {
			return nil, errFileOccupied(dir, o.GetMeta().Name, occupant)
		}
		all = append(all, strays...)
	}
	return all, nil
}

// checkFileHolds refuses a removal of the object file at path when it holds an
// object of another name (see ErrFileMismatch). Callers hold s.mu.
func (s *Store) checkFileHolds(path, name string) error {
	var meta model.ObjectMeta
	if err := readYAML(s.dir, path, &meta); err != nil {
		return err
	}
	if meta.Name == name {
		return nil
	}
	file := filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)
	return fmt.Errorf("%s: %w: it holds %q, not %q; rename the file in the config repo to match the object it holds, then retry", file, ErrFileMismatch, meta.Name, name)
}

// errFileOccupied refuses a write whose file is held by another object (a file
// whose object name differs from its file name): writing would replace that
// object without a trace. Saving the other object first moves it to its own
// file.
func errFileOccupied(sub, name, occupant string) error {
	return fmt.Errorf("%s/%s.yaml holds the object %q; save %q first so it moves to its own file", sub, name, occupant, occupant)
}

// mergeUnknownKeyWarnings folds src into dst (both relative-path -> unknown
// keys), for combining loadDir's per-directory result into one load-wide map.
func mergeUnknownKeyWarnings(dst, src map[string][]string) {
	for path, keys := range src {
		dst[path] = keys
	}
}

// AutoWriteRefused reports whether ApplyBatch would skip an upsert of the
// existing object: its file on disk has keys this gpm does not know, so an
// automatic writer must not rewrite it. The discovery planners consult it so
// they never plan a domain handover that depends on a write the store will
// drop (one side of a swap landing alone is a duplicate domain that fails the
// whole batch on every poll).
func (s *Store) AutoWriteRefused(existing model.Object) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.autoWriteRefusedLocked(existing)
}

// autoWriteRefusedLocked is AutoWriteRefused for callers holding s.mu.
func (s *Store) autoWriteRefusedLocked(existing model.Object) bool {
	dir, ok := kindDir[existing.Kind()]
	if !ok {
		return false
	}
	return unknownKeysAtPath(s.dir, filepath.Join(s.dir, dir, existing.GetMeta().Name+".yaml"), existing)
}

// unknownKeysAtPath reports whether the file CURRENTLY on disk at path has
// unknown keys against sample's concrete type - the same check loadDir runs
// at Load, re-run here at write time so an automatic writer sees the file's
// state right now, not what a caller's plan (built seconds or minutes
// earlier) read. A missing or unreadable file has nothing to protect.
func unknownKeysAtPath(root, path string, sample any) bool {
	data, err := readInDir(root, path)
	if err != nil {
		return false
	}
	return len(model.UnknownYAMLKeys(data, sample)) > 0
}

// unknownKeysWarning renders one file's unknown keys as the single WARN
// message logged for it and the string surfaced through Config.Warnings():
// "config: <path>: unknown keys ignored: a.b, c[0].d - written by a newer
// gpm? see docs/operations/upgrading.md#rollback".
func unknownKeysWarning(path string, keys []string) string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	return fmt.Sprintf("config: %s: unknown keys ignored: %s - written by a newer gpm? see docs/operations/upgrading.md#rollback",
		path, strings.Join(sorted, ", "))
}

// snapshotDirs reads every regular file directly under each named config
// subdirectory into memory, with its permissions, keyed by "<sub>/<file>". A
// missing directory is not an error - it just contributes nothing. Callers hold
// s.mu.
func (s *Store) snapshotDirs(subs []string) (map[string]fileState, error) {
	out := map[string]fileState{}
	for _, sub := range subs {
		entries, err := os.ReadDir(filepath.Join(s.dir, sub))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			f, err := snapshotFile(s.dir, filepath.Join(s.dir, sub, e.Name()))
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", sub, e.Name(), err)
			}
			if f.exists {
				out[sub+"/"+e.Name()] = f
			}
		}
	}
	return out, nil
}

// treeModes records the permission bits of every file and directory in the
// config tree, by absolute path. Git stores no more than the executable bit and
// writes files with the process umask, so a revert or restore needs them to put
// a tree back (or carry a file over) without making it readable to more users.
// Callers hold s.mu.
func (s *Store) treeModes() map[string]os.FileMode {
	modes := map[string]os.FileMode{}
	_ = filepath.WalkDir(s.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable: nothing recorded, nothing put back
		}
		if d.IsDir() && d.Name() == ".git" {
			return fs.SkipDir
		}
		if d.IsDir() || d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				modes[path] = fi.Mode().Perm()
			}
		}
		return nil
	})
	return modes
}

// applyModes puts every recorded path that is still there back to its
// permissions. With narrowNew, a config file or kind directory the tree change
// created gets the mode gpm gives a new one instead of what the umask left. A link, and a path
// that now leads outside the config dir, is left alone. Callers hold s.mu.
func (s *Store) applyModes(modes map[string]os.FileMode, narrowNew bool) {
	set := func(path string, mode os.FileMode) {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() == mode {
			return
		}
		if _, err := resolveInDir(s.dir, path); err != nil {
			return
		}
		if err := os.Chmod(path, mode); err != nil {
			log.Error().Err(err).Str("path", path).Msg("config store: could not restore the permissions of a config file")
		}
	}
	for path, mode := range modes {
		set(path, mode)
	}
	if !narrowNew {
		return
	}
	for _, sub := range kindDir {
		path := filepath.Join(s.dir, sub)
		if _, known := modes[path]; !known {
			set(path, 0o750)
		}
	}
	for _, rel := range append(s.configFiles(), dnsLedgerFile, accessListSourcesFile) {
		path := filepath.Join(s.dir, filepath.FromSlash(rel))
		if _, known := modes[path]; !known {
			set(path, 0o640)
		}
	}
}

// rollbackTree undoes a revert or restore that was refused or failed: tree and
// index go back to HEAD, the preserved files (snapshotDirs) are written back,
// and every file gets the permissions it had (treeModes). HEAD is resolved by
// git at that moment, so the tree matches it whatever happened before. Best
// effort, so it reports rather than returns. head is the commit before the
// operation, "" when there was none. ctx comes from startWrite. Callers hold
// s.mu.
func (s *Store) rollbackTree(ctx context.Context, head string, preserved map[string]fileState, modes map[string]os.FileMode) {
	if head == "" {
		return
	}
	if err := s.git.RestoreTree(ctx, "HEAD"); err != nil {
		log.Error().Err(err).Msg("config store: could not roll the working tree back; it may hold uncommitted changes")
	}
	if err := s.writeDirs(preserved); err != nil {
		log.Error().Err(err).Strs("dirs", preservedOnRevert).Msg("config store: could not write the preserved files back")
	}
	s.applyModes(modes, false)
}

// writeDirs makes each snapshotted subdirectory contain exactly the files the
// snapshot holds: files added by the intervening tree change are removed, so a
// token deleted since the revert target stays deleted rather than coming back.
// Callers hold s.mu.
func (s *Store) writeDirs(files map[string]fileState) error {
	for _, sub := range preservedOnRevert {
		full := filepath.Join(s.dir, sub)
		if err := os.MkdirAll(full, 0o750); err != nil {
			return err
		}
		// The tree change may have left the directory as a link: never prune or
		// write through one that leads outside the config dir.
		real, err := resolveInDir(s.dir, full)
		if err != nil {
			return fmt.Errorf("%s: %w", sub, err)
		}
		entries, err := os.ReadDir(real)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if _, keep := files[sub+"/"+e.Name()]; !keep {
				if err := os.Remove(filepath.Join(real, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	for rel, f := range files {
		dst := filepath.Join(s.dir, filepath.FromSlash(rel))
		// os.WriteFile follows a link the tree change left at dst.
		if _, err := resolveInDir(s.dir, dst); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			// A link inside the config dir stays a link; its file gets the content.
			if err := os.WriteFile(dst, f.data, 0o640); err != nil {
				return err
			}
			continue
		}
		mode := f.mode
		if f.link != "" {
			mode = 0o640 // the snapshot was of a link, whose own mode means nothing
		}
		if err := replaceFile(dst, f.data, mode); err != nil {
			return err
		}
	}
	return nil
}

func readYAML(root, path string, v any) error {
	b, err := readInDir(root, path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(b, v)
}

// writeYAML atomically writes v as YAML to path (temp file + rename). The
// write goes to the real location of path's directory and is refused when that
// directory resolves outside root; the rename replaces a link at path itself
// rather than writing through it.
func writeYAML(root, path string, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	dir, err := resolveInDir(root, filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(filepath.Dir(path)), err)
	}
	path = filepath.Join(dir, filepath.Base(path))
	return replaceFile(path, b, 0o640)
}
