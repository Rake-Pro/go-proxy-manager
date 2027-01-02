package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"go.yaml.in/yaml/v3"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st := New(dir, NewExecGit(dir))
	if err := st.Init(context.Background()); err != nil {
		t.Fatalf("init: %v", err)
	}
	return st
}

func sampleHost(name string) model.ProxyHost {
	return model.ProxyHost{
		ObjectMeta: model.ObjectMeta{Name: name},
		Domains:    []string{name + ".example.com"},
		Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.5", Port: 8080},
	}
}

func TestStoreInitAndLoadEmpty(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	cfg, settings, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.ProxyHosts) != 0 {
		t.Fatalf("expected no hosts, got %d", len(cfg.ProxyHosts))
	}
	if !settings.AdminAuth.LocalLoginEnabled {
		t.Fatal("default settings should enable local login")
	}
	head, err := st.Head(ctx)
	if err != nil || head == "" {
		t.Fatalf("expected an initial commit, head=%q err=%v", head, err)
	}
}

func TestStoreSaveLoadRoundTrip(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	commit, err := st.Save(ctx, sampleHost("app"), Author{Name: "admin", Email: "admin@example.com"})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if commit == "" {
		t.Fatal("expected a commit hash")
	}

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].Name != "app" {
		t.Fatalf("round-trip failed: %+v", cfg.ProxyHosts)
	}
	if cfg.ProxyHosts[0].UpdatedAt.IsZero() {
		t.Fatal("expected UpdatedAt to be stamped")
	}

	// File exists where expected.
	if _, err := os.Stat(filepath.Join(st.Dir(), "proxy-hosts", "app.yaml")); err != nil {
		t.Fatalf("expected object file: %v", err)
	}

	// History reflects the save commit.
	hist, err := st.History(ctx, "ProxyHost", "app", 10)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(hist) == 0 || hist[0].Author != "admin" {
		t.Fatalf("expected authored history, got %+v", hist)
	}
}

func TestStoreRejectsDanglingRef(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	bad := sampleHost("app")
	bad.TLS.CertificateRef = "does-not-exist"
	if _, err := st.Save(ctx, bad, Author{}); err == nil {
		t.Fatal("expected save to be rejected for dangling certificate ref")
	}

	// Nothing should have been committed beyond the initial commit.
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.ProxyHosts) != 0 {
		t.Fatalf("expected no hosts persisted, got %d", len(cfg.ProxyHosts))
	}
}

func sampleIdP(name string, secret model.Secret) model.IdentityProvider {
	return model.IdentityProvider{
		ObjectMeta: model.ObjectMeta{Name: name},
		Type:       model.IdPTypeOIDC,
		OIDC: &model.OIDCSpec{
			IssuerURL:    "https://idp.example.com",
			ClientID:     "gpm",
			ClientSecret: secret,
		},
	}
}

func TestStoreRejectsLiteralSecret(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.Save(ctx, sampleIdP("idp", model.Secret("plaintext-secret")), Author{}); err == nil {
		t.Fatal("expected save to be rejected for literal secret")
	}

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.IdentityProviders) != 0 {
		t.Fatalf("expected no idp persisted, got %d", len(cfg.IdentityProviders))
	}
}

func TestStoreAcceptsPlaceholderSecret(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.Save(ctx, sampleIdP("idp", model.Secret("${ENV:OIDC_CLIENT_SECRET}")), Author{}); err != nil {
		t.Fatalf("expected placeholder secret to be accepted, got %v", err)
	}

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.IdentityProviders) != 1 {
		t.Fatalf("expected 1 idp persisted, got %d", len(cfg.IdentityProviders))
	}
}

func TestStoreDeleteRejectsTraversal(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	victim := filepath.Join(filepath.Dir(st.Dir()), "victim.yaml")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	if _, err := st.Delete(ctx, "ProxyHost", "../../victim", Author{}); err == nil {
		t.Fatal("expected delete to reject traversal name")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim file outside dir was touched: %v", err)
	}
}

func TestStoreHistoryRejectsTraversal(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.History(context.Background(), "ProxyHost", "../../etc/x", 10); err == nil {
		t.Fatal("expected history to reject traversal name")
	}
}

func geoAccessList(name string) model.AccessList {
	return model.AccessList{
		ObjectMeta: model.ObjectMeta{Name: name},
		Geo:        &model.AccessListGeo{CountryDeny: []string{"CN"}},
	}
}

// TestSaveRejectsGeoRuleWithoutDB is the reject-at-write gate: with the geo
// predicate reporting "no database", a Save of an AccessList carrying geo rules
// must be refused (ErrGeoDBUnavailable) and commit NOTHING - HEAD is unchanged.
func TestSaveRejectsGeoRuleWithoutDB(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	st.SetGeoAvailability(func() bool { return false }) // no DB loaded

	head, _ := st.Head(ctx)

	_, err := st.Save(ctx, geoAccessList("geoblock"), Author{})
	if err == nil {
		t.Fatal("Save must refuse a geo rule while no GeoIP database is loaded")
	}
	if !errors.Is(err, ErrGeoDBUnavailable) {
		t.Fatalf("want ErrGeoDBUnavailable, got %v", err)
	}
	if after, _ := st.Head(ctx); after != head {
		t.Fatalf("nothing must be committed on reject: head moved %q -> %q", head, after)
	}
}

// TestSaveAllowsGeoRuleWithDB proves the gate does not over-reach: with the
// predicate reporting a loaded database, the identical geo Save succeeds.
func TestSaveAllowsGeoRuleWithDB(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	st.SetGeoAvailability(func() bool { return true }) // DB loaded

	if _, err := st.Save(ctx, geoAccessList("geoblock"), Author{}); err != nil {
		t.Fatalf("Save of a geo rule with a loaded DB should succeed: %v", err)
	}
}

// TestSaveGeoRuleNoPredicateSkipsGate confirms an unwired store (nil predicate,
// e.g. a CLI subcommand) is unaffected by the gate.
func TestSaveGeoRuleNoPredicateSkipsGate(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.Save(context.Background(), geoAccessList("geoblock"), Author{}); err != nil {
		t.Fatalf("with no geo predicate wired the gate must be a no-op: %v", err)
	}
}

func sampleCert(name string) model.Certificate {
	return model.Certificate{
		ObjectMeta: model.ObjectMeta{Name: name},
		Type:       model.CertTypeCustom,
		Domains:    []string{name + ".example.com"},
		Custom:     &model.CustomCertSpec{CertFile: name + ".pem", KeyFile: name + "-key.pem"},
	}
}

// TestRevertObjectRestoresOnlyTarget is the regression guard scenario:
// reverting one proxy host to an earlier commit must restore ONLY that host's
// file and leave every object created after that commit intact - unlike the
// whole-tree Revert, which would wipe the newer objects.
func TestRevertObjectRestoresOnlyTarget(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	v1 := sampleHost("web")
	v1.Upstream.Port = 8080
	target, err := st.Save(ctx, v1, Author{})
	if err != nil {
		t.Fatalf("save v1: %v", err)
	}

	v2 := sampleHost("web")
	v2.Upstream.Port = 9090
	if _, err := st.Save(ctx, v2, Author{}); err != nil {
		t.Fatalf("save v2: %v", err)
	}

	// Objects created AFTER the target commit - these must survive a scoped revert.
	for _, n := range []string{"c1", "c2", "c3"} {
		if _, err := st.Save(ctx, sampleCert(n), Author{}); err != nil {
			t.Fatalf("save cert %s: %v", n, err)
		}
	}

	if _, err := st.RevertObject(ctx, "ProxyHost", "web", target, Author{}); err != nil {
		t.Fatalf("revert object: %v", err)
	}

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].Upstream.Port != 8080 {
		t.Fatalf("host not reverted to v1: %+v", cfg.ProxyHosts)
	}
	if len(cfg.Certificates) != 3 {
		t.Fatalf("scoped revert wiped newer objects: want 3 certs, got %d", len(cfg.Certificates))
	}
}

func TestRevertObjectRejectsBadHash(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.RevertObject(context.Background(), "ProxyHost", "web", "../nope", Author{}); err == nil {
		t.Fatal("expected bad hash to be rejected")
	}
}

func TestRevertObjectRejectsUnknownKind(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.RevertObject(context.Background(), "Bogus", "web", "abc1234", Author{}); err == nil {
		t.Fatal("expected unknown kind to be rejected")
	}
}

func TestRevertObjectRejectsTraversalName(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.RevertObject(context.Background(), "ProxyHost", "../../etc/x", "abc1234", Author{}); err == nil {
		t.Fatal("expected traversal name to be rejected")
	}
}

// TestRevertObjectAbsentAtCommit: reverting to a commit where the object's file
// does not exist yet is refused with ErrPathNotInCommit (a scoped revert never
// recreates a deletion / never resurrects a not-yet-created object).
func TestRevertObjectAbsentAtCommit(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	early, err := st.Save(ctx, sampleHost("first"), Author{})
	if err != nil {
		t.Fatalf("save first: %v", err)
	}
	if _, err := st.Save(ctx, sampleHost("later"), Author{}); err != nil {
		t.Fatalf("save later: %v", err)
	}
	// "later" did not exist at the "early" commit.
	_, err = st.RevertObject(ctx, "ProxyHost", "later", early, Author{})
	if err == nil {
		t.Fatal("expected error reverting an object absent at the target commit")
	}
	if !errors.Is(err, ErrPathNotInCommit) {
		t.Fatalf("want ErrPathNotInCommit, got %v", err)
	}
}

// TestRevertObjectRollsBackOnInvalid: if restoring the single file leaves the
// whole config invalid (a dangling reference), the working tree is rolled back
// to HEAD and nothing is committed.
func TestRevertObjectRollsBackOnInvalid(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.Save(ctx, sampleCert("c1"), Author{}); err != nil {
		t.Fatalf("save cert: %v", err)
	}
	withRef := sampleHost("web")
	withRef.TLS.CertificateRef = "c1"
	target, err := st.Save(ctx, withRef, Author{})
	if err != nil {
		t.Fatalf("save host w/ ref: %v", err)
	}
	// Drop the reference, then remove the cert so the target version is now invalid.
	if _, err := st.Save(ctx, sampleHost("web"), Author{}); err != nil {
		t.Fatalf("save host w/o ref: %v", err)
	}
	if _, err := st.Delete(ctx, "Certificate", "c1", Author{}); err != nil {
		t.Fatalf("delete cert: %v", err)
	}

	head, _ := st.Head(ctx)
	if _, err := st.RevertObject(ctx, "ProxyHost", "web", target, Author{}); err == nil {
		t.Fatal("expected revert to be refused when the restored file dangles")
	}
	if after, _ := st.Head(ctx); after != head {
		t.Fatalf("nothing must be committed on refused revert: head moved %q -> %q", head, after)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load after rollback: %v", err)
	}
	if len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].TLS.CertificateRef != "" {
		t.Fatalf("working tree not rolled back cleanly: %+v", cfg.ProxyHosts)
	}
	// The rollback must leave no staged-but-uncommitted state behind (the
	// checkout stages the restored file into the index, not just the worktree).
	clean, err := st.git.IsClean(ctx)
	if err != nil {
		t.Fatalf("IsClean after rollback: %v", err)
	}
	if !clean {
		t.Fatal("index/worktree dirty after refused revert; rollback incomplete")
	}
}

func sampleToken(name, hash string) model.APIToken {
	return model.APIToken{
		ObjectMeta: model.ObjectMeta{Name: name},
		TokenHash:  hash,
		Scopes:     []string{"proxy-hosts:read"},
	}
}

// The tokenHash field is json:"-" so it never leaves through the API, but it is
// still what has to persist: the YAML round trip must carry it unchanged.
func TestAPITokenHashRoundTrips(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	const hash = "1111111111111111111111111111111111111111111111111111111111111111"
	if _, err := st.Save(ctx, sampleToken("ci", hash), Author{}); err != nil {
		t.Fatalf("save token: %v", err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.APITokens) != 1 {
		t.Fatalf("tokens = %+v", cfg.APITokens)
	}
	if cfg.APITokens[0].TokenHash != hash {
		t.Fatalf("tokenHash = %q, want %q (at-rest persistence must be unchanged)", cfg.APITokens[0].TokenHash, hash)
	}
	b, err := os.ReadFile(filepath.Join(st.Dir(), "api-tokens", "ci.yaml"))
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if !strings.Contains(string(b), "tokenHash:") || !strings.Contains(string(b), hash) {
		t.Fatalf("token file does not carry the digest:\n%s", b)
	}
}

// Rotation has to mean revocation: a scoped revert of an APIToken would restore
// an older tokenHash and silently revive a secret the operator rotated away.
func TestRevertObjectRefusedForAPIToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	const oldHash = "2222222222222222222222222222222222222222222222222222222222222222"
	const newHash = "3333333333333333333333333333333333333333333333333333333333333333"
	before, err := st.Save(ctx, sampleToken("ci", oldHash), Author{})
	if err != nil {
		t.Fatalf("save token: %v", err)
	}
	if _, err := st.Save(ctx, sampleToken("ci", newHash), Author{}); err != nil {
		t.Fatalf("rotate token: %v", err)
	}

	_, err = st.RevertObject(ctx, "APIToken", "ci", before, Author{})
	if err == nil {
		t.Fatal("reverting an API token must be refused")
	}
	if !errors.Is(err, ErrNotRevertible) {
		t.Fatalf("want ErrNotRevertible, got %v", err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.APITokens[0].TokenHash != newHash {
		t.Fatalf("tokenHash = %q, want the rotated-to digest %q", cfg.APITokens[0].TokenHash, newHash)
	}
}

// A whole-tree revert rolls everything else back but must leave api-tokens
// exactly as they are: neither reviving a rotated digest nor resurrecting a
// token that has since been deleted.
func TestRevertPreservesAPITokens(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	const oldHash = "4444444444444444444444444444444444444444444444444444444444444444"
	const newHash = "5555555555555555555555555555555555555555555555555555555555555555"

	if _, err := st.Save(ctx, sampleToken("ci", oldHash), Author{}); err != nil {
		t.Fatalf("save ci: %v", err)
	}
	if _, err := st.Save(ctx, sampleToken("legacy", oldHash), Author{}); err != nil {
		t.Fatalf("save legacy: %v", err)
	}
	target, err := st.Save(ctx, sampleHost("web"), Author{})
	if err != nil {
		t.Fatalf("save host: %v", err)
	}

	// After the revert target: ci is rotated, legacy is deleted, a new host lands.
	if _, err := st.Save(ctx, sampleToken("ci", newHash), Author{}); err != nil {
		t.Fatalf("rotate ci: %v", err)
	}
	if _, err := st.Delete(ctx, "APIToken", "legacy", Author{}); err != nil {
		t.Fatalf("delete legacy: %v", err)
	}
	if _, err := st.Save(ctx, sampleHost("later"), Author{}); err != nil {
		t.Fatalf("save later host: %v", err)
	}

	if _, err := st.Revert(ctx, target, Author{}); err != nil {
		t.Fatalf("revert: %v", err)
	}

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load after revert: %v", err)
	}
	// Everything else really did roll back.
	if len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].Name != "web" {
		t.Fatalf("hosts = %+v, want only web (the revert must still roll other kinds back)", cfg.ProxyHosts)
	}
	if len(cfg.APITokens) != 1 {
		t.Fatalf("tokens = %+v, want only ci (a deleted token must not be resurrected)", cfg.APITokens)
	}
	if cfg.APITokens[0].Name != "ci" || cfg.APITokens[0].TokenHash != newHash {
		t.Fatalf("token = %+v, want ci with the rotated-to digest %q", cfg.APITokens[0], newHash)
	}

	// The preserved state is committed, not just sitting in the working tree.
	clean, err := st.git.IsClean(ctx)
	if err != nil {
		t.Fatalf("is clean: %v", err)
	}
	if !clean {
		t.Fatal("the revert commit must include the preserved api-tokens")
	}
}

// ApplyBatch is the Ingress-discovery reconciler's write primitive: one commit
// for every upsert AND every delete in a run.
func TestApplyBatchUpsertsAndDeletesInOneCommit(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	// Seed two hosts through the ordinary path.
	for _, name := range []string{"keep", "drop"} {
		if _, err := s.Save(ctx, model.ProxyHost{
			ObjectMeta: model.ObjectMeta{Name: name},
			Domains:    []string{name + ".example.com"},
			Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.1", Port: 80},
		}, Author{}); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	before, err := s.RepoHistory(ctx, 100)
	if err != nil {
		t.Fatalf("history: %v", err)
	}

	sha, err := s.ApplyBatch(ctx,
		[]model.Object{
			model.ProxyHost{
				ObjectMeta: model.ObjectMeta{Name: "added"},
				Domains:    []string{"added.example.com"},
				Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.2", Port: 80},
			},
			model.ProxyHost{
				ObjectMeta: model.ObjectMeta{Name: "keep"},
				Domains:    []string{"keep2.example.com"},
				Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.1", Port: 80},
			},
		},
		[]ObjectRef{{Kind: "ProxyHost", Name: "drop"}},
		"Ingress discovery: reconcile (+1 ~1 -1)", Author{}, nil)
	if err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	if sha == "" {
		t.Fatal("ApplyBatch must return the new commit")
	}

	after, err := s.RepoHistory(ctx, 100)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(after) != len(before)+1 {
		t.Fatalf("batch produced %d commits, want exactly 1", len(after)-len(before))
	}
	if after[0].Message != "Ingress discovery: reconcile (+1 ~1 -1)" {
		t.Fatalf("commit message = %q", after[0].Message)
	}

	cfg, _, err := s.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	names := map[string]string{}
	for _, h := range cfg.ProxyHosts {
		names[h.Name] = strings.Join(h.Domains, ",")
	}
	if _, gone := names["drop"]; gone {
		t.Fatal("the deleted host is still present")
	}
	if names["added"] != "added.example.com" || names["keep"] != "keep2.example.com" {
		t.Fatalf("post-batch hosts = %v", names)
	}
}

// A steady-state reconcile must not produce empty revisions.
func TestApplyBatchEmptyIsANoOp(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	before, _ := s.RepoHistory(ctx, 100)
	sha, err := s.ApplyBatch(ctx, nil, nil, "nothing", Author{}, nil)
	if err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	if sha != "" {
		t.Fatalf("an empty batch must not commit, got %q", sha)
	}
	after, _ := s.RepoHistory(ctx, 100)
	if len(after) != len(before) {
		t.Fatalf("an empty batch committed %d revisions", len(after)-len(before))
	}
}

// The batch is all-or-nothing: an invalid member leaves the whole tree untouched.
func TestApplyBatchRejectsInvalidWithoutWriting(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	dir := s.Dir()
	head, _ := s.Head(ctx)

	_, err := s.ApplyBatch(ctx, []model.Object{
		model.ProxyHost{
			ObjectMeta: model.ObjectMeta{Name: "good"},
			Domains:    []string{"good.example.com"},
			Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.1", Port: 80},
		},
		model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "bad"}}, // no domains, no upstream
	}, nil, "batch", Author{}, nil)
	if err == nil {
		t.Fatal("an invalid member must fail the batch")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "proxy-hosts", "good.yaml")); statErr == nil {
		t.Fatal("a rejected batch must write nothing at all")
	}
	if now, _ := s.Head(ctx); now != head {
		t.Fatal("a rejected batch must not commit")
	}
}

// A batch that would leave a dangling reference is refused, exactly like Delete.
func TestApplyBatchRefusesDanglingDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if _, err := s.Save(ctx, sampleCert("wildcard"), Author{}); err != nil {
		t.Fatalf("seed certificate: %v", err)
	}
	if _, err := s.Save(ctx, model.ProxyHost{
		ObjectMeta: model.ObjectMeta{Name: "app"},
		Domains:    []string{"app.example.com"},
		Upstream:   model.Upstream{Scheme: "http", Host: "10.0.0.1", Port: 80},
		TLS:        model.TLSSettings{CertificateRef: "wildcard"},
	}, Author{}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	if _, err := s.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "Certificate", Name: "wildcard"}}, "drop cert", Author{}, nil); err == nil {
		t.Fatal("deleting a referenced certificate in a batch must be refused")
	}
	cfg, _, err := s.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatal("the refused delete must have left the certificate in place")
	}
}

// The reconciler works from a snapshot, so an object already removed underneath
// it is the desired end state, not an error.
func TestApplyBatchIgnoresAbsentDeletes(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	before, _ := s.RepoHistory(ctx, 100)
	sha, err := s.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "ProxyHost", Name: "never-existed"}}, "drop", Author{}, nil)
	if err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	if sha != "" {
		t.Fatal("deleting nothing must not commit")
	}
	after, _ := s.RepoHistory(ctx, 100)
	if len(after) != len(before) {
		t.Fatal("deleting an absent object must not produce a revision")
	}
}

func TestApplyBatchRejectsUnknownKindAndBadName(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if _, err := s.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "Nonsense", Name: "x"}}, "m", Author{}, nil); err == nil {
		t.Fatal("an unknown kind must be refused")
	}
	if _, err := s.ApplyBatch(ctx, nil, []ObjectRef{{Kind: "ProxyHost", Name: "../escape"}}, "m", Author{}, nil); err == nil {
		t.Fatal("a name that is not a valid object name must be refused")
	}
}

// managedByFixture returns a proxy host labelled as one Ingress discovery owns.
func managedByFixture(name string) model.ProxyHost {
	h := sampleHost(name)
	h.Labels = map[string]string{model.ManagedByLabel: model.ManagedByIngressDiscovery}
	return h
}

// ownedByDiscovery is the guard the Ingress reconciler installs.
func ownedByDiscovery(existing model.Object) error {
	if existing.GetMeta().Labels[model.ManagedByLabel] != model.ManagedByIngressDiscovery {
		return errors.New("not owned by ingress discovery")
	}
	return nil
}

// The TOCTOU the guard closes: the caller's plan is made from a snapshot taken
// before a multi-second network list, and ApplyBatch is what finally runs. An
// object relabelled (an operator adopting it) or replaced in that window must be
// left alone, not written or deleted on the strength of the stale plan.
func TestApplyBatchGuardRefusesObjectsThatChangedOwnerSincePlanning(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// The state the caller planned against: both hosts were discovery-owned.
	if _, err := s.SaveBatch(ctx, []model.Object{managedByFixture("adopt"), managedByFixture("drop")}, "seed", Author{}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// The window: an operator takes both over by removing the ownership label.
	adopted, dropped := sampleHost("adopt"), sampleHost("drop")
	if _, err := s.SaveBatch(ctx, []model.Object{adopted, dropped}, "operator adopts", Author{}); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	head, _ := s.Head(ctx)

	// The stale plan lands: rewrite "adopt", delete "drop".
	rewrite := managedByFixture("adopt")
	rewrite.Domains = []string{"rewritten.example.com"}
	sha, err := s.ApplyBatch(ctx, []model.Object{rewrite},
		[]ObjectRef{{Kind: "ProxyHost", Name: "drop"}}, "stale plan", Author{}, ownedByDiscovery)
	if err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	if sha != "" {
		t.Fatalf("nothing was authorised, so nothing may be committed (sha=%q)", sha)
	}
	if now, _ := s.Head(ctx); now != head {
		t.Fatal("a fully guarded-away batch must not move HEAD")
	}

	cfg, _, err := s.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.ProxyHosts) != 2 {
		t.Fatalf("both hosts must survive, got %d", len(cfg.ProxyHosts))
	}
	for _, h := range cfg.ProxyHosts {
		if h.Domains[0] != h.Name+".example.com" {
			t.Fatalf("host %q was clobbered: domains=%v", h.Name, h.Domains)
		}
		if h.Labels[model.ManagedByLabel] != "" {
			t.Fatalf("host %q must keep the operator's labels, got %v", h.Name, h.Labels)
		}
	}
}

// The guard for a delete sees the object as stored, even when the same batch
// also upserts that name.
func TestApplyBatchDeleteGuardSeesStoredObject(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.SaveBatch(ctx, []model.Object{managedByFixture("x")}, "seed", Author{}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	incoming := managedByFixture("x")
	incoming.Domains = []string{"incoming.example.com"}
	var seen []string
	guard := func(existing model.Object) error {
		seen = append(seen, existing.(model.ProxyHost).Domains[0])
		return nil
	}
	if _, err := s.ApplyBatch(ctx, []model.Object{incoming},
		[]ObjectRef{{Kind: "ProxyHost", Name: "x"}}, "upsert and delete", Author{}, guard); err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	if len(seen) != 2 || seen[0] != "x.example.com" || seen[1] != "x.example.com" {
		t.Fatalf("guard saw %v, want the stored object (x.example.com) for the upsert and the delete", seen)
	}
}

// The guard authorises only objects that ALREADY exist: a brand-new object has
// no owner to check, so a create still goes through beside a guarded-away update.
func TestApplyBatchGuardAllowsCreatesAndOwnedObjects(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, err := s.SaveBatch(ctx, []model.Object{managedByFixture("owned"), sampleHost("foreign")}, "seed", Author{}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	owned := managedByFixture("owned")
	owned.Domains = []string{"owned2.example.com"}
	foreign := managedByFixture("foreign")
	foreign.Domains = []string{"stolen.example.com"}

	if _, err := s.ApplyBatch(ctx,
		[]model.Object{managedByFixture("fresh"), owned, foreign},
		nil, "mixed", Author{}, ownedByDiscovery); err != nil {
		t.Fatalf("ApplyBatch: %v", err)
	}
	cfg, _, err := s.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	byName := map[string]model.ProxyHost{}
	for _, h := range cfg.ProxyHosts {
		byName[h.Name] = h
	}
	if _, ok := byName["fresh"]; !ok {
		t.Fatal("a create has no existing owner to check and must go through")
	}
	if got := byName["owned"].Domains[0]; got != "owned2.example.com" {
		t.Fatalf("an owned object must be updated, domains[0]=%q", got)
	}
	if got := byName["foreign"].Domains[0]; got != "foreign.example.com" {
		t.Fatalf("the unowned object must be untouched, domains[0]=%q", got)
	}
}

// failingCommitGit commits normally until armed, then fails - standing in for a
// commit cancelled by shutdown or a git binary that dies mid-batch.
type failingCommitGit struct {
	GitRepo
	fail bool
}

func (g *failingCommitGit) CommitAll(ctx context.Context, message string, author Author) (string, error) {
	if g.fail {
		return "", errors.New("git: commit failed")
	}
	return g.GitRepo.CommitAll(ctx, message, author)
}

// ApplyBatch writes YAML and removes files BEFORE it commits, so a failing commit
// used to leave the working tree mutated but uncommitted: the next Load would
// serve the deletions as live config while the status reported failure, and the
// following unrelated write would sweep the orphaned changes into its commit.
func TestApplyBatchRollsBackWhenTheCommitFails(t *testing.T) {
	dir := t.TempDir()
	git := &failingCommitGit{GitRepo: NewExecGit(dir)}
	s := New(dir, git)
	ctx := context.Background()
	if err := s.Init(ctx); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := s.SaveBatch(ctx, []model.Object{managedByFixture("keep"), managedByFixture("drop")}, "seed", Author{}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	head, _ := s.Head(ctx)
	before, err := os.ReadFile(filepath.Join(dir, "proxy-hosts", "keep.yaml"))
	if err != nil {
		t.Fatalf("read keep.yaml: %v", err)
	}

	git.fail = true
	updated := managedByFixture("keep")
	updated.Domains = []string{"changed.example.com"}
	if _, err := s.ApplyBatch(ctx,
		[]model.Object{updated, managedByFixture("added")},
		[]ObjectRef{{Kind: "ProxyHost", Name: "drop"}},
		"will fail", Author{}, nil); err == nil {
		t.Fatal("a failing commit must fail the batch")
	}

	if _, err := os.Stat(filepath.Join(dir, "proxy-hosts", "added.yaml")); err == nil {
		t.Fatal("a rolled-back batch must not leave the new object behind")
	}
	if _, err := os.Stat(filepath.Join(dir, "proxy-hosts", "drop.yaml")); err != nil {
		t.Fatalf("a rolled-back batch must restore the deleted object: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "proxy-hosts", "keep.yaml"))
	if err != nil {
		t.Fatalf("read keep.yaml: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("an overwritten object must be restored byte for byte:\nbefore=%s\nafter=%s", before, after)
	}
	if now, _ := s.Head(ctx); now != head {
		t.Fatal("HEAD must not move")
	}

	// The decisive check: the tree is clean again, so the next commit cannot
	// silently carry the failed batch with it.
	git.fail = false
	clean, err := git.IsClean(ctx)
	if err != nil {
		t.Fatalf("IsClean: %v", err)
	}
	if !clean {
		t.Fatal("the working tree must be clean after a rolled-back batch")
	}
}

// A discovery template or profile naming an object that does not exist used to
// pass SaveSettings and then wedge the WHOLE reconcile: the reconciler stamps the
// dangling ref onto every derived host, the batch is validated as one graph, and
// the rejection drops every other tenant's change too, on every poll, forever.
// The error has to land on the operator's own write.
func TestSaveSettingsRejectsDanglingDiscoveryRefs(t *testing.T) {
	ctx := context.Background()
	author := Author{Name: "admin", Email: "admin@example.com"}

	base := func() model.IngressDiscoverySettings {
		return model.IngressDiscoverySettings{
			Enabled:               true,
			AllowedDomainSuffixes: []string{"example.com"},
			Template: model.IngressHostTemplate{
				Upstream: model.Upstream{Scheme: "http", Host: "10.0.0.40", Port: 80},
				TLS:      model.TLSSettings{CertificateRef: "wildcard", ForceSSL: true},
			},
		}
	}
	profile := func(mw, al []string) model.IngressHostTemplate {
		return model.IngressHostTemplate{
			Upstream:    model.Upstream{Scheme: "http", Host: "10.0.0.40", Port: 80},
			TLS:         model.TLSSettings{CertificateRef: "wildcard", ForceSSL: true},
			Middlewares: mw,
			AccessLists: al,
		}
	}

	tests := []struct {
		name    string
		mutate  func(*model.IngressDiscoverySettings)
		wantErr string
	}{
		{
			name: "profile names a middleware that does not exist",
			mutate: func(d *model.IngressDiscoverySettings) {
				d.Profiles = map[string]model.IngressHostTemplate{"sso-internal": profile([]string{"nope"}, nil)}
			},
			wantErr: `unknown middleware "nope"`,
		},
		{
			name: "profile names an access list that does not exist",
			mutate: func(d *model.IngressDiscoverySettings) {
				d.Profiles = map[string]model.IngressHostTemplate{"vpn": profile(nil, []string{"ghost-vpn"})}
			},
			wantErr: `unknown accessList "ghost-vpn"`,
		},
		{
			name:    "template names a certificate that does not exist",
			mutate:  func(d *model.IngressDiscoverySettings) { d.Template.TLS.CertificateRef = "no-such-cert" },
			wantErr: `unknown certificate "no-such-cert"`,
		},
		{
			name: "template names an upstream group that does not exist",
			mutate: func(d *model.IngressDiscoverySettings) {
				d.Template.Upstream = model.Upstream{}
				d.Template.UpstreamGroupRef = "no-such-group"
			},
			wantErr: `unknown upstreamGroup "no-such-group"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			if _, err := st.Save(ctx, sampleCert("wildcard"), author); err != nil {
				t.Fatalf("seed certificate: %v", err)
			}
			_, s, err := st.Load(ctx)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			s.IngressDiscovery = base()
			tc.mutate(&s.IngressDiscovery)
			_, err = st.SaveSettings(ctx, s, author)
			if err == nil {
				t.Fatal("SaveSettings accepted a dangling ingressDiscovery reference")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to name the dangling ref (%s)", err, tc.wantErr)
			}
		})
	}

	// And the same shape, all refs resolving, is accepted.
	t.Run("resolvable refs are accepted", func(t *testing.T) {
		st := newTestStore(t)
		for _, o := range []model.Object{
			sampleCert("wildcard"),
			model.AccessList{ObjectMeta: model.ObjectMeta{Name: "lan-vpn"}, Rules: []model.IPRule{{CIDR: "10.0.0.0/8", Action: "allow"}}},
		} {
			if _, err := st.Save(ctx, o, author); err != nil {
				t.Fatalf("seed %s: %v", o.Kind(), err)
			}
		}
		_, s, err := st.Load(ctx)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		s.IngressDiscovery = base()
		s.IngressDiscovery.Template.AccessLists = []string{"lan-vpn"}
		s.IngressDiscovery.Profiles = map[string]model.IngressHostTemplate{"vpn": profile(nil, []string{"lan-vpn"})}
		if _, err := st.SaveSettings(ctx, s, author); err != nil {
			t.Fatalf("SaveSettings rejected a config whose refs all resolve: %v", err)
		}
	})

	// A DISABLED block is a draft: it is not cross-checked, exactly as
	// Settings.Validate does not shape-check it, so half-filled settings never
	// block an unrelated write.
	t.Run("a disabled block is not cross-checked", func(t *testing.T) {
		st := newTestStore(t)
		_, s, err := st.Load(ctx)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		s.IngressDiscovery = base()
		s.IngressDiscovery.Enabled = false
		s.IngressDiscovery.Profiles = map[string]model.IngressHostTemplate{"draft": profile([]string{"not-written-yet"}, nil)}
		if _, err := st.SaveSettings(ctx, s, author); err != nil {
			t.Fatalf("a disabled discovery draft must not block a settings write: %v", err)
		}
	})
}

// A config tree still carrying the retired dead-hosts/ directory must be
// refused - at Init and at every later Load - with an error that names the exact
// git commands that fix it. gpm never renames the directory itself: the store is
// a git working tree, and a silent migration would author a commit the operator
// (and their GitOps source of truth) never made.
func TestLegacyDeadHostsDirectoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dead-hosts"), 0o750); err != nil {
		t.Fatal(err)
	}
	legacy := []byte("name: gone\ndomains: [gone.example.com]\n")
	if err := os.WriteFile(filepath.Join(dir, "dead-hosts", "gone.yaml"), legacy, 0o640); err != nil {
		t.Fatal(err)
	}

	st := New(dir, NewExecGit(dir))
	err := st.Init(context.Background())
	if err == nil {
		t.Fatal("Init accepted a tree still holding config/dead-hosts/")
	}
	for _, want := range []string{"config/dead-hosts/", "config/parked-hosts/", "git mv config/dead-hosts config/parked-hosts"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Init error does not name %q:\n%s", want, err)
		}
	}

	// Same refusal on the reload path, so a follower that pulls an unmigrated
	// tree fails loudly instead of serving a config with no parked hosts in it.
	if _, _, err := st.Load(context.Background()); err == nil {
		t.Fatal("Load accepted a tree still holding config/dead-hosts/")
	}

	// Once the rename has happened the same tree loads clean.
	if err := os.Rename(filepath.Join(dir, "dead-hosts"), filepath.Join(dir, "parked-hosts")); err != nil {
		t.Fatal(err)
	}
	if err := st.Init(context.Background()); err != nil {
		t.Fatalf("init after rename: %v", err)
	}
	cfg, _, err := st.Load(context.Background())
	if err != nil {
		t.Fatalf("load after rename: %v", err)
	}
	if len(cfg.ParkedHosts) != 1 || cfg.ParkedHosts[0].Name != "gone" {
		t.Fatalf("renamed directory did not load as parked hosts: %+v", cfg.ParkedHosts)
	}
}

// TestLoadWarnsOnUnknownKeysInObjectFile is the store-level regression test for
// the rollback problem docs/operations/upgrading.md#rollback describes: a
// config a NEWER gpm wrote, loaded by this one, must still start - but say what
// it silently dropped. A key an older struct does not know about is written
// straight onto a proxy-host file (as a newer gpm's own write would produce,
// not going through Save so the object is otherwise entirely valid) and Load
// must both succeed and surface exactly one warning naming the file, the key
// and the rollback doc anchor.
func TestLoadWarnsOnUnknownKeysInObjectFile(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.Save(ctx, sampleHost("app"), Author{Name: "admin", Email: "admin@example.com"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	path := filepath.Join(st.Dir(), "proxy-hosts", "app.yaml")
	appendYAMLLine(t, path, "futureField: true")

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load must still succeed on an unknown key, got: %v", err)
	}
	if len(cfg.ProxyHosts) != 1 || cfg.ProxyHosts[0].Name != "app" {
		t.Fatalf("expected the host to still load, got %+v", cfg.ProxyHosts)
	}

	warnings := cfg.Warnings()
	want := "config: proxy-hosts/app.yaml: unknown keys ignored: futureField - written by a newer gpm? see docs/operations/upgrading.md#rollback"
	if !containsString(warnings, want) {
		t.Fatalf("Warnings() = %v, want it to contain %q", warnings, want)
	}
}

// TestLoadWarnsOnUnknownKeysInSettings is the settings.yaml analogue of
// TestLoadWarnsOnUnknownKeysInObjectFile.
func TestLoadWarnsOnUnknownKeysInSettings(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	path := filepath.Join(st.Dir(), "settings.yaml")
	appendYAMLLine(t, path, "notifications:\n  futureChannel: true")

	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load must still succeed on an unknown key, got: %v", err)
	}

	warnings := cfg.Warnings()
	want := "config: settings.yaml: unknown keys ignored: notifications.futureChannel - written by a newer gpm? see docs/operations/upgrading.md#rollback"
	if !containsString(warnings, want) {
		t.Fatalf("Warnings() = %v, want it to contain %q", warnings, want)
	}
}

// TestLoadNoUnknownKeyWarningOnCleanConfig is the negative control: a config
// with nothing unrecognised in it must not carry an unknown-key warning.
func TestLoadNoUnknownKeyWarningOnCleanConfig(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.Save(ctx, sampleHost("app"), Author{Name: "admin", Email: "admin@example.com"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, w := range cfg.Warnings() {
		if strings.Contains(w, "unknown keys ignored") {
			t.Errorf("unexpected unknown-key warning on a clean config: %q", w)
		}
	}
}

// appendYAMLLine appends a raw line (or block) to the end of the YAML file at
// path, simulating a field a newer gpm wrote that this one's struct does not
// know about.
func appendYAMLLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	if _, err := f.WriteString("\n" + line + "\n"); err != nil {
		t.Fatalf("append to %s: %v", path, err)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestDiffOneCommitAndBetweenCommits(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	first, err := s.Save(ctx, sampleHost("alpha"), Author{})
	if err != nil {
		t.Fatalf("save alpha: %v", err)
	}
	h := sampleHost("alpha")
	h.Upstream.Port = 9090
	second, err := s.Save(ctx, h, Author{})
	if err != nil {
		t.Fatalf("save alpha again: %v", err)
	}
	third, err := s.Delete(ctx, "ProxyHost", "alpha", Author{})
	if err != nil {
		t.Fatalf("delete alpha: %v", err)
	}

	// One commit against its parent: the port change, one modified file.
	d, err := s.Diff(ctx, "", second)
	if err != nil {
		t.Fatalf("diff second: %v", err)
	}
	if len(d.Files) != 1 || d.Files[0].Status != "modified" || d.Files[0].Path != "proxy-hosts/alpha.yaml" {
		t.Fatalf("files = %+v, want one modified proxy-hosts/alpha.yaml", d.Files)
	}
	// The port line plus the updatedAt stamp every save rewrites.
	if d.Files[0].Additions != 2 || d.Files[0].Deletions != 2 {
		t.Fatalf("counts = +%d -%d, want +2 -2", d.Files[0].Additions, d.Files[0].Deletions)
	}
	if !strings.Contains(d.Patch, "port: 8080") || !strings.Contains(d.Patch, "port: 9090") {
		t.Fatalf("patch does not show the port change:\n%s", d.Patch)
	}

	// The commit that created the file is an addition, even though it is not
	// the root commit (Init made that one).
	d, err = s.Diff(ctx, "", first)
	if err != nil {
		t.Fatalf("diff first: %v", err)
	}
	if len(d.Files) != 1 || d.Files[0].Status != "added" {
		t.Fatalf("files = %+v, want one added file", d.Files)
	}

	// Between two commits: from the creation to the deletion the file is gone.
	d, err = s.Diff(ctx, first, third)
	if err != nil {
		t.Fatalf("diff first..third: %v", err)
	}
	if len(d.Files) != 1 || d.Files[0].Status != "deleted" {
		t.Fatalf("files = %+v, want one deleted file", d.Files)
	}
	if d.From != first || d.To != third {
		t.Fatalf("from/to = %s/%s", d.From, d.To)
	}

	// Untrusted input is shape-checked before git sees it.
	if _, err := s.Diff(ctx, "", "--output=/tmp/x"); err == nil {
		t.Fatal("option-shaped hash accepted")
	}
	if _, err := s.Diff(ctx, "HEAD", second); err == nil {
		t.Fatal("symbolic from accepted")
	}
}

func TestAdminEdgeWritePaths(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	st.SetAdminEdgeUpstream(model.Upstream{Scheme: "http", Host: "127.0.0.1", Port: 8081})
	if _, err := st.Save(ctx, model.AccessList{ObjectMeta: model.ObjectMeta{Name: "lan"}}, Author{}); err != nil {
		t.Fatalf("seed access list: %v", err)
	}
	_, s, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.ExternalBaseURL = "https://gpm.example.com"
	s.AdminAuth.LocalLoginEnabled = true
	s.AdminEdge = model.AdminEdgeSettings{Enabled: true, AccessLists: []string{"lan"}, TLS: model.TLSSettings{ForceSSL: true}}

	// A settings write naming an access list that does not exist is refused.
	bad := s
	bad.AdminEdge.AccessLists = []string{"nope"}
	if _, err := st.SaveSettings(ctx, bad, Author{}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("dangling access list accepted: %v", err)
	}
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	// The compiled view carries the synthetic host; the plain one does not.
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ProxyHosts) != 0 {
		t.Fatalf("Load must not list the admin edge: %+v", cfg.ProxyHosts)
	}
	ccfg, _, err := st.LoadCompiled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ccfg.ProxyHosts) != 1 || ccfg.ProxyHosts[0].Name != model.AdminEdgeHostName || ccfg.ProxyHosts[0].Domains[0] != "gpm.example.com" || ccfg.ProxyHosts[0].Upstream.Port != 8081 {
		t.Fatalf("LoadCompiled hosts = %+v", ccfg.ProxyHosts)
	}

	// A stored host may claim neither the panel's hostname nor the reserved name.
	h := sampleHost("old")
	h.Domains = []string{"gpm.example.com"}
	if _, err := st.Save(ctx, h, Author{}); err == nil || !strings.Contains(err.Error(), "admin panel") {
		t.Fatalf("hostname collision accepted: %v", err)
	}
	h = sampleHost(model.AdminEdgeHostName)
	if _, err := st.Save(ctx, h, Author{}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved name accepted: %v", err)
	}
	// The same collision through a batch write.
	h = sampleHost("batch")
	h.Domains = []string{"gpm.example.com"}
	if _, err := st.SaveBatch(ctx, []model.Object{h}, "batch", Author{}); err == nil || !strings.Contains(err.Error(), "admin panel") {
		t.Fatalf("batch collision accepted: %v", err)
	}

	// The access list the edge names cannot be deleted from under it.
	if _, err := st.Delete(ctx, "AccessList", "lan", Author{}); err == nil || !strings.Contains(err.Error(), "adminEdge") {
		t.Fatalf("referenced access list deleted: %v", err)
	}

	// Turning the edge off releases the hostname and the name.
	s.AdminEdge.Enabled = false
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatalf("save settings off: %v", err)
	}
	h = sampleHost("old")
	h.Domains = []string{"gpm.example.com"}
	if _, err := st.Save(ctx, h, Author{}); err != nil {
		t.Fatalf("hostname free after disabling: %v", err)
	}
	// And the other way round: enabling with a host on the hostname is refused.
	s.AdminEdge.Enabled = true
	if _, err := st.SaveSettings(ctx, s, Author{}); err == nil || !strings.Contains(err.Error(), `"old"`) {
		t.Fatalf("enable over a stored host accepted: %v", err)
	}
}

// A host that spells the admin panel's hostname with a port routes under the
// front door's key. A write that adds one is refused; one already stored is a
// load warning, keeps the front door compiled as before, and does not block
// unrelated writes.
func TestAdminEdgePortSpellingRefusedWhenNewWarnedWhenStored(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	st.SetAdminEdgeUpstream(model.Upstream{Scheme: "http", Host: "127.0.0.1", Port: 8081})
	_, s, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.ExternalBaseURL = "https://gpm.example.com"
	s.AdminAuth.LocalLoginEnabled = true
	s.AdminEdge = model.AdminEdgeSettings{Enabled: true}
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatal(err)
	}
	h := sampleHost("old")
	h.Domains = []string{"gpm.example.com:443"}
	if _, err := st.Save(ctx, h, Author{}); err == nil || !strings.Contains(err.Error(), "domain gpm.example.com is claimed by") {
		t.Fatalf("a write that adds the collision: err = %v, want refused", err)
	}
	if _, err := st.ApplyBatch(ctx, []model.Object{h}, nil, "", Author{}, nil); err == nil {
		t.Fatal("a batch that adds the collision must be refused")
	}

	// The same host stored out of band.
	b, err := yaml.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), "proxy-hosts", "old.yaml"), b, 0o640); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	warned := 0
	for _, w := range cfg.Warnings() {
		if strings.Contains(w, `"old"`) && strings.Contains(w, `"gpm-admin"`) {
			warned++
		}
	}
	if warned != 1 {
		t.Fatalf("stored collision: %d warnings naming it, want 1: %v", warned, cfg.Warnings())
	}
	ccfg, _, err := st.LoadCompiled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	edge, warned := false, 0
	for _, ph := range ccfg.ProxyHosts {
		edge = edge || ph.AdminEdge
	}
	for _, w := range ccfg.Warnings() {
		if strings.Contains(w, `"old"`) && strings.Contains(w, "is claimed by") {
			warned++
		}
	}
	if !edge || warned != 1 {
		t.Fatalf("compiled view: front door=%v, warnings naming the collision=%d, want true and 1: %v", edge, warned, ccfg.Warnings())
	}

	if _, err := st.Save(ctx, sampleHost("other"), Author{}); err != nil {
		t.Fatalf("an unrelated save with a stored collision: %v", err)
	}
	if _, err := st.SaveBatch(ctx, []model.Object{sampleHost("batch")}, "", Author{}); err != nil {
		t.Fatalf("an unrelated batch: %v", err)
	}
	if _, err := st.ApplyBatch(ctx, []model.Object{sampleHost("apply")}, nil, "", Author{}, nil); err != nil {
		t.Fatalf("an unrelated apply: %v", err)
	}
	if _, err := st.Delete(ctx, "ProxyHost", "other", Author{}); err != nil {
		t.Fatalf("an unrelated delete: %v", err)
	}
	s.AppName = "edge"
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatalf("an unrelated settings write: %v", err)
	}
	h2 := sampleHost("second")
	h2.Domains = []string{"gpm.example.com:8443"}
	if _, err := st.Save(ctx, h2, Author{}); err == nil {
		t.Fatal("a second host joining the stored collision must be refused")
	}
	// Turning the edge off and on again would re-create it: refused.
	s.AdminEdge.Enabled = false
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatalf("turning the edge off: %v", err)
	}
	s.AdminEdge.Enabled = true
	if _, err := st.SaveSettings(ctx, s, Author{}); err == nil || !strings.Contains(err.Error(), `"old"`) {
		t.Fatalf("turning the edge on over a port spelling: err = %v, want refused", err)
	}
}

func TestAdminEdgeRevertCannotReintroduceCollision(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	st.SetAdminEdgeUpstream(model.Upstream{Scheme: "http", Host: "127.0.0.1", Port: 8081})
	h := sampleHost("old")
	h.Domains = []string{"gpm.example.com"}
	withHost, err := st.Save(ctx, h, Author{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Delete(ctx, "ProxyHost", "old", Author{}); err != nil {
		t.Fatal(err)
	}
	_, s, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.ExternalBaseURL = "https://gpm.example.com"
	s.AdminAuth.LocalLoginEnabled = true
	s.AdminEdge = model.AdminEdgeSettings{Enabled: true}
	if _, err := st.SaveSettings(ctx, s, Author{}); err != nil {
		t.Fatal(err)
	}
	// Per-object revert brings "old" back under the live settings, where the
	// edge owns the hostname: refused, nothing committed.
	if _, err := st.RevertObject(ctx, "ProxyHost", "old", withHost, Author{}); err == nil || !strings.Contains(err.Error(), "admin panel") {
		t.Fatalf("object revert reintroduced the collision: %v", err)
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ProxyHosts) != 0 {
		t.Fatalf("refused revert left hosts behind: %+v", cfg.ProxyHosts)
	}
	// A whole-config revert restores settings.yaml too, so the target state
	// (edge off, host present) is consistent and goes through.
	if _, err := st.Revert(ctx, withHost, Author{}); err != nil {
		t.Fatalf("whole-config revert to a consistent state: %v", err)
	}
	cfg, s, err = st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.AdminEdge.Enabled || len(cfg.ProxyHosts) != 1 {
		t.Fatalf("after revert: edge=%v hosts=%d", s.AdminEdge.Enabled, len(cfg.ProxyHosts))
	}
}

// Saving an object whose content is unchanged must write nothing, commit
// nothing and leave updatedAt alone; a real change still commits.
func TestSaveNoOpMakesNoCommit(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(h *model.ProxyHost)
		wantCommit bool
		dirty      bool
	}{
		{"identical object", func(h *model.ProxyHost) {}, false, false},
		{"real change", func(h *model.ProxyHost) { h.Upstream.Port = 9090 }, true, false},
		// An uncommitted change elsewhere in the tree (a commit that failed
		// after its write) is swept in by the retry rather than left behind.
		{"identical object, dirty tree", func(h *model.ProxyHost) {}, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			ctx := context.Background()
			au := Author{Name: "admin", Email: "admin@example.com"}
			if _, err := st.Save(ctx, sampleHost("app"), au); err != nil {
				t.Fatal(err)
			}
			if tc.dirty {
				if _, err := st.Save(ctx, sampleHost("other"), au); err != nil {
					t.Fatal(err)
				}
				// A comment keeps the file valid: a dirty tree, not a broken one.
				stray := filepath.Join(st.dir, "proxy-hosts", "other.yaml")
				cur, err := os.ReadFile(stray)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(stray, append(cur, []byte("# hand edit\n")...), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(st.dir, "proxy-hosts", "app.yaml")
			before, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			commits := func() int {
				out, err := exec.Command("git", "-C", st.dir, "rev-list", "--count", "HEAD").Output()
				if err != nil {
					t.Fatal(err)
				}
				n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
				return n
			}
			n0 := commits()

			time.Sleep(10 * time.Millisecond) // a restamp would change updatedAt
			h := sampleHost("app")
			tc.mutate(&h)
			sha, err := st.Save(ctx, h, au)
			if err != nil {
				t.Fatal(err)
			}
			after, _ := os.ReadFile(file)
			if tc.wantCommit {
				if sha == "" || commits() != n0+1 {
					t.Fatalf("sha=%q commits=%d, want a new commit over %d", sha, commits(), n0)
				}
				if tc.dirty {
					if clean, err := st.git.IsClean(ctx); err != nil || !clean {
						t.Fatalf("tree still dirty after the retry (clean=%v err=%v)", clean, err)
					}
				}
				return
			}
			if sha != "" {
				t.Errorf("sha = %q, want empty (no change)", sha)
			}
			if commits() != n0 {
				t.Errorf("commit count = %d, want unchanged %d", commits(), n0)
			}
			if !bytes.Equal(before, after) {
				t.Errorf("file changed on a no-op save:\n%s\n---\n%s", before, after)
			}
		})
	}
}

func gitCount(t *testing.T, dir string) int {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-list", "--count", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

// A batch where every member is unchanged makes no commit; with some changed
// members only those are rewritten and restamped.
func TestSaveBatchNoOpMakesNoCommit(t *testing.T) {
	changed := sampleHost("b")
	changed.Upstream.Port = 9090
	tests := []struct {
		name       string
		batch      []model.Object
		wantCommit bool
		wantStamp  map[string]bool // name -> updatedAt must move
	}{
		{"all unchanged", []model.Object{sampleHost("a"), sampleHost("b")}, false, map[string]bool{"a": false, "b": false}},
		{"some changed", []model.Object{sampleHost("a"), changed}, true, map[string]bool{"a": false, "b": true}},
		{"new member", []model.Object{sampleHost("a"), sampleHost("c")}, true, map[string]bool{"a": false, "c": true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			ctx := context.Background()
			au := Author{Name: "admin", Email: "admin@example.com"}
			if _, err := st.SaveBatch(ctx, []model.Object{sampleHost("a"), sampleHost("b")}, "seed", au); err != nil {
				t.Fatal(err)
			}
			read := func(n string) []byte {
				b, err := os.ReadFile(filepath.Join(st.dir, "proxy-hosts", n+".yaml"))
				if err != nil {
					return nil
				}
				return b
			}
			before := map[string][]byte{"a": read("a"), "b": read("b")}
			n0 := gitCount(t, st.dir)

			time.Sleep(10 * time.Millisecond)
			sha, err := st.SaveBatch(ctx, tc.batch, "again", au)
			if err != nil {
				t.Fatal(err)
			}
			if (sha != "") != tc.wantCommit {
				t.Fatalf("sha = %q, want commit = %v", sha, tc.wantCommit)
			}
			want := n0
			if tc.wantCommit {
				want++
			}
			if got := gitCount(t, st.dir); got != want {
				t.Fatalf("commits = %d, want %d", got, want)
			}
			for n, moved := range tc.wantStamp {
				if b, ok := before[n]; ok && bytes.Equal(b, read(n)) == moved {
					t.Errorf("%s: bytes changed = %v, want %v", n, !bytes.Equal(b, read(n)), moved)
				}
			}
		})
	}
}

// A semantically identical object whose stored file is formatted differently
// (key order, spacing, a comment) is still "no change".
func TestSaveNoOpIgnoresFormatting(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	au := Author{Name: "admin", Email: "admin@example.com"}
	if _, err := st.Save(ctx, sampleHost("app"), au); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(st.dir, "proxy-hosts", "app.yaml")
	cur, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append([]byte("# reformatted by hand\n\n"), cur...), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", st.dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qam", "reformat").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	n0 := gitCount(t, st.dir)
	time.Sleep(10 * time.Millisecond)
	sha, err := st.Save(ctx, sampleHost("app"), au)
	if err != nil {
		t.Fatal(err)
	}
	if sha != "" || gitCount(t, st.dir) != n0 {
		t.Fatalf("sha=%q commits=%d, want no commit over %d", sha, gitCount(t, st.dir), n0)
	}
}

// An unchanged settings write is a no-op only on a clean tree. On a dirty one
// (here a hand edit of settings.yaml not yet committed) it goes through as any
// settings write does: the file is written and the whole working tree is
// committed, hand edit included, so the store is clean again afterwards.
func TestSaveSettingsUnchangedOnADirtyTreeCommits(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	_, s, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.AppName = "Edge"
	b, err := yaml.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), settingsFile), b, 0o640); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	_, loaded, err := st.Load(ctx)
	if err != nil || loaded.AppName != "Edge" {
		t.Fatalf("load of the hand edit: %q, %v", loaded.AppName, err)
	}
	sha, err := st.SaveSettings(ctx, loaded, Author{})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if sha == "" || sha == head {
		t.Fatalf("an unchanged write on a dirty tree made no commit (sha %q, head %q)", sha, head)
	}
	if clean, err := st.git.IsClean(ctx); err != nil || !clean {
		t.Fatalf("tree after the write: clean=%v err=%v, want clean", clean, err)
	}
	if _, after, _ := st.Load(ctx); after.AppName != "Edge" {
		t.Fatalf("committed appName = %q, want Edge", after.AppName)
	}
}

// Stored settings with a reference error made out of band take the same
// treatment as any other write: an identical or unrelated settings write
// passes, and one that adds an error is refused with that error.
func TestSaveSettingsOnAStoredBadState(t *testing.T) {
	ctx := context.Background()
	author := Author{Name: "admin", Email: "admin@example.com"}
	cases := []struct {
		name   string
		file   string
		mutate func(*model.Settings)
		worse  func(*model.Settings)
		want   string
	}{
		{"pathBlock names a removed list", "access-lists/office.yaml", func(s *model.Settings) {
			s.PathBlock = &model.PathBlockMiddleware{Extensions: []string{".php"}, AllowFrom: []string{"@office"}}
		}, func(s *model.Settings) { s.PathBlock.AllowFrom = append(s.PathBlock.AllowFrom, "@typo") },
			`pathBlock.allowFrom: references unknown accessList "typo"`},
		{"ssoOnly names a removed provider", "identity-providers/idp.yaml", func(s *model.Settings) {
			s.AdminAuth = model.AdminAuthSettings{Providers: []string{"idp"}, SSOOnly: true}
		}, func(s *model.Settings) { s.AdminAuth.Providers = append(s.AdminAuth.Providers, "typo") },
			`adminAuth.providers: names identityProvider "typo", which does not exist`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			for _, o := range []model.Object{adminOIDC("idp"), allowList("office")} {
				if _, err := st.Save(ctx, o, author); err != nil {
					t.Fatal(err)
				}
			}
			editSettings(t, st, tc.mutate)
			head := commitOutOfBand(t, st, tc.file)
			_, stored, err := st.Load(ctx)
			if err != nil {
				t.Fatalf("the stored state must still load: %v", err)
			}
			if sha, err := st.SaveSettings(ctx, stored, author); err != nil || sha != "" || headOf(t, st) != head {
				t.Fatalf("identical write: sha %q, err %v; want no commit and no error", sha, err)
			}
			worse := stored
			if stored.PathBlock != nil {
				pb := *stored.PathBlock
				worse.PathBlock = &pb
			}
			tc.worse(&worse)
			if _, err := st.SaveSettings(ctx, worse, author); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want the added error %q", err, tc.want)
			}
			if headOf(t, st) != head {
				t.Fatal("a refused write moved HEAD")
			}
			if _, _, err := st.UpdateSettings(ctx, func(s *model.Settings) error {
				s.SavedFilters = []model.SavedFilter{{Name: "Outside", List: "logs", Query: "-status:2xx"}}
				return nil
			}, author); err != nil {
				t.Fatalf("an unrelated settings write: %v", err)
			}
		})
	}
}
