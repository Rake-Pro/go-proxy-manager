package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// selfSignedChain returns a PEM chain and DER chain for a leaf over key.
func selfSignedChain(t *testing.T, key crypto.Signer, names ...string) (chainPEM []byte, chainDER [][]byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), [][]byte{der}
}

func TestGenerateLeafKey(t *testing.T) {
	cases := []struct {
		keyType string
		check   func(crypto.Signer) bool
	}{
		{model.KeyTypeECDSAP256, func(k crypto.Signer) bool {
			e, ok := k.(*ecdsa.PrivateKey)
			return ok && e.Curve == elliptic.P256()
		}},
		{model.KeyTypeECDSAP384, func(k crypto.Signer) bool {
			e, ok := k.(*ecdsa.PrivateKey)
			return ok && e.Curve == elliptic.P384()
		}},
		{model.KeyTypeRSA3072, func(k crypto.Signer) bool {
			r, ok := k.(*rsa.PrivateKey)
			return ok && r.N.BitLen() == 3072
		}},
		// The one RSA 4096 generation in the suite.
		{model.KeyTypeRSA4096, func(k crypto.Signer) bool {
			r, ok := k.(*rsa.PrivateKey)
			return ok && r.N.BitLen() == 4096
		}},
	}
	for _, tc := range cases {
		t.Run(tc.keyType, func(t *testing.T) {
			k, err := generateLeafKey(tc.keyType)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(k) {
				t.Errorf("generateLeafKey(%q) = %T, wrong algorithm or size", tc.keyType, k)
			}
			if got := leafKeyType(k.Public()); got != tc.keyType {
				t.Errorf("leafKeyType = %q, want %q", got, tc.keyType)
			}
		})
	}
	if _, err := generateLeafKey("rsa"); err == nil {
		t.Error("generateLeafKey(rsa) succeeded, want an error")
	}
}

// TestSaveIssuedRoundTrip writes keys through saveIssued and loads them the way
// the data plane does.
func TestSaveIssuedRoundTrip(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		key       crypto.Signer
		wantBlock string
	}{
		{"ecdsa p384", p384, "EC PRIVATE KEY"},
		{"rsa 3072", rsaKey, "RSA PRIVATE KEY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			chain, _ := selfSignedChain(t, tc.key, "app.example.com")
			if err := saveIssued(dir, "app", chain, tc.key, Meta{Domains: []string{"app.example.com"}}); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(IssuedKeyPath(dir, "app"))
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(raw)
			if block == nil || block.Type != tc.wantBlock {
				t.Fatalf("key PEM block = %v, want %q", block, tc.wantBlock)
			}
			pair, err := tls.LoadX509KeyPair(IssuedCertPath(dir, "app"), IssuedKeyPath(dir, "app"))
			if err != nil {
				t.Fatalf("LoadX509KeyPair: %v", err)
			}
			if _, err := tls.X509KeyPair(chain, raw); err != nil {
				t.Fatalf("X509KeyPair: %v", err)
			}
			if pair.Leaf == nil {
				t.Fatal("loaded pair has no parsed leaf")
			}
			if got, want := leafKeyType(pair.Leaf.PublicKey), leafKeyType(tc.key.Public()); got != want {
				t.Errorf("loaded leaf key type = %q, want %q", got, want)
			}
		})
	}
}

func TestCheckIssuedChainKeyTypes(t *testing.T) {
	rsaA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		leafKey crypto.Signer
		useKey  crypto.Signer
		wantErr string
	}{
		{"rsa match", rsaA, rsaA, ""},
		{"rsa mismatch", rsaA, rsaB, "not for the requested key"},
		{"p384 match", p384, p384, ""},
		{"rsa leaf with ecdsa key", rsaA, p256, "not for the requested key"},
		{"ecdsa leaf with rsa key", p384, rsaA, "not for the requested key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chainPEM, chainDER := selfSignedChain(t, tc.leafKey, "app.example.com")
			err := checkIssuedChain(chainDER, chainPEM, tc.useKey, []string{"app.example.com"}, time.Now())
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestKeyTypeChangeMakesDue: a stored leaf whose key differs from the
// configured type is due, like a changed domain set; a match, or a leaf of a
// type gpm does not issue, is not.
func TestKeyTypeChangeMakesDue(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		stored  crypto.Signer
		keyType string
		want    bool
	}{
		{"empty equals p256", p256, "", false},
		{"ecdsa alias equals p256", p256, "ecdsa", false},
		{"explicit p256", p256, "ecdsa-p256", false},
		{"p384 configured, p256 stored", p256, "ecdsa-p384", true},
		{"p256 configured, p384 stored", p384, "", true},
		{"p384 match", p384, "ecdsa-p384", false},
		{"rsa configured, ecdsa stored", p256, "rsa-3072", true},
		{"unissuable stored type is left alone", rsa2048, "ecdsa-p384", false},
	}
	now := time.Now()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m := NewManager(Options{CertDir: dir})
			cert := model.Certificate{ObjectMeta: model.ObjectMeta{Name: "app"}, Type: model.CertTypeACME, Domains: []string{"app.example.com"}, ACME: &model.ACMESpec{Email: "a@example.com", KeyType: tc.keyType}}
			chain, _ := selfSignedChain(t, tc.stored, "app.example.com")
			if err := saveIssued(dir, "app", chain, tc.stored, Meta{Domains: cert.Domains, IssuedAt: now, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if got := m.needsRenewal(cert); got != tc.want {
				t.Errorf("needsRenewal = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestKeyTypeChangeRespectsBackoff: a failed re-issue for a key type change
// waits out the retry backoff instead of repeating on every pass.
func TestKeyTypeChangeRespectsBackoff(t *testing.T) {
	ca := newStubCA(t, []string{"http-01"})
	ca.onAccept = func(string, string) error { return errors.New("not validated") }
	dir := t.TempDir()
	m := NewManager(Options{CertDir: dir})
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	chain, _ := selfSignedChain(t, p256, "app.example.com")
	if err := saveIssued(dir, "app", chain, p256, Meta{Domains: []string{"app.example.com"}, IssuedAt: now, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cfg := acmeCert(ca.url("/directory"), "app.example.com")
	cfg.Certificates[0].ACME.KeyType = "ecdsa-p384"

	if _, err := m.EnsureAll(context.Background(), cfg); err == nil {
		t.Fatal("first pass succeeded, want the CA failure")
	}
	if ca.orders != 1 {
		t.Fatalf("orders after first pass = %d, want 1", ca.orders)
	}
	if _, err := m.EnsureAll(context.Background(), cfg); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if ca.orders != 1 {
		t.Errorf("orders after second pass = %d, want 1 (backoff)", ca.orders)
	}
}

// TestEnsureAllIssuesConfiguredKeyType runs a full order through the stub CA
// with ecdsa-p384, then switches the config back and expects a re-issue.
func TestEnsureAllIssuesConfiguredKeyType(t *testing.T) {
	ca := newStubCA(t, []string{"http-01"})
	dir := t.TempDir()
	m := NewManager(Options{CertDir: dir})
	cfg := acmeCert(ca.url("/directory"), "app.example.com")
	cfg.Certificates[0].ACME.KeyType = "ecdsa-p384"

	if _, err := m.EnsureAll(context.Background(), cfg); err != nil {
		t.Fatalf("EnsureAll: %v", err)
	}
	if pub, ok := ca.csrKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Fatalf("CSR key = %T, want an ECDSA P-384 public key", ca.csrKey)
	}
	pair, err := tls.LoadX509KeyPair(IssuedCertPath(dir, "app"), IssuedKeyPath(dir, "app"))
	if err != nil {
		t.Fatalf("stored pair does not load: %v", err)
	}
	if pair.Leaf == nil {
		t.Fatal("loaded pair has no parsed leaf")
	}
	if got := leafKeyType(pair.Leaf.PublicKey); got != model.KeyTypeECDSAP384 {
		t.Errorf("stored leaf key type = %q, want ecdsa-p384", got)
	}
	if changed, err := m.EnsureAll(context.Background(), cfg); err != nil || changed {
		t.Errorf("second pass: changed = %v, err = %v; want false, nil", changed, err)
	}

	cfg.Certificates[0].ACME.KeyType = "ecdsa"
	// Past the (default) retry spacing is irrelevant: the previous attempt succeeded.
	if changed, err := m.EnsureAll(context.Background(), cfg); err != nil || !changed {
		t.Fatalf("after switching to ecdsa: changed = %v, err = %v; want true, nil", changed, err)
	}
	if pub, ok := ca.csrKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		t.Errorf("CSR key after switch = %T, want an ECDSA P-256 public key", ca.csrKey)
	}
}

// TestEnsureAllIssuesRSA runs one rsa-3072 order through the stub CA.
func TestEnsureAllIssuesRSA(t *testing.T) {
	ca := newStubCA(t, []string{"http-01"})
	dir := t.TempDir()
	m := NewManager(Options{CertDir: dir})
	cfg := acmeCert(ca.url("/directory"), "app.example.com")
	cfg.Certificates[0].ACME.KeyType = "rsa-3072"

	if _, err := m.EnsureAll(context.Background(), cfg); err != nil {
		t.Fatalf("EnsureAll: %v", err)
	}
	if pub, ok := ca.csrKey.(*rsa.PublicKey); !ok || pub.N.BitLen() != 3072 {
		t.Fatalf("CSR key = %T, want an RSA 3072 public key", ca.csrKey)
	}
	raw, err := os.ReadFile(IssuedKeyPath(dir, "app"))
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(raw); block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Errorf("key PEM block = %v, want RSA PRIVATE KEY", block)
	}
	if fi, err := os.Stat(IssuedKeyPath(dir, "app")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v (%v), want 0600", fi, err)
	}
	if _, err := tls.LoadX509KeyPair(IssuedCertPath(dir, "app"), IssuedKeyPath(dir, "app")); err != nil {
		t.Errorf("stored pair does not load: %v", err)
	}
	if ca.orders != 1 {
		t.Fatalf("orders after first pass = %d, want 1", ca.orders)
	}
	if changed, err := m.EnsureAll(context.Background(), cfg); err != nil || changed || ca.orders != 1 {
		t.Errorf("second pass: changed = %v, err = %v, orders = %d; want false, nil, 1", changed, err, ca.orders)
	}
}

func TestKeyTypeChangedFullchain(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf256, _ := selfSignedChain(t, p256, "app.example.com")
	leaf384, _ := selfSignedChain(t, p384, "app.example.com")
	keyPEM, err := marshalLeafKey(p256)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		file    []byte // nil: no file
		keyType string
		want    bool
	}{
		{"missing file", nil, "", false},
		{"empty file", []byte{}, "", false},
		{"garbage", []byte("not a pem"), "", false},
		{"key block first", append(append([]byte{}, keyPEM...), leaf384...), "", false},
		{"multi-block, first matches", append(append([]byte{}, leaf256...), leaf384...), "", false},
		{"multi-block, first is another type", append(append([]byte{}, leaf384...), leaf256...), "", true},
		{"foreign p384 leaf, empty keyType", leaf384, "", true},
		{"foreign p384 leaf, matching keyType", leaf384, "ecdsa-p384", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.file != nil {
				if err := os.MkdirAll(issuedDir(dir, "app"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(IssuedCertPath(dir, "app"), tc.file, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			m := NewManager(Options{CertDir: dir})
			cert := model.Certificate{ObjectMeta: model.ObjectMeta{Name: "app"}, Type: model.CertTypeACME, Domains: []string{"app.example.com"}, ACME: &model.ACMESpec{Email: "a@example.com", KeyType: tc.keyType}}
			if got := m.keyTypeChanged(cert); got != tc.want {
				t.Errorf("keyTypeChanged = %v, want %v", got, tc.want)
			}
		})
	}
}
