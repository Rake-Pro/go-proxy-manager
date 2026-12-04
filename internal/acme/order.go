package acme

import (
	"bytes"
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
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/acme"
)

// requestedAuthz reports whether an authorization identifier belongs to one of
// the order's domains. A wildcard authorization carries the base name, so it
// matches the domain "*." + value.
func requestedAuthz(domains []string, value string, wildcard bool) bool {
	norm := func(v string) string { return strings.ToLower(strings.TrimSuffix(v, ".")) }
	want := norm(value)
	if wildcard {
		want = "*." + want
	}
	for _, d := range domains {
		if norm(d) == want {
			return true
		}
	}
	return false
}

// issue runs a full order (dns-01 or http-01) for cert's domains and persists
// the result. For dns-01 solver provisions the TXT records; for http-01 the
// key authorizations are parked in the manager's token store, which the data
// plane's plaintext listener serves.
func (m *Manager) issue(ctx context.Context, client *acme.Client, cert model.Certificate, solver DNSSolver) error {
	keyType, err := model.CanonicalACMEKeyType(cert.ACME.KeyType)
	if err != nil {
		return fmt.Errorf("certificate %q: key type %w", cert.Name, err)
	}
	domains := cert.Domains
	chalType := cert.ACME.EffectiveChallenge()
	if chalType == model.ChallengeDNS01 && solver == nil {
		return fmt.Errorf("certificate %q: dns-01 needs a dns provider solver", cert.Name)
	}

	// The order carries no ARI "replaces" field: x/crypto/acme has no option for
	// it, so ARI is used for polling the renewal window only (see ari.go).
	var opts []acme.OrderOption
	if p := cert.ACME.Profile; p != "" {
		// The library checks the profile against the CA's directory before
		// sending the order and fails with the profiles the CA does offer.
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(p)))
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...), opts...)
	if err != nil {
		if p := cert.ACME.Profile; p != "" {
			return fmt.Errorf("authorize order with profile %q: %w", p, err)
		}
		return fmt.Errorf("authorize order: %w", err)
	}

	type pending struct {
		chal     *acme.Challenge
		authzURL string
	}
	var (
		records    []challengeRecord
		httpTokens []string
		todo       []pending
	)
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("get authorization: %w", err)
		}
		if authz.Identifier.Type != "dns" || !requestedAuthz(domains, authz.Identifier.Value, authz.Wildcard) {
			m.http01.Delete(httpTokens...)
			return fmt.Errorf("authorization for %q was not requested by this order", authz.Identifier.Value)
		}
		if authz.Status == acme.StatusValid {
			continue // already authorized
		}
		chal := findChallenge(authz, chalType)
		if chal == nil {
			return fmt.Errorf("no %s challenge offered for %q", chalType, authz.Identifier.Value)
		}
		if chalType == model.ChallengeHTTP01 {
			keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
			if err != nil {
				m.http01.Delete(httpTokens...)
				return fmt.Errorf("compute http-01 response: %w", err)
			}
			m.http01.Put(chal.Token, keyAuth, http01TokenTTL)
			httpTokens = append(httpTokens, chal.Token)
		} else {
			val, err := client.DNS01ChallengeRecord(chal.Token)
			if err != nil {
				return fmt.Errorf("compute dns-01 record: %w", err)
			}
			records = append(records, challengeRecord{name: dnsName(authz.Identifier.Value), value: val})
		}
		todo = append(todo, pending{chal: chal, authzURL: authzURL})
	}

	if chalType == model.ChallengeHTTP01 {
		// The tokens are only servable while this order is in flight.
		defer m.http01.Delete(httpTokens...)
	} else {
		// Provision every TXT record first (apex + wildcard may share a name), then
		// clean them all up once the order resolves.
		for _, r := range records {
			if err := solver.Present(ctx, r.name, r.value); err != nil {
				m.cleanup(ctx, solver, records)
				return fmt.Errorf("present TXT %s: %w", r.name, err)
			}
		}
		defer m.cleanup(ctx, solver, records)

		if err := waitPropagation(ctx, records, m.resolver, m.propagationTimeout, m.propagationInterval); err != nil {
			return err
		}
	}

	for _, p := range todo {
		if _, err := client.Accept(ctx, p.chal); err != nil {
			return fmt.Errorf("accept challenge: %w", err)
		}
	}
	for _, p := range todo {
		if _, err := client.WaitAuthorization(ctx, p.authzURL); err != nil {
			return fmt.Errorf("authorization failed: %w", err)
		}
	}

	certKey, err := generateLeafKey(keyType)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, certKey)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}

	chainDER, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("finalize order: %w", err)
	}

	chainPEM := encodeChain(chainDER)
	if err := checkIssuedChain(chainDER, chainPEM, certKey, domains, time.Now()); err != nil {
		// Nothing is stored: the current certificate keeps serving and the
		// failure is recorded for the next attempt.
		return fmt.Errorf("issued certificate refused: %w", err)
	}
	leaf, err := ParseLeaf(chainPEM)
	if err != nil {
		return err
	}
	meta := Meta{
		Domains:      domains,
		DirectoryURL: client.DirectoryURL,
		IssuedAt:     time.Now().UTC(),
		NotBefore:    leaf.NotBefore.UTC(),
		NotAfter:     leaf.NotAfter,
		Profile:      cert.ACME.Profile,
	}
	if err := saveIssued(m.certDir, cert.Name, chainPEM, certKey, meta); err != nil {
		return fmt.Errorf("persist certificate: %w", err)
	}
	log.Info().Str("cert", cert.Name).Time("notAfter", leaf.NotAfter).Strs("domains", domains).Msg("certificate issued")
	return nil
}

func (m *Manager) cleanup(ctx context.Context, solver DNSSolver, records []challengeRecord) {
	// The records are removed even when the attempt ran out of time or was
	// cancelled: the cleanup gets its own short deadline instead of the
	// attempt's.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	for _, r := range records {
		if err := solver.CleanUp(ctx, r.name, r.value); err != nil {
			log.Warn().Str("record", r.name).Err(err).Msg("failed to clean up DNS-01 TXT record")
		}
	}
}

// cleanupTimeout bounds the removal of an attempt's TXT records.
const cleanupTimeout = 2 * time.Minute

func findChallenge(authz *acme.Authorization, typ string) *acme.Challenge {
	for _, c := range authz.Challenges {
		if c.Type == typ {
			return c
		}
	}
	return nil
}

func encodeChain(chainDER [][]byte) []byte {
	var buf bytes.Buffer
	for _, der := range chainDER {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return buf.Bytes()
}

// checkIssuedChain verifies what a CA returned before it is stored: the leaf is
// for the key gpm generated, covers every requested name, has not expired, and
// the pair loads exactly as the data plane loads it. A pair that fails here
// would otherwise be saved as issued, fail every reload and the next start, and
// count as fresh until its expiry window. NotBefore is not checked: with a local
// clock behind the CA's, every fresh leaf would be refused and renewal would
// stop, while clients with a correct clock accept the certificate.
func checkIssuedChain(chainDER [][]byte, chainPEM []byte, key crypto.Signer, domains []string, now time.Time) error {
	if len(chainDER) == 0 {
		return errors.New("the CA returned an empty chain")
	}
	leaf, err := x509.ParseCertificate(chainDER[0])
	if err != nil {
		return fmt.Errorf("parse leaf: %w", err)
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(leaf.PublicKey) {
		return errors.New("the leaf is not for the requested key")
	}
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			if !slices.ContainsFunc(leaf.DNSNames, func(n string) bool { return strings.EqualFold(n, d) }) {
				return fmt.Errorf("the leaf does not cover %q", d)
			}
			continue
		}
		if err := leaf.VerifyHostname(d); err != nil {
			return fmt.Errorf("the leaf does not cover %q", d)
		}
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("the leaf has expired (valid until %s)", leaf.NotAfter.Format(time.RFC3339))
	}
	keyPEM, err := marshalLeafKey(key)
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair(chainPEM, keyPEM); err != nil {
		return fmt.Errorf("load the certificate and key pair: %w", err)
	}
	return nil
}

// generateLeafKey creates the leaf key for a canonical key type (see
// model.CanonicalACMEKeyType).
func generateLeafKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case model.KeyTypeECDSAP256, model.KeyTypeECDSAP384:
		curve := elliptic.P256()
		if keyType == model.KeyTypeECDSAP384 {
			curve = elliptic.P384()
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		return k, nil
	case model.KeyTypeRSA3072, model.KeyTypeRSA4096:
		bits := 3072
		if keyType == model.KeyTypeRSA4096 {
			bits = 4096
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, err
		}
		return k, nil
	}
	return nil, fmt.Errorf("unsupported key type %q", keyType)
}

// marshalLeafKey PEM-encodes a leaf key: ECDSA as SEC1 "EC PRIVATE KEY" (the
// form gpm has always written), RSA as PKCS#1 "RSA PRIVATE KEY". Both load with
// tls.X509KeyPair.
func marshalLeafKey(key crypto.Signer) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case *rsa.PrivateKey:
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
	}
	return nil, fmt.Errorf("unsupported private key type %T", key)
}

// leafKeyType returns the canonical key type of a certificate's public key, or
// "" for an algorithm or size gpm does not issue.
func leafKeyType(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return model.KeyTypeECDSAP256
		case elliptic.P384():
			return model.KeyTypeECDSAP384
		}
	case *rsa.PublicKey:
		switch k.N.BitLen() {
		case 3072:
			return model.KeyTypeRSA3072
		case 4096:
			return model.KeyTypeRSA4096
		}
	}
	return ""
}
