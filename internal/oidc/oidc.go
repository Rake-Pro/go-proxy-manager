// Package oidc implements an OpenID Connect client supporting authorization
// code flow with PKCE (S256), discovery, and ID-token verification.
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ErrEmailNotVerified is returned by Exchange when RequireVerifiedEmail is set
// and the ID token does not carry email_verified: true.
var ErrEmailNotVerified = errors.New("email not verified")

// Config holds the configuration for an OIDC Client.
type Config struct {
	IssuerURL            string
	ClientID             string
	ClientSecret         string // empty allowed for public clients
	RedirectURL          string
	Scopes               []string // default ["openid","profile","email","groups"] if empty
	UsePKCE              bool     // when true, use S256 PKCE
	RequireVerifiedEmail bool
	GroupsClaim          string // default "groups"
}

// Client is a configured OIDC client built from discovery.
type Client struct {
	cfg         Config
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	oauth2Cfg   *oauth2.Config
	groupsClaim string
	endSession  *url.URL // end_session_endpoint from discovery; nil when not published
}

// New performs OIDC discovery against IssuerURL and builds the verifier and
// oauth2 config.
func New(ctx context.Context, cfg Config) (*Client, error) {
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", discoveryError(err))
	}

	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email", "groups"}
	}

	groupsClaim := cfg.GroupsClaim
	if groupsClaim == "" {
		groupsClaim = "groups"
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})

	oauth2Cfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  cfg.RedirectURL,
		Scopes:       scopes,
	}

	// Optional metadata: a value that does not decode or is not an absolute
	// http(s) URL counts as not published.
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	var endSession *url.URL
	if err := provider.Claims(&meta); err == nil {
		if u, err := url.Parse(meta.EndSession); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			endSession = u
		}
	}

	return &Client{
		cfg:         cfg,
		endSession:  endSession,
		provider:    provider,
		verifier:    verifier,
		oauth2Cfg:   oauth2Cfg,
		groupsClaim: groupsClaim,
	}, nil
}

// statusBodyRe matches go-oidc's error for a discovery answer other than 200:
// the status line, then the whole response body.
var statusBodyRe = regexp.MustCompile(`^([1-5][0-9][0-9])\b[^:]*: `)

// discoveryError rewrites an error of oidc.NewProvider so that it holds neither
// the user info nor the path or query of the configured issuer. Callers log it
// for every sign-in attempt, before anybody has authenticated.
func discoveryError(err error) error {
	var mm *oidc.IssuerMismatchError
	if errors.As(err, &mm) {
		return fmt.Errorf("the discovery document names another issuer than issuerURL: configured %q, discovered %q (%s)",
			model.RedactURL(mm.Provided), model.RedactURL(mm.Discovered), issuerDifference(mm.Provided, mm.Discovered))
	}
	if m := statusBodyRe.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("the provider answered the discovery request with HTTP %s", m[1])
	}
	return model.RedactURLError(err)
}

// issuerDifference says where two issuers differ without showing the parts
// RedactURL hides.
func issuerDifference(configured, discovered string) string {
	if strings.TrimSuffix(configured, "/") == strings.TrimSuffix(discovered, "/") {
		return "they differ only in a trailing slash"
	}
	c, cErr := url.Parse(configured)
	d, dErr := url.Parse(discovered)
	switch {
	case cErr != nil || dErr != nil:
		return "one of them is not a valid URL"
	case c.User != nil && d.User == nil:
		return "issuerURL contains user info, which an issuer never has"
	case c.Scheme != d.Scheme || c.Host != d.Host:
		return "they differ in the scheme or host"
	}
	return "they differ in the path or query"
}

var quotedRe = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// redactQuotedURLs applies model.RedactURL to every quoted URL in the text of
// err. go-oidc and oauth2 flatten the errors they wrap, so the *url.Error with
// the key set URL and the expected issuer are only there as text.
func redactQuotedURLs(err error) error {
	text := quotedRe.ReplaceAllStringFunc(err.Error(), func(q string) string {
		if !strings.Contains(q, "://") {
			return q
		}
		return `"` + model.RedactURL(q[1:len(q)-1]) + `"`
	})
	if text == err.Error() {
		return err
	}
	return redactedText{text, err}
}

// redactedText is an error with its text replaced; the original stays reachable
// for errors.Is and errors.As.
type redactedText struct {
	text string
	err  error
}

func (e redactedText) Error() string { return e.text }
func (e redactedText) Unwrap() error { return e.err }

// AuthCodeURL builds the authorization URL. When the client uses PKCE, it adds
// the S256 code challenge derived from verifier; it always adds the nonce.
func (c *Client) AuthCodeURL(state, nonce, verifier string) string {
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce)}
	if c.cfg.UsePKCE {
		opts = append(opts, oauth2.S256ChallengeOption(verifier))
	}
	return c.oauth2Cfg.AuthCodeURL(state, opts...)
}

// EndSessionURL returns the provider's RP-initiated logout URL with
// post_logout_redirect_uri set to postLogout, or ok=false when the provider's
// discovery document publishes no end_session_endpoint.
func (c *Client) EndSessionURL(postLogout string) (string, bool) {
	if c.endSession == nil {
		return "", false
	}
	u := *c.endSession
	q := u.Query()
	q.Set("client_id", c.cfg.ClientID)
	q.Set("post_logout_redirect_uri", postLogout)
	u.RawQuery = q.Encode()
	return u.String(), true
}

// Claims holds the verified identity claims extracted from the ID token.
type Claims struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	AMR           []string
	ACR           string
	Raw           map[string]any
}

// Exchange swaps the auth code for tokens, verifies the ID token (signature via
// JWKS, issuer, audience, expiry), checks the nonce matches expectedNonce,
// enforces RequireVerifiedEmail when set, and extracts claims.
func (c *Client) Exchange(ctx context.Context, code, verifier, expectedNonce string) (*Claims, error) {
	var exchangeOpts []oauth2.AuthCodeOption
	if c.cfg.UsePKCE {
		exchangeOpts = append(exchangeOpts, oauth2.VerifierOption(verifier))
	}

	tok, err := c.oauth2Cfg.Exchange(ctx, code, exchangeOpts...)
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", redactQuotedURLs(model.RedactURLError(err)))
	}

	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		return nil, fmt.Errorf("no id_token in token response")
	}

	idToken, err := c.verifier.Verify(ctx, rawID)
	if err != nil {
		return nil, fmt.Errorf("verify id_token: %w", redactQuotedURLs(err))
	}

	if idToken.Nonce != expectedNonce {
		return nil, fmt.Errorf("nonce mismatch")
	}

	var raw map[string]any
	if err := idToken.Claims(&raw); err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}

	claims := &Claims{
		Subject: idToken.Subject,
		Raw:     raw,
	}

	if v, ok := raw["email"].(string); ok {
		claims.Email = v
	}
	if v, ok := raw["email_verified"].(bool); ok {
		claims.EmailVerified = v
	}
	if v, ok := raw["name"].(string); ok {
		claims.Name = v
	}
	if v, ok := raw["acr"].(string); ok {
		claims.ACR = v
	}
	claims.Groups = stringSlice(raw[c.groupsClaim])
	claims.AMR = stringSlice(raw["amr"])

	if c.cfg.RequireVerifiedEmail && !claims.EmailVerified {
		return nil, ErrEmailNotVerified
	}

	return claims, nil
}

// stringSlice coerces a JSON-decoded claim value into a []string, handling both
// []string and []any-of-string representations.
func stringSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// NewState returns 32 random bytes encoded as base64url for use as the OAuth2
// state parameter.
func NewState() (string, error) {
	return randomURL(32)
}

// NewNonce returns 32 random bytes encoded as base64url for use as the OIDC
// nonce.
func NewNonce() (string, error) {
	return randomURL(32)
}

// GenerateVerifier wraps oauth2.GenerateVerifier to produce a PKCE code
// verifier.
func GenerateVerifier() string {
	return oauth2.GenerateVerifier()
}

func randomURL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
