package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// issuerURL may hold user info and a query, and callers log a failed discovery
// for every sign-in attempt, before anybody has authenticated: no error of New
// repeats the user info, path or query, and each still says what went wrong.
func TestNewErrorsHoldNoIssuerCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/missing"):
			http.Error(w, "nothing at "+r.URL.String(), http.StatusNotFound) // echoes the path
		case strings.HasPrefix(r.URL.Path, "/slash"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host + "/slash-S3CRET/"})
		case strings.HasPrefix(r.URL.Path, "/redirect"):
			w.Header().Set("Location", "http://admin:S3CRET%40idp.example.com/")
			w.WriteHeader(http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host})
		}
	}))
	defer srv.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	host, down := strings.TrimPrefix(srv.URL, "http://"), strings.TrimPrefix(closed.URL, "http://")

	for _, tc := range []struct{ name, issuer, want string }{
		{"issuer mismatch, user info", "http://admin:S3CRET@" + host, "issuerURL contains user info"},
		{"issuer mismatch, path", "http://" + host + "/realms/S3CRET", "they differ in the path or query"},
		{"issuer mismatch, trailing slash", "http://" + host + "/slash-S3CRET", "they differ only in a trailing slash"},
		{"unreachable, password", "http://admin:S3CRET@" + down, "connection refused"},
		{"unreachable, token as user name", "http://S3CRET@" + down, "connection refused"},
		{"unreachable, query", "http://" + down + "/?token=S3CRET", "connection refused"},
		{"unparseable", "https://admin:S3CRET%40idp.example.com", "not a valid URL"},
		{"no host", "admin:S3CRET", "unsupported protocol scheme"},
		{"answer echoes the path", "http://" + host + "/missing-S3CRET", "answered the discovery request with HTTP 404"},
		{"unparseable redirect", "http://" + host + "/redirect", "the redirect location is not a valid URL"},
	} {
		_, err := New(context.Background(), baseConfig(tc.issuer))
		if err == nil || !strings.HasPrefix(err.Error(), "oidc discovery: ") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "S3CRET") || strings.Contains(err.Error(), "admin") {
			t.Errorf("%s: the error repeats a part of issuerURL: %v", tc.name, err)
		}
	}
}

// go-oidc flattens what it wraps when it verifies a token: the expected issuer
// and the key set URL are only there as text.
func TestExchangeErrorsHoldNoIssuerCredentials(t *testing.T) {
	const verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJK"
	mp := newMockProvider(t)
	var issuer string
	var keysUp atomic.Bool
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, path, _ := strings.Cut(r.URL.Path, "/S3CRET"); path != "" {
			if path == "/jwks" && !keysUp.Load() {
				panic(http.ErrAbortHandler) // the connection drops without an answer
			}
			res, err := http.Post(mp.server.URL+path, "", nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.Copy(w, res.Body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "token_endpoint": "http://" + r.Host + "/S3CRET/token", "jwks_uri": "http://" + r.Host + "/S3CRET/jwks"})
	}))
	defer idp.Close()
	issuer = strings.Replace(idp.URL, "://", "://admin:S3CRET@", 1)
	c, err := New(context.Background(), baseConfig(issuer))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, iss, want string
		keysUp          bool
	}{
		{"key set unreachable", issuer, "EOF", false},
		{"another issuer", "https://other.example.com/x", "issued by a different provider", true},
	} {
		keysUp.Store(tc.keysUp)
		mp.claims = tokenClaims{"iss": tc.iss, "nonce": "n", "exp": time.Now().Add(time.Hour).Unix()}
		_, err := c.Exchange(context.Background(), "code", verifier, "n")
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "S3CRET") || strings.Contains(err.Error(), "admin") {
			t.Errorf("%s: err = %v, want %q without the credentials", tc.name, err, tc.want)
		}
	}

	inner := errors.New(`expected "https://admin:S3CRET@idp.example.com" got "x"`)
	if err := redactQuotedURLs(inner); err.Error() != `expected "https://(redacted)@idp.example.com" got "x"` || !errors.Is(err, inner) {
		t.Errorf("redactQuotedURLs = %v", err)
	}
}
