package model

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// hiddenURL is what RedactURL returns for a value it cannot read with
// certainty: nothing of it is shown.
const hiddenURL = "(redacted URL)"

var (
	plainHostRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)
	plainPortRe = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// RedactURL returns a configured URL in a form an error or a log line may hold:
// scheme and host, with "(redacted)" in place of a user info, a path, a query
// or a fragment, or hiddenURL for a value URLHost cannot read. An empty value
// stays empty.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	host, ok := URLHost(raw)
	if !ok {
		return hiddenURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return hiddenURL
	}
	out := u.Scheme + "://"
	if u.User != nil {
		out += "(redacted)@"
	}
	out += host
	switch rest := urlRemainder(raw); rest {
	case "", "/":
		return out + rest
	}
	return out + "/(redacted)"
}

// URLHost returns the host (with its port) of a configured URL when it is
// certain to be one, so an error or a log line may show it. A password with an
// unescaped "/", "?", "#" or "@" moves the end of the authority, and Go then
// reads a part of the password as the host or the port. So the value has to
// parse, have a scheme gpm uses (http, https, tcp), a plain host name or
// address and a numeric port, and hold no "@" after the authority, escaped or
// not. In every other case ok is false.
func URLHost(raw string) (host string, ok bool) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", false
	}
	switch u.Scheme {
	case "http", "https", "tcp":
	default:
		// "user:password" with a password starting with "//" reads as a scheme
		// and a host too.
		return "", false
	}
	if holdsAt(urlRemainder(raw)) {
		return "", false
	}
	name := u.Hostname()
	if ip, err := netip.ParseAddr(name); err != nil && !plainHostRe.MatchString(name) || err == nil && ip.Zone() != "" {
		return "", false
	}
	// Rebuilt from the checked parts, never copied from the value.
	port := u.Port()
	if port == "" {
		if strings.Contains(name, ":") {
			name = "[" + name + "]"
		}
		return name, true
	}
	if !plainPortRe.MatchString(port) {
		return "", false
	}
	return net.JoinHostPort(name, port), true
}

// holdsAt reports an "@" in s, also one escaped any number of times.
func holdsAt(s string) bool {
	for strings.Contains(s, "%25") {
		s = strings.ReplaceAll(s, "%25", "%")
	}
	return strings.Contains(s, "@") || strings.Contains(s, "%40")
}

// urlRemainder is what follows the authority of a URL, as written.
func urlRemainder(raw string) string {
	_, s, _ := strings.Cut(raw, "://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		return s[i:]
	}
	return ""
}

// RedactURLError makes the error of a URL parse or an HTTP request safe to
// show. When err holds a *url.Error it returns a new one with the URL redacted
// and without a cause that quotes it: the text around the *url.Error is
// dropped, because it already repeats the URL. Any other error is returned as
// it is.
func RedactURLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	shown := RedactURL(ue.URL)
	if ue.Op == "parse" {
		shown = hiddenURL // url.Parse cuts the fragment off, which can hold the "@"
	}
	return &url.Error{Op: ue.Op, URL: shown, Err: redactURLCause(ue.Op, ue.URL, ue.Err)}
}

func redactURLCause(op, raw string, cause error) error {
	if errors.As(cause, new(*url.Error)) {
		return RedactURLError(cause)
	}
	if op == "parse" {
		return urlCause{"not a valid URL", nil}
	}
	text := ""
	if cause != nil {
		text = cause.Error()
	}
	switch {
	case strings.Contains(text, "unsupported protocol scheme"):
		return urlCause{"unsupported protocol scheme", cause}
	case strings.Contains(text, "failed to parse Location header"):
		return urlCause{"the redirect location is not a valid URL", cause}
	case strings.Contains(text, "invalid proxy address"):
		return urlCause{"the proxy address in the environment is not a valid URL", cause}
	case RedactURL(raw) == hiddenURL && !relativeURL(raw):
		// What Go took for the host may be a part of the password, and a dial
		// or lookup error names it.
		var ne net.Error
		if errors.As(cause, &ne) && ne.Timeout() {
			return urlCause{"timed out", cause}
		}
		return urlCause{"request failed (cause withheld, it may repeat a part of the URL)", cause}
	}
	return cause
}

// relativeURL reports a reference without scheme and host. net/http puts one
// into the error of a refused redirect (the Location header as sent), so no
// host was read from it that the cause could name.
func relativeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "" && u.Host == "" && strings.HasPrefix(raw, "/")
}

// urlCause is a cause with its text replaced. The original stays reachable for
// errors.Is and errors.As.
type urlCause struct {
	text string
	err  error
}

func (e urlCause) Error() string { return e.text }
func (e urlCause) Unwrap() error { return e.err }
