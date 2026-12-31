package dataplane

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
)

// compiledErrorPages is a fully-parsed set of custom error-page templates,
// ready to execute per request with no further I/O or parse work. It mirrors
// the geoDB/SSO-key global-handle pattern for the settings-level pages (see
// SetErrorPages) and is threaded through buildRouter/buildChain for the
// per-host override.
type compiledErrorPages struct {
	byStatus  map[int]*template.Template
	def       *template.Template // "default" fallback, or nil
	intercept map[int]bool       // interceptUpstream set
}

// errorPageData is the template execution context.
type errorPageData struct {
	Status     int
	StatusText string
	Host       string
	RequestID  string
}

// compileErrorPages parses cfg's templates (dir and/or inline) with
// html/template, so an operator-authored page can never inject markup from the
// (mostly gpm-controlled) template data. Returns (nil, nil) when cfg configures
// nothing, so callers can treat "not configured" and "configured but empty" the
// same way. A parse (or unreadable dir) error is returned verbatim, naming the
// offending file/status, so the reload it is part of fails with a clear message.
// A template outside the allow-list (model.CheckErrorPageTemplate) is skipped with
// a warning instead, as if it were not configured, so a stored template or a
// file changed out of band never fails a reload or the start; writes of a new
// such inline template are refused before they are stored. Each accepted
// template is executed once here (warmErrorPage), so its one-time escaping
// cost is paid when the config is built, not by the first request; one that
// fails to execute is skipped the same way.
func compileErrorPages(cfg model.ErrorPagesConfig, certDir string) (*compiledErrorPages, error) {
	if cfg.Dir == "" && len(cfg.Inline) == 0 {
		return nil, nil
	}
	cep := &compiledErrorPages{byStatus: map[int]*template.Template{}}
	if len(cfg.InterceptUpstream) > 0 {
		cep.intercept = make(map[int]bool, len(cfg.InterceptUpstream))
		for _, s := range cfg.InterceptUpstream {
			cep.intercept[s] = true
		}
	}
	if cfg.Dir != "" {
		base := resolvePath(cfg.Dir, certDir)
		entries, err := os.ReadDir(base)
		if err != nil {
			return nil, fmt.Errorf("errorPages.dir %q: %w", cfg.Dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".html") {
				continue
			}
			name := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
			// The size limit of the check, applied before the file is read.
			if info, err := e.Info(); err == nil && info.Size() > model.MaxErrorPageTemplateBytes {
				log.Warn().Str("file", e.Name()).Str("dir", cfg.Dir).Int64("bytes", info.Size()).
					Msgf("dataplane: error page template over %d bytes skipped; the next fallback page is served instead", model.MaxErrorPageTemplateBytes)
				continue
			}
			tmpl, err := template.ParseFiles(filepath.Join(base, e.Name()))
			if err != nil {
				return nil, fmt.Errorf("errorPages.dir: parsing %q: %w", e.Name(), err)
			}
			if err := warmErrorPage(tmpl); err != nil {
				log.Warn().Err(err).Str("file", e.Name()).Str("dir", cfg.Dir).
					Msg("dataplane: error page template skipped; the next fallback page is served instead")
				continue
			}
			if name == "default" {
				cep.def = tmpl
				continue
			}
			status, err := strconv.Atoi(name)
			if err != nil || status < 100 || status > 599 {
				continue // not a status-named template; ignore
			}
			cep.byStatus[status] = tmpl
		}
	}
	for key, src := range cfg.Inline {
		tmpl, err := template.New(key).Parse(src)
		if err != nil {
			return nil, fmt.Errorf("errorPages.inline[%q]: %w", key, err)
		}
		if err := warmErrorPage(tmpl); err != nil {
			log.Warn().Err(err).Str("inline", key).
				Msg("dataplane: error page template skipped; the next fallback page is served instead")
			continue
		}
		if key == "default" {
			cep.def = tmpl
			continue
		}
		status, err := strconv.Atoi(key)
		if err != nil {
			return nil, fmt.Errorf("errorPages.inline: key %q must be a status code or \"default\"", key)
		}
		cep.byStatus[status] = tmpl
	}
	return cep, nil
}

// warmErrorPage runs model.CheckErrorPageTemplate, then executes tmpl once
// through the capped render with the longest field values gpm supplies (a
// host name of maxErrorPageHost bytes, the longest status text, a 16-character request
// ID), so html/template's escaping and any execution error happen here.
// Reaching the output cap is not an error here: the request path falls back
// for that page as it always has.
func warmErrorPage(tmpl *template.Template) error {
	if err := model.CheckErrorPageTemplate(tmpl); err != nil {
		return err
	}
	_, err := renderTemplate(tmpl, http.StatusNetworkAuthenticationRequired, warmHost, "0123456789abcdef")
	if err != nil && !errors.Is(err, errErrorPageTooLarge) {
		return fmt.Errorf("error page template does not execute: %w", err)
	}
	return nil
}

var warmHost = strings.Repeat("h", maxErrorPageHost)

// globalErrorPages is the settings-level compiled pages, set once per config
// reload via SetErrorPages and consulted live by every host that does not
// configure its own errorPages override. Mirrors geoDB's package-level handle
// (see geo.go): the alternative - threading Settings through buildRouter,
// buildChain and every middleware constructor - would touch far more of the
// data plane for a value that changes only alongside a full config reload.
var globalErrorPages atomic.Pointer[compiledErrorPages]

// SetErrorPages compiles and installs the settings-level error pages. certDir
// confines a dir-relative path exactly like a custom certificate's files. An
// error leaves the previously installed pages in place (compile fully, then
// swap), so a rejected reload never serves a half-updated set; the caller
// should treat a non-nil error as a reload failure.
func SetErrorPages(cfg model.ErrorPagesConfig, certDir string) error {
	cep, err := compileErrorPages(cfg, certDir)
	if err != nil {
		return err
	}
	globalErrorPages.Store(cep)
	return nil
}

func currentErrorPages() *compiledErrorPages { return globalErrorPages.Load() }

// lookupTemplate returns ep's template for status, falling back to ep's own
// "default" template, or nil when ep is nil or has neither.
func lookupTemplate(ep *compiledErrorPages, status int) *template.Template {
	if ep == nil {
		return nil
	}
	if t, ok := ep.byStatus[status]; ok {
		return t
	}
	return ep.def
}

// resolveTemplate looks up status against hostEP (a host's own errorPages
// override), falling back to the settings-level pages when hostEP resolves
// nothing - so "host override wins" for any status/default it actually
// configures, while a host that configures error pages at all but not this
// particular status still benefits from the settings-level fallback.
func resolveTemplate(hostEP *compiledErrorPages, status int) *template.Template {
	if t := lookupTemplate(hostEP, status); t != nil {
		return t
	}
	return lookupTemplate(currentErrorPages(), status)
}

// maxErrorPageBytes bounds one rendered error page. Execution stops at the
// first write past it and the caller falls back to the built-in response, so a
// template that expands without limit cannot grow a buffer per request.
const maxErrorPageBytes = 1 << 20

var errErrorPageTooLarge = fmt.Errorf("error page template output exceeds %d bytes", maxErrorPageBytes)

// cappedBuffer is a bytes.Buffer that refuses a write that would take it past
// max bytes.
type cappedBuffer struct {
	bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errErrorPageTooLarge
	}
	return b.Buffer.Write(p)
}

// renderTemplate executes tmpl into a buffer first (never partially written on
// a template error) and returns the rendered bytes. Output past
// maxErrorPageBytes is an error.
func renderTemplate(tmpl *template.Template, status int, host, requestID string) ([]byte, error) {
	buf := cappedBuffer{max: maxErrorPageBytes}
	data := errorPageData{Status: status, StatusText: http.StatusText(status), Host: host, RequestID: requestID}
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// inboundKey carries the inbound request's routed host name and its path onto
// the outbound request the reverse proxy builds (see newProxyWith), whose own
// Host is the one sent upstream and may differ (upstream.hostHeader), and whose
// path starts with the upstream base path.
type inboundKey struct{}

type inbound struct{ host, path string }

// maxErrorPageHost is the longest request host an error page prints: the
// longest DNS name. Anything longer is not a name gpm routes.
const maxErrorPageHost = 253

// errorPageHost is the template's .Host for r: the request's host name as the
// router matched it (hostKey: lower-case, port stripped), never the proxy
// host's object name, which can encode how the backend is organised. The value
// comes from the client, so it is printed only when it is a valid Host header
// (validHostHeader: visible ASCII, no path or userinfo characters) of at most
// maxErrorPageHost bytes and not an IPv6 literal, and html/template escapes it
// like any other field; anything else renders as the empty string.
func errorPageHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if in, ok := r.Context().Value(inboundKey{}).(inbound); ok {
		return in.host
	}
	return routedHost(r.Host)
}

// routedHost normalises a client Host header for errorPageHost.
func routedHost(host string) string {
	if !validHostHeader(host) {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		// The router matches an IPv6 literal by a truncated key (hostKey
		// stops at the first colon), so the literal need not be one of the
		// host's domains, and the domains are not known here: print none.
		return ""
	}
	h := hostKey(host)
	if len(h) > maxErrorPageHost {
		return ""
	}
	return h
}

// serveErrorPage writes a gpm-generated error response for status: the
// resolved custom template (hostEP override, else the settings-level pages)
// when one is configured, or writeDefault - today's exact plain-text output -
// when neither is. This is the single seam that keeps an unconfigured host's
// error output byte-identical to its pre-feature behaviour. host is the proxy
// host's object name, for the log line only; the page prints the request's
// host (errorPageHost).
func serveErrorPage(w http.ResponseWriter, r *http.Request, status int, hostEP *compiledErrorPages, host string, writeDefault func()) {
	tmpl := resolveTemplate(hostEP, status)
	if tmpl == nil {
		writeDefault()
		return
	}
	body, err := renderTemplate(tmpl, status, errorPageHost(r), w.Header().Get("X-GPM-Request-Id"))
	if err != nil {
		log.Error().Err(err).Int("status", status).Str("host", host).
			Msg("dataplane: error page template execution failed; falling back to default")
		writeDefault()
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	// http.Error (the writeDefault path below every caller) sets nosniff itself,
	// so without this line CONFIGURING an error page silently dropped a header the
	// built-in response had. Set unconditionally, matching http.Error:
	// the rendered body is gpm's own HTML and there is no other sane value.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// refuse writes a terminal refusal generated by gpm itself: the configured error
// page for status when one resolves (host override first, then the
// settings-level pages), otherwise the exact plain-text body that gate has
// always written. It is the auth tier's equivalent of the serveErrorPage call
// the access-list, guard, bouncer and rate-limit tiers already make - the same
// resolution rules, the same template context, and byte-identical output when
// nothing is configured.
//
// Only TERMINAL refusals go through here. A redirect into a sign-in flow (OIDC
// 302, the auth-request outpost redirect) is not an error page, and a response
// proxied from the identity provider is the IdP's to own, not gpm's.
func refuse(w http.ResponseWriter, r *http.Request, status int, ep *compiledErrorPages, host, body string) {
	serveErrorPage(w, r, status, ep, host, func() { http.Error(w, body, status) })
}

// wantsUpstreamIntercept reports whether status is configured (in hostEP if it
// is non-nil, else the settings-level pages) to also replace the UPSTREAM's own
// response body. A host that sets its own errorPages block is authoritative for
// this decision - its own (possibly empty) interceptUpstream list is used
// as-is, not merged with the settings-level one.
func wantsUpstreamIntercept(hostEP *compiledErrorPages, status int) bool {
	ep := hostEP
	if ep == nil {
		ep = currentErrorPages()
	}
	return ep != nil && ep.intercept[status]
}

// interceptUpstreamResponse replaces resp's body with the configured error page
// when its status is listed in InterceptUpstream and a template resolves for
// it; otherwise it is a no-op and the upstream's own body passes through
// unchanged (today's behaviour, and the default even when errorPages is
// configured). The upstream's own status code is preserved.
func interceptUpstreamResponse(resp *http.Response, hostEP *compiledErrorPages, host string) {
	if !wantsUpstreamIntercept(hostEP, resp.StatusCode) {
		return
	}
	tmpl := resolveTemplate(hostEP, resp.StatusCode)
	if tmpl == nil {
		return
	}
	// No response writer here (this runs inside the reverse proxy's
	// ModifyResponse, before headers reach the client), so RequestID is left
	// empty - the template must treat it as optional, per its documented contract.
	body, err := renderTemplate(tmpl, resp.StatusCode, errorPageHost(resp.Request), "")
	if err != nil {
		log.Error().Err(err).Int("status", resp.StatusCode).Str("host", host).
			Msg("dataplane: error page template execution failed for interceptUpstream; passing upstream body through")
		return
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding") // the body is fresh, unencoded HTML
}
