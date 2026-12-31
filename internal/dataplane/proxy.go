package dataplane

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/clientip"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
)

// dataplaneTransport is the single pooled transport shared by every upstream
// reverse proxy. Go's default transport caps idle connections per host at 2,
// which starves the many hosts that share a backend (several point at the same
// upstream) and forces constant reconnects under load - a real latency source.
// One tuned, shared pool keeps keep-alive reuse high across reloads.
var dataplaneTransport = &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          256,
	MaxIdleConnsPerHost:   64,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
	// Upstream response headers are capped at 1 MiB (the most the listeners
	// accept for request headers, see MaxMaxHeaderBytes) rather than at the
	// 10 MiB transport default.
	MaxResponseHeaderBytes: 1 << 20,
	// The reverse proxy must not transparently gunzip upstream bodies (CPU cost,
	// and it strips Content-Length, forcing the flush-per-write chunked path).
	DisableCompression: true,
}

// configureUpstreamTransport tunes the shared transport. Call once at startup
// before any request is served. responseHeaderTimeout caps how long the proxy
// waits for an upstream to begin its response; 0 leaves it unbounded (the prior
// behaviour). It bounds time-to-first-byte only, so it never truncates a slow
// streaming/websocket body once headers have arrived.
func configureUpstreamTransport(responseHeaderTimeout time.Duration) {
	dataplaneTransport.ResponseHeaderTimeout = responseHeaderTimeout
}

// transportFor returns the RoundTripper a host should use: the shared, pooled
// transport when it has no timeout override (the default for every host), or a
// per-host clone with adjusted dial/response timeouts. Cloning gives the override
// its own connection pool, so a custom timeout on one host never affects the
// keep-alive reuse of any other host on the shared pool.
func transportFor(t *model.HostTimeouts) http.RoundTripper {
	if t == nil || (t.ConnectSeconds <= 0 && t.ReadSeconds <= 0) {
		return dataplaneTransport
	}
	tr := dataplaneTransport.Clone()
	if t.ConnectSeconds > 0 {
		tr.DialContext = (&net.Dialer{
			Timeout:   time.Duration(t.ConnectSeconds) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	if t.ReadSeconds > 0 {
		tr.ResponseHeaderTimeout = time.Duration(t.ReadSeconds) * time.Second
	}
	return tr
}

// proxyBufBytes is the fixed size of every buffer proxyBufPool hands out. A
// larger copy buffer cuts the per-write flush count for unknown-length
// (chunked) upstream responses, which the stdlib reverse proxy flushes after
// every write; a smaller one bounds what each in-flight response holds while a
// slow client reads it. 64 KiB matches progressWriteChunk.
const proxyBufBytes = 64 << 10

// proxyBufPool is a sync.Pool-backed httputil.BufferPool of fixed 64KiB
// buffers, used by the main data-plane reverse proxy.
var proxyBufPool httputil.BufferPool = &bufferPool{}

type bufferPool struct {
	pool sync.Pool
}

func (p *bufferPool) Get() []byte {
	if b, ok := p.pool.Get().(*[]byte); ok {
		return *b
	}
	return make([]byte, proxyBufBytes)
}

func (p *bufferPool) Put(b []byte) {
	// Pointer, not slice header, so the Put does not allocate (staticcheck SA6002).
	p.pool.Put(&b)
}

// newReverseProxy builds the terminal reverse-proxy handler for an upstream.
// WebSocket upgrades are carried transparently by httputil.ReverseProxy when the
// request advertises them (the per-host toggle gates whether Upgrade is offered).
// transport is the upstream's RoundTripper from registry.upstreamTransport
// (transportFor, or the pinned transport of an upstream with
// tls.pinnedCertSHA256; nil means the shared pooled transport). ep is the host's compiled errorPages override (nil if it
// has none); it drives
// the custom page for a 502/504 upstream-unreachable response and, when
// configured, InterceptUpstream replacement of the upstream's own error body.
// strip is the host's compiled stripResponseHeaders list, applied to the
// upstream's own response headers in ModifyResponse (nil when nothing is
// configured).
// up.Path, when set, rides on the target URL: httputil's SetURL joins the
// target's path with the inbound one, so the base path is prefixed to every
// forwarded request with no per-request work. up.HostHeader selects the Host
// header the upstream sees.
func newReverseProxy(up model.Upstream, hostName string, transport http.RoundTripper, identityHeaders []string, ep *compiledErrorPages, strip []string) http.Handler {
	target := &url.URL{
		Scheme: up.Scheme,
		Host:   net.JoinHostPort(up.Host, strconv.Itoa(up.Port)),
		Path:   strings.TrimSuffix(up.Path, "/"),
	}
	if transport == nil {
		transport = dataplaneTransport
	}
	return newProxyWith(target, transport, hostName, identityHeaders, ep, strip, up.HostHeader)
}

// newGroupReverseProxy builds the terminal handler for a host backed by an
// upstream group. The Rewrite target is nominally the group's first upstream;
// the groupTransport re-points each attempt at the healthiest candidate, so the
// URL set here only seeds scheme/host for X-Forwarded computation.
// A member's own upstream.path / upstream.hostHeader are applied per attempt by
// the groupTransport (which is the only layer that knows which candidate a
// request actually went to), not here.
// members maps each pinned member to its own pinned transport (nil when no
// member is pinned); every other member rides transport.
func newGroupReverseProxy(gh *groupHealth, hostName string, transport http.RoundTripper, members map[*upstreamHealth]http.RoundTripper, identityHeaders []string, ep *compiledErrorPages, strip []string) http.Handler {
	first := gh.ups[0]
	target := &url.URL{Scheme: first.up.Scheme, Host: first.addr}
	return newProxyWith(target, &groupTransport{gh: gh, base: transport, members: members}, hostName, identityHeaders, ep, strip, "")
}

// reassertIdentity re-applies the identity headers gpm itself set on the inbound
// request to the outbound one.
//
// httputil.ReverseProxy honours the client's "Connection" header by deleting
// every header it names from the outbound request, and it does that BEFORE the
// Rewrite hook runs. gpm's auth tiers (SSO gate, mTLS passthrough, forward-auth)
// have already stripped the client's own copies and set authoritative values on
// the inbound request by then - but a client that sends
// "Connection: X-Forwarded-User" gets exactly that header dropped from the
// request the upstream sees. An upstream that trusts gpm to assert identity then
// sees an ANONYMOUS request on a gated route, which for a backend that falls back
// to a default/guest identity is an authentication bypass, not a broken header.
//
// Restoring the values here, inside Rewrite, is what closes it: the deletion has
// already happened, so the last writer wins. Only headers gpm is the asserter of
// (names is the host's asserted set) and that are actually present inbound are
// restored, so this can never resurrect a header the auth tier deliberately
// stripped.
func reassertIdentity(pr *httputil.ProxyRequest, names []string) {
	for _, name := range names {
		if v, ok := pr.In.Header[name]; ok && len(v) > 0 {
			pr.Out.Header[name] = append([]string(nil), v...)
		}
	}
}

// applyHostHeader sets the Host header of an outbound proxied request from the
// upstream's hostHeader setting: empty keeps the client's Host (the default and
// the behaviour before the setting existed), "upstream" clears out.Host so the
// stdlib derives it from the outbound URL (the upstream's own host:port), and
// anything else is sent literally. Validation constrains the literal form to a
// hostname with an optional port, so nothing else can be smuggled in.
func applyHostHeader(out *http.Request, hostHeader, clientHost string) {
	switch hostHeader {
	case "":
		out.Host = clientHost
	case model.UpstreamHostHeaderUpstream:
		out.Host = ""
	default:
		out.Host = hostHeader
	}
}

// joinUpstreamBasePath prefixes an upstream's configured base path to a request
// path, collapsing the slash between them. It is the group-failover twin of what
// httputil's SetURL does for a single upstream (the base path there rides on the
// target URL), so both paths through the proxy compose identically.
func joinUpstreamBasePath(base, p string) string {
	base = strings.TrimSuffix(base, "/")
	if base == "" {
		return p
	}
	switch {
	case p == "":
		p = base + "/"
	case !strings.HasPrefix(p, "/"):
		p = base + "/" + p
	default:
		p = base + p
	}
	return confineUpstreamPath(base, p)
}

// confineUpstreamPath is the last gate before a path leaves gpm: it re-cleans
// the composed path and pins it inside the upstream's base path.
//
// Every input is supposed to be clean already - the router cleans the client
// path (normalizeRequestPath), model validation rejects a dot segment in an
// upstream base path and in a rewrite target - so this changes nothing for a
// well-formed config. It exists because the composition is where those separate
// guarantees meet: a base path is the operator's promise that a backend only
// ever sees its own namespace, and that promise must not rest on every producer
// of a path staying correct. A result outside the base is replaced by the base
// itself and logged loudly rather than sent on.
func confineUpstreamPath(base, p string) string {
	if p == "" {
		return p // asterisk-form request target; there is no path to clean
	}
	out := cleanPath(p)
	base = strings.TrimSuffix(base, "/")
	if base == "" || base == "/" {
		return out
	}
	if out == base || strings.HasPrefix(out, base+"/") {
		return out
	}
	// Without the path: it is the request's, and no host is at hand here to
	// say what of it may be logged (accessLog.redactPaths).
	log.Error().Str("base", base).
		Msg("dataplane: composed upstream path escaped the upstream base path; sending the base path instead")
	return base + "/"
}

// setForwardedClient makes what the upstream sees agree with what gpm's own
// gates compared, from the ONE derived client IP (see clientip.go).
//
// httputil deletes every client-supplied X-Forwarded-* header before it calls a
// Rewrite hook, and SetXForwarded then writes back exactly the connection peer -
// so by default a backend behind a trusted proxy would see the PROXY's address
// as the client while gpm's own access list compared the browser's. Both cases
// are fixed here:
//
//   - X-Real-IP always carries the derived client IP, so a backend has one field
//     to read that cannot disagree with the tier that admitted the request.
//   - X-Forwarded-For keeps the peer alone when the peer is NOT trusted (the
//     forged chain such a client sent stays dropped, which is what a backend
//     reading the leftmost entry needs), and is rebuilt as "genuine inbound
//     chain, peer" when it IS trusted, which is the ordinary multi-hop form.
func setForwardedClient(pr *httputil.ProxyRequest) {
	ip := requestClientIP(pr.In)
	if ip == nil {
		pr.Out.Header.Del("X-Real-Ip")
		return
	}
	pr.Out.Header.Set("X-Real-Ip", ip.String())
	if !requestPeerTrusted(pr.In) {
		// The derived client IS the peer here; write the canonical form of it.
		pr.Out.Header.Set("X-Forwarded-For", ip.String())
		return
	}
	// Only entries that parse as an address are carried forward, and only the
	// rightmost clientip.MaxForwardedEntries of them: a backend that reads the
	// leftmost element must not be handed attacker-chosen text, and a chain a
	// client padded to thousands of entries must not be re-emitted (a backend
	// header limit would reject the whole request with a 431).
	var chain []string
	for _, e := range clientip.ForwardedChain(pr.In) {
		if ip := clientip.ParseForwardedEntry(e); ip != nil {
			chain = append(chain, ip.String())
		}
	}
	if len(chain) == 0 {
		return // trusted peer that sent no usable chain: it is itself the client
	}
	if peer := pr.Out.Header.Get("X-Forwarded-For"); peer != "" {
		chain = append(chain, peer)
	}
	pr.Out.Header.Set("X-Forwarded-For", strings.Join(chain, ", "))
}

func newProxyWith(target *url.URL, transport http.RoundTripper, hostName string, identityHeaders []string, ep *compiledErrorPages, strip []string, hostHeader string) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// The router refuses a request target not in origin form; clearing
			// Opaque here keeps the request line built from Path regardless.
			pr.Out.URL.Opaque = ""
			// SetURL joins the upstream base path and the request path; re-clean
			// and re-confine the result (see confineUpstreamPath) so a dot
			// segment cannot reach the backend even if something upstream of
			// here produced one.
			if p := confineUpstreamPath(target.Path, pr.Out.URL.Path); p != pr.Out.URL.Path {
				pr.Out.URL.Path = p
				pr.Out.URL.RawPath = ""
			}
			reapplySetRequest(pr)
			dropGateCookies(pr.In, pr.Out.Header)
			pr.SetXForwarded() // X-Forwarded-For / -Host / -Proto
			setForwardedClient(pr)
			applyHostHeader(pr.Out, hostHeader, pr.In.Host)
			reassertIdentity(pr, identityHeaders)
			// The ErrorHandler and ModifyResponse see only this outbound request,
			// whose Host and path are the ones sent upstream; an error page prints
			// the host the client asked for (see errorPageHost), and a log line
			// names the path without the upstream base path (see requestLogPath).
			pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), inboundKey{},
				inbound{host: routedHost(pr.In.Host), path: pr.In.URL.Path}))
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if clientClosed(r, err) {
				// Nobody is waiting for an answer: not an upstream failure, so no
				// error page, no warning and no upstream-error count. The access
				// log records 499 (see responseObserver).
				log.Debug().Str("host", hostName).Str("path", requestLogPath(r)).
					Msg("client closed the request before the upstream responded")
				noteClientClosed(w, r)
				return
			}
			ev := log.Warn().Str("host", hostName).Str("path", requestLogPath(r)).Err(err)
			if fp, ok := pinMismatch(err); ok {
				// A pinned upstream presented a certificate whose fingerprint is not
				// pinned: name it, so the operator can compare it with the config.
				ev = ev.Str("presentedCertSHA256", fp)
			}
			ev.Msg("upstream error")
			if mh := metricsHook(); mh != nil {
				mh.UpstreamError(hostName)
			}
			// A timeout awaiting the upstream (dial, or ResponseHeaderTimeout/
			// context deadline) is a Gateway Timeout; anything else reaching this
			// upstream (refused, reset, TLS failure) is a Bad Gateway.
			status := http.StatusBadGateway
			if isUpstreamTimeout(err) {
				status = http.StatusGatewayTimeout
			}
			serveErrorPage(w, r, status, ep, hostName, func() {
				w.WriteHeader(status)
			})
		},
		ModifyResponse: func(resp *http.Response) error {
			// An actual upstream response reached us (the ErrorHandler path, which
			// generates the 502/504, never runs ModifyResponse) - mark it so the
			// dispatch writer injects the proxied header subset, not the generated one.
			if resp.Request != nil {
				markProxiedResponse(resp.Request.Context())
			}
			// Remove the configured leaked-backend headers from the upstream's own
			// header map, while it is still only the upstream's: the stdlib has not
			// yet copied it onto the client response, so nothing gpm adds later can
			// be caught by it. The stdlib runs this hook for a 101 too, before
			// handleUpgradeResponse writes the headers to the hijacked connection,
			// so a WebSocket handshake is stripped like any other response.
			stripUpstreamResponseHeaders(resp, strip)
			rewriteUpstreamRedirect(resp)
			interceptUpstreamResponse(resp, ep, hostName)
			applyUpgradeResponseRules(resp)
			return nil
		},
		Transport:  &interimTransport{base: transport, strip: strip},
		BufferPool: proxyBufPool,
	}
	return longLivedProxy(rp)
}

// maxRelayedInterim is the most interim (1xx other than 101) responses relayed
// to the client for one request; further ones are dropped. A real 100, 102 or
// 103 flow sends a handful.
const maxRelayedInterim = 16

// maxUpstreamInterim is the most interim responses an upstream may send for one
// request; one more aborts the exchange, which the client sees as a 502.
const maxUpstreamInterim = 256

var errTooManyInterim = errors.New("upstream sent too many interim (1xx) responses")

// interimTransport filters and bounds the interim responses
// httputil.ReverseProxy relays. The proxy relays them from a Got1xxResponse
// trace hook it installs on the outbound request context, which runs before
// ModifyResponse ever sees the final response, and the Transport stops limiting
// interim responses once such a hook exists. RoundTrip wraps that hook in place,
// so each interim response is counted, and stripped of the host's
// stripResponseHeaders before the proxy copies it out: the map passed to the
// hook holds only the upstream's headers, so nothing gpm adds is removed.
type interimTransport struct {
	base  http.RoundTripper
	strip []string
}

func (t *interimTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	if trace == nil || trace.Got1xxResponse == nil {
		return t.base.RoundTrip(req)
	}
	// The trace is the one the proxy built for this request; the transport
	// reads the field only after base.RoundTrip starts, so the write is safe.
	relay := trace.Got1xxResponse
	var n atomic.Int32
	trace.Got1xxResponse = func(code int, h textproto.MIMEHeader) error {
		switch c := n.Add(1); {
		case c > maxUpstreamInterim:
			return errTooManyInterim
		case c > maxRelayedInterim:
			return nil
		}
		for _, k := range t.strip {
			h.Del(k)
		}
		return relay(code, h)
	}
	return t.base.RoundTrip(req)
}

// clientClosed reports whether err ended the upstream round trip only because
// the client went away first: the client's connection (HTTP/1.1) or stream
// (HTTP/2 RST_STREAM) closed, which is what cancels the request context.
//
// That holds because nothing on the request path derives a context of its own
// from the request's: no per-request or per-upstream deadline (upstream
// timeouts are transport dial and response-header timeouts, which fail with a
// net.Error, not a cancellation), a reload or a shutdown never cancels an
// in-flight request (Shutdown waits; a reload closes only idle pools and
// hijacked tunnels), and a group retry stops on, but never causes, a
// cancellation. A context of gpm's own on this path would end in
// DeadlineExceeded or need adding here.
//
// The one listener deadline that also cancels the context is the HTTP/1.1
// read deadline of a request body (bodyIdleTimeout): that is gpm timing a
// stalled upload out, so it keeps its status. err must be a cancellation as
// well, so an upstream that failed on its own (refused, reset, TLS, pin) stays
// a 502 even when the client leaves a moment later.
func clientClosed(r *http.Request, err error) bool {
	if !errors.Is(err, context.Canceled) || !errors.Is(r.Context().Err(), context.Canceled) {
		return false
	}
	if b, ok := r.Body.(*idleBody); ok && b.timedOut() {
		return false
	}
	return true
}

// noteClientClosed records a client abort for the access log and closes an
// HTTP/1.1 connection without a response: with nothing written the server
// would send an implicit 200 to a client that may only have half-closed. An
// HTTP/2 stream the client reset takes no more frames, so it needs nothing.
func noteClientClosed(w http.ResponseWriter, r *http.Request) {
	if m := reqMetaOf(r); m != nil {
		m.clientClosed = true
	}
	if r.ProtoMajor == 1 {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = c.Close()
		}
	}
}

// isUpstreamTimeout reports whether err represents a timeout waiting on the
// upstream (dial timeout, TLS handshake timeout, ResponseHeaderTimeout, or a
// context deadline) rather than an outright connection failure.
func isUpstreamTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// longLivedProxy clears the listener's per-connection read/write deadlines for
// the request shapes that legitimately outlive readTimeout, so the timeout added
// for idle/slow clients can never truncate real traffic:
//
//   - a protocol upgrade (WebSocket and friends). The connection is hijacked and
//     then lives for as long as both peers want it to; any deadline still set on
//     the socket would kill it mid-session.
//   - a request carrying a body. The body is streamed to the upstream at the
//     upstream's pace, so a large or slow upload is bounded by the client and the
//     backend, not by a proxy-side read deadline. (readTimeout still applies to
//     bodies read by non-proxy handlers, and readHeaderTimeout still bounds every
//     request's headers.)
//
// A bodiless, non-upgrade request keeps its deadline - and the stdlib clears that
// one itself once the handler starts, so a long-streamed RESPONSE is unaffected
// either way.
//
// Every response that is not hijacked is written through a progressWriter,
// which bounds each write by progress (see responseWriteIdleTimeout).
func longLivedProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUpgradeRequest(r) {
			rc := http.NewResponseController(w)
			// Both are best-effort: an http.ResponseWriter that does not support
			// deadlines (an httptest recorder) returns ErrNotSupported, which is
			// not a reason to fail the request.
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Time{})
			// The upstream may answer without upgrading; that body is bounded
			// like any other. A real upgrade hijacks the connection with the
			// deadline already cleared, and finish has no body to flush.
			serveWithProgress(next, w, r, rc)
			return
		}
		if r.ContentLength != 0 {
			// A body is bounded by progress, not by a total: each read of it
			// moves the connection's read deadline bodyIdleTimeout ahead, so a
			// large upload streams for as long as it keeps moving while a
			// client that opens a body and then stalls is cut off, instead of
			// holding the handler and an upstream connection open for good.
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Time{})
			if err := rc.SetReadDeadline(time.Now().Add(bodyIdleTimeout)); err == nil {
				r.Body = &idleBody{ReadCloser: r.Body, rc: rc}
			}
		}
		serveWithProgress(next, w, r, http.NewResponseController(w))
	})
}

// serveWithProgress runs next with every write bounded by a progressWriter.
// Behind a data-plane listener w already writes through one (see
// flushDeadlineHandler), so a second would only repeat its deadlines.
func serveWithProgress(next http.Handler, w http.ResponseWriter, r *http.Request, rc *http.ResponseController) {
	for u := w; ; {
		if _, ok := u.(*progressWriter); ok {
			next.ServeHTTP(w, r)
			return
		}
		uw, ok := u.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		u = uw.Unwrap()
	}
	pw := &progressWriter{ResponseWriter: w, rc: rc}
	next.ServeHTTP(pw, r)
	pw.finish()
}

// responseWriteIdleTimeout is the longest one response write may make no
// progress (a client that stops reading) before the connection's write
// deadline expires and the write fails, the response-side mirror of
// bodyIdleTimeout. It is also the listeners' HTTP/2 WriteByteTimeout.
var responseWriteIdleTimeout = 60 * time.Second

// progressWriteChunk is the most one write deadline has to cover: a larger
// Write is split, so a slow client that keeps reading is never cut off by the
// size of the proxy's copy buffer.
const progressWriteChunk = 64 << 10

// progressWriter sets the write deadline before every WriteHeader, Write chunk
// and Flush and clears it again afterwards, so the deadline bounds only a write
// that is in progress: an idle stream (server-sent events between events, a
// handler waiting for upstream trailers) holds no deadline that could expire,
// and nothing stale is left on a reused connection. Once the connection has
// been hijacked through it, it sets no deadline: the connection belongs to the
// handler that took it.
type progressWriter struct {
	http.ResponseWriter
	rc        *http.ResponseController
	wroteBody bool
	hijacked  bool
}

func (p *progressWriter) arm() {
	if !p.hijacked {
		_ = p.rc.SetWriteDeadline(time.Now().Add(responseWriteIdleTimeout))
	}
}

func (p *progressWriter) disarm() {
	if !p.hijacked {
		_ = p.rc.SetWriteDeadline(time.Time{})
	}
}

func (p *progressWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := p.rc.Hijack()
	if err == nil {
		p.hijacked = true
	}
	return c, brw, err
}

func (p *progressWriter) WriteHeader(code int) {
	p.arm()
	p.ResponseWriter.WriteHeader(code)
	p.disarm()
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n := 0
	for {
		c := min(len(b), progressWriteChunk)
		p.arm()
		m, err := p.ResponseWriter.Write(b[:c])
		p.disarm()
		n += m
		if m > 0 {
			p.wroteBody = true
		}
		if err != nil || c == len(b) {
			return n, err
		}
		b = b[c:]
	}
}

func (p *progressWriter) FlushError() error {
	p.arm()
	err := p.rc.Flush()
	p.disarm()
	return err
}

func (p *progressWriter) Flush() { _ = p.FlushError() }

func (p *progressWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// finish flushes what the server still buffers under a deadline before the
// handler returns, so a stalled client cannot hold the response's tail.
func (p *progressWriter) finish() {
	if p.wroteBody {
		_ = p.FlushError()
	}
}

// bodyIdleTimeout is the longest a request body may make no progress before
// the connection's read deadline expires and the body read fails.
var bodyIdleTimeout = 60 * time.Second

// idleBody pushes the connection's read deadline ahead on every read, so the
// deadline measures idle time between chunks rather than the whole body. Once
// the body has ended (any read error, EOF included) or been closed it never
// touches the deadline again: the transport reads a bodied request once more
// after its Content-Length is exhausted, and the stdlib has by then cleared
// the deadline for its own background read, so re-arming there would cancel
// a slow RESPONSE 60 s later, and a read after the handler returned must not
// move a reused connection's deadline.
type idleBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	mu   sync.Mutex
	done bool
	// deadline records that a read failed on the read deadline, gpm's own
	// timeout (see clientClosed).
	deadline bool
}

func (b *idleBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if !b.done {
		_ = b.rc.SetReadDeadline(time.Now().Add(bodyIdleTimeout))
	}
	b.mu.Unlock()
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.mu.Lock()
		b.done = true
		b.deadline = b.deadline || errors.Is(err, os.ErrDeadlineExceeded)
		b.mu.Unlock()
	}
	return n, err
}

func (b *idleBody) timedOut() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.deadline
}

func (b *idleBody) Close() error {
	b.mu.Lock()
	b.done = true
	b.mu.Unlock()
	return b.ReadCloser.Close()
}

// isUpgradeRequest reports whether a request asks to switch protocols, per RFC
// 7230: "Connection: Upgrade" (token match, the header may list several) plus a
// non-empty Upgrade header.
func isUpgradeRequest(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// rewriteUpstreamRedirect fixes Location headers that point back at the upstream's
// own address. Some backends (e.g. Pi-hole/civetweb) build absolute redirect URLs
// from their listening socket, ignoring the forwarded Host - so a client behind
// the proxy gets bounced to the internal host:port over http. We rewrite only
// redirects whose host matches the upstream that actually served the response
// (resp.Request.URL - correct even under group failover, where the serving
// upstream may differ from the Rewrite target), swapping in the client-facing
// scheme (from X-Forwarded-Proto, set by SetXForwarded) and host (the original
// request Host, preserved on the outbound request). Redirects to any other host -
// an IdP, an external site - are left untouched.
func rewriteUpstreamRedirect(resp *http.Response) {
	loc := resp.Header.Get("Location")
	if loc == "" {
		return
	}
	if resp.Request == nil || resp.Request.URL == nil {
		return
	}
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() {
		return // relative redirects already resolve against the public URL
	}
	if u.Host != resp.Request.URL.Host {
		return // only rewrite redirects aimed at our own upstream
	}
	if resp.Request.Host == "" {
		return
	}
	scheme := resp.Request.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "https"
	}
	u.Scheme = scheme
	u.Host = resp.Request.Host
	resp.Header.Set("Location", u.String())
}

// locationRoute is a path-scoped handler within a host: requests whose path has
// the prefix are served by handler (its own upstream + chain) instead of the
// host default. The prefix is matched on a segment boundary (see route).
type locationRoute struct {
	prefix   string
	handler  http.Handler
	upstream string // scheme://host:port, for debug headers/logging only
}

// hostHandler is the compiled handler for one ProxyHost: its middleware chain
// wrapping the reverse proxy. forceSSL records whether plaintext requests should
// be redirected to HTTPS by the HTTP listener. locations are path-scoped
// overrides, ordered longest-prefix first; the host handler is the fallback.
type hostHandler struct {
	host      string
	handler   http.Handler
	forceSSL  bool
	upstream  string // scheme://host:port, for debug headers/logging only
	locations []locationRoute

	// passThrough holds one route per interactive gate that only locations of
	// this host carry, serving that gate's pass-through paths; empty when there
	// are none. See locationOnlyGates and route.
	passThrough []passThroughRoute

	// hsts is the precomputed Strict-Transport-Security header value, or "" when
	// HSTS is disabled for this host. Emitted only on the HTTPS listener.
	hsts string

	// robots is the precomputed X-Robots-Tag value ("noindex, nofollow"), or ""
	// when this host should not discourage indexing. Emitted on HTTP and HTTPS.
	robots string

	// securityHeaders is this host's effective response-header set (the
	// settings-level default merged with the host's own securityHeaders
	// override), canonicalized and split by scope (generated vs proxied). nil when
	// neither configures anything. Injected set-if-absent at the router dispatch
	// layer (see securityHeaderWriter), so the generated subset reaches every
	// gpm-generated denial/redirect/error page for this host, and the proxied
	// subset reaches proxied upstream responses, without clobbering an upstream's
	// own security headers.
	securityHeaders *scopedHeaders

	// identityHeaders are the provider-configured identity headers this host
	// asserts; trustedNets are the peers this host trusts to set them. Both are
	// scoped to this host (see hostIdentityTrust); the baseline denylist is always
	// stripped on top, regardless of these.
	identityHeaders []string
	trustedNets     []*net.IPNet

	// trustedProxies is this host's effective L7 trusted-proxy set - its own
	// trustedProxies override, else settings.trustedProxies. It is a separate
	// grant from trustedNets above: it decides whose X-Forwarded-For sets the
	// client IP, not who may assert an identity header. The router dispatch
	// derives the client IP from it once per request and stashes the result, so
	// every tier of the chain compares one value (see clientip.go).
	trustedProxies []*net.IPNet

	// certID is the compiled client-certificate identity passthrough, or nil when
	// this host does not forward the peer certificate's identity upstream. Applied
	// in serveHTTPS, always after the identity strip.
	certID *certIdentity

	// maintenance is this host's own maintenance flag. The fleet-wide switch is
	// read live on top of it (see maintenanceActive), so a global toggle applies
	// without a router rebuild while this per-host bit is compiled in like every
	// other host field.
	maintenance bool
	// maintenanceExempt marks the admin edge and the hosts the admin sign-in
	// providers live behind: the fleet-wide switch skips them (see
	// maintenanceActive), the per-host flag does not.
	maintenanceExempt bool

	// errorPages is this host's own compiled errorPages override, or nil when it
	// has none (the settings-level pages, if any, still apply - see
	// serveErrorPage). Threaded into the middleware chain and the terminal proxy
	// at build time (see buildRouter/hostProxy).
	errorPages *compiledErrorPages

	// chainKey digests the host's access configuration (see hostChainKey). An
	// open upgraded connection is closed when a reload changes it.
	chainKey string

	// redact is the host's compiled accessLog.redactPaths, or nil.
	redact pathRedactor
}

// route returns the handler and upstream label for a request path: the
// longest-matching location prefix, or the host default when none match. The
// path is matched on a segment boundary (exact, or prefix followed by "/") so
// "/reports" does not capture "/reports-evil"; callers pass an already-cleaned
// path (see normalizeRequestPath) so dot-segments cannot dodge the match.
//
// A path no location covers, which would go to the host route, goes to the
// passThrough route instead when it is a pass-through path of a gate that only
// a location carries: the sign-in that gate started comes back on that path,
// and on the host route it would reach the upstream instead of the gate. A
// path a location covers always stays with that location.
func (hh *hostHandler) route(path string) (http.Handler, string) {
	for _, l := range hh.locations {
		if underPathPrefix(path, l.prefix) {
			return l.handler, l.upstream
		}
	}
	for _, pt := range hh.passThrough {
		if pt.owned.owns(path) {
			return pt.handler, hh.upstream
		}
	}
	return hh.handler, hh.upstream
}

// passThroughRoute is the host's chain with one location-only interactive gate
// added, used only for the paths that gate owns.
type passThroughRoute struct {
	owned   ownedPaths
	handler http.Handler
}
