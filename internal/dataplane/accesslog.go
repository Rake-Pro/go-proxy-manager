package dataplane

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/Rake-Pro/go-proxy-manager/internal/analytics"
)

// AccessEntry is one captured request line, surfaced by the admin /api/logs
// endpoint for the in-UI access-log viewer.
type AccessEntry struct {
	Time   time.Time `json:"time"`
	Method string    `json:"method"`
	Host   string    `json:"host"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	Bytes  int64     `json:"bytes"`
	DurMs  int64     `json:"durMs"`
	Client string    `json:"client"`
	// Country is the ISO-3166-1 alpha-2 code of Client when a GeoIP database
	// is loaded; empty otherwise (or for private/unknown addresses).
	Country string `json:"country,omitempty"`
	// Source is "internal" for a private, loopback, link-local or configured
	// internal-network client (settings.analytics.internalNetworks), else
	// "external"; empty when no client address was resolved.
	Source string `json:"source,omitempty"`
	// Deny is the reason an access-control tier refused the request
	// ("path-block", "access-list", "rate-limit", "guard", ...; the label set of
	// the denial counter); empty when no tier refused it.
	Deny string `json:"deny,omitempty"`
}

// internalNets is the operator's extra internal networks, shared with the
// analytics collector (SetInternalNetworks installs the same list).
var internalNets atomic.Pointer[[]netip.Prefix]

// SetInternalNetworks installs settings.analytics.internalNetworks for the
// access log's source column. Entries that do not parse are ignored (settings
// validation rejects them before they get here).
func SetInternalNetworks(cidrs []string) {
	nets, _ := analytics.ParseNetworks(cidrs)
	internalNets.Store(&nets)
}

// sourceOf classifies a client address the way the analytics collector does.
func sourceOf(ip net.IP) string {
	if ip == nil {
		return ""
	}
	var extra []netip.Prefix
	if p := internalNets.Load(); p != nil {
		extra = *p
	}
	if analytics.IsInternalIP(ip, extra) {
		return analytics.SourceInternal
	}
	return analytics.SourceExternal
}

// logRing is a fixed-capacity, mutex-guarded ring buffer of recent access
// entries. It is written only while access logging is enabled (the default
// off-path never allocates or captures), so the memory cost is bounded and opt-in.
type logRing struct {
	mu  sync.Mutex
	buf []AccessEntry
	n   int // total entries ever written
	cap int
}

func newLogRing(capacity int) *logRing { return &logRing{cap: capacity} }

func (r *logRing) add(e AccessEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) < r.cap {
		r.buf = append(r.buf, e)
	} else {
		r.buf[r.n%r.cap] = e
	}
	r.n++
}

// clear drops every retained entry. Capture continues: the next request
// lands in an empty ring.
func (r *logRing) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	// A fresh slice, so the cleared entries are no longer reachable.
	r.buf = nil
	r.n = 0
}

// capacity returns the ring's current size under the lock (resize may run
// concurrently).
func (r *logRing) capacity() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cap
}

// resize changes the capacity live, keeping the newest entries that still fit
// (oldest first in the new backing slice, so the ring restarts unwrapped).
func (r *logRing) resize(capacity int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := len(r.buf)
	if keep > capacity {
		keep = capacity
	}
	nb := make([]AccessEntry, 0, keep)
	for i := keep - 1; i >= 0; i-- {
		nb = append(nb, r.buf[(r.n-1-i)%r.cap])
	}
	r.buf = nb
	r.n = keep
	r.cap = capacity
}

// recent returns up to cap entries, newest first.
func (r *logRing) recent() []AccessEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := len(r.buf)
	out := make([]AccessEntry, 0, count)
	for i := 0; i < count; i++ {
		// logical newest index is r.n-1; element j sits at buf[j%cap].
		out = append(out, r.buf[(r.n-1-i)%r.cap])
	}
	return out
}

// statusClientClosed is the status recorded (access log, metrics,
// analytics) for a request whose client went away before the upstream sent
// response headers: nginx's 499 "client closed request". It is never sent.
const statusClientClosed = 499

// responseObserver wraps an http.ResponseWriter to capture the status code and
// body byte count for access logging, while transparently forwarding the
// optional interfaces the reverse proxy relies on: Flusher (streaming/SSE),
// Hijacker (websocket upgrades), and Unwrap (so http.ResponseController reaches
// the base writer for read/write deadlines). Without these, upgrades and
// streaming would break the moment access logging is enabled.
type responseObserver struct {
	http.ResponseWriter
	status   int
	bytes    int64
	wrote    bool
	hijacked bool
}

func (o *responseObserver) WriteHeader(code int) {
	if !o.wrote {
		o.status = code
		o.wrote = true
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *responseObserver) Write(b []byte) (int, error) {
	if !o.wrote {
		o.status = http.StatusOK
		o.wrote = true
	}
	n, err := o.ResponseWriter.Write(b)
	o.bytes += int64(n)
	return n, err
}

func (o *responseObserver) Flush() {
	if f, ok := o.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (o *responseObserver) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := o.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter is not an http.Hijacker")
	}
	o.hijacked = true
	return h.Hijack()
}

// Unwrap lets http.ResponseController (Go 1.20+) find the base writer.
func (o *responseObserver) Unwrap() http.ResponseWriter { return o.ResponseWriter }

// handlerSwitch serves whichever of two prebuilt handler chains is active,
// chosen by one atomic pointer load per request. It exists so access logging
// can be toggled live without a permanently installed observer: while every
// observability toggle is off the plain chain serves - no wrapper, no
// allocations, no clock reads - and a toggle swaps the observed chain in for
// subsequent requests. An in-flight request finishes on the chain it started
// with, so it logs (or doesn't) consistently.
type handlerSwitch struct {
	plain    http.Handler
	observed http.Handler
	active   atomic.Pointer[http.Handler]
}

func newHandlerSwitch(plain, observed http.Handler, observe bool) *handlerSwitch {
	hs := &handlerSwitch{plain: plain, observed: observed}
	hs.set(observe)
	return hs
}

// set routes future requests through the observed (true) or plain (false) chain.
func (hs *handlerSwitch) set(observed bool) {
	h := &hs.plain
	if observed {
		h = &hs.observed
	}
	hs.active.Store(h)
}

func (hs *handlerSwitch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*hs.active.Load()).ServeHTTP(w, r)
}

// dataHandler builds one listener's swappable chain: the plain dispatch handler
// and its observed wrapper are constructed once, and SetAccessLog picks the
// active side at runtime. Both sides count requests against the per-client
// in-flight limit (see limitInFlight), inside the observer so a refusal is
// logged and counted like any other response.
func (s *Server) dataHandler(dispatch http.HandlerFunc) *handlerSwitch {
	dispatch = s.limitInFlight(dispatch)
	return newHandlerSwitch(dispatch, s.observe(dispatch), s.observeActive())
}

// observe wraps next with request access logging, slow-request warnings, debug
// headers, and the /metrics counters, per the Server's toggles. It always
// wraps; whether a request pays for the observer at all is decided by the
// handlerSwitch each listener serves through, which keeps the plain chain
// active while every toggle is off - so the default configuration still has
// zero per-request overhead.
//
// It is also where a request is tagged with the ProxyHost NAME it matched, which
// the access-control tiers read back for their denial counters (see
// metricshook.go). Resolving it once here keeps the label bounded by config and
// keeps every middleware constructor's signature unchanged.
func (s *Server) observe(next http.Handler) http.Handler {
	mh := metricsHook()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// One snapshot per request: the toggle can flip mid-flight, and the ring
		// capture, log line, and slow-warn decision below must agree.
		accessLog := s.accessLog.Load()

		// Active is read once: the collector can be switched on between two
		// reads, and the host label, the note and the event below must agree.
		sink := analyticsSink()
		active := sink != nil && sink.Active()

		// The matched proxy host, resolved once: the debug headers and the metric
		// labels want the same answer, and lookup is a map hit.
		hostName := ""
		if s.debugHeaders || mh != nil || active {
			if rt := s.current(); rt != nil {
				if hh, ok := rt.lookup(r.Host); ok {
					hostName = hh.host
				}
			}
		}

		var rid string
		if s.debugHeaders {
			rid = newRequestID()
			w.Header().Set("X-GPM-Request-Id", rid)
			// Headers must be set before the handler writes; resolve the route now.
			if rt := s.current(); rt != nil {
				if hh, ok := rt.lookup(r.Host); ok {
					w.Header().Set("X-GPM-Host", hh.host)
					if _, up := hh.route(r.URL.Path); up != "" {
						w.Header().Set("X-GPM-Upstream", up)
					}
				}
			}
		}

		var body *countingBody
		if mh != nil {
			mh.RequestStarted()
			defer mh.RequestFinished()
			r = withHostName(r, hostName)
			if r.Body != nil && r.Body != http.NoBody {
				body = &countingBody{ReadCloser: r.Body}
				r.Body = body
			}
		}
		// The request note: one small allocation per observed request, only
		// while something below records the request (a collector, the access
		// log, the slow-request warning, the metrics). The tiers write the
		// denial reason and signature into it, the reverse proxy a client abort;
		// the event, the counters and the log entry are built after the handler
		// returns.
		var meta *reqMeta
		var origPath, origQuery string
		if accessLog || active || mh != nil || s.slowThreshold > 0 {
			meta = &reqMeta{}
			r = withReqMeta(r, meta)
		}
		if active {
			// The classifier must see what the client sent, not what a rewrite or
			// strip-prefix middleware turned it into.
			origPath, origQuery = r.URL.Path, r.URL.RawQuery
		} else {
			sink = nil
		}

		obs := &responseObserver{ResponseWriter: w}
		next.ServeHTTP(obs, r)

		dur := time.Since(start)
		status := obs.status
		switch {
		case meta != nil && meta.clientClosed && !obs.wrote:
			// The client went away before the upstream answered and nothing was
			// written (nginx's 499); the hijack that closed the connection is
			// not an upgrade.
			status = statusClientClosed
			obs.hijacked = false
		case status == 0:
			status = http.StatusOK // handler wrote nothing / hijacked
		}
		if mh != nil {
			label := hostName
			if label == "" {
				label = unknownHostLabel
			}
			var in int64
			if body != nil {
				in = body.n
			}
			mh.HTTPRequest(label, r.Method, status, dur, in, obs.bytes)
			// A hijacked upgrade never writes a status through the observer, so
			// treat the hijack itself as the success signal alongside a 101.
			if isUpgradeRequest(r) && (obs.hijacked || status == http.StatusSwitchingProtocols) {
				mh.WebsocketUpgrade(label)
			}
		}

		slow := s.slowThreshold > 0 && dur >= s.slowThreshold
		if sink == nil && !accessLog && !slow {
			return
		}
		// Derived once for the analytics event and the log line alike.
		clientIP := s.clientIPOf(r)

		if sink != nil {
			evHost := hostName
			if evHost == "" {
				evHost = unknownHostLabel
			}
			// Record never blocks: the collector queues the event (or drops it).
			// The event is stamped with the completion time, so a long-lived
			// connection counts in the minute it ended, never in a slot the
			// collector has already rolled past.
			sink.Record(analytics.Event{
				Time:      time.Now(),
				Host:      evHost,
				Method:    r.Method,
				Status:    status,
				BytesOut:  obs.bytes,
				DurMs:     dur.Milliseconds(),
				Client:    clientIP,
				Deny:      meta.deny,
				Signature: meta.sig,
				Path:      origPath,
				RawQuery:  origQuery,
				UserAgent: r.UserAgent(),
			})
		}
		if !accessLog && !slow {
			return
		}

		var clientStr, country, source string
		if ip := clientIP; ip != nil {
			clientStr = ip.String()
			source = sourceOf(ip)
			// Country for the log viewer and the log line, only while a GeoIP
			// database is loaded. The lookup is an in-memory mmdb walk (about a
			// microsecond) after the handler has finished writing.
			if cc, ok := currentGeoDB().Country(ip); ok {
				country = cc
			}
		}

		// Client-sized strings are clipped for the ring and the log line alike.
		method, host, path := logMethod(r.Method), logHost(r.Host), logPath(r.URL.Path)

		// Capture into the in-memory ring for the /api/logs viewer. Only when access
		// logging is on, so the default (off) path stays allocation-free. The
		// strings are copied so an entry does not keep the request line alive.
		if accessLog && s.logBuf != nil {
			s.logBuf.add(AccessEntry{
				Time:    start,
				Method:  strings.Clone(method),
				Host:    strings.Clone(host),
				Path:    strings.Clone(path),
				Status:  status,
				Bytes:   obs.bytes,
				DurMs:   dur.Milliseconds(),
				Client:  clientStr,
				Country: country,
				Source:  source,
				Deny:    meta.deny,
			})
		}

		ev := log.Info()
		if slow && !accessLog {
			ev = log.Warn()
		}
		ev = ev.Str("component", "access").
			Str("method", method).
			Str("host", host).
			Str("path", path).
			Int("status", status).
			Int64("bytes", obs.bytes).
			Dur("dur", dur).
			Str("peer", peerAddr(r))
		if clientStr != "" {
			ev = ev.Str("client", clientStr)
		}
		if country != "" {
			ev = ev.Str("country", country)
		}
		if source != "" {
			ev = ev.Str("source", source)
		}
		if meta != nil && meta.deny != "" {
			ev = ev.Str("deny", meta.deny)
		}
		if rid != "" {
			ev = ev.Str("rid", rid)
		}
		if obs.hijacked {
			ev = ev.Bool("hijacked", true)
		}
		if slow {
			ev = ev.Bool("slow", true)
		}
		ev.Msg("access")
	})
}

// clientIPOf is the client IP the log records: the one the dispatch derived from
// the matched host's trusted-proxy set (so the log agrees, byte for byte, with
// what the access list and the rate limiter compared), or - for a request that
// matched no proxy host, e.g. a 404, a redirect or a parked host - the
// fleet-wide resolver, and finally the connection peer.
func (s *Server) clientIPOf(r *http.Request) net.IP {
	if info, ok := clientIPInfoOf(r); ok {
		return info.ip
	}
	rt := s.current()
	if rt == nil {
		return peerIP(r)
	}
	// The observer wraps the dispatch, so it holds the request as it ARRIVED,
	// before dispatch stashed the derived value on a child context. Re-derive it
	// from the same host's set with the same (pure) function, so the logged
	// address is identical to the one every gate compared.
	if hh, ok := rt.lookup(r.Host); ok {
		return deriveClientIP(r, hh.trustedProxies).ip
	}
	if rt.clientIP != nil {
		if ip := rt.clientIP(r); ip != nil {
			return ip
		}
	}
	return peerIP(r)
}

func peerAddr(r *http.Request) string {
	if ip := peerIP(r); ip != nil {
		return ip.String()
	}
	return r.RemoteAddr
}

// Length bounds for request strings stored in the access-log ring or written
// to a log line. The request line and headers may be up to the listener's
// header limit long; a value over its bound is cut and marked with "...".
const (
	logMethodMax = 16
	logHostMax   = 253
	logPathMax   = 2048
)

func clipLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut at a rune boundary so a clipped value never ends in a partial
	// UTF-8 sequence. A sequence that crosses n starts at most utf8.UTFMax-1
	// bytes back; when none does, the input is not valid UTF-8 there and is
	// cut at n.
	for i := n; i >= 0 && n-i < utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			if _, size := utf8.DecodeRuneInString(s[i:]); size > n-i {
				return s[:i] + "..."
			}
			break
		}
	}
	return s[:n] + "..."
}

func logMethod(m string) string { return clipLog(m, logMethodMax) }
func logHost(h string) string   { return clipLog(hostOnly(h), logHostMax) }
func logPath(p string) string   { return clipLog(p, logPathMax) }

func hostOnly(h string) string {
	if i := strings.IndexByte(h, ':'); i >= 0 {
		return h[:i]
	}
	return h
}

// newRequestID returns a short random hex id for correlating a client-visible
// X-GPM-Request-Id header with its access-log line.
func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}
