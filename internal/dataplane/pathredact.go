package dataplane

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// redactedMarker replaces the part of a path behind an accessLog.redactPaths
// prefix.
const redactedMarker = "<redacted>"

// hostRedactor is one proxy host's compiled accessLog.redactPaths. The entries
// and the locations are kept side by side, never multiplied out, so its size is
// their sum and one path costs a scan of each.
type hostRedactor struct {
	// entries are cleaned prefixes without a trailing slash, shortest first: of
	// two that cover a path the one that hides more applies.
	entries []string
	// locations are the host's locations in the order the router tries them, so
	// an entry written as the path the upstream sees below a stripPrefix
	// location can be compared with what the client sent. nil when no location
	// strips its prefix.
	locations []redactLocation
}

type redactLocation struct {
	prefix string // normalizeLocationPrefix, "" for the root
	strip  bool
}

// pathRedactor holds the redactors that apply to one host name: the enabled
// host's own, or those of every disabled host that lists the name. nil redacts
// nothing.
type pathRedactor []*hostRedactor

func compilePathRedactor(h model.ProxyHost) pathRedactor {
	if h.AccessLog == nil || len(h.AccessLog.RedactPaths) == 0 {
		return nil
	}
	hr := &hostRedactor{entries: make([]string, 0, len(h.AccessLog.RedactPaths))}
	for _, p := range h.AccessLog.RedactPaths {
		hr.entries = append(hr.entries, strings.TrimSuffix(cleanPath(p), "/"))
	}
	sort.SliceStable(hr.entries, func(i, j int) bool { return len(hr.entries[i]) < len(hr.entries[j]) })
	if slices.ContainsFunc(h.Locations, func(l model.Location) bool { return l.StripPrefix }) {
		hr.locations = make([]redactLocation, 0, len(h.Locations))
		for _, l := range routeOrder(h.Locations) {
			hr.locations = append(hr.locations, redactLocation{
				prefix: strings.TrimSuffix(normalizeLocationPrefix(l.Path), "/"), strip: l.StripPrefix,
			})
		}
	}
	return pathRedactor{hr}
}

// foldedPrefix reports whether p continues behind prefix with a "/", without
// regard to letter case.
func foldedPrefix(p, prefix string) bool {
	n := len(prefix)
	return len(p) > n && p[n] == '/' && strings.EqualFold(p[:n], prefix)
}

// cut returns how much of the cleaned path p is shown: up to and including the
// "/" behind the shortest entry that covers it, or -1 when none does.
func (hr *hostRedactor) cut(p string) int {
	for _, e := range hr.entries {
		if len(p) > len(e)+1 && foldedPrefix(p, e) {
			return len(e) + 1
		}
	}
	return -1
}

// stripped returns the length of the prefix the request's location removes from
// p before the upstream sees it, 0 for none. The location is the one the router
// picks; when that one strips nothing, a longer one that strips and matches in
// another letter case counts, which can only redact more.
func (hr *hostRedactor) stripped(p string) int {
	folded := 0
	for _, l := range hr.locations {
		switch {
		case p == l.prefix || strings.HasPrefix(p, l.prefix) && strings.HasPrefix(p[len(l.prefix):], "/"):
			if l.strip && l.prefix != "" {
				return len(l.prefix)
			}
			return folded
		case l.strip && folded == 0 && foldedPrefix(p, l.prefix):
			folded = len(l.prefix)
		}
	}
	return folded
}

// apply returns p as it may be recorded, and whether an entry covered it. sent
// says that p is the path the client sent, so the prefix its location strips is
// still on it. The comparison runs on the cleaned path, the form the router
// serves, so "//" or dot segments cannot carry a secret past it, and ignores
// letter case, since an upstream may. An uncovered path is returned cleaned as
// well: a segment a ".." took back is not part of what was served.
func (pr pathRedactor) apply(p string, sent bool) (string, bool) {
	if p == "" || p[0] != '/' {
		return p, false
	}
	p = cleanPath(p)
	shown := -1
	show := func(n int) {
		if n >= 0 && (shown < 0 || n < shown) {
			shown = n
		}
	}
	for _, hr := range pr {
		show(hr.cut(p))
		if !sent {
			continue
		}
		if n := hr.stripped(p); n > 0 {
			if c := hr.cut(p[n:]); c >= 0 {
				show(n + c)
			}
		}
	}
	if shown < 0 {
		return p, false
	}
	return p[:shown] + redactedMarker, true
}

// recorded returns the redacted form of a request's path. sent is the path as
// the client sent it and decides; now is the path at the time of recording,
// which a strip-prefix or rewrite step may have changed. An uncovered request
// is recorded as now, so now is checked as well: an entry that names the target
// of a rewrite then hides what the rewrite produced, but nothing holds it for a
// request refused before the rewrite ran.
func (pr pathRedactor) recorded(sent, now string) (string, bool) {
	if s, ok := pr.apply(sent, true); ok {
		return s, true
	}
	return pr.apply(now, false)
}

// redactionKey tags a request with its host's redactor and the path the client
// sent, for the log lines written inside the chain.
type redactionKey struct{}

type redaction struct {
	redactor pathRedactor
	sent     string
}

// withRedaction is called at dispatch, before anything changes the path. It is
// a no-op for a host without redactPaths.
func withRedaction(r *http.Request, pr pathRedactor) *http.Request {
	if pr == nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), redactionKey{}, &redaction{redactor: pr, sent: r.URL.Path}))
}

// requestLogPath is the request's path for a log line: redacted per the host's
// accessLog.redactPaths and clipped. Every log line that names a request path
// takes it from here.
func requestLogPath(r *http.Request) string {
	p := r.URL.Path
	if in, ok := r.Context().Value(inboundKey{}).(inbound); ok {
		p = in.path // r is the outbound request: its path carries the upstream base path
	}
	if rd, ok := r.Context().Value(redactionKey{}).(*redaction); ok {
		p, _ = rd.redactor.recorded(rd.sent, p)
	}
	return logPath(p)
}

// logHostKey is the form a Host header is compared in to find the redaction of
// a request gpm does not route: a fully qualified name with its trailing dot
// is the same name.
func logHostKey(host string) string { return strings.TrimRight(hostKey(host), ".") }

// unroutedRedactors returns, by logHostKey, the redactors for names gpm does
// not route although a proxy host lists them. The clients of a disabled host
// (webhook senders) keep calling, and the 404 they get is recorded; an enabled
// host whose stored domain ends in a dot is routed under exactly that spelling.
func unroutedRedactors(hosts []model.ProxyHost) map[string]pathRedactor {
	out := map[string]pathRedactor{}
	for _, h := range hosts {
		pr := compilePathRedactor(h)
		if pr == nil {
			continue
		}
		for _, d := range h.Domains {
			if k := logHostKey(d); h.Disabled || k != hostKey(d) {
				out[k] = append(out[k], pr...)
			}
		}
	}
	return out
}

// redactorFor returns the redaction for whatever is recorded about a request to
// hostHeader, whether or not gpm routes it. The host the router picks decides,
// then an enabled host with the same name without the trailing dot, then the
// hosts in unroutedRedact.
func (rt *router) redactorFor(hostHeader string) pathRedactor {
	if hh, ok := rt.hosts[hostKey(hostHeader)]; ok {
		return hh.redact
	}
	k := logHostKey(hostHeader)
	if hh, ok := rt.hosts[k]; ok {
		return hh.redact
	}
	return rt.unroutedRedact[k]
}
