package dataplane

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// guard is a compiled GuardMiddleware: it denies a request that matches any
// trigger unless the client is in one of the allow networks.
type guard struct {
	triggers   []guardTrigger
	allowNets  []*net.IPNet
	denyStatus int

	// hasQueryEquals records that at least one trigger matches on query
	// parameters, which makes the ';' ambiguity below relevant to this guard.
	hasQueryEquals bool
}

type guardTrigger struct {
	name        string              // optional label, reported as "guard:<name>"
	paths       map[string]struct{} // compared by equality (exact, trailing-slash)
	prefixes    []string            // compared on a segment boundary (prefix)
	anyPath     bool                // no path condition
	trimSlash   bool                // trailing-slash: one trailing "/" does not count
	foldCase    bool                // caseInsensitive: compare case-folded paths
	methods     map[string]struct{} // nil = any method
	queryEquals map[string]string
}

func compileGuard(g model.GuardMiddleware) guard {
	c := guard{denyStatus: g.DenyStatus}
	if c.denyStatus == 0 {
		c.denyStatus = http.StatusForbidden
	}
	for _, cidr := range g.AllowFrom {
		if n := parseNet(cidr); n != nil {
			c.allowNets = append(c.allowNets, n)
		}
	}
	for _, t := range g.Triggers {
		gt := guardTrigger{name: t.Name, queryEquals: t.QueryEquals}
		if len(t.QueryEquals) > 0 {
			c.hasQueryEquals = true
		}
		gt.anyPath = len(t.Paths) == 0
		gt.foldCase = t.CaseInsensitive
		gt.trimSlash = t.PathMatch == model.GuardPathTrailingSlash
		for _, p := range t.Paths {
			// Match against the same canonical form the router produces, so a
			// request cannot present "/login/." or "/x/../login" to slip past
			// a guard whose trigger is "/login".
			p = cleanPath(p)
			if gt.foldCase {
				p = foldPathCase(p)
			}
			switch t.PathMatch {
			case "", model.GuardPathExact, model.GuardPathTrailingSlash:
				if gt.trimSlash {
					p = trimTrailingSlash(p)
				}
				if gt.paths == nil {
					gt.paths = map[string]struct{}{}
				}
				gt.paths[p] = struct{}{}
			default:
				// prefix. Validation refuses any other value; one that got past
				// it takes the mode that denies the most.
				gt.prefixes = append(gt.prefixes, normalizeLocationPrefix(p))
			}
		}
		if len(t.Methods) > 0 {
			gt.methods = map[string]struct{}{}
			for _, m := range t.Methods {
				gt.methods[strings.ToUpper(m)] = struct{}{}
			}
			// A HEAD is a GET without the body and reaches the same handler on
			// most backends, so a GET trigger covers it too.
			if _, ok := gt.methods[http.MethodGet]; ok {
				gt.methods[http.MethodHead] = struct{}{}
			}
		}
		c.triggers = append(c.triggers, gt)
	}
	return c
}

// matchesPath reports whether the cleaned, decoded request path is one the
// trigger covers.
func (t guardTrigger) matchesPath(p string) bool {
	if t.anyPath {
		return true
	}
	if t.foldCase {
		p = foldPathCase(p)
	}
	for _, prefix := range t.prefixes {
		if underPathPrefix(p, prefix) {
			return true
		}
	}
	if t.trimSlash {
		p = trimTrailingSlash(p)
	}
	_, ok := t.paths[p]
	return ok
}

// foldPathCase maps a path to the form caseInsensitive triggers compare. Upper
// then lower also folds the letters that only one of the two mappings joins
// (U+017F and "s", U+212A and "k", U+0131 and "i"), because a backend may use
// either one.
func foldPathCase(p string) string { return strings.ToLower(strings.ToUpper(p)) }

// trimTrailingSlash drops trailing slashes, leaving the root path alone.
func trimTrailingSlash(p string) string {
	if t := strings.TrimRight(p, "/"); t != "" {
		return t
	}
	return p
}

// underPathPrefix reports whether p is prefix or lies below it on a segment
// boundary. prefix is in the form normalizeLocationPrefix returns.
func underPathPrefix(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

func (t guardTrigger) matches(r *http.Request) bool {
	if !t.matchesPath(r.URL.Path) {
		return false
	}
	if t.methods != nil {
		// Trigger methods are stored upper-cased; net/http passes the method
		// token through as sent, so compare in the same case.
		if _, ok := t.methods[strings.ToUpper(r.Method)]; !ok {
			return false
		}
	}
	var q url.Values
	if len(t.queryEquals) > 0 {
		q = r.URL.Query()
	}
	for k, v := range t.queryEquals {
		vals := q[k]
		// A key a backend reads as k (see normalizeQueryKey) counts as k too.
		nk := normalizeQueryKey(k)
		for qk, qv := range q {
			if qk != k && normalizeQueryKey(qk) == nk {
				vals = append(vals[:len(vals):len(vals)], qv...)
			}
		}
		// A repeated key is a matcher/backend divergence: Get reads the first
		// value while a backend may read the last (or any). Fail closed and
		// treat it as matching the trigger rather than guess which one wins.
		if len(vals) > 1 {
			continue
		}
		got := ""
		if len(vals) == 1 {
			got = vals[0]
		}
		if got != v {
			return false
		}
	}
	return true
}

// normalizeQueryKey maps a decoded query parameter name to the name a
// lenient backend registers it under: the name ends at a NUL byte, leading
// spaces are dropped, a "[...]" suffix makes it an array of the part before
// it, and space, '.' and an unmatched '[' become '_' (PHP's rules, the most
// permissive in common use). A trigger compares on both the exact and the
// normalized name, so a spelling the backend folds onto a trigger key cannot
// pass the trigger.
func normalizeQueryKey(k string) string {
	if i := strings.IndexByte(k, 0); i >= 0 {
		k = k[:i]
	}
	k = strings.TrimLeft(k, " ")
	if i := strings.IndexByte(k, '['); i >= 0 && strings.IndexByte(k[i:], ']') >= 0 {
		k = k[:i]
	}
	return strings.Map(func(c rune) rune {
		if c == ' ' || c == '.' || c == '[' {
			return '_'
		}
		return c
	}, k)
}

// guardHandler denies a matching request with denyStatus unless ipOf(r) is in
// the allow networks. It fails closed: a matched request with an unresolvable
// client IP is denied (ipInNets(nil, ...) is false). host and ep resolve the
// custom error page for the denial (see serveErrorPage); ep is nil when the
// host has no errorPages override, in which case the settings-level pages
// still apply.
func guardHandler(c guard, ipOf func(*http.Request) net.IP, host string, ep *compiledErrorPages, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A ';' in the raw query is a matcher/backend divergence, the query-string
		// twin of the path check in normalizeRequestPath. r.URL.Query() follows the
		// modern rule and does NOT split on ';', so "?a=1;direct=1" parses as the
		// single parameter a="1;direct=1" and a queryEquals trigger on direct=1
		// does not fire - yet RawQuery is forwarded to the upstream byte for byte,
		// and any backend still honouring the legacy ';' separator (PHP, older
		// servlet containers, some frameworks) reads direct=1 and acts on it. The
		// guard therefore refuses the request outright rather than evaluate a
		// query it cannot interpret the same way the upstream will.
		if c.hasQueryEquals && strings.Contains(r.URL.RawQuery, ";") {
			http.Error(w, "bad request query", http.StatusBadRequest)
			return
		}
		matched := false
		var hit guardTrigger
		for _, t := range c.triggers {
			if t.matches(r) {
				matched, hit = true, t
				break
			}
		}
		if matched && !ipInNets(ipOf(r), c.allowNets) {
			countDenial(r, "guard")
			if hit.name != "" {
				noteSignature(r, "guard:"+hit.name)
			}
			serveErrorPage(w, r, c.denyStatus, ep, host, func() {
				http.Error(w, http.StatusText(c.denyStatus), c.denyStatus)
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
