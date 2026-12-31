// Package discovery holds the source-agnostic half of gpm's object discovery:
// the full-state reconcile planner that turns "here is everything the source
// currently declares" into the creates, updates, deletes and skips that bring
// the managed proxy hosts in line with it.
//
// It exists because gpm discovers from two sources - annotated Kubernetes
// Ingresses (internal/k8s) and labelled Docker containers (internal/docker) -
// and every property that makes discovery safe is a property of the PLAN, not
// of the source:
//
//   - Reconcile is FULL-STATE. The desired set is recomputed from a complete
//     listing every time and compared with what the config holds, so drift is
//     repaired in both directions.
//   - Writes are OWNERSHIP-GATED, by name AND by domain. Only hosts carrying
//     this subsystem's managed-by label pair are created, updated or deleted; a
//     hand-written host with the same name, or one already serving a domain the
//     derived host wants, is skipped with a warning and never overwritten.
//   - Operator-owned state (maintenance, a hand-set disabled, trustedProxies
//     when the template does not set it, tags added by hand) is carried
//     forward across a reconcile rather than derived.
//   - A source item that cannot be derived PROTECTS its existing host from
//     deletion, so one bad manifest or label edit cannot take a service
//     offline; the exceptions are an unresolvable profile, and a resolved
//     profile whose chain differs from the stored host's, which both fail
//     CLOSED by disabling the host so a retired chain cannot be pinned forever.
//     An existing host skipped for a domain conflict is held to the same rule:
//     a stale chain is restamped on its current domains, a domain its profile
//     no longer allows disables it.
//
// Writing those rules twice would mean maintaining two copies of the one part
// of discovery that has security consequences. The source-specific half - how
// to list, what an item's derived name is, which fields of the source are even
// looked at - stays in the per-source package, which hands this one a slice of
// already-derived Items.
//
// The freeze rule (a listing that FAILED never reaches a plan) lives in the
// callers, since only they know what a failed list looks like. This package is
// pure: it performs no I/O and never sees a client.
//
// See design/ingress-discovery.md and design/docker-discovery.md.
package discovery

import (
	"bytes"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog/log"
	"go.yaml.in/yaml/v3"
)

// Per-host outcomes reported in a Result.
const (
	ActionCreated   = "created"
	ActionUpdated   = "updated"
	ActionUnchanged = "unchanged"
	ActionDeleted   = "deleted"
	ActionSkipped   = "skipped"
)

// Ownership is everything the planner needs to know about which proxy hosts
// belong to the calling subsystem, and how to talk about them. It is a plain
// struct of values and funcs rather than an interface: the two implementations
// are both thin projections of a settings block, and an interface would add a
// vocabulary without adding a capability.
//
// The label VALUE is what keeps the two reconcilers apart. Both stamp
// <prefix>/managed-by, but with "ingress-discovery" and "docker-discovery"
// respectively, so neither can ever see - let alone delete - the other's hosts.
type Ownership struct {
	// Subsystem names the caller in operator-facing text, e.g. "ingress
	// discovery" / "docker discovery".
	Subsystem string
	// SourceKind names one source object in operator-facing text, e.g.
	// "Ingress" / "container".
	SourceKind string

	// ManagedByKey/DisabledByKey are the CURRENT-prefix label keys, and Value is
	// the label value this subsystem writes into both.
	ManagedByKey  string
	DisabledByKey string
	Value         string

	// Migrate lifts ownership recognition to labels written under a PREVIOUS
	// prefix, so a prefix change can be repaired by the next reconcile instead of
	// orphaning every host. When it is false the three funcs below are never
	// called and may be nil.
	Migrate bool
	// HasStaleManaged/HasStaleDisabled report a managed-by / disabled-by label
	// under some other prefix; StripStale deletes such labels, and stale-prefix
	// trusted-proxies-by markers, in place.
	HasStaleManaged  func(map[string]string) bool
	HasStaleDisabled func(map[string]string) bool
	StripStale       func(map[string]string)

	// TrustedProxiesByKey is the CURRENT-prefix key of the marker that a host's
	// trustedProxies was stamped from its template (model.TrustedProxiesByLabel),
	// written with Value. Empty disables the marker: no host is ever treated as
	// stamped, and none is marked.
	TrustedProxiesByKey string

	// Unwritable reports a stored host the store will refuse to rewrite (its
	// file has keys from a newer gpm; see store.AutoWriteRefused). Such a host
	// never changes domains and nothing may take a domain it holds, because a
	// handover that depends on a write the store drops would leave a duplicate
	// domain that fails the whole batch on every poll. nil means none is.
	Unwritable func(model.ProxyHost) bool

	// DomainAllowed reports whether a domain may be derived under tmpl (the
	// suffix lists and the profile's allowedHostnames). It is checked against a
	// stored host's domains when its source cannot be derived; nil skips that
	// check.
	DomainAllowed func(tmpl model.IngressHostTemplate, domain string) bool

	// Stamped is the tag memory of the previous applied pass (the Result.Stamped
	// of that plan), or nil when there is none, as on the first pass of a
	// process. Plan only reads it; the memory for the next pass comes back in
	// Result.Stamped. Like Unwritable it is runtime state the caller supplies
	// per pass, not a projection of settings.
	Stamped StampedTags
}

// Item is one source object, already derived by the caller.
//
// Name is returned even on a derive FAILURE whenever the name itself was
// computable, because that is what protects an existing host from deletion. A
// derive that could not even produce a name leaves it empty, and the plan then
// has nothing to protect.
type Item struct {
	// Ref identifies the source object for status and logs, e.g.
	// "monitoring/grafana" or a container name.
	Ref string
	// Name is the derived proxy-host name.
	Name string
	// Host is the fully derived proxy host. Only read when Err is nil.
	Host model.ProxyHost
	// Profile is the settings profile the item resolved to, or the REQUESTED
	// name when resolution failed.
	Profile string
	// Err is the derive failure, if any.
	Err error
	// UnknownProfile marks Err as "the named profile does not resolve", the one
	// failure that fails CLOSED (disable) rather than freezing.
	UnknownProfile bool
	// Resolved is the profile the item resolved to. When Err is a failure AFTER
	// profile resolution (no usable hostname, no usable upstream), the plan
	// freezes the existing host only while its stored chain still matches this
	// profile, and disables it otherwise. When Err is nil and the existing host
	// is skipped for a domain conflict, the same comparison decides whether the
	// stored host is restamped or disabled. nil when the profile did not resolve.
	Resolved *model.IngressHostTemplate
}

// HostResult is what one reconcile decided about one derived (or previously
// derived) proxy host. Callers project it onto their own JSON shape, so the
// wire format of each subsystem's status endpoint stays its own business.
type HostResult struct {
	// Name is the derived proxy-host name.
	Name string
	// Ref is the source object, empty for a delete whose source is already gone.
	Ref     string
	Domains []string
	Action  string
	// Profile is the profile the host resolved to ("template" for the default
	// block), or the REQUESTED name on a profile skip. Empty for a delete.
	Profile string
	// Reason explains a skip, and the two updates that are not a plain derive:
	// a fail-closed disable, and its reversal.
	Reason string
}

// StampedTags is a reconciler's memory of the template tags it stamped onto
// each managed host at its previous pass, keyed by host name. It is what tells
// a tag the template dropped (stamped last pass, not in the template now) from
// one an operator added by hand (never stamped). It lives in memory only: no
// marker is stored on the host, so a fresh process starts with none and treats
// nothing as stale.
type StampedTags map[string][]string

// Unwritten returns the memory to keep after a plan whose writer reported an
// empty commit with no error: the store may have dropped some or all of the
// upserts, so for every host in upserts the previous pass's entry is kept (or
// none, when there was none) instead of s's. Hosts the plan left unchanged
// keep s's entry. Neither s nor prev is modified.
func (s StampedTags) Unwritten(prev StampedTags, upserts []model.ProxyHost) StampedTags {
	out := make(StampedTags, len(s))
	for name, tags := range s {
		out[name] = tags
	}
	for _, h := range upserts {
		if old, ok := prev[h.Name]; ok {
			out[h.Name] = slices.Clone(old)
		} else {
			delete(out, h.Name)
		}
	}
	return out
}

// Result is the whole plan, before anything is written.
type Result struct {
	Upserts []model.ProxyHost
	Deletes []string

	// Stamped is the tag memory to pass to the next Plan once this one has been
	// applied: the template tags of every host created, updated, restamped or
	// left unchanged, the previous entry of every managed host this plan kept
	// as stored (frozen, held, skipped), and nothing for a deleted host.
	Stamped StampedTags

	Discovered   int
	Created      int
	Updated      int
	Skipped      int
	ManagedAfter int
	Hosts        []HostResult
}

// Managed reports whether a proxy host is one this subsystem owns: it carries
// managed-by under the CURRENT prefix with this subsystem's value. When
// Migrate is set, a host still carrying the pair under a DIFFERENT (older)
// prefix is ALSO recognised, so it is treated as owned for this run rather
// than skipped as hand-written - which is what lets its normal derive/update
// path relabel it onto the current prefix.
func (o Ownership) Managed(h model.ProxyHost) bool {
	if h.Labels[o.ManagedByKey] == o.Value {
		return true
	}
	return o.Migrate && o.HasStaleManaged != nil && o.HasStaleManaged(h.Labels)
}

// OperatorDisabled reports whether a managed host's Disabled: true was set by
// the OPERATOR rather than by discovery's own fail-closed revocation path.
// Discovery must never re-enable a host it did not disable itself - that would
// turn a hand-disable, the obvious move when an app has to come offline now,
// into a no-op on the very next poll.
func (o Ownership) OperatorDisabled(cur model.ProxyHost) bool {
	if !cur.Disabled {
		return false
	}
	if cur.Labels[o.DisabledByKey] == o.Value {
		return false
	}
	if o.Migrate && o.HasStaleDisabled != nil && o.HasStaleDisabled(cur.Labels) {
		return false
	}
	return true
}

// TrustedProxiesStamped reports whether a managed host's trustedProxies was
// stamped by discovery from a template rather than set by an operator: it
// carries a trusted-proxies-by marker (model.IsTrustedProxiesByLabel) under
// ANY prefix and with EITHER reconciler's value, whatever the migrate switch
// says. That is wider than how managed-by is recognised on purpose: an
// operator who relabelled managed-by by hand (a prefix change by
// search-and-replace, or a host moved to the other reconciler) leaves an old
// or foreign marker behind, and reading it as "no marker" would keep a value a
// template granted for good. Recognising it can only clear a value.
func (o Ownership) TrustedProxiesStamped(h model.ProxyHost) bool {
	if o.TrustedProxiesByKey == "" {
		return false
	}
	for k, v := range h.Labels {
		if model.IsTrustedProxiesByLabel(k, v) {
			return true
		}
	}
	return false
}

// trustedProxiesFor returns the trustedProxies a reconciled host carries, and
// whether it carries the stamped marker with it. derived is the derived host's
// value, non-nil exactly when the resolved template sets the key.
//
//   - Template sets it: the template's value, marked. A derived value equal to
//     the stored one returns the stored pointer, so a pointer to a nil slice
//     and one to an empty slice (the same YAML) never count as a change.
//   - Template leaves it unset, stored host marked: the value was discovery's,
//     so it goes, marker and all. Without this a host moved to a profile that
//     sets no trustedProxies, or whose template dropped the key, would keep a
//     trust no profile configures any more.
//   - Template leaves it unset, stored host unmarked: the value is the
//     operator's and is carried forward, like maintenance.
//
// An operator who edits trustedProxies by hand on a marked host cannot be told
// apart from the stamp: such a host follows its template, and loses the value
// when the template stops setting it. The operator-owned case is a host
// without the marker.
func (o Ownership) trustedProxiesFor(cur model.ProxyHost, derived *[]string) (*[]string, bool) {
	if derived != nil {
		if cur.TrustedProxies != nil && slices.Equal(*cur.TrustedProxies, *derived) {
			return cur.TrustedProxies, true
		}
		return derived, true
	}
	if o.TrustedProxiesStamped(cur) {
		return nil, false
	}
	return cur.TrustedProxies, false
}

// withTrustedProxiesMarker returns labels with every trusted-proxies-by
// marker removed (any prefix, either reconciler's value, as
// TrustedProxiesStamped reads them) and, when on, the current-prefix marker
// with this subsystem's value set, so a write never leaves an old or foreign
// marker behind. labels is never modified: it may be a stored host's map,
// which the caller's config still shares.
func (o Ownership) withTrustedProxiesMarker(labels map[string]string, on bool) map[string]string {
	if o.TrustedProxiesByKey == "" {
		return labels
	}
	var out map[string]string
	for k, v := range labels {
		if model.IsTrustedProxiesByLabel(k, v) && !(on && k == o.TrustedProxiesByKey && v == o.Value) {
			if out == nil {
				out = cloneLabels(labels)
			}
			delete(out, k)
		}
	}
	if on && labels[o.TrustedProxiesByKey] != o.Value {
		if out == nil {
			out = cloneLabels(labels)
		}
		out[o.TrustedProxiesByKey] = o.Value
	}
	if out == nil {
		return labels
	}
	return out
}

// Plan computes the whole reconcile without performing any I/O, which is what
// makes every ownership and freeze rule directly testable. items must be the
// COMPLETE derived set from a successful listing: an incomplete one read as
// complete is precisely what would delete managed hosts that should be kept.
func Plan(cfg model.Config, own Ownership, items []Item) Result {
	p := Result{Stamped: StampedTags{}}
	stamped := own.Stamped

	current := map[string]model.ProxyHost{} // every proxy host, by name
	managed := map[string]model.ProxyHost{} // only the ones this subsystem owns
	for _, h := range cfg.ProxyHosts {
		current[h.Name] = h
		if own.Managed(h) {
			managed[h.Name] = h
		}
	}
	// Redirect, parked and stream hosts share the proxy-host name space (the
	// config validator rejects a duplicate host name across all of them), so a
	// derived host with one of their names could never be written.
	otherHost := map[string]string{}
	for _, h := range cfg.RedirectHosts {
		otherHost[h.Name] = "redirect host"
	}
	for _, h := range cfg.ParkedHosts {
		otherHost[h.Name] = "parked host"
	}
	for _, h := range cfg.StreamHosts {
		otherHost[h.Name] = "stream host"
	}
	// Ingress discovery stamps the profile's upstream onto every derived host;
	// Docker discovery derives it per container and ignores the profile's, so
	// comparing it there would report every stored host as differing.
	templateUpstream := own.Value == model.ManagedByIngressDiscovery

	desired := map[string]model.ProxyHost{}
	source := map[string]string{}
	// profile records which settings profile each desired host resolved to, so
	// the status can say what chain a host actually got.
	profile := map[string]string{}
	// protected holds names that must NOT be deleted even though they are absent
	// from the desired set: their source object IS opted in but could not be
	// derived. Deletion follows from absence in a healthy list, never from a
	// parse failure - one bad edit must not take a host offline.
	protected := map[string]bool{}
	// disable holds managed hosts this run must FAIL CLOSED on: their source
	// names a profile that no longer resolves, so the chain they are still
	// serving is one nobody can point at any more.
	disable := map[string]model.ProxyHost{}
	// resolved records the profile each desired host resolved to, for the
	// domain-conflict skip below.
	resolved := map[string]*model.IngressHostTemplate{}

	// staleFor reports whether a stored managed host differs from what tmpl
	// renders today: in its chain, or in a stored domain tmpl no longer allows.
	// derived is the freshly derived host when there is one: the dns policy is
	// the profile's default overridden per source object, so it can only be
	// compared against a derive, never against the template alone.
	staleFor := func(cur model.ProxyHost, tmpl model.IngressHostTemplate, derived *model.ProxyHost) (chain, domain bool) {
		chain = ChainDiffers(cur, tmpl, templateUpstream)
		// A trustedProxies value discovery stamped is part of the chain even when
		// tmpl no longer sets the key: what tmpl renders then is no value at all.
		// ChainDiffers cannot see that (it knows nothing of the marker), so it is
		// checked here.
		if tmpl.TrustedProxies == nil && cur.TrustedProxies != nil && own.TrustedProxiesStamped(cur) {
			chain = true
		}
		if derived != nil && dnsOf(cur.DNS) != dnsOf(derived.DNS) {
			chain = true
		}
		for _, d := range cur.Domains {
			if own.DomainAllowed != nil && !own.DomainAllowed(tmpl, model.NormalizeHostname(d)) {
				domain = true
			}
		}
		return chain, domain
	}
	// failClosed returns cur disabled and marked as discovery's own disable.
	failClosed := func(cur model.ProxyHost) model.ProxyHost {
		off := cur
		off.Disabled = true
		// Mark the disable as DISCOVERY's own, so the next reconcile that
		// resolves cleanly is free to clear it - an operator's own disable
		// (no label, or a different one) never gets this treatment.
		// off.Labels aliases cur.Labels (off := cur is a shallow copy), so it
		// is cloned before being written to, or this would mutate cur - and,
		// through it, the config the caller still holds - out from under the
		// read.
		off.Labels = cloneLabels(cur.Labels)
		// The disable keeps the stored trustedProxies, so it keeps a marker
		// saying whose it is, rewritten under the current prefix and this
		// subsystem's value; read before a stale-prefix marker is stripped.
		stampedTP := own.TrustedProxiesStamped(cur)
		// During a prefix migration, cur may only carry a STALE prefix's
		// labels (that is how it got into managed[] above); strip them so the
		// host ends up with exactly the current prefix's pair, rather than old
		// and new keys both lingering.
		if own.Migrate && own.StripStale != nil {
			own.StripStale(off.Labels)
		}
		off.Labels[own.ManagedByKey] = own.Value
		off.Labels[own.DisabledByKey] = own.Value
		off.Labels = own.withTrustedProxiesMarker(off.Labels, stampedTP)
		return off
	}

	for _, it := range items {
		p.Discovered++
		if it.Err != nil {
			if it.Name != "" {
				protected[it.Name] = true
			}
			// Two derive failures, two opposite safe answers.
			//
			// A MALFORMED source object (bad hostname, unusable derived name) is a
			// tenant typo against a chain the operator still sanctions: the host on
			// disk is the last good rendering of a policy that has not changed, so
			// freezing it keeps a working service up while the manifest is fixed.
			// Failing closed there would let anyone take their own service offline
			// with a one-character edit, and would do nothing for security.
			//
			// An UNRESOLVABLE PROFILE is the opposite: the chain that host is serving
			// is one the operator has just tightened, renamed or retired. Freezing
			// would let a tenant pin a revoked chain forever simply by flipping the
			// annotation or label to a name that does not exist - the security
			// property would hold for creating a host but not for REVOKING one. So
			// the host is disabled instead: the object is preserved (nothing is
			// destroyed, the operator can re-add the profile and the very next
			// reconcile re-enables it), but it stops serving the revoked chain.
			// A malformed object whose profile still resolves only freezes the host
			// while the stored chain is the one that profile renders today, on
			// domains it still allows. Once the
			// operator has changed the profile, freezing would keep the host serving
			// the chain from before the change for as long as the object stays
			// malformed, so it fails closed exactly like an unresolvable profile.
			// A stored domain the resolved profile no longer allows counts the same:
			// freezing would keep serving it under that profile.
			stale := false
			if cur, ok := managed[it.Name]; ok && !it.UnknownProfile && it.Resolved != nil {
				chain, domain := staleFor(cur, *it.Resolved, nil)
				stale = chain || domain
			}
			if cur, ok := managed[it.Name]; ok && (it.UnknownProfile || stale) && !cur.Disabled {
				disable[it.Name] = failClosed(cur)
				p.Updated++
				reason := "disabled (fails closed rather than keep serving a chain that no longer resolves): "
				msg := ": profile no longer resolves; disabling the derived host rather than leaving it serving the old chain"
				if stale {
					reason = "disabled (fails closed rather than keep serving a chain or domain its profile no longer renders): "
					msg = ": source cannot be derived and the stored host differs from what its profile allows; disabling the derived host rather than leaving it serving the old chain"
				}
				p.Hosts = append(p.Hosts, HostResult{Name: it.Name, Ref: it.Ref, Domains: cur.Domains,
					Action: ActionUpdated, Profile: it.Profile, Reason: reason + it.Err.Error()})
				log.Warn().Str("host", it.Name).Str("source", it.Ref).Err(it.Err).Msg(own.Subsystem + msg)
				continue
			}
			p.Skipped++
			p.Hosts = append(p.Hosts, HostResult{Name: it.Name, Ref: it.Ref, Action: ActionSkipped, Profile: it.Profile, Reason: it.Err.Error()})
			log.Warn().Str("source", it.Ref).Err(it.Err).Msg(own.Subsystem + ": skipping opted-in " + own.SourceKind)
			continue
		}
		if prev, dup := source[it.Name]; dup {
			p.Skipped++
			p.Hosts = append(p.Hosts, HostResult{Name: it.Name, Ref: it.Ref, Action: ActionSkipped, Profile: it.Profile,
				Reason: "derived name collides with " + own.SourceKind + " " + prev})
			log.Warn().Str("source", it.Ref).Str("other", prev).
				Msg(own.Subsystem + ": two source objects derive the same host name")
			continue
		}
		desired[it.Name] = it.Host
		source[it.Name] = it.Ref
		profile[it.Name] = it.Profile
		resolved[it.Name] = it.Resolved
	}

	// Which managed hosts this run would remove. Needed before the domain gate
	// below: a host on its way out must not keep claiming its domains, or a
	// renamed source object could never hand its hostname over.
	doomed := map[string]bool{}
	for name := range managed {
		if _, want := desired[name]; !want && !protected[name] {
			doomed[name] = true
		}
	}

	// The DOMAIN ownership gate. Ownership of the derived NAME is not enough:
	// hosts are routed by domain, and the router's per-domain maps are filled in
	// config load order, so a derived host whose name sorts late would silently
	// take over an operator host's hostname (and its TLS/mTLS pinning with it)
	// without ever colliding on a name. Every domain already claimed by a host
	// this reconcile is not rewriting is off limits; a derived host that wants
	// one is skipped and reported, exactly like a name collision.
	claimed := map[string]claimant{}
	claim := func(owner string, domains []string) { claimInto(claimed, proxyHost(owner), domains) }
	for _, h := range cfg.ProxyHosts {
		// A managed host that this run rewrites or removes releases its domains;
		// everything else - every operator-authored host, every host owned by the
		// OTHER discovery source, and every managed host being kept as-is - holds
		// on to them.
		if own.Managed(h) {
			if _, rewritten := desired[h.Name]; rewritten || doomed[h.Name] {
				continue
			}
		}
		claim(h.Name, h.Domains)
	}
	for _, h := range cfg.RedirectHosts {
		claimInto(claimed, claimant{"redirect host", h.Name}, h.Domains)
	}
	for _, h := range cfg.ParkedHosts {
		claimInto(claimed, claimant{"parked host", h.Name}, h.Domains)
	}

	// The MOVERS: existing managed hosts this run rewrites. They are resolved
	// before any new claimant is placed, so an existing owner keeps its domain
	// ahead of a newcomer whose name sorts first (issue #50): otherwise the
	// existing host would be skipped while its stored object kept the domain,
	// and the batch would carry a duplicate the validator rejects on every poll.
	//
	// A mover moves only if every domain it wants is free once every host that
	// does NOT move holds what it serves today. Resolving them together is what
	// lets two movers swap domains, or a longer cycle rotate, in one poll
	// (issue #74): each releases what the next one gains. A refused mover holds
	// all of its current domains, which can refuse the mover before it in a
	// chain, so the loop repeats until no new refusal appears. Refusals only
	// grow, so it ends within len(movers)+1 rounds, and the final claims are
	// conflict-free by construction. The plan lands as one ApplyBatch commit,
	// validated whole, so no intermediate state ever exists on disk.
	var movers []string
	for _, name := range SortedKeys(desired) {
		if cur, exists := current[name]; exists && own.Managed(cur) && !doomed[name] {
			movers = append(movers, name)
		}
	}
	// A PINNED mover is one whose domains would change but whose file the store
	// will not rewrite: it is refused up front and for good, so it holds every
	// domain it serves today and no handover can depend on its write. A pinned
	// host whose domains stay put still goes through as an update, which the
	// store skips exactly as before.
	pinned := map[string]bool{}
	refused := map[string]bool{}
	for _, name := range movers {
		cur := current[name]
		if own.Unwritable != nil && !maps.Equal(domainSet(cur.Domains), domainSet(desired[name].Domains)) && own.Unwritable(cur) {
			pinned[name], refused[name] = true, true
		}
	}
	var hold map[string]claimant
	for {
		hold = maps.Clone(claimed)
		for _, name := range movers {
			if refused[name] {
				claimInto(hold, proxyHost(name), current[name].Domains)
				continue
			}
			// A domain a mover serves today and still wants is its own either way.
			wants := domainSet(desired[name].Domains)
			for _, d := range current[name].Domains {
				if wants[DomainKey(d)] {
					claimInto(hold, proxyHost(name), []string{d})
				}
			}
		}
		grew := false
		// First against what is certain, so no mover is refused over a domain
		// another mover gains and might yet lose; then against each other, the
		// first by name winning a domain two movers both want.
		for _, place := range []bool{false, true} {
			for _, name := range movers {
				if refused[name] {
					continue
				}
				if d, _ := firstClaimed(desired[name].Domains, hold, name); d != "" {
					refused[name], grew = true, true
				} else if place {
					claimInto(hold, proxyHost(name), desired[name].Domains)
				}
			}
			if grew {
				break
			}
		}
		if !grew {
			break
		}
	}
	// Revisit the refusals. One lost in a contest can outlive the winner (which
	// a later round refused, so the contested domain is free again); a refused
	// mover whose wanted domains are now all free moves after all, in name
	// order, releasing what it no longer wants. Each pass moves at least one
	// host or ends the loop, and every move keeps the claims conflict-free.
	for changed := true; changed; {
		changed = false
		for _, name := range movers {
			if !refused[name] || pinned[name] {
				continue
			}
			if d, _ := firstClaimed(desired[name].Domains, hold, name); d != "" {
				continue
			}
			wants := domainSet(desired[name].Domains)
			for _, d := range current[name].Domains {
				if key := DomainKey(d); !wants[key] && hold[key] == proxyHost(name) {
					delete(hold, key)
				}
			}
			claimInto(hold, proxyHost(name), desired[name].Domains)
			delete(refused, name)
			changed = true
		}
	}
	claimed = hold

	for _, name := range SortedKeys(desired) {
		want := desired[name]
		cur, exists := current[name]
		// A skipped host leaves whatever is on disk in place, so it must re-assert
		// that object's domains: otherwise a later-sorted derived host could claim
		// one and produce a duplicate the config validator would reject, failing
		// the whole batch.
		skip := func(reason string) {
			p.Skipped++
			p.Hosts = append(p.Hosts, HostResult{Name: name, Ref: source[name], Domains: want.Domains,
				Action: ActionSkipped, Profile: profile[name], Reason: reason})
			if exists {
				claim(name, cur.Domains)
			}
		}
		if pinned[name] {
			skip("the stored host's file has keys this gpm does not recognise (written by a newer gpm?), so " +
				own.Subsystem + " will not rewrite it; it keeps its current domains")
			log.Warn().Str("host", name).Str("source", source[name]).
				Msg(own.Subsystem + ": the stored host has unknown keys; holding its domains rather than moving them")
			continue
		}
		// Reasons are read off the FINAL claims, so the holder named is the host
		// that holds the domain once this plan lands. A holder outside this
		// source is named first when there is one: it is what blocks the chain,
		// and naming only the next discovered host would make a blocked swap's
		// two reasons point at each other.
		mine := func(h claimant) bool {
			_, isManaged := managed[h.name]
			_, isDesired := desired[h.name]
			_, isStored := current[h.name]
			return h == proxyHost(h.name) && (isManaged || isDesired && !isStored)
		}
		conflict, holder := firstClaimed(want.Domains, claimed, name)
		for _, d := range want.Domains {
			if h, taken := claimed[DomainKey(d)]; taken && h != proxyHost(name) && !mine(h) {
				conflict, holder = DomainKey(d), h
				break
			}
		}
		if conflict != "" {
			reason := fmt.Sprintf("domain %q is already claimed by %s %q, which %s does not manage", conflict, holder.kind, holder.name, own.Subsystem)
			if mine(holder) {
				reason = fmt.Sprintf("domain %q is already claimed by proxy host %q, also managed by %s, which holds it after this reconcile", conflict, holder.name, own.Subsystem)
			}
			// A refused existing host keeps its stored object, so it gets the same
			// rule as a source that cannot be derived: it is frozen only while its
			// stored chain and domains are what its profile renders today. A stale
			// chain is restamped from the profile on the domains it already holds
			// (which cannot conflict, they are its own); a stored domain the profile
			// no longer allows disables it.
			if tmpl := resolved[name]; exists && own.Managed(cur) && tmpl != nil && !cur.Disabled {
				chain, domain := staleFor(cur, *tmpl, &want)
				// A Docker upstream is the container's current address, which the
				// chain comparison leaves out: a stored one may belong to another
				// container by now, and nothing else rewrites it while the conflict
				// lasts.
				upstreamStale := !templateUpstream && (!cur.Upstream.Equal(want.Upstream) || cur.UpstreamGroupRef != want.UpstreamGroupRef)
				chainStale := chain
				chain = chain || upstreamStale
				if chain || domain {
					claim(name, cur.Domains)
					p.Updated++
					msg := ": domain conflict on a host whose stored chain or upstream differs from what its source renders; restamping it on its current domains"
					hr := "kept its current domains, chain restamped from its profile: " + reason
					if upstreamStale && chainStale {
						hr = "kept its current domains, chain and upstream restamped from its source: " + reason
					} else if upstreamStale {
						hr = "kept its current domains, upstream restamped from its source: " + reason
					}
					if domain {
						disable[name] = failClosed(cur)
						msg = ": domain conflict on a host that serves a domain its profile no longer allows; disabling it rather than leaving it serving that domain"
						hr = "disabled (fails closed rather than keep serving a chain or domain its profile no longer renders): " + reason
					} else {
						// The upstream is always taken from the derive: for Ingress it
						// is the profile's, for Docker the container's current address,
						// which the stored host may hold from an earlier container.
						upd := withChain(cur, want, true)
						upd.DNS = want.DNS
						// trustedProxies and its marker follow the same rule as a
						// plain update; withChain alone would keep a stamped value
						// the profile no longer sets. During a prefix migration the
						// labels move onto the current prefix first, as the
						// fail-closed write does, so the marker is never written
						// next to a stale-prefix copy of itself.
						var tpOn bool
						upd.TrustedProxies, tpOn = own.trustedProxiesFor(cur, want.TrustedProxies)
						if own.Migrate && own.StripStale != nil {
							upd.Labels = cloneLabels(cur.Labels)
							own.StripStale(upd.Labels)
							upd.Labels[own.ManagedByKey] = own.Value
						}
						upd.Labels = own.withTrustedProxiesMarker(upd.Labels, tpOn)
						upd.Tags = mergeTags(want.Tags, cur.Tags, stamped[name])
						p.Stamped[name] = slices.Clone(want.Tags)
						p.Upserts = append(p.Upserts, upd)
					}
					p.Hosts = append(p.Hosts, HostResult{Name: name, Ref: source[name], Domains: cur.Domains,
						Action: ActionUpdated, Profile: profile[name], Reason: hr})
					log.Warn().Str("host", name).Str("source", source[name]).
						Str("domain", conflict).Str("owner", holder.name).Msg(own.Subsystem + msg)
					continue
				}
			}
			skip(reason)
			log.Warn().Str("host", name).Str("source", source[name]).
				Str("domain", conflict).Str("owner", holder.name).Str("ownerKind", holder.kind).
				Msg(own.Subsystem + ": an existing host already serves this domain; refusing to shadow it")
			continue
		}
		switch {
		case exists && !own.Managed(cur):
			// Somebody hand-wrote a host with this name (or the other discovery
			// source owns it). Overwriting it is exactly what the ownership rule
			// forbids, so skip and say so - the same skip-and-warn the Pi-hole and
			// Cloudflare backends do for a record they do not own.
			skip("a proxy host with this name exists and is not managed by " + own.Subsystem)
			log.Warn().Str("host", name).Str("source", source[name]).
				Msg(own.Subsystem + ": name is taken by a proxy host this reconciler does not own; leaving it alone")
		case otherHost[name] != "":
			skip("a " + otherHost[name] + " with this name exists; host names are shared by proxy, redirect, parked and stream hosts")
			log.Warn().Str("host", name).Str("source", source[name]).Str("ownerKind", otherHost[name]).
				Msg(own.Subsystem + ": name is taken by a host of another kind; leaving it alone")
		case !exists:
			claim(name, want.Domains)
			want.Labels = own.withTrustedProxiesMarker(want.Labels, want.TrustedProxies != nil)
			p.Stamped[name] = slices.Clone(want.Tags)
			p.Upserts = append(p.Upserts, want)
			p.Created++
			p.Hosts = append(p.Hosts, HostResult{Name: name, Ref: source[name], Domains: want.Domains, Action: ActionCreated, Profile: profile[name]})
		default:
			claim(name, want.Domains)
			// Carry the original creation timestamp so an update does not rewrite it.
			want.CreatedAt = cur.CreatedAt
			// maintenance is OPERATOR-owned runtime state, like disabled below. No
			// source field derives it, so a derive always produces false - and
			// without carrying the stored value forward the next poll would quietly
			// put a host back into service while someone is still working on its
			// backend, which is the exact failure the flag exists to prevent.
			want.Maintenance = cur.Maintenance
			// disabled: true is OPERATOR-owned state once discovery did not set it
			// itself: a hand-disabled host must not be re-enabled by the next poll
			// just because its source still derives cleanly. A host discovery
			// disabled (<prefix>/disabled-by) is exempt - that disable is
			// discovery's own fail-closed hold, and a clean derive is exactly the
			// signal that lifts it (want.Disabled is already false here, and want
			// carries no disabled-by label, so it clears on its own).
			reenable := false
			if own.OperatorDisabled(cur) {
				want.Disabled = true
			} else if cur.Disabled {
				reenable = true
			}
			// trustedProxies is the template's when it sets it (the derive stamped
			// it, an empty list included, and the host is marked as stamped). When
			// the template leaves it unset, a stamped value is cleared and an
			// operator's own is kept; see trustedProxiesFor.
			var tpOn bool
			want.TrustedProxies, tpOn = own.trustedProxiesFor(cur, want.TrustedProxies)
			want.Labels = own.withTrustedProxiesMarker(want.Labels, tpOn)
			// tags are the template's followed by the stored host's own; see
			// mergeTags.
			p.Stamped[name] = slices.Clone(want.Tags)
			want.Tags = mergeTags(want.Tags, cur.Tags, stamped[name])
			if SameHost(cur, want) {
				p.Hosts = append(p.Hosts, HostResult{Name: name, Ref: source[name], Domains: want.Domains, Action: ActionUnchanged, Profile: profile[name]})
				continue
			}
			p.Upserts = append(p.Upserts, want)
			p.Updated++
			reason := ""
			switch {
			case own.OperatorDisabled(cur):
				reason = "operator-disabled host: other fields refreshed, disabled state preserved"
			case reenable:
				reason = "profile resolves again: re-enabling the host discovery had disabled"
			}
			p.Hosts = append(p.Hosts, HostResult{Name: name, Ref: source[name], Domains: want.Domains, Action: ActionUpdated, Profile: profile[name], Reason: reason})
		}
	}

	// The fail-closed writes. They are plain upserts of an existing managed
	// object with disabled: true, so they go through the same ownership guard and
	// the same single commit as everything else. Their domains were already
	// re-asserted by the claim loop above (the host is neither rewritten nor
	// doomed), so a later-sorted derived host cannot pick up a hostname a
	// disabled host is holding - the disable is a hold, not a handover.
	for _, name := range SortedKeys(disable) {
		p.Upserts = append(p.Upserts, disable[name])
	}

	for _, name := range SortedKeys(managed) {
		if !doomed[name] {
			// A managed host this plan keeps as stored (frozen, held for a
			// conflict, disabled) still carries what was stamped on it before,
			// so its memory is carried over unchanged.
			if _, done := p.Stamped[name]; !done {
				if prev, ok := stamped[name]; ok {
					p.Stamped[name] = slices.Clone(prev)
				}
			}
			continue
		}
		p.Deletes = append(p.Deletes, name)
		p.Hosts = append(p.Hosts, HostResult{Name: name, Domains: managed[name].Domains, Action: ActionDeleted})
		log.Warn().Str("host", name).Msg(own.Subsystem + ": no opted-in source object derives this managed host any more; removing it")
	}

	p.ManagedAfter = len(managed) + p.Created - len(p.Deletes)
	if p.Hosts == nil {
		p.Hosts = []HostResult{}
	}
	return p
}

// ChainDiffers reports whether the fields a derive copies verbatim from tmpl
// onto a host (TLS including client auth, timeouts, robotsNoIndex,
// middlewares, access lists and their mode, locations, response-header policy,
// the path block switch, the access-log policy, trustedProxies when tmpl sets it, and the upstream or
// upstream group when upstream is true) differ between a stored host and tmpl.
// Both sides are compared in the YAML form the store writes, so an explicit
// empty list in settings and the nil a stored host round-trips to compare
// equal, at every nesting level. trustedProxies is the exception that keeps
// its three states: a set tmpl value (an empty list meaning "trust nobody")
// differs from a host that inherits the fleet default, and unset on tmpl is
// not compared here. Unset still differs from a value discovery stamped (a
// host carrying the trusted-proxies-by marker), but only the planner knows the
// marker key, so Plan checks that case itself.
func ChainDiffers(cur model.ProxyHost, tmpl model.IngressHostTemplate, upstream bool) bool {
	want := model.ProxyHost{
		Upstream:             tmpl.Upstream,
		UpstreamGroupRef:     tmpl.UpstreamGroupRef,
		TLS:                  tmpl.TLS,
		RobotsNoIndex:        tmpl.RobotsNoIndex,
		Timeouts:             tmpl.Timeouts,
		Middlewares:          tmpl.Middlewares,
		AccessLists:          tmpl.AccessLists,
		AccessListsMode:      tmpl.AccessListsMode,
		Locations:            model.CloneLocations(tmpl.Locations),
		StripResponseHeaders: tmpl.StripResponseHeaders,
		PathBlock:            tmpl.PathBlock,
		AccessLog:            tmpl.AccessLog,
		SecurityHeaders:      tmpl.SecurityHeaders,
		TrustedProxies:       tmpl.TrustedProxies,
	}
	have := withChain(model.ProxyHost{}, cur, upstream)
	if tmpl.TrustedProxies == nil {
		have.TrustedProxies = nil
	} else {
		have.TrustedProxies = cur.TrustedProxies
	}
	a, errA := yaml.Marshal(have)
	b, errB := yaml.Marshal(withChain(model.ProxyHost{}, want, upstream))
	if errA != nil || errB != nil {
		return true
	}
	return !bytes.Equal(a, b)
}

// withChain returns dst with every field ChainDiffers compares taken from src.
// trustedProxies is taken only when src has it, because src is a derived host
// and a derive leaves it nil exactly when the template does not own it; the
// planner's restamp then settles a stamped value and its marker with
// trustedProxiesFor.
func withChain(dst, src model.ProxyHost, upstream bool) model.ProxyHost {
	if upstream {
		dst.Upstream = src.Upstream
		dst.UpstreamGroupRef = src.UpstreamGroupRef
	}
	dst.TLS = src.TLS
	dst.RobotsNoIndex = src.RobotsNoIndex
	dst.Timeouts = src.Timeouts
	dst.Middlewares = src.Middlewares
	dst.AccessLists = src.AccessLists
	dst.AccessListsMode = src.AccessListsMode
	dst.Locations = src.Locations
	dst.StripResponseHeaders = src.StripResponseHeaders
	dst.PathBlock = src.PathBlock
	dst.AccessLog = src.AccessLog
	dst.SecurityHeaders = src.SecurityHeaders
	if src.TrustedProxies != nil {
		dst.TrustedProxies = src.TrustedProxies
	}
	return dst
}

// mergeTags returns the tags a reconciled host carries: tmplTags as the
// template has them, then every stored tag not already present, in stored
// order, except the stored tags that were stamped at the previous pass
// (prevStamped) and are no longer in the template. A tag added by hand is
// therefore kept, and a tag the template (or the profile the host now
// resolves to) dropped while gpm was running is removed.
//
// Two consequences follow. A template tag removed by hand from a managed host
// does not stick: the template stamps it again. And with no memory of the
// previous pass (a fresh start), nothing is stale, so a template tag removed
// while gpm was stopped stays on the existing hosts until removed by hand.
//
// When the result has the same tags as cur it is cur itself, so a host whose
// tags already equal the template's comes out identical (nil and empty alike).
func mergeTags(tmplTags, cur, prevStamped []string) []string {
	out := append([]string(nil), tmplTags...)
	have := make(map[string]bool, len(tmplTags)+len(cur))
	for _, t := range tmplTags {
		have[t] = true
	}
	stale := map[string]bool{}
	for _, t := range prevStamped {
		if !have[t] {
			stale[t] = true
		}
	}
	for _, t := range cur {
		if have[t] || stale[t] {
			continue
		}
		have[t] = true
		out = append(out, t)
	}
	if slices.Equal(out, cur) {
		return cur
	}
	return out
}

// dnsOf returns a host's dns policy, nil read as the empty policy.
func dnsOf(p *model.DNSSyncPolicy) model.DNSSyncPolicy {
	if p == nil {
		return model.DNSSyncPolicy{}
	}
	return *p
}

// cloneLabels copies a label map so a write through the copy can never mutate
// the map the caller's ProxyHost still shares (Go maps are reference types, and
// `off := cur` only shallow-copies the struct).
func cloneLabels(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// DomainKey normalises a configured domain for comparison, matching the key the
// config validator and the router's per-domain maps use (model.DomainKey).
func DomainKey(d string) string { return model.DomainKey(d) }

// claimant is a domain's holder during planning: an object kind, as the config
// validator names it, and an object name.
type claimant struct{ kind, name string }

func proxyHost(name string) claimant { return claimant{"proxy host", name} }

// domainSet returns domains as a set of DomainKey values.
func domainSet(domains []string) map[string]bool {
	out := make(map[string]bool, len(domains))
	for _, d := range domains {
		out[DomainKey(d)] = true
	}
	return out
}

// claimInto records owner as the holder of each domain not already held.
func claimInto(claimed map[string]claimant, owner claimant, domains []string) {
	for _, dom := range domains {
		key := DomainKey(dom)
		if key == "" {
			continue
		}
		if _, taken := claimed[key]; !taken {
			claimed[key] = owner
		}
	}
}

// firstClaimed returns the first of domains already claimed by anything other
// than proxy host self, and its holder, or "" when none is. Domains self holds
// are passed over, so a host keeping one domain cannot mask a conflict on
// another it gains.
func firstClaimed(domains []string, claimed map[string]claimant, self string) (string, claimant) {
	for _, d := range domains {
		if owner, taken := claimed[DomainKey(d)]; taken && owner != proxyHost(self) {
			return DomainKey(d), owner
		}
	}
	return "", claimant{}
}

// SortedKeys returns a map's keys in sorted order, so a plan does not depend on
// map iteration order.
func SortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SameHost compares a stored host with a freshly derived one, ignoring the
// store-maintained timestamps, so a steady-state reconcile writes nothing.
func SameHost(a, b model.ProxyHost) bool {
	a.CreatedAt, a.UpdatedAt = time.Time{}, time.Time{}
	b.CreatedAt, b.UpdatedAt = time.Time{}, time.Time{}
	return reflect.DeepEqual(a, b)
}
