package ui

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/dataplane"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// jsonKeys lists the JSON keys of a struct, without the embedded ObjectMeta.
func jsonKeys(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		if tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]; tag != "" && tag != "-" {
			out = append(out, tag)
		}
	}
	return out
}

// The proxy host and stream host saves build a fresh object from the form, so
// every key of the model must be written by them or a save wipes it.
func TestHostSavesSendEveryModelField(t *testing.T) {
	js := loadAppJS(t)
	host := jsRegion(t, js, "$('#saveBtn').addEventListener('click', async () => {", "const r = await api('/api/proxy-hosts/'")
	for _, k := range jsonKeys(model.ProxyHost{}) {
		if !strings.Contains(host, "obj."+k+" = ") && !strings.Contains(host, k+": ") {
			t.Errorf("the proxy host save never writes %s; saving a loaded host drops it", k)
		}
	}
	stream := jsRegion(t, js, "wireEditor('streams', 'stream-hosts',", "return body;")
	for _, k := range jsonKeys(model.StreamHost{}) {
		if k == "forwardHost" || k == "forwardPort" {
			continue // retired keys, refused since target replaced them
		}
		if !strings.Contains(stream, "body."+k+" = ") && !strings.Contains(stream, k+": ") {
			t.Errorf("the stream host save never writes %s; saving a loaded stream drops it", k)
		}
	}
	requireAll(t, "proxy host accessLog", js,
		`id="f-redact" data-hint="proxyHost.accessLog.redactPaths" data-path="accessLog.redactPaths"`,
		"const accessLog = accessLogValue(redactCtl, $('#f-redact'), h.accessLog);",
		"if (accessLog) obj.accessLog = accessLog;",
	)
}

// The Integrations save rebuilt dnsSync from the form, which dropped the
// Pi-hole pin: both backends are now laid over the loaded block.
func TestDNSSyncSaveKeepsThePin(t *testing.T) {
	js := loadAppJS(t)
	save := jsRegion(t, js, "async function saveIntegrations(btn) {", "body.dnsSync = dnsSync;")
	requireAll(t, "dnsSync save", save,
		"const dnsSync = Object.assign({}, dnsStored, {",
		"pihole: Object.assign({}, dnsStored.pihole), cloudflare: Object.assign({}, dnsStored.cloudflare),",
		"delete dnsSync.pihole.enabled; delete dnsSync.cloudflare.enabled; delete dnsSync.cloudflare.proxied;",
		"optionalBlock((dnsStored.pihole || {}).tls, 'pinnedCertSHA256',",
		"if (phTLS) dnsSync.pihole.tls = phTLS; else delete dnsSync.pihole.tls;",
	)
	for _, k := range jsonKeys(model.PiholeDNSSync{}) {
		if !strings.Contains(save, "dnsSync.pihole."+k) {
			t.Errorf("the Integrations save does not handle dnsSync.pihole.%s", k)
		}
	}
	requireAll(t, "Pi-hole pin field", js,
		`id="set-ph-pins" data-hint="settings.dnsSync.pihole.tls.pinnedCertSHA256" data-path="dnsSync.pihole.tls.pinnedCertSHA256"`,
		"$('#set-ph-pins').disabled = !ok;",
		"$('#set-ph-url').addEventListener('input', syncPiholePins);",
	)
}

// A block with one rendered key is laid over the stored block, and a stored
// empty block is left alone, so an untouched save changes nothing.
func TestOptionalBlockKeepsStoredKeys(t *testing.T) {
	js := loadAppJS(t)
	requireAll(t, "optionalBlock", jsRegion(t, js, "function optionalBlock(stored, key, value) {", "\n}"),
		"const b = Object.assign({}, stored);",
		"if (value) b[key] = value; else delete b[key];",
		"return stored && !(key in stored) ? stored : undefined;",
	)
	requireAll(t, "accessLogValue", js, "return optionalBlock(stored, 'redactPaths', paths.length ? paths : undefined);")
}

func TestSettingsSaveRequestLimitsAndIdentityHeaders(t *testing.T) {
	js := loadAppJS(t)
	save := jsRegion(t, js, "async function saveSettings(btn) {", "const r = await api('/api/settings', { method: 'PUT', body });")
	requireAll(t, "settings save", save,
		"const requestLimits = optionalBlock(s.requestLimits, 'maxTargetBytes', maxTarget);",
		"if (requestLimits) body.requestLimits = requestLimits;",
		"if (stripIdent.length) body.stripIdentityHeaders = stripIdent;",
		"if (s.clientLimits && Object.keys(s.clientLimits).length) body.clientLimits = s.clientLimits;",
		"maxTarget < "+strconv.Itoa(model.MinMaxTargetBytes)+" || maxTarget > "+strconv.Itoa(model.MaxMaxTargetBytes),
	)
	requireAll(t, "settings render", js,
		`id="set-maxtarget" data-hint="settings.requestLimits.maxTargetBytes" data-path="requestLimits.maxTargetBytes"`,
		`id="set-stripident" data-hint="settings.stripIdentityHeaders" data-path="stripIdentityHeaders"`,
		"const stripIdentCtl = makeChipInput($('#set-stripident'), arr(s.stripIdentityHeaders), 'add header...');",
		"const STRIP_IDENTITY_MAX = "+strconv.Itoa(model.MaxStripIdentityHeaders)+";",
	)
	// The page's refusal list is the model's: every name in it is refused there,
	// and every name the model refuses by itself is in it.
	set := jsRegion(t, js, "const STRIP_IDENTITY_REFUSED = new Set([", "]);")
	names := strings.FieldsFunc(strings.TrimPrefix(set, "const STRIP_IDENTITY_REFUSED = new Set(["), func(r rune) bool { return strings.ContainsRune(" ,'\n", r) })
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
		if !model.StripIdentityHeaderRefused(n) {
			t.Errorf("the settings page refuses %q, the server does not", n)
		}
	}
	for _, n := range []string{"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
		"host", "cookie", "authorization", "accept", "accept-encoding", "accept-language", "expect", "origin", "range", "referer", "user-agent",
		"proxy-connection", "x-csrf-token", "x-authentik-csrf", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-user",
		"x-forwarded-port", "x-real-ip", "x-request-id", "forwarded", "via"} {
		if model.StripIdentityHeaderRefused(n) != have[n] {
			t.Errorf("stripIdentityHeaders %q: server refuses %v, page refuses %v", n, !have[n], have[n])
		}
	}
	requireAll(t, "refused header families", js, "/^(content|if|sec)-/.test(k)", "n.toLowerCase().replace(/_/g, '-')")
}

// A guard trigger is laid over the loaded one with every rendered key removed
// first; pathMatch and caseInsensitive stay out of the body unless set.
func TestGuardSaveSendsPathMatching(t *testing.T) {
	js := loadAppJS(t)
	ed := jsRegion(t, js, "async function middlewareEditor(c, name) {", "\n}\n")
	owned := jsRegion(t, ed, "const tr = Object.assign({}, ctl._orig);", ".forEach((k) => { delete tr[k]; });")
	for _, k := range jsonKeys(model.GuardTrigger{}) {
		if !strings.Contains(owned, "'"+k+"'") || !strings.Contains(ed, "tr."+k+" = ") {
			t.Errorf("the guard save does not own trigger key %s", k)
		}
	}
	requireAll(t, "guard triggers", ed,
		"if (ctl.matchEl.value) tr.pathMatch = ctl.matchEl.value;",
		"if (isOn(ctl.ci)) tr.caseInsensitive = true;",
		// An unset key shows as the default and stays unset; a stored "exact" is
		// offered as itself.
		"[t.pathMatch === 'exact' ? 'exact' : '', 'trailing-slash', 'prefix'], t.pathMatch || ''",
		"gateControl(ctl.matchEl, has, 'Add a path first.');",
	)
	for _, v := range []string{model.GuardPathExact, model.GuardPathTrailingSlash, model.GuardPathPrefix} {
		if !strings.Contains(jsRegion(t, js, "guardPathMatch: {", "\n  },"), "'"+v+"':") {
			t.Errorf("no label for pathMatch %q", v)
		}
	}
}

// redactPathError mirrors model.HostAccessLog: what one refuses, the other does.
func TestRedactPathRulesMirrorModel(t *testing.T) {
	requireAll(t, "redactPathError", jsRegion(t, loadAppJS(t), "function redactPathError(p) {", "\n}"),
		"if (bytes > REDACT_MAX_BYTES) return", "if (!p) return", "if (p[0] !== '/') return", "if (p.trim() !== p) return", `if (/[?#%\\;]/.test(p)) return`,
		"segs.some((x) => x === '' || x === '.' || x === '..')",
	)
	requireAll(t, "redactPaths caps", loadAppJS(t),
		"const REDACT_MAX_PATHS = "+strconv.Itoa(model.MaxRedactPaths)+";",
		"const REDACT_MAX_BYTES = "+strconv.Itoa(model.MaxRedactPathLen)+";",
		"if (paths.length > REDACT_MAX_PATHS) {",
	)
	host := func(p string) error {
		return model.ProxyHost{ObjectMeta: model.ObjectMeta{Name: "a"}, Domains: []string{"a.example.com"},
			Upstream:  model.Upstream{Scheme: "http", Host: "192.0.2.1", Port: 80},
			AccessLog: &model.HostAccessLog{RedactPaths: []string{p}}}.Validate()
	}
	for _, p := range []string{"/", "/t", "/api/webhook/", "/a b/c"} {
		if err := host(p); err != nil {
			t.Errorf("the model refuses %q, which the page accepts: %v", p, err)
		}
	}
	for _, p := range []string{"", "t", "/a ", "/a?b", "/a#b", "/a%20b", `/a\b`, "/a;b", "//", "/a//b", "/a/./b", "/a/../b"} {
		if host(p) == nil {
			t.Errorf("the model accepts %q, which the page refuses", p)
		}
	}
}

// The address rules the editors apply before a save keep a stored value
// editable, as the server does.
func TestAddressChecksKeepStoredValues(t *testing.T) {
	js := loadAppJS(t)
	requireAll(t, "addressProblem", js,
		"return n.length <= 253 && HOST_SYNTAX_RE.test(n);",
		`; write an internationalised name in its "xn--" form`,
		"if (!allowLocal && !host) return ",
		"if (!allowLocal && /^localhost\\.?$/i.test(host)) return ",
		"if (provider === 'acme-dns' && at !== -1) return ",
		"if (!v || arr(held).indexOf(v) !== -1 || ADDRESS_RULES[kind][0](v)) return '';",
		"'a hostname or an IP address (no scheme, port, path or brackets)'",
		"'a hostname (no scheme, port or path)'",
		"'a hostname or an IP address, optionally followed by :port and a path'",
		"'a bare email address such as admin@example.com'",
	)
	for _, want := range []string{
		"addressProblem('host', $('#f-uphost').value.trim(), heldHosts)", "addressProblem('host', lh, heldHosts)",
		"addressProblem('redirect', td, isNew ? [] : [o.targetDomain])", "addressProblem('host', fh, isNew ? [] : [(o.target || {}).host])",
		"addressProblem('host', host, heldHosts)", "addressProblem('email', a.email, isNew ? [] : [acme.email])",
		"dnsURLProblem(provId, cfg[urlKey], dnsToggleOn(cfg.allowInsecureLocal))",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("an editor no longer checks an address before the save: missing %q", want)
		}
	}
}

// A response that ended early is marked on the row, filterable and exported.
func TestAccessLogsShowCutShort(t *testing.T) {
	js := loadAppJS(t)
	if f, ok := reflect.TypeOf(dataplane.AccessEntry{}).FieldByName("CutShort"); !ok || strings.Split(f.Tag.Get("json"), ",")[0] != "cutShort" {
		t.Fatal(`dataplane.AccessEntry no longer has a CutShort field with json key "cutShort"`)
	}
	requireAll(t, "access logs", js,
		"\n  cutshort: 'yes: ",
		"cutshort: fvals(e.cutShort ? 'yes' : 'no'),",
		"${e.cutShort ? ' <span class=\"chip kind warn\"",
		"'deny', 'cutShort']",
	)
}

// The advice under a refused save, delete, revert or restore is matched on the
// server's own words.
func TestErrorAdviceMatchesServerText(t *testing.T) {
	js := loadAppJS(t)
	requireAll(t, "error advice", js,
		"/^(revert refused, config at|restore refused)[\\s\\S]*\\bnobody could sign in to the admin panel/",
		"[/\\bnobody could sign in to the admin panel/, lockoutAdvice]",
		"/\\bthe config repository is locked by another git process/",
		"/: unknown fields?$/",
		`<div class="ee-advice">${errorAdvice(msg)}</div>`,
		"replace(/^settings:\\s+/, '')",
	)
	// Each reason a listed provider does not work has its own fix, picked by
	// these words.
	advice := jsRegion(t, js, "function lockoutAdvice(msg) {", "\n}")
	oidc := model.IdentityProvider{ObjectMeta: model.ObjectMeta{Name: "idp"}, Type: model.IdPTypeOIDC, OIDC: &model.OIDCSpec{}}
	mapped := oidc
	mapped.RoleMapping = &model.RoleMapping{AdminGroups: []string{"admins"}}
	for _, tc := range []struct {
		base, words string
		idps        []model.IdentityProvider
	}{
		{"https://gpm.example.com", "which does not exist", nil},
		{"https://gpm.example.com", "whose type is", []model.IdentityProvider{{ObjectMeta: model.ObjectMeta{Name: "idp"}, Type: model.IdPTypeForwardAuth}}},
		{"https://gpm.example.com", "its roleMapping gives no user a role", []model.IdentityProvider{oidc}},
		{"", "externalBaseURL must be configured", []model.IdentityProvider{mapped}},
	} {
		s := model.Settings{ExternalBaseURL: tc.base, AdminAuth: model.AdminAuthSettings{SSOOnly: true, Providers: []string{"idp"}}}
		err := s.AdminLoginIssues(model.Config{IdentityProviders: tc.idps}).Lockout
		if err == nil || !strings.Contains(err.Error(), "nobody could sign in to the admin panel") || !strings.Contains(err.Error(), tc.words) {
			t.Errorf("the admin login refusal no longer reads as the page expects (%q): %v", tc.words, err)
		}
		if !strings.Contains(advice, tc.words) {
			t.Errorf("lockoutAdvice has no fix for %q", tc.words)
		}
	}
	for _, act := range []string{"'Could not revert the config'", "`Could not revert ${name}`", "'Could not restore the archive'"} {
		if !strings.Contains(js, "showRefused(e, "+act+")") {
			t.Errorf("a refusal (%s) is shown in a toast that disappears", act)
		}
	}
}

// Every new control starts from the stored value. One that starts blank looks
// unset, and the next save then removes the key.
func TestNewControlsStartFromTheStoredValue(t *testing.T) {
	js := loadAppJS(t)
	requireAll(t, "initial values", js,
		"const redactStored = arr((h.accessLog || {}).redactPaths);",
		"makeChipInput($('#f-redact'), redactStored, 'add path prefix...');",
		"makeChipInput($('#set-id-redact'), arr((idt.accessLog || {}).redactPaths), 'add path prefix...');",
		"makeChipInput($('#set-dkr-redact'), arr((ddt.accessLog || {}).redactPaths), 'add path prefix...');",
		"makeChipInput(div.querySelector('.pf-redact'), arr((p.accessLog || {}).redactPaths), 'add path prefix...');",
		"makeChipInput(div.querySelector('.dpf-redact'), arr((p.accessLog || {}).redactPaths), 'add path prefix...');",
		"placeholder=\"${PINS_PLACEHOLDER}\">${esc(upstreamPins(ds.pihole).join('\\n'))}</textarea>",
		`data-path="requestLimits.maxTargetBytes" value="${esc((s.requestLimits || {}).maxTargetBytes || '')}"`,
		`data-hint="streamHost.maxConns" inputmode="numeric" value="${esc(o.maxConns || '')}"`,
		"switchHtml(ci, !!t.caseInsensitive, 'Ignore letter case',",
	)
	// The pin field is greyed out for an http URL only, not for a blank one.
	if !strings.Contains(js, `const ok = !/^http:\/\//i.test(url);`) {
		t.Error("the Pi-hole pin field is no longer greyed out for http:// URLs only")
	}
}

// The save-error banner carries the server's words, which can echo what was
// typed: they reach the page escaped.
func TestSaveErrorBannerEscapes(t *testing.T) {
	fn := jsRegion(t, loadAppJS(t), "function showSaveError(e, title, field) {", "\n}\n")
	requireAll(t, "showSaveError", fn,
		`<div class="ee-title">${esc(title || 'Could not save')}</div>`,
		`<div class="ee-msg">${esc(msg)}</div>`,
	)
	if strings.Contains(fn, "${msg}") || strings.Contains(fn, "${title}") {
		t.Error("the banner writes a message or title without esc()")
	}
}
