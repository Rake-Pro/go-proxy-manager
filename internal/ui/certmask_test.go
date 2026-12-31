package ui

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// Stored certificate text (a client CA's caPEM and crlPEM, a certificate's
// acme.caBundle) is hidden in the admin UI until the operator asks for it. The
// risk is the save: every PUT replaces the whole object, so a masked field that
// is read from its empty textarea would wipe the stored certificate.

// Each field is filled only by wirePemField, and saved from its text(), which
// is the stored text while it is masked, through caBundleValue, which turns an
// unedited value back into the stored bytes.
func TestCertificateFieldsAreMaskedAndSavedUnchanged(t *testing.T) {
	js := loadAppJS(t)
	for _, tc := range []struct{ field, id, wire, save string }{
		{"clientCA.caPEM", "ed-capem",
			"const caCtl = wirePemField($('#ed-capem'), o.caPEM, { label: 'CA certificate', required: true });",
			"const caPEM = caBundleValue(caCtl.text(), o.caPEM);"},
		{"clientCA.crlPEM", "ed-crlpem",
			"const crlCtl = wirePemField($('#ed-crlpem'), o.crlPEM, { label: 'CRL' });",
			"[inline, file] = resolvePair(caBundleValue(crlCtl.text(), o.crlPEM), o.crlFile || '');"},
		{"certificate.acme.caBundle", "ct-cabundle",
			"const bundleCtl = wirePemField($('#ct-cabundle'), acme.caBundle, { label: 'CA bundle' });",
			"const cab = caBundleValue(bundleCtl.text(), acme.caBundle);"},
		{"certificate wizard caBundle", "wz-ct-bundle",
			"const bundleCtl = wirePemField(pane.querySelector('#wz-ct-bundle'), d.caBundle, { label: 'CA bundle' });",
			"dd.caBundle = caBundleValue(bundleCtl.text(), dd.caBundle);"},
	} {
		requireAll(t, tc.field, js, tc.wire, tc.save)
		// Nothing between the tags, and no read or write of the textarea itself.
		if !regexp.MustCompile(`<textarea [^>]*id="` + tc.id + `"[^>]*></textarea>`).MatchString(js) {
			t.Errorf("%s: the textarea is rendered with content; the stored text would be in the page before Show", tc.field)
		}
		if strings.Contains(js, "#"+tc.id+"').value") {
			t.Errorf("%s: #%s is read or written directly; while it is masked the textarea is empty, so use the control's text()", tc.field, tc.id)
		}
	}
	// caPEM goes out as built, and the pair rule still carries the other side.
	requireAll(t, "client CA save", js,
		"const body = { caPEM };",
		"if (inline) body.crlPEM = inline;",
		"[file, inline] = resolvePair($('#ed-crlfile').value.trim(), o.crlPEM || '');",
	)
}

// What these tests can and cannot see: they read app.js as text, there is no
// JavaScript runtime in go test. Whether maskPem hides a given document, and
// whether a control shows its stored value, is checked in a real browser by
// scripts outside this repository, which CI does not run.

// The helper: the textarea is emptied while masked, text() answers from the
// held copy then, and Keep stored text goes back to what was loaded.
func TestPemFieldHoldsTheTextOutsideThePage(t *testing.T) {
	js := loadAppJS(t)
	fn := jsRegion(t, js, "function wirePemField(ta, stored, opts) {", "\n}")
	requireAll(t, "wirePemField", fn,
		// The LF form a textarea returns, which caBundleValue compares with.
		"const loaded = stored.replace(/\\r\\n?/g, '\\n');",
		"let held = loaded;",
		"return { text: () => (held !== null ? held : ta.value) };",
		"{ held = ta.value; ta.value = ''; }",
		"held = open ? null : loaded;\n    paint();",
		"ta.hidden = masked;",
		// Nothing stored, or a placeholder: an ordinary textarea.
		"if (!stored.trim() || SECRET_REF_RE.test(stored.trim())) {",
		// Names for assistive technology; the buttons are native ones.
		"toggle.setAttribute('aria-label', `${masked ? 'Show' : 'Hide'} ${opts.label}`);",
		"toggle.setAttribute('aria-expanded', String(!masked));",
	)
	// The text reaches the page as a textarea value only, never as markup.
	if m := regexp.MustCompile(`innerHTML[^;]*(held|stored|loaded)`).FindString(fn); m != "" {
		t.Errorf("wirePemField writes the certificate text as markup: %s", m)
	}
	// Outside the textarea the bar holds a summary and button names, never the
	// text: no title, and only pemSummary and comparisons read it.
	if strings.Contains(fn, "title") {
		t.Error("wirePemField sets a title; the certificate text must not end up in an attribute")
	}
	sum := jsRegion(t, fn, "sum.textContent = masked", ";\n")
	for _, tmpl := range regexp.MustCompile(`\$\{(held|now|loaded|stored|ta\.value)\}`).FindAllString(sum, -1) {
		t.Errorf("the summary line prints the certificate text (%s)", tmpl)
	}
	if last := strings.LastIndex(fn, "ta.value = '';\n  paint();"); last < 0 {
		t.Error("wirePemField does not start masked with an empty textarea")
	}
}

// Every model field holding PEM text that is not a redacted secret has to be
// known here, so a new one is masked when it gets a control.
func TestEveryCertificateTextFieldIsKnown(t *testing.T) {
	known := map[string]bool{"ClientCA.caPEM": true, "ClientCA.crlPEM": true, "ACMESpec.caBundle": true}
	secret := reflect.TypeOf(model.Secret(""))
	for _, v := range []any{model.ClientCA{}, model.ACMESpec{}, model.Certificate{}, model.Settings{}, model.ProxyHost{}} {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if f.Type == secret || !(strings.HasSuffix(tag, "PEM") || strings.HasSuffix(tag, "Bundle")) {
				continue
			}
			if name := rt.Name() + "." + tag; !known[name] {
				t.Errorf("%s holds certificate text and is not masked in the admin UI (wirePemField)", name)
			}
		}
	}
}

// Documents: the History diff and the certificate wizard's Review render the
// masked text first and put the full one in only from the Show button. An error
// that echoes a certificate is masked where api() builds it.
func TestDocumentsMaskCertificateText(t *testing.T) {
	js := loadAppJS(t)
	requireAll(t, "showDiff", jsRegion(t, js, "async function showDiff(q) {", "\n}\n"),
		"const masked = maskPem(patch, 'diff');",
		"<pre class=\"diff\">${render(masked.text)}</pre>",
		"wirePemDoc(wrap, wrap.querySelector('pre.diff'), patch, masked, render)",
	)
	requireAll(t, "certificate wizard", jsRegion(t, js, "async function runCertWizard() {", "\n}\n"),
		"const masked = maskPem(yaml, 'yaml');",
		"<pre class=\"code\">${yamlHtml(masked.text)}</pre>",
		"wirePemDoc(pane, pane.querySelector('pre.code'), yaml, masked, yamlHtml);",
	)
	requireAll(t, "api", jsRegion(t, js, "async function api(path, opts) {", "\n}\n"), "new Error(maskPem(msg).text)")
	// Hide goes back to the masked text.
	requireAll(t, "wirePemDoc", jsRegion(t, js, "function wirePemDoc(root, el, full, masked, render) {", "\n}\n"),
		"el.innerHTML = render(show ? full : masked.text);",
	)
	requireAll(t, "maskPem", jsRegion(t, js, "function maskPem(doc, kind) {", "\n}\n"),
		// A run of removed and one of added lines stay apart, so a change of the
		// certificate alone still shows as a change.
		"lines[j + 1].slice(0, cols[j + 1]) === m",
		"return { text: out.join('\\n'), hidden: cert || loose.size > 0,",
	)
	// From BEGIN on everything is hidden, whatever characters it holds.
	requireAll(t, "pemScan", jsRegion(t, js, "function pemScan(rows, yaml, hide, loose) {", "\n}\n"),
		`const mark = /-{3,5}\s*(BEGIN|END)\s+(.*?)-{3,5}/gi;`,
		"const lim = open.quote ? closeQuote(s, at, open.quote) : s.length;",
		"put(rows[j], 0, up.length);",
		"if (loose && !done.has(row) && isLongBase64(s.trim()) && !(key !== null && key < ind)) loose(row.i);",
		"put(row, from, lim);",
	)
	// Every certificate key of the model is in the key rule, and the files that
	// are not scanned strictly are those of kinds without one.
	for _, k := range []string{"caPEM", "crlPEM", "caKeyPEM", "caBundle"} {
		if !strings.Contains(jsRegion(t, js, "const PEM_KEY_RE =", ";\n"), k) {
			t.Errorf("PEM_KEY_RE does not name %s; its value would show in a diff", k)
		}
	}
	noCert := jsRegion(t, js, "const NO_CERT_FILE =", ";\n")
	if strings.Contains(noCert, "client-cas") || strings.Contains(noCert, "certificates") {
		t.Error("NO_CERT_FILE lists a kind that holds certificate text")
	}
	requireAll(t, "maskPem layers", js,
		"certValueScan(rows, hide);\n        pemScan(rows, true, hide, (i) => loose.add(i));\n        if (strict) strictScan(rows, hide);",
		"let sides = null, width = 1, strict = true;",
		"if (l.startsWith('diff ')) strict = !NO_CERT_DIFF_RE.test(l);",
		"if (!YAML_KEY_RE.test(row[0].s)) {",
		"message, author: subject(h.author), email: subject(h.email)",
		// Masking is for display: the object a revert goes to is read from the
		// subject as committed, and gpm's own subjects are never masked.
		"object: message === (h.message || '') ? parseObjectCommit(h.message) : null",
		"const subject = (v) => (GPM_SUBJECT_RE.test(v || '') ? v : maskPem(v, 'subject').text);",
		"const PEM_LABEL_RE = /CERTIFICATE|PKCS|(?:^|[^a-z])(?:CRL|KEY)(?:[^a-z]|$)/i;",
		"(?:crlFile|caKeyFile|certFile|keyFile|directoryURL|kid)",
	)
	if n := strings.Count(jsRegion(t, js, "async function viewHistory(c) {", "\n}\n"), "parseObjectCommit("); n != 1 {
		t.Errorf("viewHistory parses commit subjects in %d places; only the unmasked one may be parsed", n)
	}
	// The name rule in GPM_SUBJECT_RE is the model's: a longest name passes both.
	if err := model.ValidateName(strings.Repeat("a", 253)); err != nil || model.ValidateName("A") == nil || model.ValidateName("a+b") == nil {
		t.Error("model.ValidateName no longer matches OBJECT_NAME in app.js")
	}
	requireAll(t, "object names", js, "const OBJECT_NAME = '[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?';")
	// The Show and Hide buttons stay usable for a read-only role; Replace is an
	// edit and is gated.
	ro := jsRegion(t, js, "const RO_WRITE_CONTROLS = [", "].join(', ');")
	if !strings.Contains(ro, "'.pem-replace'") || strings.Contains(ro, "pem-toggle") || strings.Contains(ro, "pem-doc-toggle") {
		t.Error("RO_WRITE_CONTROLS must gate .pem-replace and leave the Show buttons alone")
	}
}
