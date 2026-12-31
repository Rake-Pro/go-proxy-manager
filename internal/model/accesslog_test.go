package model

import (
	"strings"
	"testing"
)

// accessLog.redactPaths is held to one rule set on a proxy host and on a
// discovery template or profile: an entry that could never match the decoded,
// cleaned path is refused rather than left to redact nothing.
func TestRedactPathsValidation(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string // "" = accepted
	}{
		{"/api/webhook/", ""},
		{"/api/webhook", ""},
		{"/", ""},
		{"/s/@me", ""},
		{"", "must not be empty"},
		{"api/webhook/", `must start with "/"`},
		{" /api/webhook/", `must start with "/"`},
		{"/api/webhook/ ", "white space"},
		{"//", "segments"},
		{"///", "segments"},
		{"//api", "segments"},
		{"/api//", "segments"},
		{"/api/../hook/", "segments"},
		{"/api/./hook", "segments"},
		{"/api?token=", "plain path prefix"},
		{"/api%2Fhook/", "plain path prefix"},
		{"/api#x", "plain path prefix"},
		{`/api\hook`, "plain path prefix"},
		{"/api;v=1/", "plain path prefix"},
	} {
		block := &HostAccessLog{RedactPaths: []string{"/ok/", tc.in}}
		h := proxyHost("app", func(h *ProxyHost) { h.AccessLog = block })
		s := DefaultSettings()
		s.IngressDiscovery = validIngressDiscovery()
		s.IngressDiscovery.Template.AccessLog = block
		p := DefaultSettings()
		p.IngressDiscovery = validIngressDiscovery()
		prof := p.IngressDiscovery.Template
		prof.AccessLog = block
		p.IngressDiscovery.Profiles = map[string]IngressHostTemplate{"hooks": prof}
		for where, err := range map[string]error{
			`proxy host "app": accessLog.redactPaths[1]: `:               h.Validate(),
			"ingressDiscovery.template.accessLog.redactPaths[1]: ":       s.Validate(),
			`ingressDiscovery.profiles.hooks.accessLog.redactPaths[1]: `: p.Validate(),
		} {
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("%q: %v", tc.in, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), where) || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%q: err = %v, want %s...%s", tc.in, err, where, tc.want)
			}
		}
	}
	for _, tc := range []struct {
		n, size int
		want    string // "" = accepted
	}{
		{MaxRedactPaths, MaxRedactPathLen, ""},
		{MaxRedactPaths + 1, 8, "accessLog.redactPaths: at most 64 entries, got 65"},
		{1, MaxRedactPathLen + 1, "accessLog.redactPaths[0]: must be at most 256 bytes, got 257"},
	} {
		block := &HostAccessLog{}
		for range tc.n {
			block.RedactPaths = append(block.RedactPaths, "/"+strings.Repeat("a", tc.size-1))
		}
		s, p := DefaultSettings(), DefaultSettings()
		s.IngressDiscovery, p.IngressDiscovery = validIngressDiscovery(), validIngressDiscovery()
		s.IngressDiscovery.Template.AccessLog = block
		prof := p.IngressDiscovery.Template
		prof.AccessLog = block
		p.IngressDiscovery.Profiles = map[string]IngressHostTemplate{"hooks": prof}
		h := proxyHost("app", func(h *ProxyHost) { h.AccessLog = block })
		for where, err := range map[string]error{
			`proxy host "app": `: h.Validate(), "ingressDiscovery.template.": s.Validate(), "ingressDiscovery.profiles.hooks.": p.Validate(),
		} {
			if (err == nil) != (tc.want == "") || err != nil && err.Error() != where+tc.want {
				t.Errorf("%d entries of %d bytes: err = %v, want %q", tc.n, tc.size, err, where+tc.want)
			}
		}
	}
	empty := proxyHost("app", func(h *ProxyHost) { h.AccessLog = &HostAccessLog{} })
	if err := empty.Validate(); err != nil {
		t.Errorf("an empty accessLog block: %v", err)
	}
}

func TestRequestLimitsValidation(t *testing.T) {
	if DefaultSettings().RequestLimits != nil {
		t.Fatal("requestLimits must be unset by default")
	}
	for _, tc := range []struct {
		n  int
		ok bool
	}{{0, true}, {MinMaxTargetBytes, true}, {8192, true}, {MaxMaxTargetBytes, true},
		{-1, false}, {1, false}, {8, false}, {MinMaxTargetBytes - 1, false}, {MaxMaxTargetBytes + 1, false}} {
		s := DefaultSettings()
		s.RequestLimits = &RequestLimitsSettings{MaxTargetBytes: tc.n}
		if err := s.Validate(); (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "requestLimits.maxTargetBytes")) {
			t.Errorf("maxTargetBytes %d: err = %v, want accepted %v", tc.n, err, tc.ok)
		}
	}
}
