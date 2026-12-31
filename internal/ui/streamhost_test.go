package ui

import (
	"strings"
	"testing"
)

// The stream-host editor renders a control for maxConns only; the other
// optional TCP and UDP limits have none, and every save is a whole-object PUT,
// so the builder must carry each of them forward from the loaded object or a UI
// save wipes it.
func TestStreamEditorCarriesLimitsForward(t *testing.T) {
	js := loadAppJS(t)
	for _, want := range []string{
		`id="ed-maxconns" data-hint="streamHost.maxConns"`,
		"if (Number(mcRaw)) body.maxConns = Number(mcRaw);",
		// Greyed out with the reason for UDP, where the API refuses it.
		"gateControl($('#ed-maxconns'), !udp, why);",
		"$('#ed-proto').addEventListener('change', refreshMaxConns);",
		"if (o.idleTimeout) body.idleTimeout = o.idleTimeout;",
		"if (o.maxConnsPerSource) body.maxConnsPerSource = o.maxConnsPerSource;",
		"if (proto !== 'tcp' && o.newSessionsPerMinute) body.newSessionsPerMinute = o.newSessionsPerMinute;",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("the stream-host save no longer carries a limit forward: missing %q", want)
		}
	}
}
