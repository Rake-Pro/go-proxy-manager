package dataplane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/analytics"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// lockedBuffer is a log sink the test can read while server goroutines
// still write to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLockedLog is captureLog with a lockedBuffer.
func captureLockedLog(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	prev := log.Logger
	log.Logger = zerolog.New(b)
	t.Cleanup(func() { log.Logger = prev })
	return b
}

// holdUpstream answers only once released, and reports each request it is
// holding on entered: an upstream that sends no response headers until it has
// something to say (a long poll, an event stream before its first event).
type holdUpstream struct {
	up      model.Upstream
	entered chan struct{}
	release chan struct{}
	hits    atomic.Int64
}

func newHoldUpstream(t *testing.T) *holdUpstream {
	t.Helper()
	h := &holdUpstream{entered: make(chan struct{}, 16), release: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		h.entered <- struct{}{}
		select {
		case <-h.release:
			_, _ = io.WriteString(w, "late")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	h.up = upstreamOf(t, srv)
	return h
}

func (h *holdUpstream) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the upstream")
	}
}

// abortFixture is a Server with the access log, a metrics hook and an
// analytics sink on, serving its config on a plain HTTP listener and on a TLS
// listener that speaks HTTP/1.1 and HTTP/2.
type abortFixture struct {
	s        *Server
	hook     *fakeHook
	sink     *fakeSink
	logs     *lockedBuffer
	plain    string
	tls      string
	app, loc *holdUpstream
	grp      *holdUpstream
	grpOther *holdUpstream
}

// newAbortFixture serves app.example.com (object name "ingress-web") from
// app, with location /loc on loc, and grp.example.com from a failover group
// (fall 1) of grp and grpOther. Every host renders an error page for 502 and
// 504, so a page written to a gone client would show up as bytes.
func newAbortFixture(t *testing.T) *abortFixture {
	t.Helper()
	f := &abortFixture{logs: captureLockedLog(t), hook: installHook(t), sink: &fakeSink{active: true}}
	SetAnalyticsSink(f.sink)
	t.Cleanup(func() { SetAnalyticsSink(nil) })
	f.app, f.loc, f.grp, f.grpOther = newHoldUpstream(t), newHoldUpstream(t), newHoldUpstream(t), newHoldUpstream(t)
	pages := &model.ErrorPagesConfig{Inline: map[string]string{"502": "<p>502 {{.Host}}</p>", "504": "<p>504 {{.Host}}</p>"}}
	loc := f.loc.up
	cfg := model.Config{
		UpstreamGroups: []model.UpstreamGroup{{
			ObjectMeta:  model.ObjectMeta{Name: "g"},
			Upstreams:   gups(f.grp.up, f.grpOther.up),
			HealthCheck: model.HealthCheck{IntervalSeconds: 3600, Fall: 1},
		}},
		ProxyHosts: []model.ProxyHost{
			{
				ObjectMeta: model.ObjectMeta{Name: "ingress-web"},
				Domains:    []string{"app.example.com"},
				Upstream:   f.app.up,
				Locations:  []model.Location{{Path: "/loc", Upstream: &loc}},
				ErrorPages: pages,
			},
			{
				ObjectMeta:       model.ObjectMeta{Name: "grp"},
				Domains:          []string{"grp.example.com"},
				UpstreamGroupRef: "g",
				ErrorPages:       pages,
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("fixture config invalid: %v", err)
	}
	f.s = New(Config{AccessLog: true})
	if err := f.s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.s.health.stopAll)
	f.plain = listenWithPolicy(t, f.s.dataHandler(f.s.dispatchHTTP))
	f.tls = h2Listener(t, f.s.dataHandler(f.s.dispatchHTTPS))
	return f
}

// entry waits for the one access-log entry of the test and its log line.
func (f *abortFixture) entry(t *testing.T) AccessEntry {
	t.Helper()
	e := waitEntries(t, f.s)
	if !waitFor(t, 5*time.Second, func() bool { return strings.Contains(f.logs.String(), `"message":"access"`) }) {
		t.Fatal("no access log line")
	}
	return e
}

// waitEntries waits for the access log ring and requires one entry: the ring
// is filled after the handler returns, which can be after the client has its
// answer.
func waitEntries(t *testing.T, s *Server) AccessEntry {
	t.Helper()
	if !waitFor(t, 5*time.Second, func() bool { return len(s.RecentLogs()) > 0 }) {
		t.Fatal("no access log entry")
	}
	e := s.RecentLogs()
	if len(e) != 1 {
		t.Fatalf("access log has %d entries, want 1: %+v", len(e), e)
	}
	return e[0]
}

// h1Abort sends a request on a raw HTTP/1.1 connection and closes the
// connection as soon as the upstream holds it.
func h1Abort(t *testing.T, conn net.Conn, host, path string, upgrade bool, hold *holdUpstream) {
	t.Helper()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n"
	if upgrade {
		req += "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	hold.waitEntered(t)
	_ = conn.Close()
}

// A client that goes away before the upstream sent response headers is not
// an upstream failure, on any route kind and over HTTP/1.1 and HTTP/2: no
// error page, no "upstream error" warning, no upstream-error count, no
// passive health failure and no retry at another group member; the access
// log, the request counter and the analytics event record 499 with no bytes.
func TestClientCloseBeforeUpstreamHeadersIs499(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, f *abortFixture) *holdUpstream
	}{
		{"host upstream, HTTP/1.1", func(t *testing.T, f *abortFixture) *holdUpstream {
			c, err := net.Dial("tcp", f.plain)
			if err != nil {
				t.Fatal(err)
			}
			h1Abort(t, c, "app.example.com", "/events", false, f.app)
			return f.app
		}},
		{"host upstream, HTTP/1.1 over TLS", func(t *testing.T, f *abortFixture) *holdUpstream {
			c, err := tls.Dial("tcp", f.tls, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			if err != nil {
				t.Fatal(err)
			}
			h1Abort(t, c, "app.example.com", "/events", false, f.app)
			return f.app
		}},
		{"location upstream, HTTP/1.1", func(t *testing.T, f *abortFixture) *holdUpstream {
			c, err := net.Dial("tcp", f.plain)
			if err != nil {
				t.Fatal(err)
			}
			h1Abort(t, c, "app.example.com", "/loc/events", false, f.loc)
			return f.loc
		}},
		{"upstream group, HTTP/1.1", func(t *testing.T, f *abortFixture) *holdUpstream {
			c, err := net.Dial("tcp", f.plain)
			if err != nil {
				t.Fatal(err)
			}
			h1Abort(t, c, "grp.example.com", "/events", false, f.grp)
			return f.grp
		}},
		{"websocket upgrade, HTTP/1.1", func(t *testing.T, f *abortFixture) *holdUpstream {
			c, err := net.Dial("tcp", f.plain)
			if err != nil {
				t.Fatal(err)
			}
			h1Abort(t, c, "app.example.com", "/ws", true, f.app)
			return f.app
		}},
		{"host upstream, HTTP/2 stream reset", func(t *testing.T, f *abortFixture) *holdUpstream {
			h2Abort(t, f.tls, "app.example.com", f.app)
			return f.app
		}},
		{"upstream group, HTTP/2 stream reset", func(t *testing.T, f *abortFixture) *holdUpstream {
			h2Abort(t, f.tls, "grp.example.com", f.grp)
			return f.grp
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAbortFixture(t)
			tc.run(t, f)
			e := f.entry(t)
			if e.Status != statusClientClosed || e.Bytes != 0 || e.Deny != "" {
				t.Fatalf("access entry = %+v, want status 499, no bytes, no deny", e)
			}
			logs := f.logs.String()
			if strings.Contains(logs, "upstream error") || strings.Contains(logs, "trying next") {
				t.Fatalf("a client abort was logged as an upstream failure:\n%s", logs)
			}
			if !strings.Contains(logs, `"status":499`) || strings.Contains(logs, `"hijacked"`) {
				t.Fatalf("access line does not record a plain 499:\n%s", logs)
			}
			f.hook.mu.Lock()
			upErrs, ws, reqs := len(f.hook.upstream), len(f.hook.websocket), append([]fakeRequest(nil), f.hook.requests...)
			f.hook.mu.Unlock()
			if upErrs != 0 || ws != 0 {
				t.Fatalf("upstream errors %v, websocket upgrades %v; want none", f.hook.upstream, f.hook.websocket)
			}
			if len(reqs) != 1 || reqs[0].status != statusClientClosed || reqs[0].out != 0 {
				t.Fatalf("request counter = %+v, want one 499 with no bytes", reqs)
			}
			f.sink.mu.Lock()
			evs := append([]analytics.Event(nil), f.sink.events...)
			f.sink.mu.Unlock()
			if len(evs) != 1 || evs[0].Status != statusClientClosed {
				t.Fatalf("analytics events = %+v, want one 499", evs)
			}
			for _, u := range f.s.UpstreamHealth()["g"] {
				if !u.Healthy {
					t.Fatalf("group member %s marked unhealthy by a client abort", u.Upstream)
				}
			}
			if n := f.grpOther.hits.Load(); n != 0 {
				t.Fatalf("the other group member got %d requests; a client abort must not be retried", n)
			}
		})
	}
}

// h2Abort opens a request on an HTTP/2 connection and cancels it (RST_STREAM)
// once the upstream holds it.
func h2Abort(t *testing.T, addr, host string, hold *holdUpstream) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/events", nil)
	req.Host = host
	done := make(chan error, 1)
	var proto atomic.Value
	go func() {
		resp, err := h2Client(t, 0).Do(req)
		if err == nil {
			proto.Store(resp.Proto)
			_ = resp.Body.Close()
		}
		done <- err
	}()
	hold.waitEntered(t)
	cancel()
	if err := <-done; err == nil {
		t.Fatalf("request completed (%v) although it was canceled", proto.Load())
	}
}

// The statuses gpm decides itself stay what they were: a refused upstream is
// a 502 and an upstream that misses the host's response-header timeout a 504,
// both with the error page, the warning and the upstream-error count.
func TestUpstreamFailuresKeepTheirStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		host     func(*holdUpstream) model.ProxyHost
		want     int
		wantBody string
	}{
		{"refused", func(*holdUpstream) model.ProxyHost {
			return model.ProxyHost{Upstream: deadUpstream(t)}
		}, http.StatusBadGateway, "<p>502 app.example.com</p>"},
		{"response header timeout", func(h *holdUpstream) model.ProxyHost {
			return model.ProxyHost{Upstream: h.up, Timeouts: &model.HostTimeouts{ReadSeconds: 1}}
		}, http.StatusGatewayTimeout, "<p>504 app.example.com</p>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLockedLog(t)
			hook := installHook(t)
			hold := newHoldUpstream(t)
			h := tc.host(hold)
			h.ObjectMeta = model.ObjectMeta{Name: "app"}
			h.Domains = []string{"app.example.com"}
			h.ErrorPages = &model.ErrorPagesConfig{Inline: map[string]string{"502": "<p>502 {{.Host}}</p>", "504": "<p>504 {{.Host}}</p>"}}
			s := New(Config{AccessLog: true})
			if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{h}}); err != nil {
				t.Fatal(err)
			}
			addr := listenWithPolicy(t, s.dataHandler(s.dispatchHTTP))
			req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
			req.Host = "app.example.com"
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			close(hold.release)
			if resp.StatusCode != tc.want || string(body) != tc.wantBody {
				t.Fatalf("got %d %q, want %d %q", resp.StatusCode, body, tc.want, tc.wantBody)
			}
			if e := waitEntries(t, s); e.Status != tc.want {
				t.Fatalf("access log = %+v, want %d", e, tc.want)
			}
			hook.mu.Lock()
			n := hook.upstream["app"]
			hook.mu.Unlock()
			if n != 1 || !strings.Contains(logs.String(), "upstream error") {
				t.Fatalf("upstream errors = %d, logs:\n%s\nwant one counted and logged", n, logs)
			}
		})
	}
}

// failingTransport fails every round trip with err, after cancel (if set) has
// run, so the error the proxy handles and the state of the request context
// can be chosen independently.
type failingTransport struct {
	err    error
	cancel func()
}

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if f.cancel != nil {
		f.cancel()
	}
	return nil, f.err
}

// Only a cancellation of the client's own request counts as a client abort:
// an upstream that failed on its own is a 502 even when the client has gone
// by the time the error is handled, and a cancellation error while the
// client is still there is not a 499 either.
func TestClientClosedNeedsBothTheCancellationAndTheGoneClient(t *testing.T) {
	up := model.Upstream{Scheme: "http", Host: "192.0.2.10", Port: 80}
	for _, tc := range []struct {
		name       string
		err        error
		clientGone bool
		want       int
	}{
		{"reset, client gone a moment later", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, true, http.StatusBadGateway},
		{"refused, client gone a moment later", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, true, http.StatusBadGateway},
		{"cancellation, client still there", context.Canceled, false, http.StatusBadGateway},
		{"cancellation by the gone client", context.Canceled, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := installHook(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tr := failingTransport{err: tc.err}
			if tc.clientGone {
				tr.cancel = cancel
			}
			h := newReverseProxy(up, "app", tr, nil, nil, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "http://app.example.com/", nil).WithContext(ctx))
			hook.mu.Lock()
			n := hook.upstream["app"]
			hook.mu.Unlock()
			if tc.want == 0 {
				// The recorder's untouched default: no status, no body written.
				if rec.Code != http.StatusOK || rec.Body.Len() != 0 || n != 0 {
					t.Fatalf("client abort wrote %d %q (upstream errors %d); want nothing", rec.Code, rec.Body.String(), n)
				}
				return
			}
			if rec.Code != tc.want || n != 1 {
				t.Fatalf("status %d, upstream errors %d; want %d and one", rec.Code, n, tc.want)
			}
		})
	}
}

// A request body the client stops sending is timed out by gpm's own read
// deadline (bodyIdleTimeout), which on HTTP/1.1 also cancels the request
// context. That is not the client closing the request: it keeps the status it
// had (502 or 504), never 499.
func TestStalledUploadTimeoutIsNotClientClosed(t *testing.T) {
	const idle = 150 * time.Millisecond
	prev := bodyIdleTimeout
	bodyIdleTimeout = idle
	t.Cleanup(func() { bodyIdleTimeout = prev })
	hook := installHook(t)
	up, closeUp := backendUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(closeUp)
	s := New(Config{AccessLog: true})
	if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: up,
	}}}); err != nil {
		t.Fatal(err)
	}
	addr := listenWithPolicy(t, s.dataHandler(s.dispatchHTTP))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// Ten of the announced hundred bytes, then nothing; the connection stays
	// open and reads the answer.
	if _, err := io.WriteString(c, "POST /upload HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 100\r\n\r\n0123456789"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no response to a timed-out upload: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status %d, want the 502/504 a timed-out upload has always had", resp.StatusCode)
	}
	if e := waitEntries(t, s); e.Status != resp.StatusCode {
		t.Fatalf("access log = %+v, want %d", e, resp.StatusCode)
	}
	hook.mu.Lock()
	n := hook.upstream["app"]
	hook.mu.Unlock()
	if n != 1 {
		t.Fatalf("upstream errors = %d, want 1", n)
	}
}

// A reload while a request waits for its upstream (here one that swaps the
// host's transport, whose old pool is closed) does not end the request: it
// completes with the upstream's answer.
func TestReloadDuringPendingRequestKeepsIt(t *testing.T) {
	hold := newHoldUpstream(t)
	cfg := model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: hold.up,
		Timeouts: &model.HostTimeouts{ReadSeconds: 30},
	}}}
	s := New(Config{AccessLog: true})
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	addr := listenWithPolicy(t, s.dataHandler(s.dispatchHTTP))
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
		req.Host = "app.example.com"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		done <- result{code: resp.StatusCode}
	}()
	hold.waitEntered(t)
	cfg.ProxyHosts[0].Timeouts = &model.HostTimeouts{ReadSeconds: 20}
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	close(hold.release)
	r := <-done
	if r.err != nil || r.code != http.StatusOK {
		t.Fatalf("request across a reload: %d %v, want 200", r.code, r.err)
	}
	if e := waitEntries(t, s); e.Status != http.StatusOK {
		t.Fatalf("access log = %+v, want 200", e)
	}
}

// cancelDialTransport fails each dial the way a dial cut short by its context
// does (a *net.OpError with Op "dial" that wraps context.Canceled), once the
// request's context is done.
type cancelDialTransport struct{ dials atomic.Int64 }

func (c *cancelDialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.dials.Add(1)
	<-req.Context().Done()
	_, err := (&net.Dialer{}).DialContext(req.Context(), "tcp", req.URL.Host)
	return nil, err
}

// A connect attempt the client's cancellation cut short is not evidence
// against the upstream: the group transport neither reports a failure (fall
// 1 would mark the member down) nor tries the next member. A dial that fails
// while the client is still there still does both.
func TestGroupClientCloseDuringConnectIsNoFailure(t *testing.T) {
	a, b := newHoldUpstream(t), newHoldUpstream(t)
	gh := newGroupHealth(model.UpstreamGroup{
		ObjectMeta:  model.ObjectMeta{Name: "g"},
		Upstreams:   gups(a.up, b.up),
		HealthCheck: model.HealthCheck{IntervalSeconds: 3600, Fall: 1},
	})
	base := &cancelDialTransport{}
	gt := &groupTransport{gh: gh, base: base}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "http://app.example.com/", nil).WithContext(ctx)
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	_, err := gt.RoundTrip(req)
	if !errors.Is(err, context.Canceled) || !isConnectError(err) {
		t.Fatalf("err = %v, want the canceled dial", err)
	}
	if n := base.dials.Load(); n != 1 {
		t.Fatalf("%d attempts, want 1: a client abort is not retried", n)
	}
	for _, u := range gh.ups {
		if !u.healthy.Load() {
			t.Fatalf("%s marked unhealthy by a client abort", u.label)
		}
	}

	// The control: the same dial failing on its own is a failure.
	refused := failingTransport{err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}
	gt = &groupTransport{gh: gh, base: refused}
	_, _ = gt.RoundTrip(httptest.NewRequest("GET", "http://app.example.com/", nil))
	if gh.ups[0].healthy.Load() {
		t.Fatal("a refused dial must still mark the member down")
	}
}

// With only the metrics on (no access log, no analytics) the request counter
// still records the abort as 499, not as the 200 of a response nobody wrote.
func TestClientCloseCountedAs499WithMetricsOnly(t *testing.T) {
	hook := installHook(t)
	hold := newHoldUpstream(t)
	s := New(Config{})
	if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: hold.up,
	}}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", listenWithPolicy(t, s.dataHandler(s.dispatchHTTP)))
	if err != nil {
		t.Fatal(err)
	}
	h1Abort(t, c, "app.example.com", "/", false, hold)
	var reqs []fakeRequest
	if !waitFor(t, 5*time.Second, func() bool {
		hook.mu.Lock()
		defer hook.mu.Unlock()
		reqs = append([]fakeRequest(nil), hook.requests...)
		return len(reqs) > 0
	}) {
		t.Fatal("request never counted")
	}
	if len(reqs) != 1 || reqs[0].status != statusClientClosed {
		t.Fatalf("request counter = %+v, want one 499", reqs)
	}
}

// An HTTP/1.1 client that only half-closes (it stops sending but could still
// read) gets no response at all for an abort: not the empty 200 the server
// would write for a handler that wrote nothing.
func TestClientHalfCloseGetsNoResponse(t *testing.T) {
	hold := newHoldUpstream(t)
	s := New(Config{})
	if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: hold.up,
	}}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", listenWithPolicy(t, s.dataHandler(s.dispatchHTTP)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	hold.waitEntered(t)
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if len(got) != 0 {
		t.Fatalf("half-closed client read %q, want nothing", got)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection left open; want it closed")
	}
}

// seqBody returns the queued read errors in order.
type seqBody struct{ errs []error }

func (b *seqBody) Read([]byte) (int, error) {
	err := b.errs[0]
	if len(b.errs) > 1 {
		b.errs = b.errs[1:]
	}
	return 0, err
}

func (b *seqBody) Close() error { return nil }

// Once a body read has failed on the read deadline the request stays timed
// out by gpm: a later read error of another kind (the connection then reset)
// does not turn it into a client close.
func TestIdleBodyDeadlineStaysRecorded(t *testing.T) {
	ib := &idleBody{
		ReadCloser: &seqBody{errs: []error{os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, syscall.ECONNRESET}},
		rc:         http.NewResponseController(httptest.NewRecorder()),
	}
	buf := make([]byte, 8)
	for i := 0; i < 3; i++ {
		_, _ = ib.Read(buf)
	}
	if !ib.timedOut() {
		t.Fatal("the deadline failure was forgotten after a later read error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "http://app.example.com/upload", nil).WithContext(ctx)
	r.Body = ib
	if clientClosed(r, context.Canceled) {
		t.Fatal("a request timed out by gpm's body deadline counted as a client close")
	}
}
