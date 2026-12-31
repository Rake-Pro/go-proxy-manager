package dataplane

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/analytics"
	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// streamingUpstream answers 201 with "first" at once. On /broken it then drops
// the connection without ending the chunked body; on /whole it ends the response;
// on any other path it keeps writing until the request is canceled.
func streamingUpstream(t *testing.T) model.Upstream {
	t.Helper()
	up, stop := backendUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			c, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
			_ = c.Close()
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "first")
		if r.URL.Path == "/whole" {
			return
		}
		rc := http.NewResponseController(w)
		for r.Context().Err() == nil {
			_ = rc.Flush()
			time.Sleep(5 * time.Millisecond)
			_, _ = io.WriteString(w, "more")
		}
	}))
	t.Cleanup(stop)
	return up
}

// h1TLSRequest sends one POST over an HTTP/1.1 TLS connection and reads the
// response up to the first five body bytes. rest returns the read error of the
// remaining body; leave closes the client's connection.
func h1TLSRequest(t *testing.T, addr, path string) (rest func() error, leave func()) {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 2\r\n\r\nhi"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	return readFirst(t, resp), func() { _ = c.Close() }
}

// h2Request is h1TLSRequest over HTTP/2, where leaving resets the stream.
func h2Request(t *testing.T, addr, path string) (rest func() error, leave func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, strings.NewReader("hi"))
	req.Host = "app.example.com"
	resp, err := h2Client(t, 0).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto %s, want HTTP/2", resp.Proto)
	}
	return readFirst(t, resp), cancel
}

func readFirst(t *testing.T, resp *http.Response) func() error {
	t.Helper()
	buf := make([]byte, len("first"))
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "first" || resp.StatusCode != http.StatusCreated {
		t.Fatalf("got %d %q, %v; want 201 and the first body bytes", resp.StatusCode, buf, err)
	}
	return func() error { _, err := io.Copy(io.Discard, resp.Body); return err }
}

// A response that ends early after its headers went out is recorded once, with
// the status sent, the bytes so far and the cut-short marker, in the access
// log, the log line, the request counter and the analytics event, and the
// abort still reaches the client as a broken response. A response that
// finishes normally is recorded once, without the marker.
func TestCutShortResponseIsRecorded(t *testing.T) {
	for _, proto := range []struct {
		name string
		do   func(t *testing.T, addr, path string) (func() error, func())
	}{{"HTTP/1.1 over TLS", h1TLSRequest}, {"HTTP/2", h2Request}} {
		for _, tc := range []struct {
			name, path  string
			clientLeave bool
			cutShort    bool
		}{
			{"client leaves after the headers", "/transfer", true, true},
			{"upstream breaks off", "/broken", false, true},
			{"normal finish", "/whole", false, false},
		} {
			t.Run(proto.name+", "+tc.name, func(t *testing.T) {
				logs := captureLockedLog(t)
				hook := installHook(t)
				sink := &fakeSink{active: true}
				SetAnalyticsSink(sink)
				t.Cleanup(func() { SetAnalyticsSink(nil) })
				s := New(Config{AccessLog: true})
				if err := s.Reload(model.Config{ProxyHosts: []model.ProxyHost{{
					ObjectMeta: model.ObjectMeta{Name: "app"}, Domains: []string{"app.example.com"}, Upstream: streamingUpstream(t),
				}}}); err != nil {
					t.Fatal(err)
				}
				rest, leave := proto.do(t, h2Listener(t, s.dataHandler(s.dispatchHTTPS)), tc.path)
				if tc.clientLeave {
					leave()
				} else if err := rest(); (err != nil) != tc.cutShort {
					t.Fatalf("client read the rest with %v; cut short: %v", err, tc.cutShort)
				}

				e := waitEntries(t, s)
				if e.Status != http.StatusCreated || e.CutShort != tc.cutShort || e.Bytes < int64(len("first")) || e.Method != http.MethodPost {
					t.Fatalf("access entry = %+v, want a 201 with its bytes and cutShort %v", e, tc.cutShort)
				}
				if !waitFor(t, 5*time.Second, func() bool { return strings.Contains(logs.String(), `"message":"access"`) }) {
					t.Fatal("no access log line")
				}
				if n := strings.Count(logs.String(), `"message":"access"`); n != 1 || strings.Contains(logs.String(), `"cutShort":true`) != tc.cutShort {
					t.Fatalf("%d access lines, want one with cutShort %v:\n%s", n, tc.cutShort, logs)
				}
				hook.mu.Lock()
				reqs, started, finished := append([]fakeRequest(nil), hook.requests...), hook.started, hook.finished
				hook.mu.Unlock()
				if len(reqs) != 1 || reqs[0].status != http.StatusCreated || reqs[0].out != e.Bytes || started != 1 {
					t.Fatalf("request counter = %+v (started %d), want one 201", reqs, started)
				}
				if finished != 1 && !waitFor(t, 5*time.Second, func() bool {
					hook.mu.Lock()
					defer hook.mu.Unlock()
					return hook.finished == 1
				}) {
					t.Fatal("the in-flight gauge was not released")
				}
				sink.mu.Lock()
				evs := append([]analytics.Event(nil), sink.events...)
				sink.mu.Unlock()
				if len(evs) != 1 || evs[0].Status != http.StatusCreated || evs[0].BytesOut != e.Bytes {
					t.Fatalf("analytics events = %+v, want one 201", evs)
				}
			})
		}
	}
}

// A handler that fails before any status went out is recorded as 499 when the
// client had left and as 500 otherwise, never as the 200 nobody was sent. The
// panic value reaches the caller unchanged.
func TestAbortBeforeAnyStatus(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name  string
		gone  bool
		write bool
		value any
		want  int
	}{
		{"client gone, nothing sent", true, false, http.ErrAbortHandler, statusClientClosed},
		{"client there, nothing sent", false, false, http.ErrAbortHandler, http.StatusInternalServerError},
		{"panic, nothing sent", false, false, boom, http.StatusInternalServerError},
		{"panic after a status", false, true, boom, http.StatusTeapot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Config{AccessLog: true})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h := s.observe(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.write {
					w.WriteHeader(http.StatusTeapot)
				}
				if tc.gone {
					cancel()
				}
				panic(tc.value)
			}))
			func() {
				defer func() {
					if got := recover(); got != tc.value {
						t.Errorf("recovered %v, want %v unchanged", got, tc.value)
					}
				}()
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://app.example.com/", nil).WithContext(ctx))
			}()
			if e := waitEntries(t, s); e.Status != tc.want || !e.CutShort {
				t.Fatalf("access entry = %+v, want status %d, cut short", e, tc.want)
			}
		})
	}
}

// A request target over requestLimits.maxTargetBytes is answered with 414 on
// both listeners and protocols before the host's gate and its upstream, and is
// recorded with its deny reason; one at the limit, and any target while the
// setting is unset, is served as before.
func TestMaxTargetBytes(t *testing.T) {
	const limit = model.MinMaxTargetBytes
	target := func(n int) string { return "/a?q=" + strings.Repeat("x", n-len("/a?q=")) }
	h1 := func(dial func(t *testing.T, plain, tlsAddr string) (net.Conn, error)) func(*testing.T, string, string, string) int {
		return func(t *testing.T, plain, tlsAddr, uri string) int {
			c, err := dial(t, plain, tlsAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, "GET "+uri+" HTTP/1.1\r\nHost: app.example.com\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
	}
	protos := []struct {
		name string
		do   func(t *testing.T, plain, tlsAddr, uri string) int
	}{
		{"HTTP/1.1", h1(func(_ *testing.T, plain, _ string) (net.Conn, error) { return net.Dial("tcp", plain) })},
		{"HTTP/1.1 over TLS", h1(func(_ *testing.T, _, tlsAddr string) (net.Conn, error) {
			return tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		})},
		{"HTTP/2", func(t *testing.T, _, tlsAddr, uri string) int {
			req, _ := http.NewRequest("GET", "https://"+tlsAddr+uri, nil)
			req.Host = "app.example.com"
			resp, err := h2Client(t, 0).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.ProtoMajor != 2 {
				t.Fatalf("proto %s, want HTTP/2", resp.Proto)
			}
			return resp.StatusCode
		}},
	}
	for _, p := range protos {
		for _, tc := range []struct {
			name     string
			settings *model.RequestLimitsSettings
			bytes    int
			want     int // the fixture's gate answers 401 for a request that gets past the limit
		}{
			{"over the limit", &model.RequestLimitsSettings{MaxTargetBytes: limit}, limit + 1, http.StatusRequestURITooLong},
			{"at the limit", &model.RequestLimitsSettings{MaxTargetBytes: limit}, limit, http.StatusUnauthorized},
			{"block without a limit", &model.RequestLimitsSettings{}, 3 * limit, http.StatusUnauthorized},
			{"unset", nil, 3 * limit, http.StatusUnauthorized},
		} {
			t.Run(p.name+", "+tc.name, func(t *testing.T) {
				SetRequestLimits(tc.settings)
				t.Cleanup(func() { SetRequestLimits(nil) })
				s, hook, plain, tlsAddr, hits := connectFixture(t)
				if got := p.do(t, plain, tlsAddr, target(tc.bytes)); got != tc.want {
					t.Fatalf("status %d, want %d", got, tc.want)
				}
				if n := hits.Load(); n != 0 {
					t.Fatalf("upstream contacted %d times", n)
				}
				e := waitEntries(t, s)
				hook.mu.Lock()
				denials := hook.denials["app|"+denyTarget]
				hook.mu.Unlock()
				refused := tc.want == http.StatusRequestURITooLong
				if e.Status != tc.want || (e.Deny == denyTarget) != refused || (denials == 1) != refused {
					t.Fatalf("access log = %+v, %d %q denials; want status %d, denied for its target: %v", e, denials, denyTarget, tc.want, refused)
				}
			})
		}
	}
}
