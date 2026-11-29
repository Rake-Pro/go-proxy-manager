package dataplane

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// connectFixture serves a gated proxy host (basic auth, so a request that
// reached the chain would get 401) on a plain and a TLS listener with the
// access log and a metrics hook on, and counts upstream hits.
func connectFixture(t *testing.T) (s *Server, hook *fakeHook, plain, tlsAddr string, hits *atomic.Int64) {
	t.Helper()
	hits = new(atomic.Int64)
	up, closeUp := backendUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(closeUp)
	hook = installHook(t)
	gate := basicMW(t, "u", "pw", "")
	cfg := model.Config{ProxyHosts: []model.ProxyHost{{
		ObjectMeta: model.ObjectMeta{Name: "app"},
		Domains:    []string{"app.example.com"},
		Upstream:   up,
		Auth:       &gate,
	}}}
	s = New(Config{AccessLog: true})
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	return s, hook, listenWithPolicy(t, s.dataHandler(s.dispatchHTTP)), h2Listener(t, s.dataHandler(s.dispatchHTTPS)), hits
}

// CONNECT is refused with 405 on every data-plane listener and protocol,
// before routing and before any tier: the gate does not answer, the upstream
// is never contacted, nothing is logged or counted as an upstream error, and
// the access log has one entry with deny reason "connect".
func TestConnectRefusedOnDataPlane(t *testing.T) {
	cases := []struct {
		name string
		do   func(t *testing.T, plain, tlsAddr string) *http.Response
	}{
		{"HTTP/1.1", func(t *testing.T, plain, _ string) *http.Response {
			c, err := net.Dial("tcp", plain)
			if err != nil {
				t.Fatal(err)
			}
			return rawConnect(t, c)
		}},
		{"HTTP/1.1 over TLS", func(t *testing.T, _, tlsAddr string) *http.Response {
			c, err := tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			if err != nil {
				t.Fatal(err)
			}
			return rawConnect(t, c)
		}},
		{"HTTP/2", func(t *testing.T, _, tlsAddr string) *http.Response {
			req, _ := http.NewRequest(http.MethodConnect, "https://"+tlsAddr, nil)
			req.Host = "app.example.com:443"
			resp, err := h2Client(t, 0).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.ProtoMajor != 2 {
				t.Fatalf("proto %s, want HTTP/2", resp.Proto)
			}
			return resp
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLockedLog(t)
			s, hook, plain, tlsAddr, hits := connectFixture(t)
			resp := tc.do(t, plain, tlsAddr)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			const allow = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
			if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != allow {
				t.Fatalf("got %d (Allow %q) %q, want 405 with Allow %q", resp.StatusCode, resp.Header.Get("Allow"), body, allow)
			}
			if resp.ProtoMajor == 1 && !resp.Close {
				t.Fatal("an HTTP/1.1 CONNECT refusal must close the connection (net/http does)")
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("upstream contacted %d times", n)
			}
			if e := waitEntries(t, s); e.Status != http.StatusMethodNotAllowed || e.Deny != denyConnect || e.Method != http.MethodConnect {
				t.Fatalf("access log = %+v, want a CONNECT 405 denied as %q", e, denyConnect)
			}
			if strings.Contains(logs.String(), "upstream error") {
				t.Fatalf("CONNECT logged as an upstream error:\n%s", logs)
			}
			hook.mu.Lock()
			defer hook.mu.Unlock()
			if len(hook.upstream) != 0 || hook.denials["app|"+denyConnect] != 1 {
				t.Fatalf("upstream errors %v, denials %v; want none and one connect denial", hook.upstream, hook.denials)
			}
		})
	}
}

// rawConnect sends a forward-proxy style CONNECT on c and reads the answer.
func rawConnect(t *testing.T, c net.Conn) *http.Response {
	t.Helper()
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// An RFC 8441 extended CONNECT (WebSocket over HTTP/2) is not offered: the
// HTTPS listener does not send SETTINGS_ENABLE_CONNECT_PROTOCOL, so a client
// never sends one. Should one reach the handler anyway (a Go runtime started
// with GODEBUG=http2xconnect=1 lets it through), it is refused the same way.
func TestExtendedConnectNotOfferedAndRefused(t *testing.T) {
	s, _, _, tlsAddr, hits := connectFixture(t)

	c, err := tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	if hdr[3] != 0x4 || hdr[4]&0x1 != 0 {
		t.Fatalf("first server frame type %d flags %d, want SETTINGS", hdr[3], hdr[4])
	}
	payload := make([]byte, int(hdr[0])<<16|int(hdr[1])<<8|int(hdr[2]))
	if _, err := io.ReadFull(c, payload); err != nil {
		t.Fatal(err)
	}
	for i := 0; i+6 <= len(payload); i += 6 {
		if binary.BigEndian.Uint16(payload[i:]) == 0x8 && binary.BigEndian.Uint32(payload[i+2:]) != 0 {
			t.Fatal("the listener advertises SETTINGS_ENABLE_CONNECT_PROTOCOL")
		}
	}

	// What the HTTP/2 server hands the handler for :method CONNECT with
	// :protocol websocket.
	req := httptest.NewRequest(http.MethodConnect, "https://app.example.com/chat", nil)
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	req.Header.Set(":protocol", "websocket")
	rec := httptest.NewRecorder()
	s.dataHandler(s.dispatchHTTPS).ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || hits.Load() != 0 {
		t.Fatalf("extended CONNECT: %d, upstream hits %d; want 405 and none", rec.Code, hits.Load())
	}
}
