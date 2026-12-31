package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIsLinkLocal(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"169.254.169.254", true},
		{"224.0.0.251", true},
		{"fe80::1", true},
		{"ff02::1", true},
		{"::ffff:169.254.169.254", true},
		{"::a9fe:a9fe", true},
		{"::224.0.0.1", true},
		{"::ffff:0:a9fe:a9fe", true}, // IPv4-translated
		{"::ffff:0:224.0.0.1", true},
		{"64:ff9b::a9fe:a9fe", true},
		{"64:ff9b::224.0.0.1", true},
		{"2002:a9fe:a9fe::1", true},
		{"2002:a9fe:a9fe:1:2:3:4:5", true},
		{"64:ff9b:1::a9fe:a9fe", true},       // /96
		{"64:ff9b:1:2:3:4:a9fe:a9fe", true},  // /96 with a non-zero subnet
		{"64:ff9b:1:a9fe:a9:fe00::", true},   // /48
		{"64:ff9b:1:a9:fe:a9fe::", true},     // /56
		{"64:ff9b:1:0:a9:fea9:fe00:0", true}, // /64
		// Ambiguous or invalid under the local-use prefix: refused.
		{"64:ff9b:1:a9fe:1a9:fe08:808:808", true}, // 169.254.169.254 under a /48, bits 64 to 71 set
		{"64:ff9b:1:a9fe::192.0.2.10", true},      // 169.254.0.0 under a /48
		{"64:ff9b:1:0:100::192.0.2.10", true},     // bits 64 to 71 set

		{"127.0.0.1", false},
		{"::1", false},
		{"::", false},
		{"0.0.0.0", false},
		{"10.0.0.5", false},
		{"192.0.2.10", false},
		{"fd00::1", false},
		{"2001:db8::a9fe:a9fe", false},
		{"::ffff:192.0.2.10", false},
		{"::192.0.2.10", false},
		{"64:ff9b::192.0.2.10", false},
		{"64:ff9b:1::192.0.2.10", false},
		{"64:ff9b:2::a9fe:a9fe", false},
		{"::ffff:0:192.0.2.10", false},
		{"::fffe:0:a9fe:a9fe", false},       // next to the IPv4-translated prefix
		{"2002:c000:20a::a9fe:a9fe", false}, // 6to4 of 192.0.2.10; the tail is an interface id
	} {
		if got := IsLinkLocal(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("IsLinkLocal(%s) = %v, want %v", tc.addr, got, tc.want)
		}
		if got := IsLinkLocalLiteral(tc.addr + "%eth0"); got != tc.want {
			t.Errorf("IsLinkLocalLiteral(%s%%eth0) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	for _, s := range []string{"", "example.com", "169.254.169.254:80"} {
		if IsLinkLocalLiteral(s) {
			t.Errorf("IsLinkLocalLiteral(%q) = true, want false", s)
		}
	}
}

// Under 64:ff9b:1::/48 an address has one reading per RFC 6052 prefix length
// and a caller has to accept all of them; only 64:ff9b:1::/96 itself has one.
func TestEmbeddedIPv4(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.10":                  "",
		"2001:db8::192.0.2.10":        "",
		"::ffff:192.0.2.10":           "192.0.2.10",
		"::192.0.2.10":                "192.0.2.10",
		"::ffff:0:192.0.2.10":         "192.0.2.10",
		"64:ff9b::192.0.2.10":         "192.0.2.10",
		"2002:c000:20a::1":            "192.0.2.10",
		"64:ff9b:1::192.0.2.10":       "192.0.2.10",
		"64:ff9b:1::":                 "0.0.0.0",
		"64:ff9b:1:fffe::192.0.2.10":  "192.0.2.10 255.254.0.0 254.0.0.0 0.0.0.192",
		"64:ff9b:1:c000:2:a00::":      "0.0.0.0 192.0.2.10 0.2.10.0 2.10.0.0",    // /48
		"64:ff9b:1:c0:0:20a::":        "0.0.0.0 0.192.0.2 192.0.2.10 0.2.10.0",   // /56
		"64:ff9b:1:0:c0:2:a00:0":      "10.0.0.0 0.0.192.0 0.192.0.2 192.0.2.10", // /64
		"64:ff9b:1:a05::808:808":      "8.8.8.8 10.5.0.0 5.0.0.0 0.0.0.8",
		"64:ff9b:1:0:100::192.0.2.10": "refuse", // bits 64 to 71 set
		"64:ff9b:1:0:ff00::":          "refuse",
	} {
		v4s, ok := EmbeddedIPv4(netip.MustParseAddr(addr))
		var got []string
		for _, a := range v4s {
			got = append(got, a.String())
		}
		if !ok {
			got = []string{"refuse"}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("EmbeddedIPv4(%s) = %v, want %q", addr, got, want)
		}
	}
}

func TestIsLocalHost(t *testing.T) {
	for host, want := range map[string]bool{
		"":                 true,
		"localhost":        true,
		"LOCALHOST.":       true,
		"127.0.0.1":        true,
		"127.8.8.8":        true,
		"::1":              true,
		"::ffff:127.0.0.1": true,
		"0.0.0.0":          true,
		"::":               true,
		"::ffff:0.0.0.0":   true,
		"192.0.2.10":       false,
		"2001:db8::1":      false,
		"example.com":      false,
		"localhost.lan":    false,
		"169.254.169.254":  false,
	} {
		if got := IsLocalHost(host); got != want {
			t.Errorf("IsLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestControl(t *testing.T) {
	for _, tc := range []struct{ client, address, want string }{
		{"", "[64:ff9b::a9fe:a9fe]:80", "link-local destination 64:ff9b::a9fe:a9fe refused"},
		{"docker", "169.254.169.254%eth0:80", "docker: link-local destination 169.254.169.254%eth0 refused"},
		{"docker", "example.com:80", `docker: destination "example.com" is not an IP address; refused`},
		{"docker", "192.0.2.10:80", ""},
		{"docker", ":80", ""},
	} {
		err := Control(tc.client)("tcp", tc.address, nil)
		if tc.want == "" {
			if err != nil {
				t.Errorf("Control(%q)(%s) = %v, want nil", tc.client, tc.address, err)
			}
			continue
		}
		var refused *Refused
		if err == nil || err.Error() != tc.want || !errors.As(err, &refused) {
			t.Errorf("Control(%q)(%s) = %v, want a *Refused reading %q", tc.client, tc.address, err, tc.want)
		}
	}
	if err := Control("")("unix", "/var/run/docker.sock", nil); err != nil {
		t.Errorf("unix socket refused: %v", err)
	}
}

// The guard judges the address a name resolved to: a hostile DNS answer that
// points a configured name at a link-local address, plain or embedded, is
// refused before the connect call.
func TestControlRefusesHostileDNSAnswer(t *testing.T) {
	const typeA, typeAAAA = 1, 28
	for _, tc := range []struct {
		name string
		typ  uint16
		addr string
	}{
		{"A record", typeA, "169.254.169.254"},
		{"AAAA record with a NAT64 embedding", typeAAAA, "64:ff9b::a9fe:a9fe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			go func() {
				buf := make([]byte, 512)
				for {
					n, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					end := 12 // the question: labels, a zero byte, type and class
					for end < n && buf[end] != 0 {
						end += int(buf[end]) + 1
					}
					end += 5
					if end > n {
						continue
					}
					res := append([]byte(nil), buf[:end]...)
					binary.BigEndian.PutUint16(res[2:], 0x8180) // response, recursion available
					clear(res[6:12])
					if binary.BigEndian.Uint16(buf[end-4:]) == tc.typ {
						res[7] = 1
						ip := netip.MustParseAddr(tc.addr).AsSlice()
						res = append(res, 0xc0, 12)
						res = binary.BigEndian.AppendUint16(res, tc.typ)
						res = append(res, 0, 1, 0, 0, 0, 60)
						res = binary.BigEndian.AppendUint16(res, uint16(len(ip)))
						res = append(res, ip...)
					}
					_, _ = pc.WriteTo(res, from)
				}
			}()
			d := net.Dialer{
				Timeout: 5 * time.Second,
				Control: Control(""),
				Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
				}},
			}
			c, err := d.Dial("tcp", "ns1.example.com.:80")
			if err == nil {
				c.Close()
			}
			var refused *Refused
			if !errors.As(err, &refused) || refused.Dest != tc.addr {
				t.Fatalf("dial = %v, want %s refused by the guard", err, tc.addr)
			}
		})
	}
}
