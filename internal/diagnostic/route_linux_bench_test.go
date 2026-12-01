//go:build linux

package diagnostic

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// Parse-only route benchmarks. Every reply is built in memory from the kernel's
// wire format, so these measure the CPU and allocations of the netlink parser
// alone: no socket is opened and no routing table is read. The kernel-backed
// arms are in route_linux_netns_bench_test.go, and the host loopback arm is
// BenchmarkRouteLookupsOneEgress in route_linux_test.go.

// routeTiers are the three table sizes every route benchmark is run at, in
// IPv6 routes per dump. A dump carries every table, so the stress tier is well
// past what a small host holds.
var routeTiers = []struct {
	name   string
	routes int
}{
	{"small", 10},
	{"representative", 100},
	{"stress", 1000},
}

// nlEncode frames one message the way the kernel does: a length that counts the
// header and the body, then padding to the netlink alignment.
func nlEncode(msg netlinkMessage) []byte {
	length := nlMsgHdrLen + len(msg.Data)
	out := make([]byte, nlAlign(length))
	binary.NativeEndian.PutUint32(out[0:4], uint32(length)) // #nosec G115 -- a fixed test buffer
	binary.NativeEndian.PutUint16(out[4:6], msg.Type)
	copy(out[nlMsgHdrLen:], msg.Data)
	return out
}

// mockedIPv6Dump is the byte stream readRouteDump would receive for n IPv6
// routes in the main table. The first route is the default, the only one the
// parser resolves an interface for. The rest are /64 specifics, which it
// discards on destination length before it reads any attribute.
func mockedIPv6Dump(n int) []byte {
	var raw []byte
	raw = append(raw, nlEncode(rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_OIF, u32(2)),
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("2001:db8:1::1").To16()),
		rtAttr(unix.RTA_PRIORITY, u32(100)),
	))...)
	for i := 1; i < n; i++ {
		dst := net.ParseIP("2001:db8::").To16()
		dst[4], dst[5] = byte(i>>8), byte(i) // #nosec G115 -- the low bytes of i, by design
		raw = append(raw, nlEncode(rtMsg(unix.AF_INET6, 64, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_DST, dst),
			rtAttr(unix.RTA_OIF, u32(3)),
			rtAttr(unix.RTA_PRIORITY, u32(100)),
		))...)
	}
	return raw
}

// The fixture has the shape the benchmark assumes: every message frames, and
// exactly the default route survives the parse.
func TestMockedIPv6DumpParsesToTheDefaultOnly(t *testing.T) {
	msgs, err := netlinkMessages(mockedIPv6Dump(100))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 100 {
		t.Fatalf("framed %d messages, want 100", len(msgs))
	}
	routes := mainIPv6Defaults(msgs, func(int) string { return "eth0" })
	if len(routes) != 1 || routes[0].iface != "eth0" {
		t.Fatalf("defaults = %+v, want the one default route through eth0", routes)
	}
}

// BenchmarkRouteMockedDumpParse is the cost of framing and filtering one IPv6
// dump of each tier. It opens no socket.
func BenchmarkRouteMockedDumpParse(b *testing.B) {
	name := func(int) string { return "eth0" }
	for _, tier := range routeTiers {
		raw := mockedIPv6Dump(tier.routes)
		b.Run(tier.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				msgs, err := netlinkMessages(raw)
				if err != nil {
					b.Fatal(err)
				}
				if routes := mainIPv6Defaults(msgs, name); len(routes) != 1 {
					b.Fatalf("got %d defaults, want 1", len(routes))
				}
			}
		})
	}
}

// BenchmarkRouteMockedLookupParse is one lookup's reply, parsed with its
// interface already read by the pass. Route count does not enter it, so it has
// no tiers.
func BenchmarkRouteMockedLookupParse(b *testing.B) {
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) { return "eth0", 1500, ifaceFacts{Name: "eth0"} }
	b.Cleanup(func() { linkAcquire = saved })
	dst := netip.MustParseAddr("198.51.100.7")
	reply := []netlinkMessage{rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()),
		rtAttr(unix.RTA_PREFSRC, net.ParseIP("192.168.1.20").To4()),
		rtAttr(unix.RTA_PRIORITY, u32(100)),
		rtAttr(unix.RTA_OIF, u32(7)),
	)}
	links := newLinkCache()
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := parseRouteReply(reply, dst, links); !ok {
			b.Fatal("a well formed reply did not parse")
		}
	}
}
