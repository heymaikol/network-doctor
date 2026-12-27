//go:build linux

package diagnostic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// The tests below build kernel replies byte by byte, so the parser is checked
// against the wire format rather than against whatever this developer's own
// machine happens to route today.

func u16(v uint16) []byte {
	b := make([]byte, 2)
	binary.NativeEndian.PutUint16(b, v)
	return b
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

// rtMsg lays out an rtmsg header the way the kernel does.
func rtMsg(family, dstLen, table, rtType uint8, attrs ...[]byte) netlinkMessage {
	data := make([]byte, rtMsgLen)
	data[0], data[1], data[4], data[7] = family, dstLen, table, rtType
	for _, a := range attrs {
		data = append(data, a...)
	}
	return netlinkMessage{Type: unix.RTM_NEWROUTE, Data: data}
}

func TestParseRouteReplyReadsTheKernelsDecision(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	msg := rtMsg(unix.AF_INET, 16, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()),
		rtAttr(unix.RTA_PREFSRC, net.ParseIP("192.168.1.20").To4()),
		rtAttr(unix.RTA_PRIORITY, u32(100)),
		rtAttr(unix.RTA_TABLE, u32(unix.RT_TABLE_MAIN)),
	)
	got, ok := parseRouteReply([]netlinkMessage{msg}, dst, nil)
	if !ok {
		t.Fatal("a well formed reply was not parsed")
	}
	// The kernel echoes the length the request asked about rather than the
	// entry it matched, so no prefix is claimed on this platform.
	if got.Prefix.IsValid() {
		t.Errorf("prefix = %q, want none: a route lookup reply does not carry the matched entry", got.Prefix)
	}
	if got.Gateway.String() != "192.168.1.1" || got.Source.String() != "192.168.1.20" {
		t.Errorf("gateway/source = %v/%v, want 192.168.1.1/192.168.1.20", got.Gateway, got.Source)
	}
	if !got.MetricKnown || got.Metric != 100 {
		t.Errorf("metric = %d (known %t), want 100", got.Metric, got.MetricKnown)
	}
	if got.Table != "" {
		t.Errorf("table = %q, want the main table reported as unremarkable", got.Table)
	}
	if got.Unreachable {
		t.Error("a unicast route was reported as unreachable")
	}
}

// A metric of 0 is a real metric on Linux, and an absent RTA_PRIORITY is not
// the same thing.
func TestParseRouteReplyKeepsAZeroMetricApartFromNone(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	with, _ := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_PRIORITY, u32(0)))}, dst, nil)
	if !with.MetricKnown || with.Metric != 0 {
		t.Errorf("an explicit metric of 0 = %d (known %t), want a recorded zero", with.Metric, with.MetricKnown)
	}
	without, _ := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST)}, dst, nil)
	if without.MetricKnown {
		t.Error("an absent metric was reported as known")
	}
}

// The kernel's own way of saying there is no route. RTN_THROW is not one of
// them: it abandons a table and sends the lookup on to the next rule, so a
// later table may still route the destination and calling it "no route" would
// answer a question the kernel had not finished asking.
func TestParseRouteReplyReportsUnreachableRouteTypes(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	thrown, ok := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_THROW)}, dst, nil)
	if ok && thrown.Unreachable {
		t.Error("a throw route was reported as no route, but it only ends one table's lookup")
	}
	for _, rtType := range []uint8{unix.RTN_UNREACHABLE, unix.RTN_BLACKHOLE, unix.RTN_PROHIBIT} {
		got, ok := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, rtType)}, dst, nil)
		if !ok || !got.Unreachable {
			t.Errorf("rtm_type %d = %+v/%v, want an unreachable decision", rtType, got, ok)
		}
		if got.Iface != "" || got.Prefix.IsValid() {
			t.Errorf("rtm_type %d invented path fields: %+v", rtType, got)
		}
	}
}

// A next hop the kernel expressed in the other address family is still a next
// hop. Reading only RTA_GATEWAY would leave the decision looking gatewayless,
// and a gatewayless decision is reported as on-link, which would be netdoc
// saying there is no router in the way while the kernel was naming one.
func TestParseRouteReplyReadsAViaNextHop(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	via := append(append([]byte{}, u16(unix.AF_INET6)...), net.ParseIP("fe80::1").To16()...)
	got, ok := parseRouteReply([]netlinkMessage{
		rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_VIA, via)),
	}, dst, nil)
	if !ok || got.Gateway == nil || got.Gateway.String() != "fe80::1" {
		t.Fatalf("gateway = %v (ok %v), want the via next hop", got.Gateway, ok)
	}
	got.Iface = "eth0"
	if reason := routeReason(got, RouteDecision{}); reason == RouteReasonOnLink {
		t.Errorf("reason = %q for a destination the kernel gave a router for", reason)
	}
	// A malformed or unfamiliar rtvia is no next hop rather than a guess.
	for _, bad := range [][]byte{{}, u16(unix.AF_INET6), append(u16(unix.AF_INET), 1, 2, 3), u16(0xff)} {
		if ip := netlinkVia(bad); ip != nil {
			t.Errorf("netlinkVia(%v) = %v, want none", bad, ip)
		}
	}
}

// A policy-routing table keeps its number, because the number is the point.
func TestRouteTableNameKeepsPolicyTableNumbers(t *testing.T) {
	cases := map[uint32]struct {
		name  string
		known bool
	}{
		// The main table is a table the kernel named, spelled as the
		// unremarkable case; RT_TABLE_UNSPEC is the kernel naming none, and
		// the two must not come out the same.
		unix.RT_TABLE_MAIN:    {"", true},
		unix.RT_TABLE_UNSPEC:  {"", false},
		unix.RT_TABLE_LOCAL:   {"local", true},
		unix.RT_TABLE_DEFAULT: {"default", true},
		51820:                 {"table 51820", true},
	}
	for id, want := range cases {
		got, known := routeTableName(id)
		if got != want.name || known != want.known {
			t.Errorf("routeTableName(%d) = %q/%v, want %q/%v", id, got, known, want.name, want.known)
		}
	}
	// rtm_table saturates at a byte, so the attribute has to win.
	dst := netip.MustParseAddr("198.51.100.7")
	got, _ := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, 0, 253, unix.RTN_UNICAST, rtAttr(unix.RTA_TABLE, u32(51820)))}, dst, nil)
	if got.Table != "table 51820" {
		t.Errorf("table = %q, want the attribute to win over the saturated byte", got.Table)
	}
}

// A reply that is not a route, and a truncated one, are both "no answer"
// rather than a decision assembled out of zeroes.
func TestParseRouteReplyRefusesWhatIsNotADecision(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	if _, ok := parseRouteReply(nil, dst, nil); ok {
		t.Error("an empty reply produced a decision")
	}
	if _, ok := parseRouteReply([]netlinkMessage{{Type: unix.RTM_NEWLINK, Data: make([]byte, rtMsgLen)}}, dst, nil); ok {
		t.Error("a link message was parsed as a route")
	}
	if _, ok := parseRouteReply([]netlinkMessage{{Type: unix.RTM_NEWROUTE, Data: []byte{1, 2}}}, dst, nil); ok {
		t.Error("a truncated route message produced a decision")
	}
}

// rtm_dst_len is the length the request asked about, not the entry the kernel
// matched: every answer to a host lookup comes back at the full address
// length whatever the table holds. Reading it as the matched prefix would
// report every destination as a host route, so no length in the reply may
// produce one.
func TestParseRouteReplyNeverReadsTheEchoedPrefixLength(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	for _, dstLen := range []uint8{0, 16, 32, 99} {
		got, ok := parseRouteReply([]netlinkMessage{rtMsg(unix.AF_INET, dstLen, unix.RT_TABLE_MAIN, unix.RTN_UNICAST)}, dst, nil)
		if !ok {
			t.Fatalf("dst_len %d: the reply was rejected outright", dstLen)
		}
		if got.Prefix.IsValid() {
			t.Errorf("dst_len %d produced prefix %q, want none", dstLen, got.Prefix)
		}
		if routeReason(got, RouteDecision{}) == RouteReasonHostRoute {
			t.Errorf("dst_len %d was read as a host route", dstLen)
		}
	}
}

// Destinations that leave by one interface read that interface once per pass,
// not once per destination. The probe budget allows maxAttempts destinations,
// so that many routes through one egress is the realistic worst case.
func TestParseRouteReplyAcquiresASharedInterfaceOnce(t *testing.T) {
	var acquired []int
	saved := linkAcquire
	linkAcquire = func(index int) (string, int, ifaceFacts) {
		acquired = append(acquired, index)
		return "eth0", 1500, ifaceFacts{Name: "eth0", NoLinkLayer: true}
	}
	t.Cleanup(func() { linkAcquire = saved })
	links := newLinkCache()
	for i := range maxAttempts {
		dst := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		msg := rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(7)))
		got, ok := parseRouteReply([]netlinkMessage{msg}, dst, links)
		if !ok || got.Iface != "eth0" {
			t.Fatalf("destination %d = %+v/%v, want a route through eth0", i, got, ok)
		}
	}
	if len(acquired) != 1 {
		t.Errorf("acquired interface %d times for %d destinations through it (indexes %v), want once", len(acquired), maxAttempts, acquired)
	}
}

// Outside a pass there is no cache, and each decision reads its interface, as
// every lookup did before the pass cache existed.
func TestNilLinkCacheReadsEveryDecision(t *testing.T) {
	var acquired int
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		acquired++
		return "eth0", 1500, ifaceFacts{Name: "eth0"}
	}
	t.Cleanup(func() { linkAcquire = saved })
	for i := range 3 {
		dst := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		msg := rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(7)))
		if _, ok := parseRouteReply([]netlinkMessage{msg}, dst, nil); !ok {
			t.Fatalf("destination %d was not parsed", i)
		}
	}
	if acquired != 3 {
		t.Errorf("acquired interface %d times without a pass cache, want one per decision", acquired)
	}
}

// Different interfaces stay apart: each index is read once, and a decision
// reports the interface its own index named, never another pass's.
func TestLinkCacheKeepsInterfacesApart(t *testing.T) {
	names := map[int]string{7: "eth0", 9: "wg0"}
	reads := map[int]int{}
	saved := linkAcquire
	linkAcquire = func(index int) (string, int, ifaceFacts) {
		reads[index]++
		return names[index], 1500, ifaceFacts{Name: names[index]}
	}
	t.Cleanup(func() { linkAcquire = saved })
	links := newLinkCache()
	dst := netip.MustParseAddr("198.51.100.7")
	for _, index := range []uint32{7, 9, 7, 9, 7} {
		msg := rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(index)))
		got, ok := parseRouteReply([]netlinkMessage{msg}, dst, links)
		if !ok || got.Iface != names[int(index)] {
			t.Fatalf("index %d = %+v/%v, want %q", index, got, ok, names[int(index)])
		}
	}
	if reads[7] != 1 || reads[9] != 1 {
		t.Errorf("reads = %v, want one per interface index", reads)
	}
}

// A read that found nothing is the answer for the pass. The interface stays
// unknown, and asking again would only repeat the miss.
func TestLinkCacheKeepsAFailedReadAsTheAnswer(t *testing.T) {
	var reads int
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		reads++
		return "", 0, ifaceFacts{}
	}
	t.Cleanup(func() { linkAcquire = saved })
	links := newLinkCache()
	dst := netip.MustParseAddr("198.51.100.7")
	for range 3 {
		msg := rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(7)))
		got, ok := parseRouteReply([]netlinkMessage{msg}, dst, links)
		if !ok || got.Iface != "" || got.MTU != 0 || got.Tunnel != TunnelUnknown {
			t.Fatalf("failed read = %+v/%v, want an unknown interface", got, ok)
		}
	}
	if reads != 1 {
		t.Errorf("read the failed interface %d times, want once per pass", reads)
	}
}

// The cache changes when an interface is read, never what a decision says.
func TestLinkCacheDecisionsMatchUncachedReads(t *testing.T) {
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		return "wg0", 1420, ifaceFacts{Name: "wg0", Kind: "wireguard", PointToPoint: true}
	}
	t.Cleanup(func() { linkAcquire = saved })
	dst := netip.MustParseAddr("198.51.100.7")
	msg := rtMsg(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()), rtAttr(unix.RTA_OIF, u32(5)))
	plain, _ := parseRouteReply([]netlinkMessage{msg}, dst, nil)
	cached, _ := parseRouteReply([]netlinkMessage{msg}, dst, newLinkCache())
	if !reflect.DeepEqual(plain, cached) {
		t.Errorf("cached decision = %+v, want the uncached %+v", cached, plain)
	}
	if cached.Iface != "wg0" || cached.MTU != 1420 {
		t.Errorf("decision = %+v, want wg0 at MTU 1420", cached)
	}
}

// Askers for an interface already being read wait for that read, which happens
// once. synctest.Wait returns only once every asker is blocked in the cache.
func TestLinkCacheReadsOneInterfaceOnceWhileInFlight(t *testing.T) {
	saved := linkAcquire
	defer func() { linkAcquire = saved }()
	synctest.Test(t, func(t *testing.T) {
		var reads atomic.Int32
		release := make(chan struct{})
		linkAcquire = func(int) (string, int, ifaceFacts) {
			reads.Add(1)
			<-release
			return "eth0", 1500, ifaceFacts{Name: "eth0"}
		}
		links := newLinkCache()
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if name, _, _ := links.get(7); name != "eth0" {
					t.Errorf("waiter read %q, want eth0", name)
				}
			})
		}
		synctest.Wait()
		if n := reads.Load(); n != 1 {
			t.Errorf("%d reads in flight, want 1", n)
		}
		close(release)
		wg.Wait()
	})
}

// Reads of different interfaces overlap: each waits inside the read until the
// other has entered too. A cache holding one lock across a read cannot allow it.
func TestLinkCacheReadsDifferentInterfacesConcurrently(t *testing.T) {
	saved := linkAcquire
	t.Cleanup(func() { linkAcquire = saved })
	// Buffered for both workers, so a read that runs late never blocks on
	// announcing itself.
	entered, release := make(chan int, 2), make(chan struct{})
	linkAcquire = func(index int) (string, int, ifaceFacts) {
		entered <- index
		<-release
		return "eth0", 1500, ifaceFacts{Name: "eth0"}
	}
	links := newLinkCache()
	var wg sync.WaitGroup
	// Deferred, so every return path, including the failed Fatal, closes release
	// and joins both workers before Cleanup restores linkAcquire. Defers run in
	// reverse order: close(release) first, then the Wait.
	defer wg.Wait()
	defer close(release)
	for _, index := range []int{7, 9} {
		wg.Go(func() { links.get(index) })
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("interface reads were serialized: the second never entered while the first was in flight")
		}
	}
}

// Each pass builds its own lookups, so the interface cache is fresh on every
// Watch Mode pass, and one pass's reads never serve the next.
func TestEachPassGetsItsOwnLinkCache(t *testing.T) {
	saved := linkAcquire
	var reads int
	linkAcquire = func(index int) (string, int, ifaceFacts) {
		reads++
		return saved(index)
	}
	t.Cleanup(func() { linkAcquire = saved })
	loopback := func(routeFor func(dst, source net.IP) (RouteDecision, bool)) {
		for i := 1; i <= 4; i++ {
			if _, ok := routeFor(net.IPv4(127, 0, 0, byte(i)), nil); !ok {
				t.Skip("the kernel did not answer loopback route lookups in this environment")
			}
		}
	}
	first, _ := newPassRouteLookups()
	loopback(first)
	if reads != 1 {
		t.Errorf("first pass read loopback %d times for four destinations, want once", reads)
	}
	second, _ := newPassRouteLookups()
	loopback(second)
	if reads != 2 {
		t.Errorf("second pass read loopback %d times in total, want a fresh read (2)", reads)
	}
}

// BuildProbesFromSources asks for one lookup pair per pass and installs it, so
// each pass's probes answer from the pair that pass was built with. A count
// alone would pass even if the pair were built and never reached the cache.
func TestBuildProbesFromSourcesBuildsOnePassLookupPair(t *testing.T) {
	saved := defaultOps.passRoutes
	var built int
	defaultOps.passRoutes = func() (
		func(dst, source net.IP) (RouteDecision, bool),
		func(dst, source net.IP, zone string) (RouteDecision, bool),
	) {
		built++
		name := fmt.Sprintf("pass-%d", built)
		return func(net.IP, net.IP) (RouteDecision, bool) {
				return RouteDecision{Iface: name}, true
			}, func(net.IP, net.IP, string) (RouteDecision, bool) {
				return RouteDecision{}, false
			}
	}
	t.Cleanup(func() { defaultOps.passRoutes = saved })
	for pass := 1; pass <= 2; pass++ {
		var got string
		for _, p := range BuildProbesFromSources(nil, nil, "", false) {
			if p.ID == ProbeIface {
				if r := p.Run(context.Background(), map[ProbeID]ProbeResult{}); len(r.Routes) != 0 {
					got = r.Routes[0].Iface
				}
			}
		}
		if want := fmt.Sprintf("pass-%d", pass); got != want {
			t.Errorf("pass %d reported route via %q, want %q from its own lookup pair", pass, got, want)
		}
	}
	if built != 2 {
		t.Errorf("built %d lookup pairs for two passes, want one each", built)
	}
}

// One pass asking about sixteen loopback destinations, all leaving by lo. The
// real kernel answers every lookup, so the gap between the two rows is the
// interface reads a pass no longer repeats. Numbers are for loopback only.
func BenchmarkRouteLookupsOneEgress(b *testing.B) {
	dsts := make([]net.IP, maxAttempts)
	for i := range dsts {
		dsts[i] = net.IPv4(127, 0, 0, byte(i+1))
	}
	b.Run("uncached", func(b *testing.B) {
		for b.Loop() {
			for _, dst := range dsts {
				lookupRouteDecision(dst, nil)
			}
		}
	})
	b.Run("per-pass", func(b *testing.B) {
		for b.Loop() {
			routeFor, _ := newPassRouteLookups()
			for _, dst := range dsts {
				routeFor(dst, nil)
			}
		}
	})
}

// The real kernel, on this machine, for a destination that is certainly not a
// host route: it must not come back claiming to be one.
func TestLookupRouteDecisionClaimsNoMatchedPrefix(t *testing.T) {
	got, ok := lookupRouteDecision(net.ParseIP("127.0.0.1"), nil)
	if !ok {
		t.Skip("the kernel did not answer a route lookup in this environment")
	}
	if got.Prefix.IsValid() {
		t.Errorf("prefix = %q, want none on a platform that does not report the matched entry", got.Prefix)
	}
}

func TestNetlinkAttrsWalksTheAttributeStream(t *testing.T) {
	var b []byte
	b = append(b, rtAttr(unix.RTA_OIF, u32(3))...)
	b = append(b, rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4())...)
	b = append(b, rtAttr(iflaIfName, []byte("wg0\x00"))...)
	attrs := netlinkAttrs(b)
	if len(attrs) != 3 {
		t.Fatalf("walked %d attributes, want 3", len(attrs))
	}
	if attrs[0].Type != unix.RTA_OIF || binary.NativeEndian.Uint32(attrs[0].Value) != 3 {
		t.Errorf("first attribute = %+v, want the output interface index", attrs[0])
	}
	if got := nullTerminated(attrs[2].Value); got != "wg0" {
		t.Errorf("interface name = %q, want wg0", got)
	}
	// A length field that runs past the buffer stops the walk instead of
	// reading beyond it.
	truncated := append([]byte(nil), b...)
	binary.NativeEndian.PutUint16(truncated[0:2], uint16(len(truncated)+8)) // #nosec G115 -- a fixed test buffer
	if got := netlinkAttrs(truncated); len(got) != 0 {
		t.Errorf("a length past the end yielded %d attributes, want none", len(got))
	}
	if got := netlinkAttrs([]byte{1}); len(got) != 0 {
		t.Errorf("a stub buffer yielded %d attributes, want none", len(got))
	}
}

// The nested-attribute type bits are masked off, which is what lets the link
// kind be read out of IFLA_LINKINFO.
func TestNetlinkAttrsStripsTheNestedFlag(t *testing.T) {
	b := rtAttr(iflaLinkInfo|0x8000, rtAttr(iflaInfoKind, []byte("wireguard\x00")))
	attrs := netlinkAttrs(b)
	if len(attrs) != 1 || attrs[0].Type != iflaLinkInfo {
		t.Fatalf("attributes = %+v, want one IFLA_LINKINFO", attrs)
	}
	nested := netlinkAttrs(attrs[0].Value)
	if len(nested) != 1 || nullTerminated(nested[0].Value) != "wireguard" {
		t.Errorf("nested attributes = %+v, want the wireguard kind", nested)
	}
}

func TestNetlinkMessagesReportsTheKernelsError(t *testing.T) {
	errMsg := make([]byte, nlMsgHdrLen+4)
	binary.NativeEndian.PutUint32(errMsg[0:4], uint32(len(errMsg))) // #nosec G115 -- a fixed test buffer
	binary.NativeEndian.PutUint16(errMsg[4:6], unix.NLMSG_ERROR)
	code := -int32(unix.ENETUNREACH)
	binary.NativeEndian.PutUint32(errMsg[nlMsgHdrLen:], uint32(code)) // #nosec G115 -- a negated errno, the kernel's own encoding
	if _, err := netlinkMessages(errMsg); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("netlinkMessages error = %v, want ENETUNREACH", err)
	}
	// An acknowledgement of zero is success, not an error.
	binary.NativeEndian.PutUint32(errMsg[nlMsgHdrLen:], 0)
	if msgs, err := netlinkMessages(errMsg); err != nil || len(msgs) != 0 {
		t.Errorf("netlinkMessages(ack) = %+v/%v, want no messages and no error", msgs, err)
	}
}

// The errors that mean "there is no route" are told apart from the ones that
// mean the lookup itself failed, which must never be recorded as no route.
func TestUnreachableNetlinkErrorNamesOnlyRoutingFailures(t *testing.T) {
	for _, err := range []error{unix.ENETUNREACH, unix.EHOSTUNREACH, unix.ENETDOWN} {
		if !unreachableNetlinkError(err) {
			t.Errorf("%v is not treated as an absent route", err)
		}
	}
	for _, err := range []error{unix.EACCES, unix.EPERM, unix.EINVAL, unix.ENOBUFS, nil} {
		if unreachableNetlinkError(err) {
			t.Errorf("%v was treated as an absent route", err)
		}
	}
}

// The real kernel, asked about the loopback address. It needs no privileges,
// no network, and no particular routing table: every Linux machine routes
// 127.0.0.1 to loopback, and a machine that does not is broken in a way this
// test is entitled to notice.
func TestLookupRouteDecisionAnswersForLoopback(t *testing.T) {
	got, ok := lookupRouteDecision(net.ParseIP("127.0.0.1"), nil)
	if !ok {
		t.Skip("the kernel did not answer a route lookup in this environment")
	}
	if got.Unreachable {
		t.Fatalf("loopback reported unreachable: %+v", got)
	}
	if got.Iface == "" {
		t.Errorf("decision = %+v, want a selected interface", got)
	}
	if got.Tunnel != TunnelDirect {
		t.Errorf("loopback tunnel state = %q, want %q", got.Tunnel, TunnelDirect)
	}
}

// The lookup has to ask about the flow netdoc's own probes make. Under --iface
// every dial leaves from a chosen local address, and a policy rule selecting
// on source address resolves differently for a packet that carries one, so the
// request carries it too. src_len has to be set beside the attribute or the
// kernel reads it as a zero-length prefix and ignores the constraint.
func TestRouteLookupRequestCarriesTheBoundSource(t *testing.T) {
	dst := netip.MustParseAddr("198.51.100.7")
	plain := routeLookupRequest(dst, netip.Addr{}, 0)
	if plain[2] != 0 {
		t.Errorf("src_len = %d on an unconstrained lookup, want 0", plain[2])
	}
	for _, attr := range netlinkAttrs(plain[rtMsgLen:]) {
		if attr.Type == unix.RTA_SRC {
			t.Error("an unconstrained lookup carried a source address")
		}
	}

	src := netip.MustParseAddr("192.168.1.20")
	bound := routeLookupRequest(dst, src, 0)
	if bound[2] != 32 {
		t.Errorf("src_len = %d, want 32 so the kernel reads the source as one address", bound[2])
	}
	var carried net.IP
	for _, attr := range netlinkAttrs(bound[rtMsgLen:]) {
		if attr.Type == unix.RTA_SRC {
			carried = netlinkIP(attr.Value)
		}
	}
	if carried == nil || carried.String() != "192.168.1.20" {
		t.Errorf("RTA_SRC = %v, want the bound source", carried)
	}

	v6 := netip.MustParseAddr("2001:db8::7")
	if got := routeLookupRequest(v6, netip.MustParseAddr("2001:db8::20"), 0); got[2] != 128 {
		t.Errorf("IPv6 src_len = %d, want 128", got[2])
	}
}

// A scoped link-local lookup is bound to its zone's interface, the way the
// connected socket is: RTA_OIF carries the index, and nothing else changes.
func TestRouteLookupRequestCarriesTheZoneInterface(t *testing.T) {
	dst := netip.MustParseAddr("fe80::1")
	for _, oif := range []uint32{0, 7} {
		var got []uint32
		for _, attr := range netlinkAttrs(routeLookupRequest(dst, netip.Addr{}, int(oif))[rtMsgLen:]) {
			if attr.Type == unix.RTA_OIF && len(attr.Value) == 4 {
				got = append(got, binary.NativeEndian.Uint32(attr.Value))
			}
		}
		if oif == 0 && len(got) != 0 || oif != 0 && (len(got) != 1 || got[0] != oif) {
			t.Errorf("oif %d: RTA_OIF = %v", oif, got)
		}
	}
}

// Against the real kernel, a scoped lookup answers for the zone's interface or
// not at all. Loopback is the one interface every host has; whatever this
// kernel says about fe80::1 through it, it may not name another link. Its
// index is 1 in every network namespace, which covers the numeric zone.
func TestScopedRouteLookupNamesOnlyItsZone(t *testing.T) {
	for _, zone := range []string{"lo", "1"} {
		got, ok := lookupScopedRouteDecision(net.ParseIP("fe80::1"), nil, zone)
		if ok && !got.Unreachable && got.Iface != "lo" {
			t.Errorf("zone %q: route via %q, want lo or no answer", zone, got.Iface)
		}
	}
	if got, ok := lookupScopedRouteDecision(net.ParseIP("fe80::1"), nil, "netdoc-no-such-if"); ok {
		t.Errorf("unknown zone answered %+v, want no route", got)
	}
}

// A source only constrains a lookup in its own family. One in the other family
// is not a constraint the kernel could apply, so it is dropped rather than
// sent as an attribute the reply would be wrong about.
func TestRouteQuerySourceKeepsOnlyAUsableConstraint(t *testing.T) {
	v4, v6 := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")
	if got := routeQuerySource(v4, net.ParseIP("192.168.1.20")); got.String() != "192.168.1.20" {
		t.Errorf("IPv4 source = %v, want it kept", got)
	}
	// A v4-in-v6 encoded address is still an IPv4 source, which is how
	// net.ParseIP hands one back.
	if got := routeQuerySource(v4, net.ParseIP("::ffff:192.168.1.20")); got.String() != "192.168.1.20" {
		t.Errorf("mapped IPv4 source = %v, want it unmapped and kept", got)
	}
	for _, c := range []struct {
		name   string
		dst    netip.Addr
		source net.IP
	}{
		{"no binding at all", v4, nil},
		{"an IPv6 source for an IPv4 lookup", v4, net.ParseIP("2001:db8::20")},
		{"an IPv4 source for an IPv6 lookup", v6, net.ParseIP("192.168.1.20")},
		{"nonsense", v4, net.IP{1, 2, 3}},
	} {
		if got := routeQuerySource(c.dst, c.source); got.IsValid() {
			t.Errorf("%s produced the constraint %v, want none", c.name, got)
		}
	}
}

// The real kernel, asked the constrained question every source-bound run asks.
// Loopback needs no network, no privileges, and no particular table: every
// Linux machine routes 127.0.0.1 to lo from 127.0.0.1.
func TestLookupRouteDecisionAnswersAConstrainedLookup(t *testing.T) {
	loopback := net.ParseIP("127.0.0.1")
	got, ok := lookupRouteDecision(loopback, loopback)
	if !ok {
		t.Skip("the kernel did not answer a route lookup in this environment")
	}
	if got.Unreachable || got.Iface == "" {
		t.Fatalf("constrained loopback decision = %+v, want a selected interface", got)
	}
	// The kernel has no source selection left to report once the question
	// carried one, and the address the flow leaves from is still known.
	if got.Source == nil || !got.Source.Equal(loopback) {
		t.Errorf("source = %v, want the address the lookup was constrained to", got.Source)
	}
	// A source in the other address family is not a constraint this lookup
	// could carry, so it is dropped and the kernel answers the plain question.
	other, ok := lookupRouteDecision(loopback, net.ParseIP("2001:db8::20"))
	if !ok || other.Iface != got.Iface {
		t.Errorf("cross-family source = %+v/%v, want the unconstrained answer for %q", other, ok, got.Iface)
	}
	// A source the kernel will not route from is answered as no route, which
	// is this flow's truthful answer and not a path to invent one for: the
	// addresses a run binds to are its own, so a flow the kernel refuses is a
	// flow the probe would have failed to make.
	refused, ok := lookupRouteDecision(loopback, net.ParseIP("203.0.113.9"))
	if ok && refused.Iface != "" && refused.Iface != got.Iface {
		t.Errorf("a refused source produced the invented path %+v", refused)
	}
}

// The real kernel on the table distinction the shared model now carries. IPv6
// loopback is resolved in the local table on every Linux machine and an
// ordinary destination in main, so this proves both that a table is read and
// that a known main table is not the same value as a known other one.
func TestLookupRouteDecisionReadsTheRoutingTableTheKernelUsed(t *testing.T) {
	local, ok := lookupRouteDecision(net.ParseIP("::1"), nil)
	if !ok || local.Unreachable {
		t.Skip("the kernel did not answer an IPv6 loopback route lookup in this environment")
	}
	if !local.TableKnown {
		t.Fatal("a Linux route decision reported no table knowledge at all")
	}
	if local.Table != "local" {
		t.Errorf("table = %q, want the local table the kernel resolved ::1 in", local.Table)
	}
	main, ok := lookupRouteDecision(net.ParseIP("127.0.0.1"), nil)
	if !ok || main.Unreachable {
		t.Skip("the kernel did not answer an IPv4 loopback route lookup in this environment")
	}
	if !main.TableKnown || main.Table != "" {
		t.Errorf("table = %q (known %t), want a known main table", main.Table, main.TableKnown)
	}
	// Both are tables the kernel consults on its own, so the pair is the same
	// routing domain as far as any conclusion goes. A table a rule selected is
	// not, and this machine has no such rule to offer, so it is stated here.
	if comparePaths(main, local).Table != pathSame {
		t.Error("the kernel's own local and main tables compared as different routing domains")
	}
	policy := main
	policy.Table = "table 51820"
	if comparePaths(main, policy).Table != pathDiffers {
		t.Error("a known main table compared as the same domain as a policy table")
	}
}

func TestMainIPv6DefaultsExcludeOtherTables(t *testing.T) {
	main := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_GATEWAY, net.ParseIP("2001:db8::1").To16()), rtAttr(unix.RTA_PRIORITY, u32(50)))
	foreign := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_TABLE, u32(100)), rtAttr(unix.RTA_OIF, u32(3)), rtAttr(unix.RTA_PRIORITY, u32(1)))
	specific := rtMsg(unix.AF_INET6, 64, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(3)))
	name := func(index int) string {
		if index == 2 {
			return "eth0"
		}
		return "eth1"
	}
	routes := mainIPv6Defaults([]netlinkMessage{foreign, main, specific}, name)
	if len(routes) != 1 || routes[0].iface != "eth0" || routes[0].metric != 50 || !routes[0].gateway.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("main defaults = %+v", routes)
	}
	worst := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_PRIORITY, u32(0xffffffff)))
	if routes := mainIPv6Defaults([]netlinkMessage{worst}, name); len(routes) != 1 || routes[0].metric != 0xffffffff {
		t.Fatalf("highest priority defaults = %+v", routes)
	}
	multipath := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_MULTIPATH, nil))
	if routes := mainIPv6Defaults([]netlinkMessage{main, multipath}, name); routes != nil {
		t.Fatalf("partial inventory = %+v", routes)
	}
}

func nlFrame(msgType, flags uint16, seq uint32, payload []byte) []byte {
	length := nlMsgHdrLen + len(payload)
	out := make([]byte, nlAlign(length))
	binary.NativeEndian.PutUint32(out[0:4], uint32(length)) // #nosec G115 -- fixed test buffer
	binary.NativeEndian.PutUint16(out[4:6], msgType)
	binary.NativeEndian.PutUint16(out[6:8], flags)
	binary.NativeEndian.PutUint32(out[8:12], seq)
	copy(out[nlMsgHdrLen:], payload)
	return out
}

func TestNetlinkMessagesRefusesTruncatedAndMismatchedReplies(t *testing.T) {
	validRoute := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()))
	goodFrame := nlFrame(unix.RTM_NEWROUTE, 0, 7, validRoute.Data)

	// Short header (< nlMsgHdrLen).
	if msgs, err := netlinkMessages([]byte{1, 2, 3}); err == nil || len(msgs) != 0 {
		t.Fatalf("short buffer = %+v, %v; want error", msgs, err)
	}
	// Declared length smaller than nlmsghdr.
	badSmall := make([]byte, nlMsgHdrLen)
	binary.NativeEndian.PutUint32(badSmall[0:4], 8)
	if _, err := netlinkMessages(badSmall); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("length<hdr error = %v, want errNetlinkTruncated", err)
	}
	// Declared length exceeds buffer.
	truncated := append([]byte(nil), goodFrame...)
	binary.NativeEndian.PutUint32(truncated[0:4], uint32(len(truncated)+16)) // #nosec G115 -- fixed test buffer
	if msgs, err := netlinkMessages(truncated); !errors.Is(err, errNetlinkTruncated) || len(msgs) != 0 {
		t.Fatalf("truncated message = %+v, %v; want errNetlinkTruncated", msgs, err)
	}
	// Valid first message followed by truncated second message must fail as a whole.
	partialTail := append(append([]byte(nil), goodFrame...), truncated[:len(goodFrame)-4]...)
	if msgs, err := netlinkMessages(partialTail); !errors.Is(err, errNetlinkTruncated) || len(msgs) != 0 {
		t.Fatalf("valid+truncated = %+v, %v; want errNetlinkTruncated and no messages", msgs, err)
	}
	// Valid message followed by trailing incomplete header bytes.
	trailing := append(append([]byte(nil), goodFrame...), 0x01, 0x02, 0x03)
	if msgs, err := netlinkMessages(trailing); !errors.Is(err, errNetlinkTruncated) || len(msgs) != 0 {
		t.Fatalf("trailing header bytes = %+v, %v; want errNetlinkTruncated", msgs, err)
	}
	// Truncated NLMSG_ERROR payload (< 4 bytes).
	shortErr := nlFrame(unix.NLMSG_ERROR, 0, 7, []byte{1, 2})
	if _, err := netlinkMessages(shortErr); err == nil {
		t.Fatal("truncated NLMSG_ERROR succeeded, want error")
	}
	// Unaligned message whose aligned step exceeds buffer length.
	unalignedMsg := make([]byte, nlMsgHdrLen+1)
	binary.NativeEndian.PutUint32(unalignedMsg[0:4], nlMsgHdrLen+1)
	binary.NativeEndian.PutUint16(unalignedMsg[4:6], unix.RTM_NEWROUTE)
	binary.NativeEndian.PutUint32(unalignedMsg[8:12], 7)
	if _, err := netlinkMessages(unalignedMsg); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("unaligned message error = %v, want errNetlinkTruncated", err)
	}
	// NLMSG_DONE with truncated 1-3 byte payload or non-zero status must fail.
	shortDone := nlFrame(unix.NLMSG_DONE, 0, 7, []byte{1, 2})
	if _, err := netlinkMessages(shortDone); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("short NLMSG_DONE error = %v, want errNetlinkTruncated", err)
	}
	failDone := nlFrame(unix.NLMSG_DONE, 0, 7, u32(1))
	if _, err := netlinkMessages(failDone); err == nil {
		t.Fatal("non-zero NLMSG_DONE was accepted in netlinkMessages")
	}
	// Sequence mismatch rejected.
	if _, err := netlinkMessagesSeq(goodFrame, 8); err == nil {
		t.Fatal("wrong sequence was accepted, want error")
	}
	// Valid route followed by NLMSG_ERROR must fail parseRouteReplyRaw.
	code := -int32(unix.EINVAL)
	errFrame := nlFrame(unix.NLMSG_ERROR, 0, 7, u32(uint32(code))) // #nosec G115 -- kernel negated errno
	combined := append(append([]byte(nil), goodFrame...), errFrame...)
	if _, ok, err := parseRouteReplyRaw(combined, 7, nil); !errors.Is(err, unix.EINVAL) || ok {
		t.Fatalf("route+error = ok:%v err:%v, want EINVAL and !ok", ok, err)
	}
}

func TestValidateDumpChunkCases(t *testing.T) {
	route := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_OIF, u32(2)))
	f1 := nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 1, route.Data)
	f2 := nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 1, route.Data)
	doneOK := nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, u32(0))

	// Two valid route messages in one chunk.
	two := append(append([]byte(nil), f1...), f2...)
	if end, done, err := validateDumpChunk(two, 1); err != nil || done || end != len(two) {
		t.Fatalf("two valid routes = (%d, %v, %v), want (%d, false, nil)", end, done, err, len(two))
	}
	// Route message followed by NLMSG_DONE(0) in the same chunk.
	withDone := append(append([]byte(nil), f1...), doneOK...)
	if end, done, err := validateDumpChunk(withDone, 1); err != nil || !done || end != len(f1) {
		t.Fatalf("route+done = (%d, %v, %v), want (%d, true, nil)", end, done, err, len(f1))
	}
	// Interrupted dump flag on route message or NLMSG_DONE.
	intrRoute := nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, 1, route.Data)
	if _, _, err := validateDumpChunk(intrRoute, 1); err == nil {
		t.Fatal("NLM_F_DUMP_INTR on route was accepted")
	}
	intrDone := nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, 1, u32(0))
	if _, _, err := validateDumpChunk(intrDone, 1); err == nil {
		t.Fatal("NLM_F_DUMP_INTR on NLMSG_DONE was accepted")
	}
	// Non-zero or truncated NLMSG_DONE status.
	doneFail := nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, u32(1))
	if _, _, err := validateDumpChunk(doneFail, 1); err == nil {
		t.Fatal("non-zero NLMSG_DONE was accepted")
	}
	doneShort := nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, []byte{1, 2})
	if _, _, err := validateDumpChunk(doneShort, 1); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("short NLMSG_DONE = %v, want errNetlinkTruncated", err)
	}
	// NLMSG_ERROR mid-dump (both error errno and unexpected ack).
	negENOMEM := -int32(unix.ENOMEM)
	midErr := append(append([]byte(nil), f1...), nlFrame(unix.NLMSG_ERROR, 0, 1, u32(uint32(negENOMEM)))...) // #nosec G115 -- negated errno
	if _, _, err := validateDumpChunk(midErr, 1); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("mid-dump NLMSG_ERROR = %v, want ENOMEM", err)
	}
	midAck := append(append([]byte(nil), f1...), nlFrame(unix.NLMSG_ERROR, 0, 1, u32(0))...)
	if _, _, err := validateDumpChunk(midAck, 1); err == nil {
		t.Fatal("mid-dump NLMSG_ERROR(0) ack was accepted")
	}
	// Wrong sequence number.
	if _, _, err := validateDumpChunk(f1, 2); err == nil {
		t.Fatal("wrong dump sequence was accepted")
	}
	// Truncated body and trailing partial header.
	if _, _, err := validateDumpChunk(f1[:len(f1)-4], 1); err == nil {
		t.Fatal("truncated dump message was accepted")
	}
	if _, _, err := validateDumpChunk(append(append([]byte(nil), f1...), 1, 2, 3), 1); err == nil {
		t.Fatal("trailing dump header bytes were accepted")
	}
	// Unaligned message whose aligned step exceeds remaining bytes.
	unaligned := make([]byte, nlMsgHdrLen+1)
	binary.NativeEndian.PutUint32(unaligned[0:4], nlMsgHdrLen+1)
	binary.NativeEndian.PutUint16(unaligned[4:6], unix.RTM_NEWROUTE)
	binary.NativeEndian.PutUint32(unaligned[8:12], 1)
	if _, _, err := validateDumpChunk(unaligned, 1); err == nil {
		t.Fatal("unaligned truncated dump message was accepted")
	}
	// Empty chunk, unaligned NLMSG_DONE, and trailing bytes after NLMSG_DONE must fail.
	if _, _, err := validateDumpChunk(nil, 1); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("empty chunk = %v, want errNetlinkTruncated", err)
	}
	unalignedDone := make([]byte, nlMsgHdrLen+5)
	binary.NativeEndian.PutUint32(unalignedDone[0:4], nlMsgHdrLen+5)
	binary.NativeEndian.PutUint16(unalignedDone[4:6], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint32(unalignedDone[8:12], 1)
	if _, _, err := validateDumpChunk(unalignedDone, 1); err == nil {
		t.Fatal("unaligned NLMSG_DONE was accepted in validateDumpChunk")
	}
	trailingDone := append(append([]byte(nil), doneOK...), f1...)
	if _, _, err := validateDumpChunk(trailingDone, 1); err == nil {
		t.Fatal("trailing bytes after NLMSG_DONE were accepted in validateDumpChunk")
	}
}

func TestRouteAndLinkParsedFieldsDoNotAliasScratchBuffer(t *testing.T) {
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		return "wg0", 1420, ifaceFacts{Name: "wg0", Kind: "wireguard", PointToPoint: true}
	}
	t.Cleanup(func() { linkAcquire = saved })

	routeMsg := rtMsg(unix.AF_INET, 32, 253, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()),
		rtAttr(unix.RTA_PREFSRC, net.ParseIP("192.168.1.20").To4()),
		rtAttr(unix.RTA_TABLE, u32(51820)),
		rtAttr(unix.RTA_OIF, u32(5)),
	)
	scratch := nlFrame(unix.RTM_NEWROUTE, 0, 1, routeMsg.Data)
	got, ok, err := parseRouteReplyRaw(scratch, 1, newLinkCache())
	if err != nil || !ok {
		t.Fatalf("parseRouteReplyRaw failed: ok=%v err=%v", ok, err)
	}
	// Poison the scratch buffer completely; owned fields must remain intact.
	for i := range scratch {
		scratch[i] = 0xff
	}
	if got.Gateway.String() != "192.168.1.1" || got.Source.String() != "192.168.1.20" ||
		got.Iface != "wg0" || got.Table != "table 51820" || got.TunnelKind != "wireguard" {
		t.Fatalf("parsed route aliased scratch buffer: %+v", got)
	}

	// Same ownership proof for RTA_VIA.
	viaPayload := append(u16(unix.AF_INET6), net.ParseIP("fe80::1").To16()...)
	viaMsg := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_VIA, viaPayload))
	viaScratch := nlFrame(unix.RTM_NEWROUTE, 0, 2, viaMsg.Data)
	gotVia, ok, err := parseRouteReplyRaw(viaScratch, 2, nil)
	if err != nil || !ok {
		t.Fatalf("parseRouteReplyRaw(via) failed: ok=%v err=%v", ok, err)
	}
	for i := range viaScratch {
		viaScratch[i] = 0xaa
	}
	if gotVia.Gateway.String() != "fe80::1" {
		t.Fatalf("parsed RTA_VIA aliased scratch buffer: %v", gotVia.Gateway)
	}

	// Same ownership proof for RTM_NEWLINK name and nested IFLA_INFO_KIND.
	linkBody := make([]byte, ifInfoMsgLen)
	linkBody = append(linkBody, rtAttr(iflaIfName, []byte("wg0\x00"))...)
	linkBody = append(linkBody, rtAttr(iflaMTU, u32(1420))...)
	linkBody = append(linkBody, rtAttr(iflaLinkInfo|0x8000, rtAttr(iflaInfoKind, []byte("wireguard\x00")))...)
	linkScratch := nlFrame(unix.RTM_NEWLINK, 0, 3, linkBody)
	name, mtu, facts, err := parseLinkReplyRaw(linkScratch, 3)
	if err != nil {
		t.Fatalf("parseLinkReplyRaw failed: %v", err)
	}
	for i := range linkScratch {
		linkScratch[i] = 0x55
	}
	if name != "wg0" || mtu != 1420 || facts.Kind != "wireguard" {
		t.Fatalf("parsed link aliased scratch buffer: (%q, %d, %+v)", name, mtu, facts)
	}
}

func rawAttr(length, attrType uint16, value []byte) []byte {
	out := make([]byte, rtAttrHdrLen+len(value))
	binary.NativeEndian.PutUint16(out[0:2], length)
	binary.NativeEndian.PutUint16(out[2:4], attrType)
	copy(out[rtAttrHdrLen:], value)
	return out
}

func TestParseRouteReplyRefusesMalformedAndPartialAttributes(t *testing.T) {
	var linkCalls int
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		linkCalls++
		return "eth0", 1500, ifaceFacts{Name: "eth0"}
	}
	t.Cleanup(func() { linkAcquire = saved })

	goodOIF := rtAttr(unix.RTA_OIF, u32(5))
	goodGW := rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4())

	badAttrCases := []struct {
		name  string
		attrs []byte
	}{
		{"trailing 2 bytes after valid attrs", append(append([]byte(nil), goodOIF...), 0x01, 0x02)},
		{"zero attr length", append(append([]byte(nil), goodOIF...), rawAttr(0, unix.RTA_TABLE, nil)...)},
		{"length smaller than header", append(append([]byte(nil), goodOIF...), rawAttr(3, unix.RTA_TABLE, nil)...)},
		{"length past end of message", append(append([]byte(nil), goodOIF...), rawAttr(20, unix.RTA_GATEWAY, []byte{1, 2, 3, 4})...)},
		{"unpadded unaligned final attr", append(append([]byte(nil), goodOIF...), rawAttr(5, unix.RTA_GATEWAY, []byte{1})...)},
		{"partial alignment padding", append(append([]byte(nil), goodOIF...), rawAttr(5, unix.RTA_GATEWAY, []byte{1, 0})...)},
		{"short RTA_OIF", rtAttr(unix.RTA_OIF, []byte{1, 2})},
		{"oversized RTA_OIF", rtAttr(unix.RTA_OIF, make([]byte, 8))},
		{"short RTA_TABLE", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_TABLE, []byte{1, 2})...)},
		{"short RTA_PRIORITY", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_PRIORITY, []byte{1, 2, 3})...)},
		{"truncated RTA_GATEWAY", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_GATEWAY, []byte{192, 168})...)},
		{"truncated RTA_PREFSRC", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_PREFSRC, []byte{10, 0, 1})...)},
		{"short RTA_VIA header", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_VIA, []byte{1})...)},
		{"truncated IPv4 RTA_VIA", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_VIA, append(u16(unix.AF_INET), 1, 2, 3))...)},
		{"truncated IPv6 RTA_VIA", append(append([]byte(nil), goodOIF...), rtAttr(unix.RTA_VIA, append(u16(unix.AF_INET6), 1, 2, 3, 4))...)},
	}
	for _, tc := range badAttrCases {
		t.Run(tc.name, func(t *testing.T) {
			linkCalls = 0
			msg := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, tc.attrs)
			frame := nlFrame(unix.RTM_NEWROUTE, 0, 1, msg.Data)
			if d, ok, err := parseRouteReplyRaw(frame, 1, newLinkCache()); err == nil || ok {
				t.Fatalf("parseRouteReplyRaw accepted malformed attrs: d=%+v ok=%v err=%v", d, ok, err)
			}
			if linkCalls != 0 {
				t.Errorf("malformed route called linkAcquire %d times, want 0", linkCalls)
			}
			if d, ok := parseRouteReply([]netlinkMessage{msg}, netip.MustParseAddr("198.51.100.7"), newLinkCache()); ok {
				t.Fatalf("parseRouteReply accepted malformed attrs: %+v", d)
			}
		})
	}

	// Even RTN_UNREACHABLE must refuse truncated or malformed known attributes.
	badUnreach := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNREACHABLE, rawAttr(12, unix.RTA_TABLE, []byte{1, 2}))
	if d, ok, err := parseRouteReplyRaw(nlFrame(unix.RTM_NEWROUTE, 0, 1, badUnreach.Data), 1, nil); err == nil || ok {
		t.Fatalf("RTN_UNREACHABLE with truncated attr accepted: d=%+v ok=%v err=%v", d, ok, err)
	}
	badUnreachWidth := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNREACHABLE, rtAttr(unix.RTA_TABLE, []byte{1, 2}))
	if d, ok, err := parseRouteReplyRaw(nlFrame(unix.RTM_NEWROUTE, 0, 1, badUnreachWidth.Data), 1, nil); err == nil || ok {
		t.Fatalf("RTN_UNREACHABLE with 2-byte RTA_TABLE accepted: d=%+v ok=%v err=%v", d, ok, err)
	}

	// A valid first RTM_NEWROUTE followed by a second malformed RTM_NEWROUTE
	// must be refused as a whole without resolving interface facts.
	valid := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, goodOIF, goodGW)
	badSecond := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, rtAttr(unix.RTA_TABLE, []byte{1, 2}))
	linkCalls = 0
	twoRoutes := append(nlFrame(unix.RTM_NEWROUTE, 0, 1, valid.Data), nlFrame(unix.RTM_NEWROUTE, 0, 1, badSecond.Data)...)
	if d, ok, err := parseRouteReplyRaw(twoRoutes, 1, newLinkCache()); !errors.Is(err, errNetlinkTruncated) || ok {
		t.Fatalf("valid+malformed routes = d:%+v ok:%v err:%v, want errNetlinkTruncated", d, ok, err)
	}
	if linkCalls != 0 {
		t.Errorf("valid+malformed routes called linkAcquire %d times, want 0", linkCalls)
	}
	if d, ok := parseRouteReply([]netlinkMessage{valid, badSecond}, netip.MustParseAddr("198.51.100.7"), newLinkCache()); ok {
		t.Fatalf("parseRouteReply accepted valid+malformed routes: %+v", d)
	}
	if linkCalls != 0 {
		t.Errorf("parseRouteReply(valid+malformed) called linkAcquire %d times, want 0", linkCalls)
	}

	// Valid route with NLM_F_MULTI must be rejected unless terminated by NLMSG_DONE.
	multiNoDone := nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 1, valid.Data)
	linkCalls = 0
	if _, ok, err := parseRouteReplyRaw(multiNoDone, 1, newLinkCache()); !errors.Is(err, errNetlinkTruncated) || ok {
		t.Fatalf("unterminated NLM_F_MULTI = ok:%v err:%v, want errNetlinkTruncated", ok, err)
	}
	if linkCalls != 0 {
		t.Errorf("unterminated multipart route called linkAcquire %d times, want 0", linkCalls)
	}
	multiWithAck := append(append([]byte(nil), multiNoDone...), nlFrame(unix.NLMSG_ERROR, 0, 1, u32(0))...)
	if _, ok, err := parseRouteReplyRaw(multiWithAck, 1, nil); !errors.Is(err, errNetlinkTruncated) || ok {
		t.Fatalf("NLM_F_MULTI terminated by NLMSG_ERROR(0) = ok:%v err:%v, want errNetlinkTruncated", ok, err)
	}
	multiWithDone := append(append([]byte(nil), multiNoDone...), nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, u32(0))...)
	if d, ok, err := parseRouteReplyRaw(multiWithDone, 1, nil); err != nil || !ok || d.Iface != "eth0" {
		t.Fatalf("properly terminated NLM_F_MULTI = d:%+v ok:%v err:%v", d, ok, err)
	}

	// NLM_F_DUMP_INTR, trailing bytes after NLMSG_DONE/NLMSG_ERROR(0), and
	// route+error must refuse without querying linkAcquire.
	intrFrame := nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_DUMP_INTR, 1, valid.Data)
	if _, ok, err := parseRouteReplyRaw(intrFrame, 1, nil); err == nil || ok {
		t.Fatalf("NLM_F_DUMP_INTR route accepted: ok=%v err=%v", ok, err)
	}
	trailingAfterDone := append(append([]byte(nil), multiWithDone...), 0x01, 0x02, 0x03, 0x04)
	if _, ok, err := parseRouteReplyRaw(trailingAfterDone, 1, nil); !errors.Is(err, errNetlinkTruncated) || ok {
		t.Fatalf("trailing bytes after NLMSG_DONE = ok:%v err:%v, want errNetlinkTruncated", ok, err)
	}
	ackThenJunk := append(nlFrame(unix.NLMSG_ERROR, 0, 1, u32(0)), 0x01, 0x02, 0x03, 0x04)
	if _, err := netlinkMessagesSeq(ackThenJunk, 1); !errors.Is(err, errNetlinkTruncated) {
		t.Fatalf("trailing bytes after NLMSG_ERROR(0) = %v, want errNetlinkTruncated", err)
	}
	linkCalls = 0
	negEINVAL := -int32(unix.EINVAL)
	routeThenErr := append(nlFrame(unix.RTM_NEWROUTE, 0, 1, valid.Data), nlFrame(unix.NLMSG_ERROR, 0, 1, u32(uint32(negEINVAL)))...) // #nosec G115 -- negated errno
	if _, ok, err := parseRouteReplyRaw(routeThenErr, 1, newLinkCache()); !errors.Is(err, unix.EINVAL) || ok {
		t.Fatalf("route+error = ok:%v err:%v, want EINVAL", ok, err)
	}
	if linkCalls != 0 {
		t.Errorf("route followed by NLMSG_ERROR called linkAcquire %d times, want 0", linkCalls)
	}
}

func TestParseLinkReplyRawRefusesMalformedAndPartialAttributes(t *testing.T) {
	mkLink := func(attrs ...[]byte) []byte {
		body := make([]byte, ifInfoMsgLen)
		for _, a := range attrs {
			body = append(body, a...)
		}
		return nlFrame(unix.RTM_NEWLINK, 0, 1, body)
	}
	goodName := rtAttr(iflaIfName, []byte("wg0\x00"))
	goodMTU := rtAttr(iflaMTU, u32(1420))

	negENODEV := -int32(unix.ENODEV)
	cases := []struct {
		name  string
		frame []byte
	}{
		{"empty reply", nil},
		{"no RTM_NEWLINK", nlFrame(unix.NLMSG_DONE, 0, 1, u32(0))},
		{"truncated ifinfomsg", nlFrame(unix.RTM_NEWLINK, 0, 1, []byte{1, 2, 3, 4})},
		{"missing IFLA_IFNAME", mkLink(goodMTU)},
		{"empty IFLA_IFNAME", mkLink(rtAttr(iflaIfName, nil), goodMTU)},
		{"short IFLA_MTU", mkLink(goodName, rtAttr(iflaMTU, []byte{1, 2}))},
		{"oversized IFLA_MTU", mkLink(goodName, rtAttr(iflaMTU, make([]byte, 8)))},
		{"trailing bytes after attrs", mkLink(goodName, goodMTU, []byte{1, 2})},
		{"bad attr length", mkLink(goodName, rawAttr(2, iflaMTU, nil))},
		{"partial attr padding", mkLink(goodName, rawAttr(5, iflaMTU, []byte{1, 0}))},
		{"truncated nested IFLA_LINKINFO", mkLink(goodName, goodMTU, rtAttr(iflaLinkInfo|0x8000, rawAttr(16, iflaInfoKind, []byte("wg"))))},
		{"trailing bytes inside IFLA_LINKINFO", mkLink(goodName, goodMTU, rtAttr(iflaLinkInfo|0x8000, append(rtAttr(iflaInfoKind, []byte("wireguard\x00")), 0x01, 0x02)))},
		{"unterminated NLM_F_MULTI", nlFrame(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 1, append(make([]byte, ifInfoMsgLen), goodName...))},
		{"valid link then malformed link", append(append(mkLink(goodName, goodMTU), mkLink(goodName, rtAttr(iflaMTU, []byte{1, 2}))...), nlFrame(unix.NLMSG_DONE, 0, 1, u32(0))...)},
		{"valid link then NLMSG_ERROR", append(mkLink(goodName, goodMTU), nlFrame(unix.NLMSG_ERROR, 0, 1, u32(uint32(negENODEV)))...)}, // #nosec G115 -- negated errno
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if name, mtu, facts, err := parseLinkReplyRaw(tc.frame, 1); err == nil {
				t.Fatalf("parseLinkReplyRaw accepted %s: (%q, %d, %+v)", tc.name, name, mtu, facts)
			}
		})
	}
}

func TestParseLinkMessageExtractsClassificationFacts(t *testing.T) {
	mk := func(ifiType uint16, flags uint32, attrs ...[]byte) []byte {
		body := make([]byte, ifInfoMsgLen)
		binary.NativeEndian.PutUint16(body[2:4], ifiType)
		binary.NativeEndian.PutUint32(body[8:12], flags)
		for _, a := range attrs {
			body = append(body, a...)
		}
		return body
	}
	_, _, eth, err := parseLinkMessage(mk(1, unix.IFF_UP,
		rtAttr(iflaIfName, []byte("eth0\x00")),
		rtAttr(iflaMTU, u32(1500)),
		rtAttr(iflaAddress, []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}),
	))
	if err != nil || eth != (ifaceFacts{Name: "eth0"}) {
		t.Fatalf("ethernet facts = %+v, err=%v", eth, err)
	}
	_, _, lo, err := parseLinkMessage(mk(772, unix.IFF_UP|unix.IFF_LOOPBACK,
		rtAttr(iflaIfName, []byte("lo\x00")),
		rtAttr(iflaAddress, []byte{0, 0, 0, 0, 0, 0}),
	))
	if err != nil || lo != (ifaceFacts{Name: "lo", Loopback: true, NoLinkLayer: true}) {
		t.Fatalf("loopback facts = %+v, err=%v", lo, err)
	}
	_, _, tun, err := parseLinkMessage(mk(arphrdGREIPv4, unix.IFF_UP|unix.IFF_POINTOPOINT,
		rtAttr(iflaIfName, []byte("gre0\x00")),
		rtAttr(iflaAddress, []byte{192, 0, 2, 1}),
		rtAttr(iflaLinkInfo|0x8000, rtAttr(iflaInfoKind, []byte("gre\x00"))),
	))
	if err != nil || tun != (ifaceFacts{Name: "gre0", Kind: "gre", PointToPoint: true, NoLinkLayer: true}) {
		t.Fatalf("gre tunnel facts = %+v, err=%v", tun, err)
	}

	// IPv6 GRE tunnel with a 16-byte endpoint address must also report NoLinkLayer.
	ip6Addr := make([]byte, 16)
	ip6Addr[0], ip6Addr[15] = 0x20, 0x01
	_, _, gre6, err := parseLinkMessage(mk(arphrdGREIPv6, unix.IFF_UP|unix.IFF_POINTOPOINT,
		rtAttr(iflaIfName, append([]byte("ip6gre0"), 0)),
		rtAttr(iflaMTU, u32(1420)),
		rtAttr(iflaAddress, ip6Addr),
		rtAttr(iflaLinkInfo, rtAttr(iflaInfoKind, append([]byte("ip6gre"), 0))),
	))
	if err != nil || !gre6.PointToPoint || gre6.Loopback || !gre6.NoLinkLayer || gre6.Kind != "ip6gre" {
		t.Fatalf("ip6gre tunnel facts = %+v, err=%v", gre6, err)
	}

	// Layer-3 tunnel with absent IFLA_ADDRESS (e.g. WireGuard).
	_, _, wg, err := parseLinkMessage(mk(unix.ARPHRD_NONE, unix.IFF_UP|unix.IFF_POINTOPOINT,
		rtAttr(iflaIfName, append([]byte("wg0"), 0)),
		rtAttr(iflaMTU, u32(1420)),
		rtAttr(iflaLinkInfo, rtAttr(iflaInfoKind, append([]byte("wireguard"), 0))),
	))
	if err != nil || !wg.PointToPoint || wg.Loopback || !wg.NoLinkLayer || wg.Kind != "wireguard" {
		t.Fatalf("wireguard facts = %+v, err=%v", wg, err)
	}

	// Empty IFLA_ADDRESS attribute must report NoLinkLayer.
	_, _, emptyAddr, err := parseLinkMessage(mk(1, unix.IFF_UP,
		rtAttr(iflaIfName, append([]byte("dummy0"), 0)),
		rtAttr(iflaMTU, u32(1500)),
		rtAttr(iflaAddress, nil),
	))
	if err != nil || emptyAddr.PointToPoint || emptyAddr.Loopback || !emptyAddr.NoLinkLayer {
		t.Fatalf("empty IFLA_ADDRESS facts = %+v, err=%v", emptyAddr, err)
	}
}

func TestMainIPv6DefaultsRefusesMalformedAttributes(t *testing.T) {
	var lookups int
	name := func(index int) string {
		lookups++
		return fmt.Sprintf("eth%d", index)
	}
	validMain := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_PRIORITY, u32(100)))

	// Foreign table route must not even call interfaceName(oif).
	foreign := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_OIF, u32(9)), rtAttr(unix.RTA_TABLE, u32(100)))
	lookups = 0
	if defs := mainIPv6Defaults([]netlinkMessage{foreign}, name); len(defs) != 0 || lookups != 0 {
		t.Fatalf("foreign table = %+v lookups=%d, want empty and 0 lookups", defs, lookups)
	}

	badMessages := []struct {
		name string
		msg  netlinkMessage
	}{
		{"truncated rtmsg", netlinkMessage{Type: unix.RTM_NEWROUTE, Data: []byte{1, 2}}},
		{"truncated RTA_TABLE hiding foreign table", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_OIF, u32(2)), rawAttr(12, unix.RTA_TABLE, []byte{100, 0}))},
		{"short RTA_TABLE", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_TABLE, []byte{1, 2}))},
		{"short RTA_OIF", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_OIF, []byte{2}))},
		{"short RTA_PRIORITY", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_PRIORITY, []byte{1, 2}))},
		{"truncated RTA_GATEWAY", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			rtAttr(unix.RTA_OIF, u32(2)), rtAttr(unix.RTA_GATEWAY, []byte{0x20, 0x01}))},
		{"trailing bytes in attrs", rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
			append(rtAttr(unix.RTA_OIF, u32(2)), 0xaa, 0xbb))},
	}
	for _, tc := range badMessages {
		t.Run(tc.name, func(t *testing.T) {
			if defs := mainIPv6Defaults([]netlinkMessage{validMain, tc.msg}, name); defs != nil {
				t.Fatalf("mainIPv6Defaults accepted %s: %+v", tc.name, defs)
			}
		})
	}
}

func FuzzParseNetlinkReply(f *testing.F) {
	saved := linkAcquire
	linkAcquire = func(int) (string, int, ifaceFacts) {
		return "fuzz0", 1500, ifaceFacts{Name: "fuzz0"}
	}
	defer func() { linkAcquire = saved }()

	routeBody := rtMsg(unix.AF_INET, 32, 253, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("192.168.1.1").To4()),
		rtAttr(unix.RTA_PREFSRC, net.ParseIP("192.168.1.20").To4()),
		rtAttr(unix.RTA_PRIORITY, u32(100)),
		rtAttr(unix.RTA_TABLE, u32(51820)),
		rtAttr(unix.RTA_OIF, u32(5)),
	).Data
	v6RouteBody := rtMsg(unix.AF_INET6, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_GATEWAY, net.ParseIP("2001:db8::1").To16()),
		rtAttr(unix.RTA_PRIORITY, u32(50)),
		rtAttr(unix.RTA_OIF, u32(2)),
	).Data
	viaBody := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNICAST,
		rtAttr(unix.RTA_VIA, append(u16(unix.AF_INET6), net.ParseIP("fe80::1").To16()...)),
	).Data
	unreachBody := rtMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, unix.RTN_UNREACHABLE).Data
	linkBody := make([]byte, ifInfoMsgLen)
	linkBody = append(linkBody, rtAttr(iflaIfName, []byte("wg0\x00"))...)
	linkBody = append(linkBody, rtAttr(iflaMTU, u32(1420))...)
	linkBody = append(linkBody, rtAttr(iflaLinkInfo|0x8000, rtAttr(iflaInfoKind, []byte("wireguard\x00")))...)

	routeFrame := nlFrame(unix.RTM_NEWROUTE, 0, 1, routeBody)
	v6DumpFrame := append(nlFrame(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, 1, v6RouteBody), nlFrame(unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, u32(0))...)
	linkFrame := nlFrame(unix.RTM_NEWLINK, 0, 1, linkBody)
	negENETUNREACH := -int32(unix.ENETUNREACH)
	errFrame := nlFrame(unix.NLMSG_ERROR, 0, 1, u32(uint32(negENETUNREACH))) // #nosec G115 -- negated errno

	f.Add(routeFrame, uint32(1))
	f.Add(v6DumpFrame, uint32(1))
	f.Add(nlFrame(unix.RTM_NEWROUTE, 0, 1, viaBody), uint32(1))
	f.Add(nlFrame(unix.RTM_NEWROUTE, 0, 1, unreachBody), uint32(1))
	f.Add(linkFrame, uint32(1))
	f.Add(errFrame, uint32(1))
	f.Add(routeFrame[:len(routeFrame)-3], uint32(1))
	f.Add(linkFrame[:len(linkFrame)-2], uint32(1))
	f.Add([]byte{}, uint32(0))

	f.Fuzz(func(t *testing.T, data []byte, seq uint32) {
		msgs, msgErr := netlinkMessagesSeq(data, seq)

		routeBuf := append([]byte(nil), data...)
		dec, ok, routeErr := parseRouteReplyRaw(routeBuf, seq, nil)
		if msgErr != nil && routeErr == nil {
			t.Fatalf("netlinkMessagesSeq failed (%v) but parseRouteReplyRaw succeeded (ok=%v)", msgErr, ok)
		}
		if routeErr == nil && ok {
			wantGW, wantSrc := dec.Gateway.String(), dec.Source.String()
			for i := range routeBuf {
				routeBuf[i] = 0xff
			}
			if dec.Gateway.String() != wantGW || dec.Source.String() != wantSrc {
				t.Fatalf("route decision aliased input buffer: gw=%q/%q src=%q/%q", dec.Gateway, wantGW, dec.Source, wantSrc)
			}
		}

		linkBuf := append([]byte(nil), data...)
		name, mtu, facts, linkErr := parseLinkReplyRaw(linkBuf, seq)
		if msgErr != nil && linkErr == nil {
			t.Fatalf("netlinkMessagesSeq failed (%v) but parseLinkReplyRaw succeeded (%q, %d, %+v)", msgErr, name, mtu, facts)
		}
		if linkErr == nil {
			wantName, wantKind := string([]byte(name)), string([]byte(facts.Kind))
			for i := range linkBuf {
				linkBuf[i] = 0xaa
			}
			if name != wantName || facts.Kind != wantKind {
				t.Fatalf("link facts aliased input buffer")
			}
		}

		if validEnd, _, chunkErr := validateDumpChunk(data, seq); chunkErr == nil {
			if validEnd < 0 || validEnd > len(data) {
				t.Fatalf("validateDumpChunk validEnd=%d out of bounds for len=%d", validEnd, len(data))
			}
			if _, err := netlinkMessagesSeq(data[:validEnd], seq); err != nil {
				t.Fatalf("validateDumpChunk succeeded (validEnd=%d) but netlinkMessagesSeq failed: %v", validEnd, err)
			}
		}

		if msgErr == nil {
			_ = mainIPv6Defaults(msgs, func(int) string { return "eth0" })
		}
	})
}
