//go:build linux && netns_integration

package diagnostic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Kernel-backed route benchmarks in a fresh namespace. The harness makes that
// namespace itself, without privileges on the host:
//
//	unshare -Urn env NETDOC_D413_ROUTE_NETNS=1 ./diagnostic.test \
//	    -test.run='^$' -test.bench='^BenchmarkRouteNetns' -test.benchmem
//
// Inside it the process holds CAP_NET_ADMIN over its own namespace only, so the
// devices and routes below cannot reach the host's tables. The guard refuses to
// start anywhere the marker is missing or the namespace is not pristine.
//
// Addresses are documentation ranges (RFC 5737, RFC 3849). Nothing is dialed:
// the benchmarks ask the kernel route questions over netlink.
//
// Topology, all dummy devices:
//
//	d0  192.0.2.20/24, 2001:db8:1::20/64      main default via .1 and ::1
//	d1  198.51.100.20/24, 2001:db8:2::20/64   table 100 default via .1 and ::1
//	rules: from 198.51.100.20 and from 2001:db8:2::20/128 lookup 100
//	d2  the tier's extra specific routes, /24 IPv4 and /64 IPv6, in main
//
// A destination looked up with a bound source lands in table 100 on d1. The
// same destination looked up unbound lands in main on d0.

const routeNetnsEnv = "NETDOC_D413_ROUTE_NETNS"

// routeNetnsFresh records that this process saw a pristine namespace before it
// changed anything. Benchmarks run more than once per process, and each run
// rebuilds the fixture, so later calls trust this record rather than look again
// at a namespace the first call already built.
var routeNetnsFresh bool

// requireFreshRouteNetns skips unless the marker is set, and fails unless this
// process has seen a pristine namespace: loopback alone and down, with no IPv4
// route at all.
func requireFreshRouteNetns(b *testing.B) {
	b.Helper()
	if os.Getenv(routeNetnsEnv) != "1" {
		b.Skipf("%s=1 is set only inside a fresh namespace (unshare -Urn)", routeNetnsEnv)
	}
	if routeNetnsFresh {
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		b.Fatal(err)
	}
	if len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		names := make([]string, 0, len(ifaces))
		for _, ifi := range ifaces {
			names = append(names, ifi.Name)
		}
		b.Fatalf("namespace is not fresh (interfaces %v): refusing to change its routes", names)
	}
	raw, err := os.ReadFile(procIPv4Routes)
	if err != nil {
		b.Fatal(err)
	}
	// The header line is allowed; any route line is not.
	if bytes.Count(raw, []byte("\n")) > 1 {
		b.Fatal("namespace already has IPv4 routes: refusing to change them")
	}
	routeNetnsFresh = true
}

// routeBenchIP runs one iproute2 command from argv, with an optional batch on
// stdin. Nothing reaches a shell.
func routeBenchIP(b *testing.B, stdin string, args ...string) {
	b.Helper()
	cmd := exec.Command("ip", args...) // #nosec G204 -- fixed binary; the arguments are constants or numbers this file formats
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		b.Fatalf("ip %v: %v\n%s", args, err, out)
	}
}

// routeBenchIPQuiet is routeBenchIP for teardown: a device that is not there
// has nothing to remove, so its failure is not an error.
func routeBenchIPQuiet(args ...string) {
	_ = exec.Command("ip", args...).Run() // #nosec G204 -- fixed binary and constant arguments
}

// prepareRouteNetns rebuilds the fixture with extra specific routes on each
// family. Deleting d0, d1 and d2 removes their addresses and routes; the two
// policy rules are removed by name first. So every call starts from one state.
func prepareRouteNetns(b *testing.B, extra int) {
	b.Helper()
	for _, dev := range []string{"d0.100", "br0", "v0", "d2", "d1", "d0"} {
		routeBenchIPQuiet("link", "del", dev)
	}
	routeBenchIPQuiet("rule", "del", "from", "198.51.100.20", "lookup", "100")
	routeBenchIPQuiet("-6", "rule", "del", "from", "2001:db8:2::20/128", "lookup", "100")

	// Links and their IPv4 state come first: the IPv6 batch needs d0 and d1 up.
	var v4 strings.Builder
	v4.WriteString("link add d0 type dummy\nlink set d0 up\n")
	v4.WriteString("link add d1 type dummy\nlink set d1 up\n")
	v4.WriteString("link add d2 type dummy\nlink set d2 up\n")
	v4.WriteString("addr add 192.0.2.20/24 dev d0\naddr add 198.51.100.20/24 dev d1\n")
	v4.WriteString("route add default via 192.0.2.1 dev d0\n")
	v4.WriteString("route add default via 198.51.100.1 dev d1 table 100\n")
	v4.WriteString("rule add from 198.51.100.20 lookup 100\n")
	for i := range extra {
		fmt.Fprintf(&v4, "route add 10.%d.%d.0/24 dev d2\n", i>>8, i&0xff)
	}
	routeBenchIP(b, v4.String(), "-4", "-batch", "-")

	var v6 strings.Builder
	v6.WriteString("addr add 2001:db8:1::20/64 dev d0 nodad\n")
	v6.WriteString("addr add 2001:db8:2::20/64 dev d1 nodad\n")
	v6.WriteString("route add default via 2001:db8:1::1 dev d0\n")
	v6.WriteString("route add default via 2001:db8:2::1 dev d1 table 100\n")
	v6.WriteString("rule add from 2001:db8:2::20/128 lookup 100\n")
	for i := range extra {
		fmt.Fprintf(&v6, "route add 2001:db8:1000:%x::/64 dev d2\n", i)
	}
	routeBenchIP(b, v6.String(), "-6", "-batch", "-")
}

// routePathCase is one question a benchmark asks, with the answer the fixture
// makes the kernel give. The benchmark checks it once before any timing: a
// bound lookup the kernel refused would silently take the unbound fallback, and
// that is a different measurement.
type routePathCase struct {
	name  string
	dst   net.IP
	src   net.IP // nil for an unbound lookup
	iface string
	table string
}

var routeNetnsCases = []routePathCase{
	{"v4-bound", net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.20"), "d1", "table 100"},
	{"v4-unbound", net.ParseIP("203.0.113.7"), nil, "d0", ""},
	{"v6-bound", net.ParseIP("2001:db8:ffff::7"), net.ParseIP("2001:db8:2::20"), "d1", "table 100"},
	{"v6-unbound", net.ParseIP("2001:db8:ffff::7"), nil, "d0", ""},
}

// checkRoutePath fails unless the decision names the interface and table the
// fixture promises, and, for a bound question, the source it was asked with.
func checkRoutePath(b *testing.B, c routePathCase, got RouteDecision, ok bool) {
	b.Helper()
	if !ok || got.Unreachable || got.Iface != c.iface || got.Table != c.table {
		b.Fatalf("%s: decision %+v (ok %v), want iface %s table %q", c.name, got, ok, c.iface, c.table)
	}
	if c.src != nil && !got.Source.Equal(c.src) {
		b.Fatalf("%s: source %v, want the bound %v", c.name, got.Source, c.src)
	}
}

// BenchmarkRouteNetnsLookup is one uncached lookup, which is one RTM_GETROUTE
// exchange plus, on first use of each interface, its link reads. Each tier is
// the number of extra specific routes in the main table.
func BenchmarkRouteNetnsLookup(b *testing.B) {
	for _, tier := range routeTiers {
		b.Run(tier.name, func(b *testing.B) {
			requireFreshRouteNetns(b)
			prepareRouteNetns(b, tier.routes)
			for _, c := range routeNetnsCases {
				b.Run(c.name, func(b *testing.B) {
					got, ok := lookupRouteDecision(c.dst, c.src)
					checkRoutePath(b, c, got, ok)
					b.ReportAllocs()
					for b.Loop() {
						lookupRouteDecision(c.dst, c.src)
					}
				})
			}
		})
	}
}

// BenchmarkRouteNetnsPass is one pass's route work: a fresh per-pass lookup
// set, eight bound IPv4 and eight bound IPv6 destinations, then both family
// default inventories. The real pass asks the public endpoints instead; this
// asks documentation addresses, which the kernel answers the same way.
func BenchmarkRouteNetnsPass(b *testing.B) {
	for _, tier := range routeTiers {
		b.Run(tier.name, func(b *testing.B) {
			requireFreshRouteNetns(b)
			prepareRouteNetns(b, tier.routes)
			v4src, v6src := net.ParseIP("198.51.100.20"), net.ParseIP("2001:db8:2::20")
			type question struct {
				dst, src net.IP
			}
			var questions []question
			for i := 1; i <= 8; i++ {
				questions = append(questions,
					question{net.IPv4(203, 0, 113, byte(i)), v4src},
					question{net.ParseIP(fmt.Sprintf("2001:db8:ffff::%x", i)), v6src})
			}
			// The first pass answer is checked before any timing.
			routeFor, _ := newPassRouteLookups()
			got, ok := routeFor(questions[0].dst, questions[0].src)
			checkRoutePath(b, routeNetnsCases[0], got, ok)
			got, ok = routeFor(questions[1].dst, questions[1].src)
			checkRoutePath(b, routeNetnsCases[2], got, ok)
			b.ReportAllocs()
			for b.Loop() {
				routeFor, _ = newPassRouteLookups()
				for _, q := range questions {
					routeFor(q.dst, q.src)
				}
				defaultRoutesFor(counterfactualIPv4)
				defaultRoutesFor(counterfactualIPv6)
			}
		})
	}
}

// BenchmarkRouteNetnsDefaults is the two default-route inventories a pass reads,
// timed apart. The IPv6 result also reports whether the dump stayed inside the
// reply budget, because past it the inventory comes back empty and no error is
// raised. dump-bytes is the whole IPv6 route dump the kernel returns, across
// every table, and the budget is 65536 bytes.
func BenchmarkRouteNetnsDefaults(b *testing.B) {
	for _, tier := range routeTiers {
		b.Run(tier.name, func(b *testing.B) {
			requireFreshRouteNetns(b)
			prepareRouteNetns(b, tier.routes)
			b.Run("ipv4", func(b *testing.B) {
				if len(defaultRoutesFor(counterfactualIPv4)) == 0 {
					b.Fatal("the IPv4 inventory is empty: /proc/net/route does not show the fixture")
				}
				b.ReportAllocs()
				for b.Loop() {
					defaultRoutesFor(counterfactualIPv4)
				}
			})
			b.Run("ipv6", func(b *testing.B) {
				raw, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET6)
				if err != nil {
					b.Fatal(err)
				}
				inventory := 0.0
				if len(defaultRoutesFor(counterfactualIPv6)) > 0 {
					inventory = 1
				}
				b.ReportAllocs()
				for b.Loop() {
					defaultRoutesFor(counterfactualIPv6)
				}
				// After the loop: b.Loop resets the timer and its metrics on entry.
				b.ReportMetric(float64(len(raw)), "dump-bytes")
				b.ReportMetric(inventory, "inventory-ok")
			})
		})
	}
}

// prepareRouteNetnsExtraLinks adds veth, bridge, and vlan devices inside the
// benchmark namespace so RTM_GETLINK measurements cover multi-attribute kinds.
func prepareRouteNetnsExtraLinks(b *testing.B) map[string]int {
	b.Helper()
	for _, dev := range []string{"d0.100", "br0", "v0"} {
		routeBenchIPQuiet("link", "del", dev)
	}
	var batch strings.Builder
	batch.WriteString("link add v0 type veth peer name v1\nlink set v0 up\nlink set v1 up\n")
	batch.WriteString("link add br0 type bridge\nlink set br0 up\n")
	batch.WriteString("link add link d0 name d0.100 type vlan id 100\nlink set d0.100 up\n")
	routeBenchIP(b, batch.String(), "-batch", "-")
	b.Cleanup(func() {
		for _, dev := range []string{"d0.100", "br0", "v0"} {
			routeBenchIPQuiet("link", "del", dev)
		}
	})

	indices := make(map[string]int, 6)
	for _, name := range []string{"lo", "d0", "d1", "v0", "br0", "d0.100"} {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			b.Fatalf("interface %s: %v", name, err)
		}
		indices[name] = ifi.Index
	}
	return indices
}

// BenchmarkRouteNetnsGetRoute isolates non-dump RTM_GETROUTE lookups using a
// pre-warmed linkCache so RTM_GETLINK and net.InterfaceByName are excluded.
func BenchmarkRouteNetnsGetRoute(b *testing.B) {
	requireFreshRouteNetns(b)
	prepareRouteNetns(b, 100)
	indices := prepareRouteNetnsExtraLinks(b)

	links := newLinkCache()
	for _, idx := range []int{indices["d0"], indices["d1"]} {
		if name, mtu, _ := links.get(idx); name == "" || mtu <= 0 {
			b.Fatalf("pre-warm link %d failed: %q mtu=%d", idx, name, mtu)
		}
	}

	cases := []struct {
		name  string
		dst   netip.Addr
		src   netip.Addr
		oif   int
		iface string
		table string
	}{
		{"v4-unbound", netip.MustParseAddr("203.0.113.7"), netip.Addr{}, 0, "d0", ""},
		{"v4-bound", netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.20"), 0, "d1", "table 100"},
		{"v6-unbound", netip.MustParseAddr("2001:db8:ffff::7"), netip.Addr{}, 0, "d0", ""},
		{"v6-bound", netip.MustParseAddr("2001:db8:ffff::7"), netip.MustParseAddr("2001:db8:2::20"), 0, "d1", "table 100"},
		{"v6-linklocal-scoped", netip.MustParseAddr("fe80::1"), netip.Addr{}, indices["d0"], "d0", ""},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			got, ok := routeLookup(c.dst, c.src, c.oif, links)
			if !ok || got.Unreachable || got.Iface != c.iface || got.Table != c.table {
				b.Fatalf("%s: got %+v (ok=%v), want iface=%s table=%q", c.name, got, ok, c.iface, c.table)
			}
			b.ReportAllocs()
			for b.Loop() {
				if d, ok := routeLookup(c.dst, c.src, c.oif, links); !ok || d.Iface != c.iface {
					b.Fatalf("%s: unexpected decision %+v (ok=%v)", c.name, d, ok)
				}
			}
		})
	}
}

// BenchmarkRouteNetnsGetLink isolates non-dump RTM_GETLINK exchanges through
// linkFacts across several Linux device kinds.
func BenchmarkRouteNetnsGetLink(b *testing.B) {
	requireFreshRouteNetns(b)
	prepareRouteNetns(b, 10)
	indices := prepareRouteNetnsExtraLinks(b)

	for _, c := range []struct {
		name string
		kind string
	}{
		{"lo", ""},
		{"d0", "dummy"},
		{"v0", "veth"},
		{"br0", "bridge"},
		{"d0.100", "vlan"},
	} {
		idx := indices[c.name]
		b.Run(c.name, func(b *testing.B) {
			if name, mtu, facts := linkFacts(idx); name != c.name || mtu <= 0 || facts.Kind != c.kind {
				b.Fatalf("linkFacts(%d) = (%q, %d, %q), want (%q, >0, %q)", idx, name, mtu, facts.Kind, c.name, c.kind)
			}
			b.ReportAllocs()
			for b.Loop() {
				if name, mtu, facts := linkFacts(idx); name != c.name || mtu <= 0 || facts.Kind != c.kind {
					b.Fatalf("linkFacts(%d) = (%q, %d, %q)", idx, name, mtu, facts.Kind)
				}
			}
		})
	}
}

// BenchmarkRouteNetnsWatch measures repeated WatchSession passes inside the
// isolated namespace with real local TCP dials and real Linux netlink lookups.
func BenchmarkRouteNetnsWatch(b *testing.B) {
	requireFreshRouteNetns(b)
	prepareRouteNetns(b, 100)
	routeBenchIP(b, "", "link", "set", "lo", "up")

	ln, err := net.Listen("tcp4", "192.0.2.20:0")
	if err != nil {
		b.Fatalf("listen on d0: %v", err)
	}
	b.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	target, err := ParseTarget(fmt.Sprintf("192.0.2.20:%s", portStr))
	if err != nil {
		b.Fatalf("ParseTarget: %v", err)
	}

	buildProbes := func() []Probe {
		o := opsFromSources(nil)
		o.lookupIP = func(context.Context, string) ([]net.IP, []string, error) {
			return []net.IP{net.ParseIP("192.0.2.20")}, []string{"127.0.0.1:53"}, nil
		}
		o.lookupPublicIP = func(context.Context, string, string) ([]net.IP, []string, error) {
			return nil, nil, errors.New("offline netns")
		}
		o.ssid = func(context.Context, string) string { return "" }
		o.proxyFromEnv = func(*http.Request) (*url.URL, error) { return nil, nil }
		o.portalCheck = nil
		o = probeOps(target, o)
		sel := ProbeSelection{
			NoReferenceEgress: true,
			Check:             map[ProbeID]struct{}{ProbeTargetTCP: {}},
		}
		return sel.Apply(o.timedProbes(target, "", false))
	}
	verify := func(tb testing.TB, res map[ProbeID]ProbeResult) {
		tb.Helper()
		for _, id := range []ProbeID{ProbeIface, ProbeTargetTCP} {
			if r, ok := res[id]; !ok || r.Status != StatusPass || len(r.Routes) == 0 {
				tb.Fatalf("probe %s = %+v (ok=%v), want Pass with route decisions", id, r, ok)
			}
		}
	}

	for _, mode := range []string{"incremental", "fresh"} {
		b.Run(mode, func(b *testing.B) {
			now := time.Unix(1_700_000_000, 0)
			sess := NewWatchSession(func() time.Time { return now })
			sess.unbiased = nil
			p0 := sess.Begin(buildProbes(), 5*time.Second)
			r0 := RunAll(context.Background(), p0.Probes(), 5*time.Second)
			verify(b, r0)
			if !p0.Publish(r0) {
				b.Fatal("initial pass did not publish")
			}
			b.ReportAllocs()
			for b.Loop() {
				now = now.Add(5 * time.Second)
				if mode == "fresh" {
					sess.Force()
				}
				p := sess.Begin(buildProbes(), 5*time.Second)
				r := RunAll(context.Background(), p.Probes(), 5*time.Second)
				verify(b, r)
				if !p.Publish(r) {
					b.Fatal("pass did not publish")
				}
			}
		})
	}
}

// BenchmarkRouteNetnsConcurrent measures concurrent diagnostic passes exercising
// route lookups, scoped lookups, link resolution, and IPv6 dumps in parallel.
func BenchmarkRouteNetnsConcurrent(b *testing.B) {
	requireFreshRouteNetns(b)
	prepareRouteNetns(b, 100)
	v4src, v6src := net.ParseIP("198.51.100.20"), net.ParseIP("2001:db8:2::20")
	dstV4, dstV6, dstLL := net.ParseIP("203.0.113.7"), net.ParseIP("2001:db8:ffff::7"), net.ParseIP("fe80::1")

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			routeFor, routeForZone := newPassRouteLookups()
			if d, ok := routeFor(dstV4, nil); !ok || d.Iface != "d0" || d.Table != "" {
				b.Errorf("v4-unbound: %+v ok=%v", d, ok)
				return
			}
			if d, ok := routeFor(dstV4, v4src); !ok || d.Iface != "d1" || d.Table != "table 100" {
				b.Errorf("v4-bound: %+v ok=%v", d, ok)
				return
			}
			if d, ok := routeFor(dstV6, nil); !ok || d.Iface != "d0" || d.Table != "" {
				b.Errorf("v6-unbound: %+v ok=%v", d, ok)
				return
			}
			if d, ok := routeFor(dstV6, v6src); !ok || d.Iface != "d1" || d.Table != "table 100" {
				b.Errorf("v6-bound: %+v ok=%v", d, ok)
				return
			}
			if d, ok := routeForZone(dstLL, nil, "d0"); !ok || d.Iface != "d0" {
				b.Errorf("v6-linklocal: %+v ok=%v", d, ok)
				return
			}
			if defs := defaultRoutesFor(counterfactualIPv6); len(defs) != 1 || defs[0].iface != "d0" {
				b.Errorf("ipv6 defaults: %+v", defs)
				return
			}
		}
	})
}
