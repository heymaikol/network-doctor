//go:build linux && netns_integration

package diagnostic

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	routeNetnsTestEnv     = "NETDOC_ROUTE_NETNS_TEST"
	routeNetnsIsolatedEnv = "NETDOC_ROUTE_NETNS_ISOLATED"
	routeNetnsOKLine      = "ROUTE NETNS INTEGRATION OK"
)

func TestRouteNetlinkInNamespace(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		skipOrRequireNetns(t, "ip(8) is needed to build the test namespace")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRouteNetlinkHelper$", "-test.v", "-test.timeout=90s") //nolint:gosec // G204: re-runs this test binary with a fixed helper name.
	cmd.Env = append(os.Environ(), routeNetnsTestEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		skipOrRequireNetns(t, fmt.Sprintf("unprivileged user namespaces are not available: %v", err))
	}
	if err != nil {
		t.Fatalf("namespace helper failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), routeNetnsOKLine) {
		t.Fatalf("namespace helper did not complete:\n%s", out)
	}
}

func TestRouteNetlinkHelper(t *testing.T) {
	if os.Getenv(routeNetnsTestEnv) == "" {
		t.Skip("runs inside its own user and network namespace")
	}

	// Disable IPv6 DAD inside this isolated namespace when /proc/sys is writable
	// so automatic link-local setup completes immediately. If /proc/sys is mounted
	// read-only, waitForIPv6DAD below waits for tentative addresses to clear
	// before taking exact-count dump comparisons.
	for _, sysctl := range []string{
		"/proc/sys/net/ipv6/conf/default/accept_dad",
		"/proc/sys/net/ipv6/conf/all/accept_dad",
	} {
		if err := os.WriteFile(sysctl, []byte("0\n"), 0o600); err != nil &&
			!errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
			t.Fatalf("disable IPv6 DAD (%s): %v", sysctl, err)
		}
	}

	// Build a multi-link, dual-stack, policy-routed topology inside this namespace.
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "d0", "type", "dummy"},
		{"link", "set", "d0", "up"},
		{"link", "add", "d1", "type", "dummy"},
		{"link", "set", "d1", "up"},
		{"link", "add", "d2", "type", "dummy"},
		{"link", "set", "d2", "up"},
		{"link", "add", "v0", "type", "veth", "peer", "name", "v1"},
		{"link", "set", "v0", "up"},
		{"link", "set", "v1", "up"},
		{"link", "add", "br0", "type", "bridge"},
		{"link", "set", "br0", "up"},
		{"link", "add", "link", "d0", "name", "d0.100", "type", "vlan", "id", "100"},
		{"link", "set", "d0.100", "up"},
		{"addr", "add", "192.0.2.20/24", "dev", "d0"},
		{"addr", "add", "198.51.100.20/24", "dev", "d1"},
		{"route", "add", "default", "via", "192.0.2.1", "dev", "d0", "metric", "100"},
		{"route", "add", "default", "via", "198.51.100.1", "dev", "d1", "table", "100", "metric", "50"},
		{"route", "add", "unreachable", "203.0.113.100/32"},
		{"rule", "add", "from", "198.51.100.20", "lookup", "100"},
		{"-6", "addr", "add", "2001:db8:1::20/64", "dev", "d0", "nodad"},
		{"-6", "addr", "add", "2001:db8:2::20/64", "dev", "d1", "nodad"},
		{"-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "d0", "metric", "100"},
		{"-6", "route", "add", "default", "via", "2001:db8:2::1", "dev", "d1", "table", "100", "metric", "50"},
		{"-6", "route", "add", "unreachable", "2001:db8:dead::1/128"},
		{"-6", "rule", "add", "from", "2001:db8:2::20/128", "lookup", "100"},
	} {
		llIP(t, args...)
	}

	// 1. Verify unbound & source-bound IPv4/IPv6 decisions and policy tables.
	routeFor, routeForZone := newPassRouteLookups()
	v4Unbound, ok := routeFor(net.ParseIP("203.0.113.7"), nil)
	if !ok || v4Unbound.Iface != "d0" || v4Unbound.Table != "" || !v4Unbound.TableKnown ||
		!v4Unbound.Gateway.Equal(net.ParseIP("192.0.2.1")) || !v4Unbound.Source.Equal(net.ParseIP("192.0.2.20")) {
		t.Fatalf("v4 unbound = %+v ok=%v", v4Unbound, ok)
	}
	v4Bound, ok := routeFor(net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.20"))
	if !ok || v4Bound.Iface != "d1" || v4Bound.Table != "table 100" || !v4Bound.TableKnown ||
		!v4Bound.Gateway.Equal(net.ParseIP("198.51.100.1")) || !v4Bound.Source.Equal(net.ParseIP("198.51.100.20")) {
		t.Fatalf("v4 bound = %+v ok=%v", v4Bound, ok)
	}
	v6Unbound, ok := routeFor(net.ParseIP("2001:db8:ffff::7"), nil)
	if !ok || v6Unbound.Iface != "d0" || v6Unbound.Table != "" || !v6Unbound.Gateway.Equal(net.ParseIP("2001:db8:1::1")) ||
		!v6Unbound.MetricKnown || v6Unbound.Metric != 100 {
		t.Fatalf("v6 unbound = %+v ok=%v", v6Unbound, ok)
	}
	v6Bound, ok := routeFor(net.ParseIP("2001:db8:ffff::7"), net.ParseIP("2001:db8:2::20"))
	if !ok || v6Bound.Iface != "d1" || v6Bound.Table != "table 100" ||
		!v6Bound.Gateway.Equal(net.ParseIP("2001:db8:2::1")) || !v6Bound.Source.Equal(net.ParseIP("2001:db8:2::20")) {
		t.Fatalf("v6 bound = %+v ok=%v", v6Bound, ok)
	}

	// 2. Verify IPv4 and IPv6 unreachable routes report Unreachable.
	for _, ip := range []string{"203.0.113.100", "2001:db8:dead::1"} {
		d, ok := routeFor(net.ParseIP(ip), nil)
		if !ok || !d.Unreachable {
			t.Fatalf("unreachable route %s = %+v ok=%v, want Unreachable", ip, d, ok)
		}
	}

	// 3. Verify link-local scoped routing strictly matches the requested zone.
	for _, zone := range []string{"d0", "v0"} {
		d, ok := routeForZone(net.ParseIP("fe80::1"), nil, zone)
		if !ok || d.Unreachable || d.Iface != zone {
			t.Fatalf("scoped fe80::1%%%s = %+v ok=%v, want iface=%s", zone, d, ok, zone)
		}
	}

	// 4. Verify RTM_GETLINK device kind and MTU discovery across link types.
	for _, want := range []struct {
		name string
		kind string
	}{
		{"d0", "dummy"},
		{"v0", "veth"},
		{"br0", "bridge"},
		{"d0.100", "vlan"},
	} {
		ifi, err := net.InterfaceByName(want.name)
		if err != nil {
			t.Fatalf("InterfaceByName(%s): %v", want.name, err)
		}
		name, mtu, facts := linkFacts(ifi.Index)
		if name != want.name || mtu <= 0 || facts.Kind != want.kind {
			t.Fatalf("linkFacts(%s) = (%q, %d, %q), want (%q, >0, %q)", want.name, name, mtu, facts.Kind, want.name, want.kind)
		}
	}

	// 5. Verify concurrent lookups inside the namespace (both shared pass cache and fresh passes).
	sharedRF, sharedRFZ := newPassRouteLookups()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 20 {
				rf, rfz := sharedRF, sharedRFZ
				if i%2 == 1 {
					rf, rfz = newPassRouteLookups()
				}
				if d, ok := rf(net.ParseIP("203.0.113.7"), nil); !ok || d.Iface != "d0" {
					t.Errorf("concurrent v4 unbound = %+v ok=%v", d, ok)
					return
				}
				if d, ok := rf(net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.20")); !ok || d.Iface != "d1" || d.Table != "table 100" {
					t.Errorf("concurrent v4 bound = %+v ok=%v", d, ok)
					return
				}
				if d, ok := rfz(net.ParseIP("fe80::1"), nil, "d0"); !ok || d.Iface != "d0" {
					t.Errorf("concurrent scoped = %+v ok=%v", d, ok)
					return
				}
				if defs := defaultRoutesFor(counterfactualIPv6); len(defs) != 1 || defs[0].iface != "d0" {
					t.Errorf("concurrent ipv6 defaults = %+v", defs)
					return
				}
			}
		})
	}
	wg.Wait()

	// Ensure any tentative IPv6 link-local addresses have completed DAD before
	// comparing exact route dump counts (handles read-only /proc/sys containers).
	waitForIPv6DAD(t)

	// Exact-count dump chunk-retry check inside the static namespace (zero host churn).
	dumpBody := make([]byte, rtMsgLen)
	dumpBody[0] = unix.AF_INET6
	baseDump, err := netlinkExchangeFlags(unix.RTM_GETROUTE, dumpBody, unix.NLM_F_DUMP)
	if err != nil || len(baseDump) == 0 {
		t.Fatalf("namespace IPv6 dump = len:%d err:%v", len(baseDump), err)
	}
	retriedDump, err := netlinkExchangeDump(unix.RTM_GETROUTE, dumpBody, unix.NLM_F_DUMP, 64, netlinkReplyMax)
	if err != nil || len(retriedDump) != len(baseDump) {
		t.Fatalf("namespace retried dump = len:%d err:%v, want len:%d", len(retriedDump), err, len(baseDump))
	}

	// 6. Verify near-budget multipart IPv6 dump (450 routes) succeeds, and
	// over-budget dump (1000 routes) returns nil rather than partial inventory.
	var batch450 strings.Builder
	for i := range 450 {
		fmt.Fprintf(&batch450, "route add 2001:db8:2000:%x::/64 dev d2\n", i)
	}
	cmd450 := exec.Command("ip", "-6", "-batch", "-") //nolint:gosec // G204: fixed ip(8) batch in isolated netns.
	cmd450.Stdin = strings.NewReader(batch450.String())
	if out, err := cmd450.CombinedOutput(); err != nil {
		t.Fatalf("ip -6 batch 450: %v\n%s", err, out)
	}
	defs450 := defaultRoutesFor(counterfactualIPv6)
	if len(defs450) != 1 || defs450[0].iface != "d0" || defs450[0].metric != 100 {
		t.Fatalf("450-route dump defaults = %+v, want d0 metric 100", defs450)
	}

	var batchOver strings.Builder
	for i := 450; i < 1000; i++ {
		fmt.Fprintf(&batchOver, "route add 2001:db8:2000:%x::/64 dev d2\n", i)
	}
	cmdOver := exec.Command("ip", "-6", "-batch", "-") //nolint:gosec // G204: fixed ip(8) batch in isolated netns.
	cmdOver.Stdin = strings.NewReader(batchOver.String())
	if out, err := cmdOver.CombinedOutput(); err != nil {
		t.Fatalf("ip -6 batch 1000: %v\n%s", err, out)
	}
	if defsOver := defaultRoutesFor(counterfactualIPv6); defsOver != nil {
		t.Fatalf("over-budget 1000-route dump returned %+v, want nil (refused)", defsOver)
	}

	// 7. Verify route change invalidation: replacing main default immediately changes next pass.
	llIP(t, "route", "replace", "default", "via", "198.51.100.1", "dev", "d1", "metric", "20")
	nextPass, _ := newPassRouteLookups()
	afterChange, ok := nextPass(net.ParseIP("203.0.113.7"), nil)
	if !ok || afterChange.Iface != "d1" || !afterChange.Gateway.Equal(net.ParseIP("198.51.100.1")) {
		t.Fatalf("after route change = %+v ok=%v, want d1 via 198.51.100.1", afterChange, ok)
	}

	// 8. Verify namespace isolation: a fresh child netns sees its own route table only.
	child := exec.Command(os.Args[0], "-test.run=^TestRouteNetlinkIsolatedChildHelper$", "-test.v") //nolint:gosec // G204: fixed test helper in child netns.
	child.Env = append(os.Environ(), routeNetnsIsolatedEnv+"=1")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated child netns failed: %v\n%s", err, out)
	}

	fmt.Println(routeNetnsOKLine)
}

func TestRouteNetlinkIsolatedChildHelper(t *testing.T) {
	if os.Getenv(routeNetnsIsolatedEnv) == "" {
		t.Skip("runs inside child network namespace")
	}
	llIP(t, "link", "add", "ns2dev", "type", "dummy")
	llIP(t, "link", "set", "ns2dev", "up")
	llIP(t, "addr", "add", "192.0.2.99/24", "dev", "ns2dev")
	llIP(t, "route", "add", "default", "via", "192.0.2.254", "dev", "ns2dev")

	d, ok := lookupRouteDecision(net.ParseIP("203.0.113.7"), nil)
	if !ok || d.Iface != "ns2dev" || !d.Gateway.Equal(net.ParseIP("192.0.2.254")) {
		t.Fatalf("child netns route = %+v ok=%v, want ns2dev via 192.0.2.254", d, ok)
	}

	// Without a default, two halves still lead everywhere, as a VPN sets them.
	llIP(t, "route", "del", "default")
	for _, c := range []struct{ family, dst, lower, upper string }{
		{"-4", "203.0.113.7", "0.0.0.0/1", "128.0.0.0/1"},
		{"-6", "2001:db8:ffff::7", "::/1", "8000::/1"},
	} {
		dst := net.ParseIP(c.dst)
		if got := routeFailureCause(dst); got != RouteCauseNoDefaultRoute {
			t.Fatalf("%s without any route: cause %q, want %q", c.dst, got, RouteCauseNoDefaultRoute)
		}
		cause := func() (RouteDecision, bool, string) {
			path, ok := lookupRouteDecision(dst, nil)
			path.Destination = dst
			return path, ok, policyRoutedCause(routeFailureCause(dst), []RouteDecision{path}, dst, routeCovered)
		}
		// Halves in a table that no rule selects lead nowhere.
		llIP(t, c.family, "route", "add", c.lower, "dev", "ns2dev", "table", "100")
		llIP(t, c.family, "route", "add", c.upper, "dev", "ns2dev", "table", "100")
		if path, ok, got := cause(); !ok || got != RouteCauseNoDefaultRoute {
			t.Fatalf("%s with halves in an unused table: route %+v, cause %q, want %q", c.dst, path, got, RouteCauseNoDefaultRoute)
		}
		llIP(t, c.family, "route", "add", c.lower, "dev", "ns2dev")
		llIP(t, c.family, "route", "add", c.upper, "dev", "ns2dev")
		if path, ok, got := cause(); !ok || got != "" {
			t.Fatalf("%s covered by a half: route %+v, cause %q, want none", c.dst, path, got)
		}
	}
}

func waitForIPv6DAD(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, err := exec.Command("ip", "-6", "addr", "show", "tentative").CombinedOutput()
		if err != nil {
			t.Fatalf("ip -6 addr show tentative: %v\n%s", err, out)
		}
		if strings.TrimSpace(string(out)) == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("IPv6 tentative addresses did not settle:\n%s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
