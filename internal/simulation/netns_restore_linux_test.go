//go:build linux

package simulation

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The fixtures are the shape `ip -j` prints on iproute2 7.0 for an interface
// with a global IPv4 address, a nodad global IPv6 address, one static route per
// family through it, and an alternate default route on another interface.
const (
	restoreAddrs = `[{"ifname":"p0","addr_info":[
		{"family":"inet","local":"10.55.1.1","prefixlen":24,"scope":"global"},
		{"family":"inet6","local":"2001:db8:1::1","prefixlen":64,"scope":"global","nodad":true},
		{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link","protocol":"kernel_ll","tentative":true}]}]`
	restoreRoutes4 = `[
		{"dst":"10.55.1.0/24","dev":"p0","protocol":"kernel","scope":"link","prefsrc":"10.55.1.1"},
		{"dst":"10.66.0.0/24","gateway":"10.55.1.2","dev":"p0","metric":5},
		{"dst":"default","gateway":"10.55.1.9","dev":"p9","metric":0}]`
	restoreRoutes6 = `[
		{"dst":"2001:db8:1::/64","dev":"p0","protocol":"kernel","metric":256},
		{"dst":"2001:db8:66::/64","gateway":"2001:db8:1::2","dev":"p0","metric":1024},
		{"dst":"fe80::/64","dev":"p0","protocol":"kernel","metric":256}]`
)

func restoreFixture(t *testing.T) ifaceState {
	t.Helper()
	live, err := parseIfaceState([]byte(restoreAddrs), []byte(restoreRoutes4), []byte(restoreRoutes6))
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return live
}

func TestParseIfaceStateKeepsGlobalAddressesAndTheirSettledState(t *testing.T) {
	got := restoreFixture(t)
	wantAddrs := []ifaceAddress{
		{Prefix: netip.MustParsePrefix("10.55.1.1/24")},
		{Prefix: netip.MustParsePrefix("2001:db8:1::1/64")},
	}
	if !slices.Equal(got.addresses, wantAddrs) {
		t.Fatalf("addresses = %+v, want %+v (link-local must be excluded)", got.addresses, wantAddrs)
	}
	kernel := 0
	for _, r := range got.routes {
		if r.Kernel {
			kernel++
		}
	}
	if kernel != 3 {
		t.Errorf("kernel-generated routes = %d, want 3 (two connected, one link-local)", kernel)
	}
	if !slices.ContainsFunc(got.routes, func(r ifaceRoute) bool {
		return r.Destination == "10.66.0.0/24" && r.Via == "10.55.1.2" && r.Metric == 5 && !r.Kernel
	}) {
		t.Errorf("static IPv4 route missing or mis-parsed: %+v", got.routes)
	}
}

func TestParseIfaceStateMarksUnsettledAddresses(t *testing.T) {
	addrs := `[{"ifname":"p0","addr_info":[
		{"family":"inet6","local":"2001:db8:1::1","prefixlen":64,"scope":"global","tentative":true},
		{"family":"inet6","local":"2001:db8:2::1","prefixlen":64,"scope":"global","dadfailed":true},
		{"family":"inet6","local":"2001:db8:3::1","prefixlen":64,"scope":"global","nodad":true}]}]`
	got, err := parseIfaceState([]byte(addrs), []byte("[]"), []byte("[]"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []ifaceAddress{
		{Prefix: netip.MustParsePrefix("2001:db8:1::1/64"), Unsettled: true},
		{Prefix: netip.MustParsePrefix("2001:db8:2::1/64"), Unsettled: true},
		{Prefix: netip.MustParsePrefix("2001:db8:3::1/64")},
	}
	if !slices.Equal(got.addresses, want) {
		t.Fatalf("addresses = %+v, want %+v: tentative and dadfailed must be unsettled, nodad settled", got.addresses, want)
	}
}

func TestCapturedStateIsDeviceBoundAndExcludesKernelRoutes(t *testing.T) {
	got := capturedState(restoreFixture(t), "p0")
	if len(got.addresses) != 2 {
		t.Errorf("captured addresses = %+v, want both global addresses", got.addresses)
	}
	if len(got.routes) != 2 {
		t.Fatalf("captured routes = %+v, want only the two static routes on p0", got.routes)
	}
	for _, r := range got.routes {
		if r.Dev != "p0" || r.Kernel {
			t.Errorf("captured a route it must not: %+v", r)
		}
		if r.Destination == "default" {
			t.Errorf("captured the alternate default on p9: %+v", r)
		}
	}
}

func TestPlanRestoreRestoresOnlyWhatTheDownRemoved(t *testing.T) {
	captured := capturedState(restoreFixture(t), "p0")
	// The IPv4 address survives admin-down; the IPv6 address and both static
	// routes do not, and the kernel has regenerated only its connected prefixes.
	afterUp := ifaceState{
		addresses: []ifaceAddress{{Prefix: netip.MustParsePrefix("10.55.1.1/24")}},
		routes: []ifaceRoute{
			{Family: "ipv4", Destination: "10.55.1.0/24", Dev: "p0", Kernel: true},
		},
	}
	plan := planRestore(captured, afterUp)
	if len(plan.addresses) != 1 || plan.addresses[0].Prefix != netip.MustParsePrefix("2001:db8:1::1/64") {
		t.Errorf("planned addresses = %+v, want only the IPv6 address", plan.addresses)
	}
	if len(plan.routes) != 2 || len(plan.blocked) != 0 {
		t.Errorf("planned routes = %+v blocked %+v, want both static routes and nothing blocked", plan.routes, plan.blocked)
	}
}

func TestPlanRestoreIsEmptyWhenTheKernelAlreadyHoldsTheCapture(t *testing.T) {
	captured := capturedState(restoreFixture(t), "p0")
	plan := planRestore(captured, captured)
	if len(plan.addresses) != 0 || len(plan.routes) != 0 || len(plan.blocked) != 0 {
		t.Errorf("a second restore of present state planned work: %+v", plan)
	}
}

func TestPlanRestoreNeverOverwritesAConflictingRoute(t *testing.T) {
	captured := capturedState(restoreFixture(t), "p0")
	// The same destination and metric is live through another gateway. Replacing
	// it would undo a route the scenario put there on purpose.
	live := ifaceState{routes: []ifaceRoute{
		{Family: "ipv4", Destination: "10.66.0.0/24", Via: "10.55.1.3", Dev: "p0", Metric: 5},
	}}
	plan := planRestore(captured, live)
	if !slices.ContainsFunc(plan.blocked, func(r ifaceRoute) bool { return r.Destination == "10.66.0.0/24" }) {
		t.Errorf("conflicting route not reported as blocked: %+v", plan)
	}
	for _, r := range plan.routes {
		if r.Destination == "10.66.0.0/24" {
			t.Errorf("conflicting route planned for restore: %+v", r)
		}
	}
	for _, argv := range restoreCommands("p0", plan) {
		if strings.Contains(strings.Join(argv, " "), "10.66.0.0/24") {
			t.Errorf("command would overwrite the conflict: %v", argv)
		}
	}
}

func TestRestoreCommandsAddAddressesBeforeRoutesAndIPv6WithNoDAD(t *testing.T) {
	plan := restorePlan{
		addresses: []ifaceAddress{
			{Prefix: netip.MustParsePrefix("2001:db8:1::1/64")},
			{Prefix: netip.MustParsePrefix("10.55.1.1/24")},
		},
		routes: []ifaceRoute{
			{Family: "ipv4", Destination: "10.66.0.0/24", Via: "10.55.1.2", Dev: "p0", Metric: 5},
			{Family: "ipv6", Destination: "2001:db8:66::/64", Via: "2001:db8:1::2", Dev: "p0", Metric: 1024},
		},
	}
	want := [][]string{
		{"ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "p0", "nodad"},
		{"ip", "-4", "addr", "add", "10.55.1.1/24", "dev", "p0"},
		{"ip", "-4", "route", "add", "10.66.0.0/24", "via", "10.55.1.2", "dev", "p0", "metric", "5"},
		{"ip", "-6", "route", "add", "2001:db8:66::/64", "via", "2001:db8:1::2", "dev", "p0", "metric", "1024"},
	}
	got := restoreCommands("p0", plan)
	if len(got) != len(want) {
		t.Fatalf("commands = %v, want %v", got, want)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("command %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestApplyRestoreStopsAtTheFirstFailure(t *testing.T) {
	commands := [][]string{{"a"}, {"b"}, {"c"}}
	var ran []string
	err := applyRestore(context.Background(), commands, func(argv []string) error {
		ran = append(ran, argv[0])
		if argv[0] == "b" {
			return errors.New("RTNETLINK answers: No route to host")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "No route to host") {
		t.Fatalf("err = %v, want the failing command's error", err)
	}
	if !slices.Equal(ran, []string{"a", "b"}) {
		t.Errorf("commands run = %v; a command after the failure must not run", ran)
	}
}

func TestVerifyRestoreRejectsStateTheKernelDoesNotHold(t *testing.T) {
	addr := ifaceAddress{Prefix: netip.MustParsePrefix("2001:db8:1::1/64")}
	route := ifaceRoute{Family: "ipv4", Destination: "10.66.0.0/24", Via: "10.55.1.2", Dev: "p0", Metric: 5}
	captured := ifaceState{addresses: []ifaceAddress{addr}, routes: []ifaceRoute{route}}

	if err := verifyRestore(captured, nil, ifaceState{addresses: []ifaceAddress{addr}, routes: []ifaceRoute{route}}); err != nil {
		t.Errorf("complete restore rejected: %v", err)
	}
	if err := verifyRestore(captured, nil, ifaceState{addresses: []ifaceAddress{addr}}); err == nil {
		t.Error("a route the kernel does not hold was reported as restored")
	}
	tentative := ifaceAddress{Prefix: addr.Prefix, Unsettled: true}
	if err := verifyRestore(captured, nil, ifaceState{addresses: []ifaceAddress{tentative}, routes: []ifaceRoute{route}}); err == nil {
		t.Error("a tentative address was reported as restored")
	}
	if err := verifyRestore(captured, nil, ifaceState{routes: []ifaceRoute{route}}); err == nil {
		t.Error("a missing address was reported as restored")
	}
	// A route a live route blocks was reported by the plan, not restored, so its
	// absence is not a verification failure.
	if err := verifyRestore(captured, []ifaceRoute{route}, ifaceState{addresses: []ifaceAddress{addr}}); err != nil {
		t.Errorf("a blocked route was verified as restored: %v", err)
	}
}

// TestRestoreCyclesLeaveNoStaleStateOrDuplicates drives the pure path through
// repeated down/up cycles against a simulated kernel: each down removes what the
// kernel removes, each up restores what the capture holds, and the state must
// settle to the same configuration every cycle without duplicate routes.
func TestRestoreCyclesLeaveNoStaleStateOrDuplicates(t *testing.T) {
	configured := capturedState(restoreFixture(t), "p0")
	kernel := ifaceState{addresses: slices.Clone(configured.addresses), routes: slices.Clone(configured.routes)}
	for cycle := 1; cycle <= 3; cycle++ {
		captured := capturedState(kernel, "p0")
		captured.addresses = slices.Clone(captured.addresses)
		// admin-down: IPv4 address survives, IPv6 address and static routes go.
		kernel.addresses = slices.DeleteFunc(kernel.addresses, func(a ifaceAddress) bool { return a.Prefix.Addr().Is6() })
		kernel.routes = slices.DeleteFunc(kernel.routes, func(r ifaceRoute) bool { return r.Dev == "p0" && !r.Kernel })
		plan := planRestore(captured, kernel)
		if len(plan.addresses) != 1 || plan.addresses[0].Prefix != netip.MustParsePrefix("2001:db8:1::1/64") {
			t.Fatalf("cycle %d planned addresses = %+v, want the original IPv6 address", cycle, plan.addresses)
		}
		kernel.addresses = append(kernel.addresses, plan.addresses...)
		kernel.routes = append(kernel.routes, plan.routes...)
		if len(plan.blocked) != 0 {
			t.Fatalf("cycle %d blocked %+v", cycle, plan.blocked)
		}
		if err := verifyRestore(captured, plan.blocked, kernel); err != nil {
			t.Fatalf("cycle %d: %v", cycle, err)
		}
		if got := capturedState(kernel, "p0"); !slices.Equal(got.routes, configured.routes) || !slices.Equal(got.addresses, configured.addresses) {
			t.Fatalf("cycle %d settled to %+v, want %+v", cycle, got, configured)
		}
	}
}

func TestParseIfaceStateRejectsOversizedAndMalformedOutput(t *testing.T) {
	if _, err := parseIfaceState([]byte(strings.Repeat(" ", maxIfaceStateOutput+1)), []byte("[]"), []byte("[]")); err == nil {
		t.Error("oversized address listing was accepted")
	}
	if _, err := parseIfaceState([]byte(restoreAddrs), []byte("not json"), []byte("[]")); err == nil {
		t.Error("malformed route listing was accepted")
	}
}

func TestParseIfaceStateAcceptsEmptyListings(t *testing.T) {
	empty := []byte("[]")
	got, err := parseIfaceState(empty, empty, empty)
	if err != nil || len(got.addresses) != 0 || len(got.routes) != 0 {
		t.Fatalf("empty listings yielded %+v, %v", got, err)
	}
}

// A route metric outside the range the route-table parser accepts is refused here
// too, while the boundary itself is still state to restore.
func TestParseIfaceStateBoundsRouteMetrics(t *testing.T) {
	route := func(metric int64) string {
		return fmt.Sprintf(`[{"dst":"10.66.0.0/24","gateway":"10.55.1.2","dev":"p0","metric":%d}]`, metric)
	}
	for _, metric := range []int64{-1, int64(maxRouteMetric) + 1} {
		if _, err := parseIfaceState([]byte(restoreAddrs), []byte(route(metric)), []byte("[]")); err == nil {
			t.Errorf("metric %d was accepted; the route-table parser refuses it", metric)
		}
	}
	got, err := parseIfaceState([]byte(restoreAddrs), []byte(route(int64(maxRouteMetric))), []byte("[]"))
	if err != nil {
		t.Fatalf("boundary metric %d refused: %v", maxRouteMetric, err)
	}
	if len(got.routes) != 1 || got.routes[0].Metric != maxRouteMetric {
		t.Errorf("boundary route = %+v, want one route at metric %d", got.routes, maxRouteMetric)
	}
}
