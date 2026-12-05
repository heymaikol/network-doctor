//go:build netns_integration

package simulation

import (
	"slices"
	"strings"
	"testing"
)

// These tests flap one interface of a repository base scenario through the real
// backend. The verdict is judged from three things the test does not produce:
// the kernel's reading of the interface after the up (the Observed note), the
// kernel tables of the flapped node read after the scheduler has joined, and the
// simulator's own dials from the client after the scheduler has joined. Nothing
// here sleeps to make a fault happen; a flap that never applied fails.

func flapped(t *testing.T, base string, faults ...Fault) *Scenario {
	t.Helper()
	s := cloneScenario(loadHuntBase(t, base))
	s.Faults = append(s.Faults, faults...)
	return s
}

func linkFlap(node, segment string, events ...ScheduledEvent) Fault {
	return Fault{Type: FaultScheduledLink, Node: node, Segment: segment, Events: events}
}

// holdRun keeps a run open past a scheduled offset. A LAN target needs no default
// route, and the netem delay holds each attempt, so the run lasts about a second
// even when the internet probes fail at once. Without it, the simulator cancels
// any event the run ends before reaching.
func holdRun(s *Scenario) {
	s.Faults = append(s.Faults, Fault{Type: FaultNetem, Node: "client", Segment: "client-lan", Delay: "1000ms"})
	s.Tests = []Test{{Name: "LAN target", Node: "client", Target: "10.77.1.1:80"}}
}

func familyStateOf(rep Report, node, family string) string {
	for _, item := range rep.Evidence.FamilyReachability {
		if item.Node == node && item.Family == family {
			return item.State
		}
	}
	return ""
}

// kernelTable is the table one node's kernel held when the run ended, or nil
// when that table was not read.
func kernelTable(rep Report, node, family string) []KernelRoute {
	for _, table := range rep.Evidence.RouteTables {
		if table.Node == node && table.Family == family {
			return table.Routes
		}
	}
	return nil
}

// declaredRow is the configured row for one route, as the topology wrote it.
func declaredRow(rep Report, node, destination string) *RouteEvidence {
	for i := range rep.Evidence.Routes {
		row := &rep.Evidence.Routes[i]
		if row.Node == node && row.Destination == destination && !row.Selected {
			return row
		}
	}
	return nil
}

// declaredFamilyRow is declaredRow for one family, for destinations that are
// declared once per family, such as the client's default.
func declaredFamilyRow(rep Report, node, destination, family string) *RouteEvidence {
	for i := range rep.Evidence.Routes {
		row := &rep.Evidence.Routes[i]
		if row.Node == node && row.Destination == destination && row.Family == family && !row.Selected {
			return row
		}
	}
	return nil
}

func TestScheduledGatewayFlapRestoresIPv4ReferenceRoutes(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		linkFlap("gateway", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	// Two static references lost with the link; the connected IPv4 address survived.
	if !strings.Contains(up.Observed, "restored 0 address(es) and 2 route(s)") {
		t.Errorf("up observed %q, want the two gateway reference routes restored", up.Observed)
	}
	if got := familyStateOf(rep, "client", "ipv4"); got != FamilyStateReachable {
		t.Errorf("client IPv4 internet family after the up = %q, want reachable; evidence %+v", got, rep.Evidence.FamilyReachability)
	}
	// The gateway's own kernel table, read after the restore, holds the references,
	// and the declared rows say so too.
	if !slices.ContainsFunc(kernelTable(rep, "gateway", "ipv4"), func(r KernelRoute) bool {
		return r.Destination == "1.1.1.1/32" && r.Via == "10.77.2.20" && r.Segment == "upstream"
	}) {
		t.Errorf("gateway IPv4 kernel table after the up lacks the 1.1.1.1 reference: %+v", kernelTable(rep, "gateway", "ipv4"))
	}
	if row := declaredRow(rep, "gateway", "1.1.1.1/32"); row == nil || row.Installed == nil || !*row.Installed {
		t.Errorf("declared gateway row for 1.1.1.1 = %+v, want installed in the kernel", row)
	}
	assertCleanedUp(t, rep)
}

func TestScheduledTargetFlapRestoresTheReturnRoute(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		linkFlap("target", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	// The target's return route to the client LAN is the only static state on it.
	if !strings.Contains(up.Observed, "restored 0 address(es) and 1 route(s)") {
		t.Errorf("up observed %q, want the target's return route restored", up.Observed)
	}
	if got := familyStateOf(rep, "client", "ipv4"); got != FamilyStateReachable {
		t.Errorf("client IPv4 internet family after the up = %q, want reachable: replies cannot leave the target without the return route", got)
	}
	if !slices.ContainsFunc(kernelTable(rep, "target", "ipv4"), func(r KernelRoute) bool {
		return r.Destination == "10.77.1.0/24" && r.Via == "10.77.2.1" && r.Segment == "upstream"
	}) {
		t.Errorf("target IPv4 kernel table after the up lacks its return route: %+v", kernelTable(rep, "target", "ipv4"))
	}
	assertCleanedUp(t, rep)
}

// A link that goes down and never comes back is the case the declared topology
// gets wrong: the scenario still declares the references, and the kernel holds
// none of them. The declared rows must say so rather than report them configured
// and reachable.
func TestGatewayDownWithoutAnUpLeavesTheReferencesAbsentFromTheKernel(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		linkFlap("gateway", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "30000ms", State: LinkStateUp}))
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	// The up is far past the run, so the run ends with it skipped. The link it
	// lowered is read back down, which is the state that really holds at the end.
	if down := appliedEvent(t, rep, FaultScheduledLink, LinkStateDown); down.Observed != "kernel link up=false" {
		t.Errorf("the down's kernel reading = %q, want the link read back down", down.Observed)
	}
	if !skippedEvent(rep, FaultScheduledLink, LinkStateUp) {
		t.Errorf("the unreached up was not recorded as skipped: %+v", rep.Timeline)
	}
	if slices.ContainsFunc(kernelTable(rep, "gateway", "ipv4"), func(r KernelRoute) bool { return r.Destination == "1.1.1.1/32" }) {
		t.Errorf("gateway IPv4 kernel table holds the 1.1.1.1 reference with its link down: %+v", kernelTable(rep, "gateway", "ipv4"))
	}
	if row := declaredRow(rep, "gateway", "1.1.1.1/32"); row == nil || row.Installed == nil || *row.Installed {
		t.Errorf("declared gateway row for 1.1.1.1 = %+v, want declared but not installed", row)
	}
	// The client's default is not on the flapped node, so its row stays installed.
	if row := declaredRow(rep, "client", "default"); row == nil || row.Installed == nil || !*row.Installed {
		t.Errorf("declared client default = %+v, want installed", row)
	}
	assertCleanedUp(t, rep)
}

func TestScheduledGatewayFlapRestoresBothFamilies(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "dual-stack-healthy",
		linkFlap("gateway", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	// The IPv6 address is the one thing admin-down removes that the kernel does not
	// bring back; its two references and the two IPv4 references follow it.
	if !strings.Contains(up.Observed, "restored 1 address(es) and 4 route(s)") {
		t.Errorf("up observed %q, want the IPv6 address and four references restored", up.Observed)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		if got := familyStateOf(rep, "client", family); got != FamilyStateReachable {
			t.Errorf("client %s internet family after the up = %q, want reachable", family, got)
		}
	}
	// The IPv6 reference was added without a declared metric, so the kernel holds
	// it at 1024; the declared row must still match the kernel table.
	for _, want := range []struct{ node, destination string }{
		{"gateway", "2606:4700:4700::1111/128"},
		{"client", "::/0"},
	} {
		row := declaredFamilyRow(rep, want.node, want.destination, "ipv6")
		if row == nil || row.Installed == nil || !*row.Installed {
			t.Errorf("declared %s IPv6 %s row = %+v, want installed in the kernel", want.node, want.destination, row)
		}
	}
	assertCleanedUp(t, rep)
}

func TestRepeatedGatewayFlapsRestoreEachCycleWithoutDuplicates(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network", linkFlap("gateway", "upstream",
		ScheduledEvent{At: "0ms", State: LinkStateDown},
		ScheduledEvent{At: "300ms", State: LinkStateUp},
		ScheduledEvent{At: "600ms", State: LinkStateDown},
		ScheduledEvent{At: "900ms", State: LinkStateUp}))
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	// Each up must restore exactly what its own down removed: two routes each
	// time, and no event that failed because the route was already back.
	ups := 0
	for _, item := range rep.Timeline {
		if item.Event.Type != FaultScheduledLink || item.Event.State != LinkStateUp {
			continue
		}
		ups++
		if item.Result != EventApplied || !strings.Contains(item.Observed, "restored 0 address(es) and 2 route(s)") {
			t.Errorf("up cycle %d: result %s observed %q error %q", ups, item.Result, item.Observed, item.Error)
		}
	}
	if ups != 2 {
		t.Fatalf("up events applied = %d, want 2; timeline %+v", ups, rep.Timeline)
	}
	if got := familyStateOf(rep, "client", "ipv4"); got != FamilyStateReachable {
		t.Errorf("client IPv4 internet family after the last up = %q, want reachable", got)
	}
	assertCleanedUp(t, rep)
}

func TestGatewayFlapLeavesAMissingClientDefaultRouteMissing(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		Fault{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"},
		linkFlap("client", "client-lan", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	holdRun(scenario)
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	// The removed default is a setup-time fault. The flap is on the client's own
	// interface, where that default lived, so a restore that brought it back would
	// show on the node it belongs to. The flap never captured it, so the restore
	// must not bring it back; the client's kernel table is the witness.
	if defaults := defaultRoutesIn(kernelTable(rep, "client", "ipv4")); len(defaults) != 0 {
		t.Errorf("client IPv4 table has a default route after the flap: %+v", defaults)
	}
	if row := declaredRow(rep, "client", "default"); row != nil && row.Installed != nil && *row.Installed {
		t.Errorf("declared client default reported installed although the fault removed it: %+v", row)
	}
	assertCleanedUp(t, rep)
}

// A default the scenario replaced before the flap is what the flap captures, so
// the up restores the replacement and nothing else: the client holds one default,
// the replacement, at its metric.
func TestReplacedClientDefaultIsWhatTheFlapRestores(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		Fault{Type: FaultReplaceDefaultRoute, Node: "client", Family: "ipv4", Via: "10.77.1.1", Metric: 7},
		linkFlap("client", "client-lan", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	holdRun(scenario)
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	defaults := defaultRoutesIn(kernelTable(rep, "client", "ipv4"))
	if len(defaults) != 1 || defaults[0].Via != "10.77.1.1" || defaults[0].Metric != 7 {
		t.Errorf("client IPv4 defaults after the flap = %+v, want the one replacement via 10.77.1.1 at metric 7", defaults)
	}
	assertCleanedUp(t, rep)
}

// An up with no down before it finds no capture. The link was already up, so
// there is nothing to put back, and the note must say so rather than imply a
// restore happened.
func TestUnmatchedScheduledUpRestoresNothing(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network", linkFlap("gateway", "upstream", ScheduledEvent{At: "900ms", State: LinkStateUp}))
	holdRun(scenario)
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	if up.Observed != "kernel link up=true; no captured state to restore" {
		t.Errorf("unmatched up observed %q", up.Observed)
	}
	if got := familyStateOf(rep, "client", "ipv4"); got != FamilyStateReachable {
		t.Errorf("client IPv4 internet family = %q, want reachable: an unmatched up must leave a healthy network alone", got)
	}
	assertCleanedUp(t, rep)
}

// A permanent link_down is an administrative down like any other. A scheduled up
// that follows it restores the state the permanent down removed, because that is
// the state the link had when it was lowered.
func TestPermanentLinkDownThenScheduledUpRestoresWhatTheDownRemoved(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		Fault{Type: FaultLinkDown, Node: "gateway", Segment: "upstream"},
		linkFlap("gateway", "upstream", ScheduledEvent{At: "900ms", State: LinkStateUp}))
	holdRun(scenario)
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	if !strings.Contains(up.Observed, "restored 0 address(es) and 2 route(s)") {
		t.Errorf("up observed %q, want the state the permanent down removed restored", up.Observed)
	}
	if got := familyStateOf(rep, "client", "ipv4"); got != FamilyStateReachable {
		t.Errorf("client IPv4 internet family after the up = %q, want reachable", got)
	}
	assertCleanedUp(t, rep)
}

// skippedEvent reports whether the run ended before reaching a scheduled event of
// this kind and state, so the event was recorded as skipped rather than applied.
func skippedEvent(rep Report, kind, state string) bool {
	return slices.ContainsFunc(rep.Timeline, func(item FaultEventEvidence) bool {
		return item.Result == EventSkipped && item.Event.Type == kind && item.Event.State == state
	})
}

// Each reference the gateway declares on its upstream link is restored on its own,
// and each declared row says so. The references come from the scenario, so one the
// scenario adds is covered without a new test. Each one is checked in the family it
// is declared in, IPv4 or IPv6.
func TestScheduledGatewayFlapRestoresEachDeclaredReference(t *testing.T) {
	t.Parallel()
	requireBackend(t)
	netdoc, sim := buildBinaries(t)
	scenario := flapped(t, "healthy-routed-network",
		linkFlap("gateway", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	var references []Route
	for _, route := range scenario.Topology.Routes {
		if route.Node == "gateway" && !route.Default {
			references = append(references, route)
		}
	}
	if len(references) == 0 {
		t.Fatal("the scenario declares no gateway reference to check")
	}
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	for _, ref := range references {
		family := "ipv4"
		if strings.Contains(ref.Destination, ":") {
			family = "ipv6"
		}
		t.Run(ref.Destination+" "+family, func(t *testing.T) {
			if !slices.ContainsFunc(kernelTable(rep, "gateway", family), func(r KernelRoute) bool {
				return r.Destination == ref.Destination && r.Via == ref.Via && r.Segment == "upstream"
			}) {
				t.Errorf("gateway %s kernel table lacks %s via %s after the up: %+v",
					family, ref.Destination, ref.Via, kernelTable(rep, "gateway", family))
			}
			if row := declaredFamilyRow(rep, "gateway", ref.Destination, family); row == nil || row.Installed == nil || !*row.Installed {
				t.Errorf("declared gateway row for %s = %+v, want installed in the kernel", ref.Destination, row)
			}
		})
	}
	assertCleanedUp(t, rep)
}
