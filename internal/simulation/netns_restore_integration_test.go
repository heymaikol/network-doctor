//go:build netns_integration

package simulation

import (
	"strings"
	"testing"
)

// These tests flap one interface of a repository base scenario through the real
// backend. The verdict is judged from two things the test does not produce:
// the kernel's reading of the interface after the up (the Observed note), and
// the simulator's own dials from the client after the scheduler has joined.
// Nothing here sleeps to make a fault happen; a flap that never applied fails.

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
		linkFlap("gateway", "upstream", ScheduledEvent{At: "0ms", State: LinkStateDown}, ScheduledEvent{At: "900ms", State: LinkStateUp}))
	holdRun(scenario)
	rep := runScenarioDefinition(t, sim, netdoc, scenario, "-timeout", timedTimeout)
	up := appliedEvent(t, rep, FaultScheduledLink, LinkStateUp)
	if !strings.Contains(up.Observed, "restored 0 address(es) and 2 route(s)") {
		t.Errorf("up observed %q: the gateway's references should still be restored", up.Observed)
	}
	// The removed default is a setup-time fault. The flap never captured it, so
	// the restore must not bring it back; the client's kernel table is the witness.
	for _, table := range rep.Evidence.RouteTables {
		if table.Node != "client" || table.Family != "ipv4" {
			continue
		}
		if defaults := defaultRoutesIn(table.Routes); len(defaults) != 0 {
			t.Errorf("client IPv4 table has a default route after the flap: %+v", defaults)
		}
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
