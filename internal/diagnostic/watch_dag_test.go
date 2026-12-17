package diagnostic

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestWatchDAGReusesAcrossStablePassesAndRecompilesOnChanges(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)

	base := n.graph()
	p1 := s.Begin(base, time.Second)
	dag1 := s.dag
	if dag1 == nil {
		t.Fatal("Begin did not compile watchDAG")
	}
	res1 := RunAll(context.Background(), p1.Probes(), time.Second)
	if !p1.Publish(res1) {
		t.Fatal("first pass was not published")
	}

	// Stable passes reuse the exact compiled DAG pointer and cache map.
	cacheAfterFirst := s.cache
	for range 3 {
		clock.Advance(5 * time.Second)
		p := s.Begin(n.graph(), time.Second)
		if s.dag != dag1 {
			t.Fatal("stable pass recompiled watchDAG unexpectedly")
		}
		res := RunAll(context.Background(), p.Probes(), time.Second)
		if !p.Publish(res) {
			t.Fatal("stable pass was not published")
		}
		if p.Fresh() {
			t.Fatal("stable pass did not reuse observations")
		}
	}
	if len(s.cache) != len(cacheAfterFirst) {
		t.Fatalf("cache size changed on stable passes: got %d, want %d", len(s.cache), len(cacheAfterFirst))
	}

	// Mutating the caller's Deps slice in place must trigger recompilation.
	mutated := n.graph()
	for i := range mutated {
		if mutated[i].ID == ProbeQUIC {
			mutated[i].Deps = append([]ProbeID(nil), mutated[i].Deps...)
			mutated[i].Deps = append(mutated[i].Deps, ProbeDNS)
		}
	}
	clock.Advance(5 * time.Second)
	pMut := s.Begin(mutated, time.Second)
	if s.dag == dag1 {
		t.Fatal("dependency change did not recompile watchDAG")
	}
	dagMut := s.dag
	// QUIC's ancestor set grew, so the prior observation must not be reused.
	resMut := RunAll(context.Background(), pMut.Probes(), time.Second)
	if _, reused := resMut[ProbeQUIC].ReusedFrom(); reused {
		t.Fatal("QUIC reused observation after its dependencies changed")
	}

	// Toggling Probe.fresh must trigger recompilation and force execution.
	freshGraph := n.graph()
	for i := range freshGraph {
		if freshGraph[i].ID == ProbeQUIC {
			freshGraph[i].fresh = true
		}
	}
	pFresh := s.Begin(freshGraph, time.Second)
	if s.dag == dagMut || s.dag == dag1 {
		t.Fatal("fresh flag change did not recompile watchDAG")
	}
	if pFresh.dag.reusable[findProbeIdx(t, freshGraph, ProbeQUIC)] {
		t.Fatal("probe marked fresh stayed reusable in watchDAG")
	}

	// Switching target/probe selection (e.g. dropping public DNS or switching to generic)
	// must trigger recompilation and update depth.
	generic := ProbePlan(nil, "", false)
	for i := range generic {
		generic[i].Run = func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			return ProbeResult{Status: StatusPass}
		}
	}
	pGen := s.Begin(generic, time.Second)
	if pGen.dag.depth != chainDepth(generic) {
		t.Fatalf("generic watchDAG depth = %d, want %d", pGen.dag.depth, chainDepth(generic))
	}
	if pGen.dag.depth >= dag1.depth {
		t.Fatalf("generic depth %d should be shallower than targeted depth %d", pGen.dag.depth, dag1.depth)
	}
}

func TestWatchDAGCallerDepsSliceInPlaceMutationDetected(t *testing.T) {
	clock := newWatchClock()
	s := NewWatchSession(clock.Now)

	deps := []ProbeID{ProbeIface}
	base := []Probe{
		{ID: ProbeIface, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ProbeResult{Status: StatusPass} }},
		{ID: ProbeDNS, Deps: []ProbeID{ProbeIface}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ProbeResult{Status: StatusPass} }},
		{ID: ProbeQUIC, Deps: deps, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ProbeResult{Status: StatusPass} }},
	}
	s.Begin(base, time.Second)
	dag1 := s.dag

	// Mutate backing array element in place without reallocating slice.
	deps[0] = ProbeDNS
	s.Begin(base, time.Second)
	if s.dag == dag1 {
		t.Fatal("in-place mutation of caller Deps slice was not detected")
	}
}

func TestProbeSchedulerFallsBackWhenWatchProbesAreModified(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	pass := s.Begin(n.graph(), time.Second)

	// Sub-slicing pass.Probes() changes topology so scheduler must rebuild edges
	// rather than reusing the full watchDAG.
	sub := append([]Probe(nil), pass.Probes()[:2]...)
	sched := NewProbeScheduler(sub, nil, nil)
	if len(sched.remaining) != len(sub) {
		t.Fatalf("scheduler remaining len = %d, want %d", len(sched.remaining), len(sub))
	}
	seen := 0
	for {
		i, _, ok := sched.Next()
		if !ok {
			break
		}
		seen++
		sched.Complete(ProbeResult{ID: sub[i].ID, Status: StatusPass})
	}
	if seen != len(sub) {
		t.Fatalf("dispatched %d probes, want %d", seen, len(sub))
	}
}

func TestProbeSchedulerEdgeCasesDuplicateIDsAndUnknownDeps(t *testing.T) {
	probes := []Probe{
		{ID: "a"},
		{ID: "a"},
		{ID: "dupdep", Deps: []ProbeID{"a", "a"}},
		{ID: "orphan", Deps: []ProbeID{"missing"}},
	}
	s := NewProbeScheduler(probes, nil, nil)
	var dispatched []int
	for {
		i, blocked, ok := s.Next()
		if !ok {
			break
		}
		if blocked {
			t.Fatalf("probe %d unexpectedly blocked", i)
		}
		dispatched = append(dispatched, i)
		s.Complete(ProbeResult{ID: probes[i].ID, Status: StatusPass})
	}
	// Duplicate ID "a" dispatches once; "dupdep" unlocks once "a" completes; "orphan" stays pending.
	if len(dispatched) != 2 || dispatched[0] != 0 || dispatched[1] != 2 {
		t.Fatalf("dispatched = %v, want [0 2]", dispatched)
	}
	// Completing unknown dep later unlocks orphan.
	s.Complete(ProbeResult{ID: "missing", Status: StatusPass})
	i, blocked, ok := s.Next()
	if !ok || blocked || i != 3 {
		t.Fatalf("orphan after completing missing = (%d, %v, %v), want (3, false, true)", i, blocked, ok)
	}
}

func TestWatchDAGHandlesCyclesAndUnknownDeps(t *testing.T) {
	clock := newWatchClock()
	s := NewWatchSession(clock.Now)

	cycle := []Probe{
		{ID: "a", Deps: []ProbeID{"b"}},
		{ID: "b", Deps: []ProbeID{"a"}},
	}
	pCycle := s.Begin(cycle, time.Second)
	if pCycle.dag.depth != chainDepth(cycle) {
		t.Fatalf("cycle depth = %d, want %d", pCycle.dag.depth, chainDepth(cycle))
	}

	unknown := []Probe{
		{ID: ProbeQUIC, Deps: []ProbeID{"missing"}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			return ProbeResult{Status: StatusPass}
		}},
	}
	pUnk := s.Begin(unknown, time.Second)
	if pUnk.dag.depth != chainDepth(unknown) {
		t.Fatalf("unknown dep depth = %d, want %d", pUnk.dag.depth, chainDepth(unknown))
	}
	// Invoking wrapped ProbeQUIC directly must not record or reuse with an unknown ancestor.
	res := pUnk.Probes()[0].Run(context.Background(), nil)
	if res.Status != StatusPass {
		t.Fatalf("status = %v, want pass", res.Status)
	}
	if len(pUnk.ran) != 0 {
		t.Fatalf("recorded observation with missing ancestor: %+v", pUnk.ran)
	}
}

func TestWatchRunAllCancelledContextSkipsSyncReuse(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	clock.Advance(5 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	base := n.graph()
	for i := range base {
		if base[i].ID == ProbeIface {
			base[i].Run = func(c context.Context, _ map[ProbeID]ProbeResult) ProbeResult {
				return ProbeResult{Status: StatusFail, Detail: c.Err().Error()}
			}
		}
	}
	pass := s.Begin(base, time.Second)
	res := RunAll(ctx, pass.Probes(), time.Second)
	if res[ProbeQUIC].Status != StatusSkip {
		t.Fatalf("QUIC status = %v, want skip after cancelled iface failed", res[ProbeQUIC].Status)
	}
	if _, reused := res[ProbeQUIC].ReusedFrom(); reused {
		t.Fatal("QUIC was reused despite failed prerequisite")
	}
}

func TestAppendPathKeyCanonicalAndOrderIndependent(t *testing.T) {
	rA := RouteDecision{
		Destination: net.ParseIP("198.51.100.1"),
		Iface:       "eth0",
		Gateway:     net.ParseIP("192.0.2.1"), // 16-byte mapped IPv4
		Source:      net.IPv4(192, 0, 2, 10).To4(),
		Tunnel:      TunnelDirect,
	}
	rB := RouteDecision{
		Destination: net.ParseIP("198.51.100.99"), // destination ignored
		Iface:       "eth0",
		Gateway:     net.IP{192, 0, 2, 1}, // 4-byte IPv4
		Source:      net.ParseIP("192.0.2.10"),
		Tunnel:      TunnelDirect,
	}
	rC := RouteDecision{
		Iface:   "wg0",
		Gateway: net.ParseIP("fe80::1"),
		Tunnel:  TunnelKnown,
	}

	res1 := map[ProbeID]ProbeResult{
		ProbeInternet:  {Routes: []RouteDecision{rA, rC}},
		ProbeTargetTCP: {Routes: []RouteDecision{rB}},
		ProbeTLS:       {Routes: []RouteDecision{{Iface: "ignored-reusable"}}},
	}
	res2 := map[ProbeID]ProbeResult{
		ProbeInternet:  {Routes: []RouteDecision{rC, rB}},
		ProbeTargetTCP: {Routes: []RouteDecision{rA}},
		ProbeTLS:       {Routes: []RouteDecision{{Iface: "different-reusable"}}},
	}
	k1 := string(appendPathKey(nil, res1))
	k2 := string(appendPathKey(nil, res2))
	if k1 != k2 {
		t.Fatalf("equivalent paths produced different keys:\n  k1=%q\n  k2=%q", k1, k2)
	}

	resChanged := map[ProbeID]ProbeResult{
		ProbeInternet:  {Routes: []RouteDecision{rA, rC}},
		ProbeTargetTCP: {Routes: []RouteDecision{{Iface: "eth1", Gateway: rB.Gateway, Source: rB.Source, Tunnel: rB.Tunnel}}},
	}
	if string(appendPathKey(nil, resChanged)) == k1 {
		t.Fatal("different interface produced the same path key")
	}
}

func findProbeIdx(t *testing.T, probes []Probe, id ProbeID) int {
	t.Helper()
	for i, p := range probes {
		if p.ID == id {
			return i
		}
	}
	t.Fatalf("probe %s not found", id)
	return -1
}
