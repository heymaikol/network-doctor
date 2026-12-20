package diagnostic

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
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
	if s.cache != cacheAfterFirst {
		t.Fatal("stable passes replaced immutable watchCache pointer")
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

func TestWatchCancelledContextSkipsReuseInBothExecutors(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	// Keep ProbeIface passing so ProbeQUIC is ready (not blocked) and directly
	// exercises cancellation handling in RunAll and WatchPass.wrap.
	build := func(called *atomic.Int64, sawCanceled *atomic.Bool) []Probe {
		base := n.graph()
		for i := range base {
			if base[i].ID == ProbeQUIC {
				base[i].Run = func(c context.Context, _ map[ProbeID]ProbeResult) ProbeResult {
					called.Add(1)
					if c.Err() == context.Canceled {
						sawCanceled.Store(true)
					}
					return ProbeResult{Status: StatusFail, Detail: "canceled"}
				}
			}
		}
		return base
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Headless RunAll path.
	clock.Advance(5 * time.Second)
	var runAllCalls atomic.Int64
	var runAllCanceled atomic.Bool
	pRunAll := s.Begin(build(&runAllCalls, &runAllCanceled), time.Second)
	res := RunAll(ctx, pRunAll.Probes(), time.Second)
	if runAllCalls.Load() != 1 || !runAllCanceled.Load() {
		t.Fatalf("RunAll with canceled ctx: calls=%d sawCanceled=%v, want 1/true", runAllCalls.Load(), runAllCanceled.Load())
	}
	if _, reused := res[ProbeQUIC].ReusedFrom(); reused {
		t.Fatal("RunAll reused QUIC under canceled context")
	}

	// Direct WatchPass.wrap path (used by TUI tea.Cmd workers).
	var wrapCalls atomic.Int64
	var wrapCanceled atomic.Bool
	pWrap := s.Begin(build(&wrapCalls, &wrapCanceled), time.Second)
	probes := pWrap.Probes()
	ifaceIdx := findProbeIdx(t, probes, ProbeIface)
	quicIdx := findProbeIdx(t, probes, ProbeQUIC)
	probes[ifaceIdx].Run(context.Background(), nil)
	wrapRes := probes[quicIdx].Run(ctx, nil)
	if wrapCalls.Load() != 1 || !wrapCanceled.Load() {
		t.Fatalf("WatchPass.wrap with canceled ctx: calls=%d sawCanceled=%v, want 1/true", wrapCalls.Load(), wrapCanceled.Load())
	}
	if _, reused := wrapRes.ReusedFrom(); reused {
		t.Fatal("WatchPass.wrap reused QUIC under canceled context")
	}
}

func TestWatchCacheStructuralImmutabilityAndOverlappingPasses(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)

	// Publish first fresh pass so s.cache takes ownership of p1's recorded observations.
	p1 := s.Begin(n.graph(), time.Second)
	res1 := RunAll(context.Background(), p1.Probes(), time.Second)
	if !p1.Publish(res1) {
		t.Fatal("first pass was not published")
	}
	cache1 := s.cache
	if cache1 == nil || cache1.len() == 0 {
		t.Fatal("expected populated immutable cache after first pass")
	}

	// Copy-on-write without() must leave the original snapshot untouched.
	evicted := cache1.without(ProbeHTTPS)
	if evicted == cache1 {
		t.Fatal("without() did not return a new watchCache")
	}
	if _, ok := cache1.get(ProbeHTTPS); !ok {
		t.Fatal("without() mutated the original watchCache")
	}
	if _, ok := evicted.get(ProbeHTTPS); ok {
		t.Fatal("without() kept evicted probe")
	}

	// Concurrently rerun published p1.Probes() while p2 reads the shared cache
	// and publishes. Under -race, sealing p1 and detaching p1.ran must prevent
	// any concurrent map read/write on s.cache.
	clock.Advance(5 * time.Second)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		RunAll(context.Background(), p1.Probes(), time.Second)
	}()
	p2 := s.Begin(n.graph(), time.Second)
	res2 := RunAll(context.Background(), p2.Probes(), time.Second)
	if !p2.Publish(res2) {
		t.Fatal("second pass was not published")
	}
	wg.Wait()
	if s.cache != cache1 {
		t.Fatal("stable pass did not retain identical watchCache pointer")
	}

	// Overlapping pass A whose reusable probes read cache1 concurrently while
	// pass B starts and publishes an empty failing cache (nil).
	started := make(chan struct{})
	release := make(chan struct{})
	slowGraph := n.graph()
	for i := range slowGraph {
		if slowGraph[i].ID == ProbeIface {
			orig := slowGraph[i].Run
			slowGraph[i].Run = func(ctx context.Context, deps map[ProbeID]ProbeResult) ProbeResult {
				close(started)
				<-release
				return orig(ctx, deps)
			}
		}
	}
	clock.Advance(5 * time.Second)
	pSlow := s.Begin(slowGraph, time.Second)
	var slowRes map[ProbeID]ProbeResult
	wg.Add(1)
	go func() {
		defer wg.Done()
		slowRes = RunAll(context.Background(), pSlow.Probes(), time.Second)
	}()
	<-started

	// Pass B uses a separate failing network so pSlow's ProbeIface still passes
	// and its reusable probes actually consult cache1 while s.cache becomes nil.
	downNet := newWatchNet()
	downNet.ifaceDown = true
	clock.Advance(5 * time.Second)
	s.Force()
	pDown := s.Begin(downNet.graph(), time.Second)
	resDown := RunAll(context.Background(), pDown.Probes(), time.Second)
	if !pDown.Publish(resDown) {
		t.Fatal("forced failing pass was not published")
	}
	if s.cache != nil {
		t.Fatalf("cache after failing fresh pass = %v, want nil", s.cache)
	}
	// A duplicate Publish on an already-sealed pass (even after it expires)
	// must be refused without mutating s.cache, s.force, or s.requests.
	requestsBeforeDup := s.requests
	forceBeforeDup := s.force
	clock.Advance(2 * time.Hour)
	if pDown.Publish(resDown) {
		t.Fatal("duplicate Publish on expired sealed pass succeeded, want false")
	}
	if s.requests != requestsBeforeDup || s.force != forceBeforeDup {
		t.Fatalf("duplicate Publish on expired sealed pass mutated session state: force=%v/%v requests=%d/%d", s.force, forceBeforeDup, s.requests, requestsBeforeDup)
	}
	clock.Advance(-2 * time.Hour)
	close(release)
	wg.Wait()
	if _, reused := slowRes[ProbeQUIC].ReusedFrom(); !reused {
		t.Fatal("overlapping pass did not read shared cache1 concurrently")
	}

	// Recovery pass after nil cache must succeed and repopulate cleanly.
	clock.Advance(5 * time.Second)
	pRecover := s.Begin(n.graph(), time.Second)
	resRecover := RunAll(context.Background(), pRecover.Probes(), time.Second)
	if !pRecover.Publish(resRecover) {
		t.Fatal("recovery pass was not published")
	}
	if s.cache == nil || s.cache.len() == 0 {
		t.Fatal("recovery pass did not repopulate watchCache")
	}
}

func TestWatchRunAllSyncReuseRespectsWrappedReplacedNilAndMutatedProbes(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	// 1. Wrapping probes[i].Run after Begin (e.g., progress callback) must run.
	clock.Advance(5 * time.Second)
	p1 := s.Begin(n.graph(), time.Second)
	probes1 := slices.Clone(p1.Probes())
	quicIdx := findProbeIdx(t, probes1, ProbeQUIC)
	var wrappedCalled atomic.Int64
	orig := probes1[quicIdx].Run
	probes1[quicIdx].Run = func(ctx context.Context, deps map[ProbeID]ProbeResult) ProbeResult {
		wrappedCalled.Add(1)
		return orig(ctx, deps)
	}
	res1 := RunAll(context.Background(), probes1, time.Second)
	if wrappedCalled.Load() != 1 {
		t.Fatalf("caller-wrapped Run called %d times, want 1", wrappedCalled.Load())
	}
	if _, reused := res1[ProbeQUIC].ReusedFrom(); !reused {
		t.Fatal("caller-wrapped Run did not delegate to WatchPass reuse")
	}

	// 2. Replacing probes[i].Run after Begin must invoke the replacement.
	clock.Advance(5 * time.Second)
	p2 := s.Begin(n.graph(), time.Second)
	probes2 := slices.Clone(p2.Probes())
	var replacedCalled atomic.Int64
	probes2[quicIdx].Run = func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
		replacedCalled.Add(1)
		return ProbeResult{Status: StatusFail, Cause: "injected"}
	}
	res2 := RunAll(context.Background(), probes2, time.Second)
	if replacedCalled.Load() != 1 || res2[ProbeQUIC].Cause != "injected" {
		t.Fatalf("replaced Run: called=%d cause=%q, want 1/injected", replacedCalled.Load(), res2[ProbeQUIC].Cause)
	}

	// 3. Probe with Run == nil at Begin mutated in place to customFn must not reuse.
	clock.Advance(5 * time.Second)
	nilBase := n.graph()
	nilBase[quicIdx].Run = nil
	p3 := s.Begin(nilBase, time.Second)
	probes3 := p3.Probes()
	var customCalled atomic.Int64
	probes3[quicIdx].Run = func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
		customCalled.Add(1)
		return ProbeResult{Status: StatusPass, Detail: "custom"}
	}
	res3 := RunAll(context.Background(), probes3, time.Second)
	if customCalled.Load() != 1 || res3[ProbeQUIC].Detail != "custom" {
		t.Fatalf("post-Begin assigned Run: called=%d detail=%q, want 1/custom", customCalled.Load(), res3[ProbeQUIC].Detail)
	}

	// 4. Mutating Deps post-Begin disables matchesRunAll.
	clock.Advance(5 * time.Second)
	p4 := s.Begin(n.graph(), time.Second)
	mutProbes := slices.Clone(p4.Probes())
	mutProbes[quicIdx].Deps = append(slices.Clone(mutProbes[quicIdx].Deps), ProbeDNS)
	if p4.matchesRunAll(mutProbes) {
		t.Fatal("matchesRunAll accepted slice with modified Deps")
	}
}

func TestWatchResultNestedMutationIsolationAcrossReuse(t *testing.T) {
	clock := newWatchClock()
	s := NewWatchSession(clock.Now)
	base := []Probe{
		{ID: ProbeIface, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			return ProbeResult{Status: StatusPass, Iface: "eth0"}
		}},
		{ID: ProbeQUIC, Deps: []ProbeID{ProbeIface}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			return ProbeResult{
				Status:     StatusPass,
				Addrs:      []net.IP{net.ParseIP("198.51.100.7").To4()},
				SelectedIP: net.ParseIP("198.51.100.7").To4(),
				Source:     net.ParseIP("192.0.2.10").To4(),
				Families:   &FamilyConnectivity{IPv4: FamilyReachable},
				Portal:     &Portal{RedirectURL: "https://portal.example"},
				Routes: []RouteDecision{{
					Iface:     "eth0",
					Gateway:   net.ParseIP("192.0.2.1").To4(),
					Competing: []CompetingRoute{{Iface: "wlan0", Metric: 600}},
				}},
				Attempts: []Attempt{{IP: net.ParseIP("198.51.100.7").To4()}},
				alternateDefaults: map[string][]defaultRouteState{
					"ipv4": {{iface: "wlan0", gateway: net.ParseIP("192.0.2.2").To4(), metric: 600}},
				},
			}
		}},
	}

	p1 := s.Begin(base, time.Second)
	res1 := RunAll(context.Background(), p1.Probes(), time.Second)
	if !p1.Publish(res1) {
		t.Fatal("first pass was not published")
	}

	// Pass 2 reuses ProbeQUIC; verify reuse, then aggressively mutate every nested slice/pointer/map.
	clock.Advance(5 * time.Second)
	p2 := s.Begin(base, time.Second)
	res2 := RunAll(context.Background(), p2.Probes(), time.Second)
	q2 := res2[ProbeQUIC]
	sampled2, reused2 := q2.ReusedFrom()
	if !reused2 {
		t.Fatal("pass 2 did not reuse ProbeQUIC")
	}
	q2.Addrs[0][0] = 255
	q2.SelectedIP[0] = 255
	q2.Source[0] = 255
	q2.Families.IPv4 = FamilyUnreachable
	q2.Portal.RedirectURL = "mutated"
	q2.Routes[0].Gateway[0] = 255
	q2.Routes[0].Competing[0].Iface = "mutated"
	q2.Attempts[0].IP[0] = 255
	q2.alternateDefaults["ipv4"][0].iface = "mutated"
	q2.alternateDefaults["ipv4"][0].gateway[0] = 255
	if !p2.Publish(res2) {
		t.Fatal("second pass was not published")
	}

	// Pass 3 must still reuse the same sample and observe untouched nested fields.
	clock.Advance(5 * time.Second)
	p3 := s.Begin(base, time.Second)
	res3 := RunAll(context.Background(), p3.Probes(), time.Second)
	q3 := res3[ProbeQUIC]
	sampled3, reused3 := q3.ReusedFrom()
	if !reused3 || !sampled3.Equal(sampled2) {
		t.Fatalf("pass 3 reuse = (%v, %v), want reused from %v", sampled3, reused3, sampled2)
	}
	if !q3.Addrs[0].Equal(net.ParseIP("198.51.100.7")) ||
		!q3.SelectedIP.Equal(net.ParseIP("198.51.100.7")) ||
		!q3.Source.Equal(net.ParseIP("192.0.2.10")) ||
		q3.Families.IPv4 != FamilyReachable ||
		q3.Portal.RedirectURL != "https://portal.example" ||
		!q3.Routes[0].Gateway.Equal(net.ParseIP("192.0.2.1")) ||
		q3.Routes[0].Competing[0].Iface != "wlan0" ||
		!q3.Attempts[0].IP.Equal(net.ParseIP("198.51.100.7")) ||
		q3.alternateDefaults["ipv4"][0].iface != "wlan0" ||
		!q3.alternateDefaults["ipv4"][0].gateway.Equal(net.ParseIP("192.0.2.2")) {
		t.Fatalf("nested mutation on pass 2 corrupted pass 3 cached observation: %+v", q3)
	}
}

func TestWatchSingleReuseDecisionOnMiss(t *testing.T) {
	// Verify that once tryReuse misses (observation expired at watchMaxAge),
	// a backward wall-clock step before the worker starts cannot cause WatchPass.wrap
	// to reverse the decision and serve stale data.
	start := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	now := start
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var quicRuns atomic.Int64
	base := []Probe{
		{ID: ProbeIface, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			return ProbeResult{Status: StatusPass, Iface: "eth0"}
		}},
		{ID: ProbeQUIC, Deps: []ProbeID{ProbeIface}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
			quicRuns.Add(1)
			return ProbeResult{Status: StatusPass}
		}},
	}
	s := NewWatchSession(clock)
	p1 := s.Begin(base, time.Second)
	if !p1.Publish(RunAll(context.Background(), p1.Probes(), time.Second)) {
		t.Fatal("first pass was not published")
	}

	// Move past watchMaxAge while keeping lastFull fresh so per-row expiry decides.
	// Call order on pass 2: (1) Begin, (2) ProbeIface.wrap, (3) ProbeQUIC.tryReuse,
	// (4) ProbeQUIC.wrap. Step the clock back inside watchMaxAge right after call 3.
	now = start.Add(watchMaxAge + time.Second)
	s.lastFull = now
	var callNum atomic.Int64
	s.now = func() time.Time {
		n := callNum.Add(1)
		mu.Lock()
		defer mu.Unlock()
		t := now
		if n == 3 {
			now = start.Add(10 * time.Second)
		}
		return t
	}
	quicRuns.Store(0)
	p2 := s.Begin(base, time.Second)
	res2 := RunAll(context.Background(), p2.Probes(), time.Second)
	if _, reused := res2[ProbeQUIC].ReusedFrom(); reused {
		t.Fatal("worker reversed tryReuse miss after backward clock step")
	}
	if got := quicRuns.Load(); got != 1 {
		t.Fatalf("QUIC runs = %d, want 1 after tryReuse miss", got)
	}
	if got := callNum.Load(); got != 4 {
		t.Fatalf("clock calls = %d, want 4 (Begin, Iface.wrap, QUIC.tryReuse, QUIC.wrap)", got)
	}
}

func TestWatchDAGRetainedMemoryBounded(t *testing.T) {
	base := ProbePlan(watchTarget(), DefaultPublicDNS, true)
	var sink *watchDAG
	br := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			sink = compileWatchDAG(base)
		}
	})
	if sink == nil {
		t.Fatal("compileWatchDAG returned nil")
	}
	// Production 13-probe graph metadata (including temporary compilation scratch)
	// should stay small (a few KiB per WatchSession).
	bytesPerCompile := br.AllocedBytesPerOp()
	t.Logf("compileWatchDAG(13 probes): %d B/op, %d allocs/op", bytesPerCompile, br.AllocsPerOp())
	if bytesPerCompile > 8<<10 {
		t.Fatalf("compileWatchDAG allocated %d B, exceeds 8 KiB bound", bytesPerCompile)
	}

	// Switching from a large graph back to the production graph must replace s.dag
	// completely without retaining large backing arrays.
	s := NewWatchSession(newWatchClock().Now)
	large := schedulerGraph(500, "wide")
	s.Begin(large, time.Second)
	if len(s.dag.ids) != 500 {
		t.Fatalf("large dag ids = %d, want 500", len(s.dag.ids))
	}
	s.Begin(base, time.Second)
	if len(s.dag.ids) != len(base) || cap(s.dag.ids) != len(base) || cap(s.dag.deps) > 32 {
		t.Fatalf("small dag retained oversized backing slices: len=%d cap(ids)=%d cap(deps)=%d", len(s.dag.ids), cap(s.dag.ids), cap(s.dag.deps))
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
