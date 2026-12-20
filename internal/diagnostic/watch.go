package diagnostic

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// watchMaxAge bounds how long a passing protocol observation may stand in for
// a fresh run. It is also the safety refresh: a change that no fresh row can
// see is found by the next run of the observation, at most this long after it
// was sampled. A route, address, link, rule or nexthop change reported by
// Invalidate ends the stand-in sooner. Without a route event source, watchMaxAge
// is the only bound.
const watchMaxAge = 60 * time.Second

// watchReusable lists the rows a Watch pass may answer from its last passing
// observation. Every other row runs on every pass: the interface, Wi-Fi, system
// DNS, public DNS, the reference TCP egress, the target's TCP connect, and path
// MTU. Public DNS is fresh because reconcileDNS compares its answers with the
// system answers of the same pass. Path MTU is fresh because it sends its payload
// on every pass, and that transfer is the measurement. The rest are the liveness
// signals the reusable rows are keyed on. A row added later is fresh until
// someone lists it here.
var watchReusable = map[ProbeID]bool{
	ProbeTLS:          true,
	ProbeHTTP:         true,
	ProbeHTTPS:        true,
	ProbeSSH:          true,
	ProbeSMTP:         true,
	ProbeQUIC:         true,
	ProbeDNSEncrypted: true,
	ProbeProxy:        true,
}

// WatchSession holds what one Watch session may reuse between passes. A target
// switch or a different probe selection needs a new session. Only the owner
// that publishes passes may touch it: the Update loop in the TUI, or the loop
// in headless Watch.
type WatchSession struct {
	now func() time.Time
	// unbiased reads the unbiased interrupt-time count, which a suspend does not
	// advance. It is nil where the monotonic clock already stops in a suspend;
	// see SystemUnbiasedClock.
	unbiased func() (uint64, bool)
	cache    *watchCache
	// last is the verdict of every row in the last published pass.
	last map[ProbeID]watchVerdict
	// path names the routes the rows that run on every pass measured in the last
	// published pass. A reused row describes the path it was sampled on, so a
	// pass that measured a different path is not published with it.
	path string
	// settled says the last published pass was OK: every row reported and none
	// failed. Only a settled session reuses a row. After a failing pass, every
	// row runs again, so a failure is followed, and its recovery confirmed, on
	// evidence measured in full.
	settled bool
	// lastFull is when the last published pass that reused no row began. Every
	// row in such a pass was measured by it, so it is the newest whole
	// measurement the session holds.
	lastFull time.Time
	// force makes the next pass acquire every row fresh. It stays set until a
	// pass that ran fresh is published, so a cancelled forced pass is retried.
	force bool
	// requests counts each request for a fresh pass, from Force or from a
	// discarded pass. A pass records the count when it begins. Publishing clears
	// force only if no request came after that, so a retest that arrives while a
	// pass runs still gets its fresh pass.
	requests uint64
	// generation counts the route, address, link, rule and nexthop changes reported
	// to this session by Invalidate. An observation records the generation its pass
	// began with, and is reused only while the session still has that generation.
	// It is atomic because a route event source calls Invalidate from its own goroutine.
	generation atomic.Uint64
	// feed is the running route-event subscription, if FollowRouteEvents started
	// one. Only the owner that publishes passes touches it.
	feed *routeFeed
	// dag caches immutable topology metadata for the last probe graph passed to
	// Begin. Rebuilt automatically whenever IDs, dependencies, or fresh flags change.
	dag *watchDAG
}

// watchCache is an immutable snapshot of reusable probe observations shared
// read-only between WatchSession and in-flight WatchPass instances. Callers
// must never mutate entries after construction; every change constructs a new
// *watchCache so overlapping passes cannot race on a shared map.
type watchCache struct {
	entries map[ProbeID]watchObservation
}

func (c *watchCache) get(id ProbeID) (watchObservation, bool) {
	if c == nil {
		return watchObservation{}, false
	}
	ob, ok := c.entries[id]
	return ob, ok
}

func (c *watchCache) len() int {
	if c == nil {
		return 0
	}
	return len(c.entries)
}

func (c *watchCache) without(id ProbeID) *watchCache {
	if c == nil {
		return nil
	}
	if _, ok := c.entries[id]; !ok {
		return c
	}
	if len(c.entries) == 1 {
		return nil
	}
	next := make(map[ProbeID]watchObservation, len(c.entries)-1)
	for k, v := range c.entries {
		if k != id {
			next[k] = v
		}
	}
	return &watchCache{entries: next}
}

// ancestorRef identifies one transitive ancestor of a reusable probe and its
// slot in WatchPass.fps (-1 when the dependency ID is not present in the graph).
type ancestorRef struct {
	id   ProbeID
	slot int
}

// ancestorInput records one ancestor's fingerprint at the time a reusable probe
// was sampled, stored in sorted ID order matching watchDAG.ancestors.
type ancestorInput struct {
	id ProbeID
	fp string
}

// watchFP stores a finished row's fingerprint in WatchPass.fps.
type watchFP struct {
	fp string
	ok bool
}

// watchDAG holds immutable topology metadata derived solely from a probe
// slice's (ID, Deps, fresh) structure. It owns private copies of IDs and Deps
// so caller mutations cannot corrupt it.
type watchDAG struct {
	sched         schedulerDAG
	ids           []ProbeID
	fresh         []bool
	deps          []ProbeID
	depRanges     [][2]int
	depth         int
	reusable      []bool
	reusableCount int
	ancestors     [][]ancestorRef
	fpSlot        []int
	fpCount       int
}

func (d *watchDAG) matches(base []Probe, checkFresh bool) bool {
	if d == nil || len(d.ids) != len(base) {
		return false
	}
	for i, p := range base {
		r := d.depRanges[i]
		if d.ids[i] != p.ID || (checkFresh && d.fresh[i] != p.fresh) || !slices.Equal(d.deps[r[0]:r[1]], p.Deps) {
			return false
		}
	}
	return true
}

func compileWatchDAG(base []Probe) *watchDAG {
	n := len(base)
	if n == 0 {
		return &watchDAG{}
	}
	sched := buildSchedulerDAG(base)
	slotCount := len(sched.idIndex)
	totalDeps := 0
	for _, p := range base {
		totalDeps += len(p.Deps)
	}
	ids := make([]ProbeID, n)
	fresh := make([]bool, n)
	deps := make([]ProbeID, 0, totalDeps)
	depRanges := make([][2]int, n)
	reusable := make([]bool, n)
	reusableCount := 0
	direct := make([][]ProbeID, slotCount)
	inBase := make([]bool, slotCount)
	for i, p := range base {
		ids[i] = p.ID
		fresh[i] = p.fresh
		start := len(deps)
		deps = append(deps, p.Deps...)
		depRanges[i] = [2]int{start, len(deps)}
		slot := sched.slotOf(i)
		direct[slot] = deps[start:]
		inBase[slot] = true
		if watchReusable[p.ID] && !p.fresh {
			reusable[i] = true
			reusableCount++
		}
	}

	memo := make([]int, slotCount)
	var depthOf func(int) int
	depthOf = func(slot int) int {
		if d := memo[slot]; d != 0 {
			return d
		}
		memo[slot] = 1
		longest := 0
		for _, dep := range direct[slot] {
			longest = max(longest, depthOf(sched.idIndex[dep]))
		}
		memo[slot] = longest + 1
		return memo[slot]
	}
	depth := 0
	for i := range base {
		depth = max(depth, depthOf(sched.slotOf(i)))
	}

	slotFP := make([]int, slotCount)
	for s := range slotFP {
		slotFP[s] = -1
	}
	fpCount := 0
	var ancestors [][]ancestorRef
	if reusableCount > 0 {
		ancestors = make([][]ancestorRef, n)
		seen := make([]int, slotCount)
		var stack []ProbeID
		for i := range base {
			if !reusable[i] {
				continue
			}
			gen := i + 1
			r := depRanges[i]
			stack = append(stack[:0], deps[r[0]:r[1]]...)
			var anc []ancestorRef
			for len(stack) > 0 {
				id := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				slot := sched.idIndex[id]
				if seen[slot] == gen {
					continue
				}
				seen[slot] = gen
				fp := -1
				if inBase[slot] {
					if slotFP[slot] < 0 {
						slotFP[slot] = fpCount
						fpCount++
					}
					fp = slotFP[slot]
				}
				anc = append(anc, ancestorRef{id: id, slot: fp})
				stack = append(stack, direct[slot]...)
			}
			slices.SortFunc(anc, func(a, b ancestorRef) int {
				return cmp.Compare(a.id, b.id)
			})
			ancestors[i] = anc
		}
	}
	fpSlot := make([]int, n)
	for i := range base {
		fpSlot[i] = slotFP[sched.slotOf(i)]
	}
	return &watchDAG{
		sched:         sched,
		ids:           ids,
		fresh:         fresh,
		deps:          deps,
		depRanges:     depRanges,
		depth:         depth,
		reusable:      reusable,
		reusableCount: reusableCount,
		ancestors:     ancestors,
		fpSlot:        fpSlot,
		fpCount:       fpCount,
	}
}

// watchObservation is one passing, reusable row and the evidence it was
// sampled from. Its result is a private copy that no pass changes.
type watchObservation struct {
	result      ProbeResult
	fingerprint string
	sampled     time.Time
	// generation is the session generation when the pass that sampled this row
	// began. It is taken at Begin, not when the row finishes, so a change that
	// lands while the row runs still makes the observation stale.
	generation uint64
	// inputs is the fingerprint of every row this one reads, directly or through
	// another row, when it was sampled. Reuse needs each of them unchanged. Only
	// direct dependencies would miss a change that reaches a row through a
	// dependency whose own result stayed the same.
	inputs []ancestorInput
}

// watchVerdict is what a pass says about one row, without the evidence behind
// it. A pass is confirmed when its verdicts match the last published pass.
type watchVerdict struct {
	status Status
	cause  string
}

// NewWatchSession returns a session whose first pass is fresh. A nil clock
// means time.Now.
func NewWatchSession(now func() time.Time) *WatchSession {
	if now == nil {
		now = time.Now
	}
	return &WatchSession{now: now, unbiased: SystemUnbiasedClock, force: true}
}

// Force makes the next pass acquire every row fresh. A user-requested retest
// asks for it.
func (s *WatchSession) Force() {
	s.force = true
	s.requests++
}

// Invalidate reports a route, address, link, rule or nexthop change. Every
// reusable observation sampled before the call is refused from now on, so the
// next pass runs those rows fresh instead of waiting out watchMaxAge. The rows that
// always run are untouched, and the pass is not forced: a pass that reuses nothing
// is published as fresh.
//
// It is safe from any goroutine, and repeated calls only move the generation
// on, so a burst of events costs one fresh pass, not one per event. A change
// reported while a pass runs refuses reuse from the next row that asks, and
// the rows that already answered are kept until the next pass.
//
// Every change refuses every reusable row, whatever address family it names.
// An IPv4 path can leave through an IPv6 underlay: an XFRM policy adds no device
// that a route lookup names, and a tunnel kind missing from encapsulatingKinds
// reads as direct. An IPv6 message therefore does not prove that an IPv4 row is
// unaffected, so no event is scoped to a family.
func (s *WatchSession) Invalidate() {
	s.generation.Add(1)
}

// Begin starts one pass over base, the probe graph of this session's target.
// timeout is the per-probe timeout the pass runs under, the same value given to
// RunAll. Run the probes Begin returns, then give the results to Publish.
//
// A pass acquires every row when the session is forced, when the last
// published pass was not settled, or when the last whole measurement is no
// longer within watchMaxAge. The last rule is what bounds the age of a whole
// measurement. Rows that reach their maximum age at different times, after an
// input changed, could otherwise leave no pass in which every row was measured.
func (s *WatchSession) Begin(base []Probe, timeout time.Duration) *WatchPass {
	if !s.dag.matches(base, true) {
		s.dag = compileWatchDAG(base)
	}
	dag := s.dag
	at := s.now()
	pass := &WatchPass{
		session:    s,
		dag:        dag,
		at:         at,
		window:     passWindowForDepth(dag.depth, timeout),
		force:      s.force || !s.settled || !within(at, s.lastFull),
		requested:  s.requests,
		cache:      s.cache,
		generation: s.generation.Load(),
	}
	if dag.fpCount > 0 {
		pass.fps = make([]watchFP, dag.fpCount)
	}
	if s.unbiased != nil {
		if ticks, ok := s.unbiased(); ok {
			pass.unbiased, pass.start, pass.hasUnbiased = s.unbiased, ticks, true
		} else {
			// The platform has the count but cannot read it now. The pass keeps
			// watchMaxAge, so it claims no more protection than that bound gives.
			pass.window = watchMaxAge
		}
	}
	pass.probes = make([]Probe, len(base))
	for i, probe := range base {
		probe.watchPass = pass
		probe.watchIdx = int32(i)
		pass.probes[i] = pass.wrap(i, probe)
	}
	return pass
}

// passWindow is how long after Begin a pass may still publish. The window is
// watchMaxAge unless the probes may legitimately run longer. Each rung of the
// deepest dependency chain spends at most one timeout, and the factor of two
// leaves room for a probe that returns just past its deadline. So a pass that
// honors its deadlines finishes inside the window, whatever the timeout is.
func passWindow(base []Probe, timeout time.Duration) time.Duration {
	return passWindowForDepth(chainDepth(base), timeout)
}

func passWindowForDepth(depth int, timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	limit := time.Duration(2 * depth)
	if limit == 0 {
		return watchMaxAge
	}
	// --timeout has no upper bound outside peer mode, so the product saturates
	// rather than wrapping negative, which would refuse every pass.
	if timeout > math.MaxInt64/limit {
		return math.MaxInt64
	}
	return max(watchMaxAge, timeout*limit)
}

// chainDepth returns how many rows lie on the longest dependency chain in base,
// the row itself included. A cycle is a graph bug that the budget test rejects;
// here it only has to terminate.
func chainDepth(base []Probe) int {
	deps := make(map[ProbeID][]ProbeID, len(base))
	for _, p := range base {
		deps[p.ID] = p.Deps
	}
	memo := make(map[ProbeID]int, len(base))
	var depth func(ProbeID) int
	depth = func(id ProbeID) int {
		if d, ok := memo[id]; ok {
			return d
		}
		memo[id] = 1
		longest := 0
		for _, dep := range deps[id] {
			longest = max(longest, depth(dep))
		}
		memo[id] = longest + 1
		return memo[id]
	}
	deepest := 0
	for _, p := range base {
		deepest = max(deepest, depth(p.ID))
	}
	return deepest
}

// WatchPass is one pass of a Watch session. Its probes run concurrently, so
// they touch only the immutable cache snapshot from Begin, immutable dag
// metadata, and their own per-pass records guarded by mu. The session changes
// only in Publish, which never mutates s.cache in place.
type WatchPass struct {
	session    *WatchSession
	dag        *watchDAG
	at         time.Time
	force      bool
	requested  uint64
	generation uint64
	window     time.Duration // how long after at the pass may publish; see passWindow
	// unbiased and start hold the unbiased count when the pass began.
	// hasUnbiased says that count was readable, so publication checks it too.
	unbiased    func() (uint64, bool)
	start       uint64
	hasUnbiased bool
	probes      []Probe
	cache       *watchCache
	// reuseMissed tracks probe indices (0..63) where RunAll's synchronous
	// tryReuse missed, so WatchPass.wrap skips a redundant reuse check and
	// cannot reverse a miss across a backward clock step. Indices >= 64 bypass
	// the bitmask safely and fall back to wrap re-evaluating reuse (shipped
	// graphs have at most 15 probes).
	reuseMissed atomic.Uint64

	mu sync.Mutex
	// sealed is set by Publish before detaching ran into an immutable
	// *watchCache, blocking late worker writes and duplicate Publish calls.
	sealed bool
	ran    map[ProbeID]watchObservation
	reused map[ProbeID]bool
	// fps holds each ancestor row's fingerprint, indexed by dag.fpSlot, so a row
	// computes its own once however many rows depend on it.
	fps []watchFP
}

// watchWrapRunPC is the code entry point shared by closures created in
// WatchPass.wrap. funcPC uses reflect.Value.Pointer rather than unsafe, so it
// checks the closure code PC rather than per-closure heap identity: it detects
// caller-wrapped, replaced, or post-Begin-assigned Probe.Run functions, while
// matchesRunAll validates per-element (watchPass, watchIdx) and topology.
// Splicing a WatchPass.wrap closure from another pass or probe onto an intact
// Probe shares this PC; no production path does so.
var watchWrapRunPC = funcPC((&WatchPass{
	dag: &watchDAG{reusable: []bool{true}, fpSlot: []int{-1}},
}).wrap(0, Probe{
	Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ProbeResult{} },
}).Run)

func funcPC(fn func(context.Context, map[ProbeID]ProbeResult) ProbeResult) uintptr {
	if fn == nil {
		return 0
	}
	return reflect.ValueOf(fn).Pointer()
}

// Probes returns the graph to run. The probes are the same rows as the graph
// Begin was given, with each reusable row consulting the session before it runs.
func (p *WatchPass) Probes() []Probe {
	return p.probes
}

// Prevent inlining so watchWrapRunPC and Begin instantiate closures with the
// exact same underlying code PC across compiler optimizations.
//
//go:noinline
func (p *WatchPass) wrap(idx int, probe Probe) Probe {
	run := probe.Run
	if run == nil {
		return probe
	}
	reusable := p.dag.reusable[idx]
	fpSlot := p.dag.fpSlot[idx]
	if !reusable && fpSlot < 0 {
		return probe
	}
	id := probe.ID
	probe.Run = func(ctx context.Context, in map[ProbeID]ProbeResult) ProbeResult {
		sampled := p.session.now()
		if reusable && ctx.Err() == nil && (idx >= 64 || p.reuseMissed.Load()&(1<<uint(idx)) == 0) {
			if r, fp, ok := p.reuse(idx, id, sampled); ok {
				if fpSlot >= 0 {
					p.setFingerprint(fpSlot, fp)
				}
				return r
			}
		}
		r := run(ctx, in)
		if fpSlot >= 0 || (reusable && r.Status == StatusPass) {
			fp := fingerprint(r)
			if fpSlot >= 0 {
				p.setFingerprint(fpSlot, fp)
			}
			if reusable && r.Status == StatusPass {
				p.record(idx, id, fp, sampled, r)
			}
		}
		return r
	}
	return probe
}

// matchesRunAll reports whether probes is an intact slice produced by this
// pass whose topology and fresh flags still match p.dag.
func (p *WatchPass) matchesRunAll(probes []Probe) bool {
	if p == nil || p.dag == nil || !p.dag.matches(probes, true) {
		return false
	}
	for i := range probes {
		if probes[i].watchPass != p || int(probes[i].watchIdx) != i {
			return false
		}
	}
	return true
}

// tryReuse answers a reusable row synchronously for RunAll once all its
// prerequisites have completed, avoiding worker goroutine, timer, and deps map
// overhead when a cached observation is valid and probe.Run was not wrapped or
// replaced by the caller.
func (p *WatchPass) tryReuse(idx int, probe Probe) (ProbeResult, bool) {
	if p == nil || p.dag == nil || p.force || idx < 0 || idx >= len(p.dag.reusable) || !p.dag.reusable[idx] || p.dag.ids[idx] != probe.ID {
		return ProbeResult{}, false
	}
	if idx < 64 && p.reuseMissed.Load()&(1<<uint(idx)) != 0 {
		return ProbeResult{}, false
	}
	if funcPC(probe.Run) != watchWrapRunPC {
		return ProbeResult{}, false
	}
	ob, ok := p.cache.get(probe.ID)
	if !ok || ob.generation != p.session.generation.Load() {
		if idx < 64 {
			p.reuseMissed.Or(1 << uint(idx))
		}
		return ProbeResult{}, false
	}
	r, fp, ok := p.reuse(idx, probe.ID, p.session.now())
	if !ok {
		if idx < 64 {
			p.reuseMissed.Or(1 << uint(idx))
		}
		return ProbeResult{}, false
	}
	if fpSlot := p.dag.fpSlot[idx]; fpSlot >= 0 {
		p.setFingerprint(fpSlot, fp)
	}
	return r, true
}

// inWindow reports whether an age is inside a window. A negative age means the
// clock went back, and nothing is trusted from it.
func inWindow(age, window time.Duration) bool {
	return age >= 0 && age < window
}

// within reports whether a measurement taken at then is still inside its window
// at now. Times without a monotonic reading compare on the wall clock alone.
func within(now, then time.Time) bool {
	mono, wall := elapsed(now, then)
	return fresh(mono, wall)
}

// elapsed returns the time from then to now on the monotonic clock and on the
// wall clock. Round(0) strips the monotonic reading, so the second value is wall.
func elapsed(now, then time.Time) (mono, wall time.Duration) {
	return now.Sub(then), now.Round(0).Sub(then.Round(0))
}

// fresh reports whether a measurement is inside its window on both clocks. The
// monotonic age does not count a suspend on some systems, as the time package
// documents, so alone it would let a measurement from before a suspend stand.
// The wall age advances through a suspend and refuses it. The monotonic age
// bounds a wall clock that steps back, which the wall age alone would extend
// without limit.
func fresh(mono, wall time.Duration) bool {
	return inWindow(mono, watchMaxAge) && inWindow(wall, watchMaxAge)
}

// Clock drift allowance bounds. The floor covers reads of the two clocks landing
// at different moments. The slew term is 500 ppm, the Linux kernel's NTP frequency
// limit (MAXFREQ in timex.h), taken as the bound for a clock whose monotonic source
// is not slewed. Linux CLOCK_MONOTONIC follows frequency adjustments (clock_gettime(2)),
// so there the term does no work. The cap keeps a suspend of a minute or more
// visible however long the pass runs, on a system whose monotonic clock stops in a
// suspend.
const (
	driftFloor = time.Second
	driftCap   = 10 * time.Second
)

// driftAllowance returns how far the wall clock may move away from the monotonic
// clock over a pass that ran mono long. The cap is what stops a long timeout from
// hiding a suspend on a system whose monotonic clock stops in one: the suspend
// shows as drift, so the allowance may not reach the freshness limit.
func driftAllowance(mono time.Duration) time.Duration {
	return min(driftFloor+mono/2000, driftCap)
}

// passCurrent reports whether a pass that began mono ago on the monotonic clock
// and wall ago on the wall clock may publish, inside window. The wall clock runs
// through a suspend, so the window refuses a pass that a suspend carried past it.
// A suspend that stops the monotonic clock shows as wall minus monotonic, and that
// drift is refused even inside the window once it exceeds driftAllowance. A system
// whose monotonic clock runs through a suspend shows no drift, so there the window
// alone stands. Both ages lie in [0, window) before the difference is taken, so
// the subtraction cannot overflow.
func passCurrent(mono, wall, window time.Duration) bool {
	if !inWindow(mono, window) || !inWindow(wall, window) {
		return false
	}
	drift := wall - mono
	if drift < 0 {
		drift = -drift
	}
	return drift <= driftAllowance(mono)
}

// unbiasedTick is one unit of the unbiased count, which Windows reports in 100 ns.
const unbiasedTick = 100 * time.Nanosecond

// ticksElapsed returns the time from start to end on the unbiased count. A count
// that moved backward is not a measurement, so it returns -1, which refuses the
// pass. A difference too large for a Duration saturates.
func ticksElapsed(start, end uint64) time.Duration {
	if end < start {
		return -1
	}
	ticks := end - start
	if ticks > math.MaxInt64/uint64(unbiasedTick) {
		return math.MaxInt64
	}
	return time.Duration(ticks) * unbiasedTick
}

// unbiasedCurrent reports whether the unbiased count agrees with the monotonic
// clock over a pass. Where the monotonic clock counts a suspend and the count does
// not, the gap between the two is the suspend. The allowance is the one passCurrent
// gives the monotonic age, so the two checks share one bound. Both ages lie in
// [0, window) before the difference is taken, so the subtraction cannot overflow.
func unbiasedCurrent(mono, working, window time.Duration) bool {
	if !inWindow(mono, window) || !inWindow(working, window) {
		return false
	}
	drift := mono - working
	if drift < 0 {
		drift = -drift
	}
	return drift <= driftAllowance(mono)
}

// reuse answers a row from its passing observation when nothing it was sampled
// from has changed, and the observation is within watchMaxAge. It never answers
// a forced pass.
func (p *WatchPass) reuse(idx int, id ProbeID, now time.Time) (ProbeResult, string, bool) {
	if p.force {
		return ProbeResult{}, "", false
	}
	ob, ok := p.cache.get(id)
	if !ok {
		return ProbeResult{}, "", false
	}
	// Read live, not from the pass: a change reported while this pass runs
	// refuses every observation sampled before it, from here on.
	if ob.generation != p.session.generation.Load() {
		return ProbeResult{}, "", false
	}
	if !within(now, ob.sampled) {
		return ProbeResult{}, "", false
	}
	anc := p.dag.ancestors[idx]
	if len(ob.inputs) != len(anc) {
		return ProbeResult{}, "", false
	}
	p.mu.Lock()
	if p.sealed {
		p.mu.Unlock()
		return ProbeResult{}, "", false
	}
	for k, a := range anc {
		if a.slot < 0 {
			p.mu.Unlock()
			return ProbeResult{}, "", false
		}
		fp := p.fps[a.slot]
		if !fp.ok || ob.inputs[k].id != a.id || fp.fp != ob.inputs[k].fp {
			p.mu.Unlock()
			return ProbeResult{}, "", false
		}
	}
	if p.reused == nil {
		p.reused = make(map[ProbeID]bool, p.dag.reusableCount)
	}
	p.reused[id] = true
	p.mu.Unlock()
	// The reused copy did not run this pass, so it reports no duration and no
	// socket: the socket it names belonged to the graph of the pass that sampled
	// it, and that graph has been released. Its attempts keep their addresses and
	// outcomes, which are the evidence.
	r := cloneProbeResult(ob.result)
	r.Dur = 0
	r.acquisition = 0
	r.reusedFrom = ob.sampled
	for i := range r.Attempts {
		r.Attempts[i].Dur = 0
	}
	return r, ob.fingerprint, true
}

// Fresh reports whether every row in a published pass was measured by that
// pass. It is false when any row was answered from an earlier one. Only a fresh
// pass measures the whole graph, so it is the only kind a caller may record as
// one run's evidence.
func (p *WatchPass) Fresh() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reused) == 0
}

// Straddled reports whether the session's generation moved while this pass was
// in flight. A pass that straddles a route change can hold rows from before the
// change and rows from after it, so it describes no single network state. It is
// still published and, when fresh, still counts as a run; a caller that keeps
// baselines must not take a healthy straddled pass as one.
func (p *WatchPass) Straddled() bool {
	return p.session.generation.Load() != p.generation
}

func (p *WatchPass) record(idx int, id ProbeID, fp string, sampled time.Time, r ProbeResult) {
	anc := p.dag.ancestors[idx]
	inputs := make([]ancestorInput, len(anc))
	p.mu.Lock()
	for k, a := range anc {
		if a.slot < 0 || !p.fps[a.slot].ok {
			p.mu.Unlock()
			// A row runs only after every row it reads has finished, because a
			// failed or skipped one blocks it. A gap here means nothing can be
			// checked later, so nothing is kept.
			return
		}
		inputs[k] = ancestorInput{id: a.id, fp: p.fps[a.slot].fp}
	}
	p.mu.Unlock()
	ob := watchObservation{
		result:      cloneProbeResult(r),
		fingerprint: fp,
		sampled:     sampled,
		generation:  p.generation,
		inputs:      inputs,
	}
	p.mu.Lock()
	if p.sealed {
		p.mu.Unlock()
		return
	}
	if p.ran == nil {
		p.ran = make(map[ProbeID]watchObservation, p.dag.reusableCount)
	}
	p.ran[id] = ob
	p.mu.Unlock()
}

func (p *WatchPass) setFingerprint(slot int, fp string) {
	p.mu.Lock()
	if !p.sealed {
		p.fps[slot] = watchFP{fp: fp, ok: true}
	}
	p.mu.Unlock()
}

// Publish takes the finished pass's results, after the diagnosis has been
// finalized, and reports whether they may be recorded. A pass is refused first
// when it is no longer current: it began more than its window ago (see
// passWindow), or a row it reused has aged out. Such a pass is discarded and the
// next one runs fresh.
// Otherwise a forced pass, and a pass that reused no row, is published: every
// row in it is fresh. A pass that reused a row is published only when every row
// has the same status and cause as in the last published pass, and the routes
// its rows that always run measured are the same. Such a pass may still carry
// new addresses, because a row whose inputs changed was run again. A reused
// pass whose verdicts or routes differ may have judged a change against
// evidence older than this pass, so nothing from it is kept and the next pass
// runs fresh. When Publish returns false, the caller runs the next pass straight
// away.
//
// Publish also records whether the session may reuse at all. Only a pass whose
// results are OK settles it, and only a pass that reused no row moves lastFull.
// Fresh tells a caller which of the two a published pass was.
func (p *WatchPass) Publish(results map[ProbeID]ProbeResult) bool {
	s := p.session
	sameVerdicts := verdictsMatch(s.last, results)
	var pathScratch [512]byte
	pathBytes := appendPathKey(pathScratch[:0], results)
	samePath := string(pathBytes) == s.path
	now := s.now()
	timesOK := p.currentTimes(now)
	p.mu.Lock()
	if p.sealed {
		p.mu.Unlock()
		return false
	}
	if !timesOK || !p.reusedCurrentLocked(now) {
		p.mu.Unlock()
		s.force = true
		s.requests++
		return false
	}
	reused := len(p.reused)
	if !p.force && reused > 0 && (!sameVerdicts || !samePath) {
		p.mu.Unlock()
		s.force = true
		s.requests++
		return false
	}
	// Sealing and detaching p.ran under p.mu ensures exclusive ownership of
	// any map transferred to *watchCache with zero copy. When nothing ran and
	// reused == p.cache.len(), p.reused is strictly a subset of p.cache, so
	// p.cache already holds the exact published observation set.
	p.sealed = true
	var nextCache *watchCache
	switch {
	case len(p.ran) == 0 && reused == p.cache.len():
		nextCache = p.cache
	case reused == 0:
		if len(p.ran) > 0 {
			nextCache = &watchCache{entries: p.ran}
			p.ran = nil
		}
	default:
		next := make(map[ProbeID]watchObservation, len(p.ran)+reused)
		for id, ob := range p.ran {
			next[id] = ob
		}
		for id := range p.reused {
			if ob, ok := p.cache.get(id); ok {
				next[id] = ob
			}
		}
		nextCache = &watchCache{entries: next}
		p.ran = nil
	}
	p.mu.Unlock()
	s.cache = nextCache
	if !sameVerdicts {
		verdicts := make(map[ProbeID]watchVerdict, len(results))
		for id, r := range results {
			verdicts[id] = watchVerdict{status: r.Status, cause: r.Cause}
		}
		s.last = verdicts
	}
	if !samePath {
		s.path = string(pathBytes)
	}
	s.settled = p.settledBy(results)
	if reused == 0 {
		s.lastFull = p.at
	}
	if s.requests == p.requested {
		s.force = false
	}
	return true
}

func verdictsMatch(last map[ProbeID]watchVerdict, results map[ProbeID]ProbeResult) bool {
	if len(last) != len(results) {
		return false
	}
	for id, r := range results {
		v, ok := last[id]
		if !ok || v.status != r.Status || v.cause != r.Cause {
			return false
		}
	}
	return true
}

// currentTimes reports whether the pass window and platform unbiased clock are
// still current at now. Publish checks reused observations' watchMaxAge under
// p.mu via reusedCurrentLocked.
func (p *WatchPass) currentTimes(now time.Time) bool {
	mono, wall := elapsed(now, p.at)
	if !passCurrent(mono, wall, p.window) {
		return false
	}
	if p.hasUnbiased {
		ticks, ok := p.unbiased()
		if !ok || !unbiasedCurrent(mono, ticksElapsed(p.start, ticks), p.window) {
			return false
		}
	}
	return true
}

func (p *WatchPass) reusedCurrentLocked(now time.Time) bool {
	for id := range p.reused {
		ob, ok := p.cache.get(id)
		if !ok || !within(now, ob.sampled) {
			return false
		}
	}
	return true
}

// settledBy reports whether results are OK over the rows this pass ran.
func (p *WatchPass) settledBy(results map[ProbeID]ProbeResult) bool {
	for _, probe := range p.probes {
		r, reported := results[probe.ID]
		if !okResult(r, reported) {
			return false
		}
	}
	return true
}

type pathDecision struct {
	id ProbeID
	r  *RouteDecision
}

// appendPathKey encodes the routes the rows that run on every pass measured.
// Each decision contributes its row, interface, next hop, source, and tunnel
// state. The destination is left out, because a target's chosen address can
// rotate while its route stays the same. Reusable rows are left out, even when
// they carry routes: whether one was reused depends on the pass before, so its
// routes would change the key on the pass after it was run, and every other
// pass would be discarded. The rows that always run are the path evidence each
// pass has in common.
func appendPathKey(b []byte, results map[ProbeID]ProbeResult) []byte {
	var stack [16]pathDecision
	decisions := stack[:0]
	for id, r := range results {
		if watchReusable[id] || len(r.Routes) == 0 {
			continue
		}
		for i := range r.Routes {
			decisions = append(decisions, pathDecision{id: id, r: &r.Routes[i]})
		}
	}
	slices.SortFunc(decisions, comparePathDecision)
	for _, d := range decisions {
		b = appendFingerprintString(b, string(d.id))
		b = appendFingerprintString(b, d.r.Iface)
		b = appendFingerprintIP(b, d.r.Gateway)
		b = appendFingerprintIP(b, d.r.Source)
		b = appendFingerprintString(b, string(d.r.Tunnel))
	}
	return b
}

func comparePathDecision(a, b pathDecision) int {
	if c := cmp.Compare(a.id, b.id); c != 0 {
		return c
	}
	if c := cmp.Compare(a.r.Iface, b.r.Iface); c != 0 {
		return c
	}
	if c := compareIP(a.r.Gateway, b.r.Gateway); c != 0 {
		return c
	}
	if c := compareIP(a.r.Source, b.r.Source); c != 0 {
		return c
	}
	return cmp.Compare(a.r.Tunnel, b.r.Tunnel)
}

func compareIP(a, b net.IP) int {
	ka, ba := canonicalIP(a)
	kb, bb := canonicalIP(b)
	if ka != kb {
		return cmp.Compare(ka, kb)
	}
	return bytes.Compare(ba, bb)
}

func canonicalIP(ip net.IP) (byte, []byte) {
	if len(ip) == 0 {
		return 0, nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return 4, ip4
	}
	if len(ip) == net.IPv6len {
		return 6, ip
	}
	return 9, ip
}

// fingerprint names what a row tells the rows built on it and the diagnosis: its
// outcome, and the addresses, interface, routes, and family state it was
// measured through. Duration, detail text, and attempt timing are left out, so a
// row that measures the same thing again compares equal.
//
// The encoding is a canonical, length-prefixed binary representation so equality
// is exact without hash collisions or fmt reflection overhead. Compared with
// the earlier fmt-based formatting, this encoding intentionally improves three
// edge cases: every net.IP (including unexported alternateDefaults gateways)
// normalizes 4-byte and 16-byte IPv4 through ip.To4, Attempt.Err distinguishes
// nil from errors.New("<nil>"), and length-prefixed strings prevent field
// boundary collisions in RouteDecision and FamilyConnectivity. Supported Watch
// paths build probes through BuildProbesFromSources (wrapRun -> cleanResult),
// which replaces non-nil Attempt.Err with errors.New before fingerprint runs.
func fingerprint(r ProbeResult) string {
	var scratch [512]byte
	return string(appendFingerprint(scratch[:0], &r))
}

func appendFingerprint(b []byte, r *ProbeResult) []byte {
	var flags byte
	if r.ifaceAmbiguous {
		flags |= 1 << 0
	}
	if r.DNSNotFound {
		flags |= 1 << 1
	}
	if r.downgraded {
		flags |= 1 << 2
	}
	if r.timedOut {
		flags |= 1 << 3
	}
	if r.ConnectCleartext {
		flags |= 1 << 4
	}
	if r.Families != nil {
		flags |= 1 << 5
	}
	if r.Portal != nil {
		flags |= 1 << 6
	}
	b = append(b, flags)
	b = binary.AppendVarint(b, int64(r.Status))
	b = appendFingerprintString(b, r.Cause)
	b = appendFingerprintString(b, r.causeFamily)
	b = appendFingerprintString(b, r.Iface)
	b = appendFingerprintString(b, r.Network)
	b = appendFingerprintIP(b, r.SelectedIP)
	b = appendFingerprintIP(b, r.Source)
	b = binary.AppendUvarint(b, uint64(len(r.Addrs)))
	for _, ip := range r.Addrs {
		b = appendFingerprintIP(b, ip)
	}
	b = binary.AppendUvarint(b, uint64(len(r.ResolverTargets)))
	for _, target := range r.ResolverTargets {
		b = appendFingerprintString(b, target)
	}
	b = appendFingerprintString(b, r.resolver)
	b = binary.AppendUvarint(b, uint64(len(r.Routes)))
	for i := range r.Routes {
		b = appendFingerprintRoute(b, &r.Routes[i])
	}
	b = appendFingerprintAlternates(b, r.alternateDefaults)
	if r.Families != nil {
		b = appendFingerprintString(b, r.Families.IPv4)
		b = appendFingerprintString(b, r.Families.IPv6)
	}
	if r.Portal != nil {
		b = appendFingerprintString(b, r.Portal.RedirectURL)
	}
	b = binary.AppendUvarint(b, uint64(len(r.Attempts)))
	for _, a := range r.Attempts {
		var aflags byte
		if a.Aborted {
			aflags |= 1 << 0
		}
		if a.Err != nil {
			aflags |= 1 << 1
		}
		b = append(b, aflags)
		b = appendFingerprintIP(b, a.IP)
		b = appendFingerprintString(b, a.Cause)
		if a.Err != nil {
			b = appendFingerprintString(b, a.Err.Error())
		}
	}
	return b
}

func appendFingerprintString(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

// appendFingerprintIP matches net.IP.String equivalence: empty/nil compare equal,
// and 4-byte IPv4 and 16-byte IPv4-mapped IPv6 normalize through ip.To4.
func appendFingerprintIP(b []byte, ip net.IP) []byte {
	if len(ip) == 0 {
		return append(b, 0)
	}
	if ip4 := ip.To4(); ip4 != nil {
		b = append(b, 4)
		return append(b, ip4...)
	}
	if len(ip) == net.IPv6len {
		b = append(b, 6)
		return append(b, ip...)
	}
	b = append(b, 9)
	b = binary.AppendUvarint(b, uint64(len(ip)))
	return append(b, ip...)
}

func appendFingerprintPrefix(b []byte, p netip.Prefix) []byte {
	if !p.IsValid() {
		return append(b, 0)
	}
	addr := p.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		b = append(b, 4)
		b = binary.AppendVarint(b, int64(p.Bits()))
		return append(b, a4[:]...)
	}
	a16 := addr.As16()
	b = append(b, 6)
	b = binary.AppendVarint(b, int64(p.Bits()))
	return append(b, a16[:]...)
}

func appendFingerprintRoute(b []byte, d *RouteDecision) []byte {
	var rflags byte
	if d.MetricKnown {
		rflags |= 1 << 0
	}
	if d.TableKnown {
		rflags |= 1 << 1
	}
	if d.Unreachable {
		rflags |= 1 << 2
	}
	b = append(b, rflags)
	b = appendFingerprintIP(b, d.Destination)
	b = appendFingerprintString(b, d.Family)
	b = appendFingerprintString(b, d.Iface)
	b = appendFingerprintIP(b, d.Gateway)
	b = appendFingerprintIP(b, d.Source)
	b = appendFingerprintPrefix(b, d.Prefix)
	b = binary.AppendVarint(b, int64(d.Metric))
	b = appendFingerprintString(b, d.Table)
	b = binary.AppendVarint(b, int64(d.MTU))
	b = appendFingerprintString(b, string(d.Tunnel))
	b = appendFingerprintString(b, d.TunnelKind)
	b = appendFingerprintString(b, string(d.Reason))
	b = binary.AppendUvarint(b, uint64(len(d.Competing)))
	for _, c := range d.Competing {
		b = appendFingerprintString(b, c.Iface)
		b = binary.AppendVarint(b, int64(c.Metric))
	}
	return b
}

func appendFingerprintAlternates(b []byte, m map[string][]defaultRouteState) []byte {
	b = binary.AppendUvarint(b, uint64(len(m)))
	switch len(m) {
	case 0:
		return b
	case 1:
		for k, v := range m {
			b = appendFingerprintAlternateEntry(b, k, v)
		}
		return b
	case 2:
		var k0, k1 string
		first := true
		for k := range m {
			if first {
				k0, first = k, false
			} else {
				k1 = k
			}
		}
		if k0 > k1 {
			k0, k1 = k1, k0
		}
		b = appendFingerprintAlternateEntry(b, k0, m[k0])
		return appendFingerprintAlternateEntry(b, k1, m[k1])
	default:
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			b = appendFingerprintAlternateEntry(b, k, m[k])
		}
		return b
	}
}

func appendFingerprintAlternateEntry(b []byte, family string, routes []defaultRouteState) []byte {
	b = appendFingerprintString(b, family)
	b = binary.AppendUvarint(b, uint64(len(routes)))
	for _, rt := range routes {
		b = appendFingerprintString(b, rt.iface)
		b = appendFingerprintIP(b, rt.gateway)
		b = binary.AppendUvarint(b, rt.metric)
	}
	return b
}
