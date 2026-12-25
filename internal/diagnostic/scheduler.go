package diagnostic

// schedulerDAG holds the immutable reverse-edge topology of a probe slice.
// It is shared read-only across stable Watch passes via watchDAG and built
// fresh for standalone runs.
type schedulerDAG struct {
	idIndex    map[ProbeID]int // distinct ProbeID (probe or dep) -> dense slot
	probeSlot  []int           // non-nil only when probes contain duplicate IDs
	dependents [][]int         // reverse edges per slot, in probe index order
	inDegree   []int           // len(Deps) per probe index; nil when graph has no edges
	roots      []int           // probe indices with no dependencies
}

func (g *schedulerDAG) slotOf(i int) int {
	if g.probeSlot != nil {
		return g.probeSlot[i]
	}
	return i
}

// buildSchedulerDAG builds the dense ID index and flat CSR reverse edges for
// probes in one pass, avoiding per-node slice allocations.
func buildSchedulerDAG(probes []Probe) schedulerDAG {
	n := len(probes)
	if n == 0 {
		return schedulerDAG{}
	}
	idIndex := make(map[ProbeID]int, n)
	nextSlot := 0
	hasDup := false
	totalDeps := 0
	rootCount := 0
	for _, p := range probes {
		if _, exists := idIndex[p.ID]; exists {
			hasDup = true
		} else {
			idIndex[p.ID] = nextSlot
			nextSlot++
		}
		totalDeps += len(p.Deps)
		if len(p.Deps) == 0 {
			rootCount++
		}
	}
	var probeSlot []int
	if hasDup {
		probeSlot = make([]int, n)
		for i, p := range probes {
			probeSlot[i] = idIndex[p.ID]
		}
	}
	if totalDeps == 0 {
		roots := make([]int, n)
		for i := range roots {
			roots[i] = i
		}
		return schedulerDAG{
			idIndex:   idIndex,
			probeSlot: probeSlot,
			roots:     roots,
		}
	}
	var countStack [32]int
	var counts []int
	if nextSlot <= len(countStack) {
		counts = countStack[:nextSlot]
	} else {
		counts = make([]int, nextSlot)
	}
	for _, p := range probes {
		for _, dep := range p.Deps {
			slot, ok := idIndex[dep]
			if !ok {
				slot = nextSlot
				idIndex[dep] = slot
				nextSlot++
				counts = append(counts, 0)
			}
			counts[slot]++
		}
	}
	dependents := make([][]int, nextSlot)
	edges := make([]int, totalDeps)
	offset := 0
	for slot, c := range counts {
		if c > 0 {
			dependents[slot] = edges[offset : offset : offset+c]
			offset += c
		}
	}
	inDegree := make([]int, n)
	roots := make([]int, 0, rootCount)
	for i, p := range probes {
		if len(p.Deps) == 0 {
			roots = append(roots, i)
			continue
		}
		inDegree[i] = len(p.Deps)
		for _, dep := range p.Deps {
			slot := idIndex[dep]
			dependents[slot] = append(dependents[slot], i)
		}
	}
	return schedulerDAG{
		idIndex:    idIndex,
		probeSlot:  probeSlot,
		dependents: dependents,
		inDegree:   inDegree,
		roots:      roots,
	}
}

// ProbeScheduler owns one pass's dependency counts and ready queue. Only the
// executor's scheduling loop may use it; workers receive result snapshots.
type ProbeScheduler struct {
	probes      []Probe
	remaining   []int
	blocked     []bool
	dependents  [][]int
	idIndex     map[ProbeID]int
	probeSlot   []int
	started     map[ProbeID]bool
	startedSlot []bool
	completed   []bool
	ready       []int
	head        int
}

// NewProbeScheduler builds or reuses immutable reverse edges and initializes
// fresh per-pass dependency counts and ready state. started belongs to this
// scheduler and its executor; results is read only during initialization, so
// a TUI can resume a partially completed pass without rescanning it later.
// Unknown dependencies and cycles stay pending, as in the scan scheduler.
func NewProbeScheduler(probes []Probe, started map[ProbeID]bool, results map[ProbeID]ProbeResult) *ProbeScheduler {
	n := len(probes)
	var g schedulerDAG
	if n > 0 && probes[0].watchPass != nil && probes[0].watchPass.dag.matches(probes, false) {
		g = probes[0].watchPass.dag.sched
	} else {
		g = buildSchedulerDAG(probes)
	}
	slots := max(len(g.dependents), len(g.idIndex))
	ints := make([]int, 2*n)
	boolCount := n + slots
	if started == nil {
		boolCount += slots
	}
	bools := make([]bool, boolCount)
	s := &ProbeScheduler{
		probes:     probes,
		remaining:  ints[:n:n],
		ready:      ints[n : n : 2*n],
		blocked:    bools[:n:n],
		completed:  bools[n : n+slots : n+slots],
		dependents: g.dependents,
		idIndex:    g.idIndex,
		probeSlot:  g.probeSlot,
		started:    started,
	}
	if started == nil {
		s.startedSlot = bools[n+slots:]
	}
	if len(g.inDegree) > 0 {
		copy(s.remaining, g.inDegree)
	}
	if len(results) == 0 {
		s.ready = append(s.ready, g.roots...)
		return s
	}
	for id, r := range results {
		slot, ok := s.idIndex[id]
		if !ok || s.completed[slot] {
			continue
		}
		s.completed[slot] = true
		if slot < len(s.dependents) {
			blocking := r.Status == StatusFail || r.Status == StatusSkip
			for _, i := range s.dependents[slot] {
				if blocking {
					s.blocked[i] = true
				}
				s.remaining[i]--
			}
		}
	}
	for i := range probes {
		if s.remaining[i] == 0 {
			s.ready = append(s.ready, i)
		}
	}
	return s
}

// Next dispatches one ready probe exactly once per ID. blocked probes must be
// recorded as SkipPrereq and completed synchronously by the executor. Queue
// order follows probe order, then completion order and declared reverse edges.
func (s *ProbeScheduler) Next() (index int, blocked, ok bool) {
	for s.head < len(s.ready) {
		i := s.ready[s.head]
		s.head++
		if s.started != nil {
			id := s.probes[i].ID
			if s.started[id] {
				continue
			}
			s.started[id] = true
		} else {
			slot := i
			if s.probeSlot != nil {
				slot = s.probeSlot[i]
			}
			if s.startedSlot[slot] {
				continue
			}
			s.startedSlot[slot] = true
		}
		return i, s.blocked[i], true
	}
	return 0, false, false
}

// Complete visits only the result's outgoing edges. Even a blocked dependent
// waits for every parent, preserving DepsState's all-dependencies-ready rule.
// Repeated completions cannot decrement a dependency twice.
func (s *ProbeScheduler) Complete(r ProbeResult) {
	slot, ok := s.idIndex[r.ID]
	if !ok || s.completed[slot] {
		return
	}
	s.completed[slot] = true
	if slot >= len(s.dependents) {
		return
	}
	blocking := r.Status == StatusFail || r.Status == StatusSkip
	for _, i := range s.dependents[slot] {
		if blocking && !s.probes[i].anyway {
			s.blocked[i] = true
		}
		s.remaining[i]--
		if s.remaining[i] == 0 {
			s.ready = append(s.ready, i)
		}
	}
}
