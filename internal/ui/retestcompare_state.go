package ui

import (
	"slices"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// acceptedRun is one run this session accepted as complete: every probe
// reported, and under Watch the pass was published. It is copied at acceptance
// and shares no memory with the live run: results are deep copies, and probes
// keep only what evidence reads. The target is never written after it is built,
// so it is shared.
type acceptedRun struct {
	at      time.Time
	target  *diagnostic.Target
	probes  []diagnostic.Probe
	results map[diagnostic.ProbeID]diagnostic.ProbeResult
}

// retestIntent is a manual retest the user asked for. It is bound to the
// generation it launched, so only the run that launch started can answer it.
type retestIntent struct {
	gen     int
	base    *acceptedRun // nil when no run was accepted at launch
	carried bool         // already carried once into the remeasurement of a rejected pass
}

// retestPair is an accepted manual retest with the run it repeats, and the rows
// classifyRetest found between them. A pair exists only when that comparison is
// valid.
type retestPair struct {
	before, after *acceptedRun
	rows          []retestRow
}

// anyFailed reports whether a finished run has a failing row.
func anyFailed(results map[diagnostic.ProbeID]diagnostic.ProbeResult) bool {
	for _, r := range results {
		if r.Status == diagnostic.StatusFail {
			return true
		}
	}
	return false
}

// evidenceProbes keeps the part of each probe that a run's evidence reads: its
// ID, name and dependencies. The body and the socket link are left out, because
// ReleaseProbes tears the link down when the graph is replaced, and a recorded
// run must not depend on either.
func evidenceProbes(probes []diagnostic.Probe) []diagnostic.Probe {
	out := make([]diagnostic.Probe, len(probes))
	for i, p := range probes {
		out[i] = diagnostic.Probe{ID: p.ID, Name: p.Name, Deps: slices.Clone(p.Deps)}
	}
	return out
}

// acceptRun keeps the run that just completed as the last accepted one. It is
// reached only from the accepted branch of probeDoneMsg, so a rejected or held
// pass never gets here.
func (m *model) acceptRun() {
	if m.pass != nil && m.pass.Straddled() && !anyFailed(m.results) {
		// A healthy pass that straddles a route change can hold rows from before
		// and after the change, so it is no single network state to compare with.
		// A failing one is still recorded, as the diagnostic layer records it.
		m.retesting = nil
		return
	}
	rec := &acceptedRun{
		at:      m.incidentNow(),
		target:  m.target,
		probes:  evidenceProbes(m.probes),
		results: diagnostic.CloneResults(m.results),
	}
	if r := m.retesting; r != nil {
		m.retesting = nil
		if r.gen == m.generation && r.base != nil {
			if rows, ok := classifyRetest(r.base, rec); ok {
				m.retestResult = &retestPair{before: r.base, after: rec, rows: rows}
			}
		}
	}
	m.accepted = rec
}
