package ui

import (
	"slices"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// acceptedRun is one run this session accepted as complete: every probe
// reported, and under Watch the pass was published. It is frozen at acceptance
// and holds no probe, result or target, so nothing the live run does later
// reaches it: the snapshot is built from the run's own copies, and the facts
// and zone are values.
type acceptedRun struct {
	at time.Time
	// zone is the target's IPv6 zone, which the snapshot's target identity omits.
	zone string
	// snap freezes the run as the .ndoc artifact records it, with the diagnosis
	// the screen showed and the settings it ran with.
	snap ndoc.Snapshot
	// facts holds the runtime facts the snapshot does not carry, for the rows that
	// have one.
	facts map[diagnostic.ProbeID]runFact
}

// runFact is one row's runtime-only fact: reuse provenance and the HTTP status
// key a comparison reads.
type runFact struct {
	reusedFrom time.Time
	detailKey  string
}

// retestIntent is a manual retest the user asked for. It is bound to the
// generation it launched, so only the run that launch started can answer it.
type retestIntent struct {
	gen                 int
	base                *acceptedRun // nil when no run was accepted at launch
	carried             bool         // already carried once into the remeasurement of a rejected pass
	progressNoticeUntil time.Time    // ownership of the launch’s optional notice
}

// retestPair is an accepted manual retest with the run it repeats, the rows
// classifyRetest found between them, and the generation that produced the retest.
// A pair exists only when that comparison is valid. The generation is what keeps
// the inline summary to the retest's own run: a later automatic pass moves the
// generation on and leaves the pair in place for the Actions menu.
type retestPair struct {
	before, after *acceptedRun
	rows          []retestRow
	gen           int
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

// targetZone is the IPv6 zone of the target, or "" without a target.
func targetZone(t *diagnostic.Target) string {
	if t == nil {
		return ""
	}
	return t.Zone
}

// snapshotOf freezes the run as the .ndoc artifact records it: with the diagnosis
// the screen shows and the settings the run was made with.
func (m *model) snapshotOf() ndoc.Snapshot {
	s := diagnostic.BuildSnapshotWithDiagnosis(m.target, m.probes, m.results, m.diagnosis())
	s.Options = m.snapshotOptions()
	return s
}

// snapshotOptions sets the same fields the CLI's artifact sets for a run, so two
// runs are compared only when they were made the same way.
func (m *model) snapshotOptions() ndoc.Options {
	o := ndoc.Options{
		ProbeTimeoutMs: diagnostic.ProbeTimeoutMs(m.probeTimeout),
		PublicDNS:      m.publicDNS,
		PublicDNSAuto:  m.publicDNSAuto,
		Check:          slices.Clone(m.snapshotCheck),
		Skip:           slices.Clone(m.snapshotSkip),
	}
	if m.sources != nil {
		source := ndoc.Source{Interface: m.sources.Iface}
		if m.sources.IPv4 != nil {
			source.IPv4 = m.sources.IPv4.String()
		}
		if m.sources.IPv6 != nil {
			source.IPv6 = m.sources.IPv6.String()
		}
		o.Source = &source
	}
	return o
}

// runFacts keeps the runtime facts a comparison reads and a snapshot does not
// carry: reuse provenance and the HTTP status key. A row with neither has no entry.
func runFacts(results map[diagnostic.ProbeID]diagnostic.ProbeResult) map[diagnostic.ProbeID]runFact {
	facts := make(map[diagnostic.ProbeID]runFact)
	for id, r := range results {
		reusedFrom, _ := r.ReusedFrom()
		if reusedFrom.IsZero() && r.DetailKey == "" {
			continue
		}
		facts[id] = runFact{reusedFrom: reusedFrom, detailKey: r.DetailKey}
	}
	return facts
}

// acceptRun keeps the run that just completed as the last accepted one. It is
// reached only from the accepted branch of probeDoneMsg, so a rejected or held
// pass never gets here.
func (m *model) acceptRun() {
	if m.pass != nil && m.pass.Straddled() && !anyFailed(m.results) {
		// A healthy pass that straddles a route change can hold rows from before
		// and after the change, so it is no single network state to compare with.
		// It is shown, so the older accepted run it would otherwise leave in place
		// is no longer the baseline either: the next retest has none to compare
		// with. A failing one is still recorded, as the diagnostic layer records it.
		m.retesting = nil
		m.accepted = nil
		return
	}
	rec := &acceptedRun{
		at:    m.incidentNow(),
		zone:  targetZone(m.target),
		snap:  m.snapshotOf(),
		facts: runFacts(m.results),
	}
	if r := m.retesting; r != nil {
		m.retesting = nil
		// This accepted immediate Retest is no longer in progress. Clear
		// only its own feedback, never anything posted during the run.
		if !m.watch && r.gen == m.generation && !r.progressNoticeUntil.IsZero() && r.progressNoticeUntil.Equal(m.noticeDeadline) {
			m.notice, m.noticeDeadline = "", time.Time{}
		}
		if r.gen == m.generation && r.base != nil && r.base.zone == rec.zone {
			if rows, ok := classifyRetest(r.base, rec); ok {
				m.retestResult = &retestPair{before: r.base, after: rec, rows: rows, gen: m.generation}
			}
		}
	}
	m.accepted = rec
}
