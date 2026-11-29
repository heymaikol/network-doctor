package ui

import (
	"maps"
	"slices"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// acceptedRun is one run this session accepted as complete: every probe
// reported, and under Watch the pass was published. It is a copy taken at
// acceptance, so no later result, restart or graph rebuild changes it.
type acceptedRun struct {
	at      time.Time
	target  *diagnostic.Target
	probes  []diagnostic.Probe
	results map[diagnostic.ProbeID]diagnostic.ProbeResult
}

// retestIntent is a manual retest the user asked for. It is bound to the
// generation it launched, so only the run that launch started can answer it.
type retestIntent struct {
	gen  int
	base *acceptedRun // nil when no run was accepted at launch
}

// retestPair is an accepted manual retest with the run it repeats.
type retestPair struct {
	before, after *acceptedRun
}

// acceptRun keeps the run that just completed as the last accepted one. It is
// reached only from the accepted branch of probeDoneMsg, so a rejected or held
// pass never gets here.
func (m *model) acceptRun() {
	rec := &acceptedRun{
		at:      m.incidentNow(),
		target:  m.target,
		probes:  slices.Clone(m.probes),
		results: maps.Clone(m.results),
	}
	if r := m.retesting; r != nil {
		m.retesting = nil
		if r.gen == m.generation && r.base != nil {
			m.retestResult = &retestPair{before: r.base, after: rec}
		}
	}
	m.accepted = rec
}
