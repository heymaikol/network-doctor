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

// acceptRun keeps the run that just completed as the last accepted one. It is
// reached only from the accepted branch of probeDoneMsg, so a rejected or held
// pass never gets here.
func (m *model) acceptRun() {
	m.accepted = &acceptedRun{
		at:      m.incidentNow(),
		target:  m.target,
		probes:  slices.Clone(m.probes),
		results: maps.Clone(m.results),
	}
}
