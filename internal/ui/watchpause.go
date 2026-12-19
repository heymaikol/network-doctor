// Watch pause: the session is held between passes. While paused no pass starts
// and no tick is armed. A pass already running finishes and is recorded, since
// it was observed. Resume starts a fresh pass that measures every check, so no
// sample from before the pause answers for the pass after it.

package ui

import (
	"maps"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// observedNow is the clock an open incident's duration is measured on. While
// paused, nothing past the last published pass was observed, so the duration
// stops there rather than claiming the failure is still going on.
func (m *model) observedNow() time.Time {
	if m.paused && !m.lastPassAt.IsZero() {
		return m.lastPassAt
	}
	return m.incidentNow()
}

// toggleWatchPause pauses a running Watch session or resumes a paused one. The
// caller has already checked that this is a Watch run.
func (m model) toggleWatchPause() (tea.Model, tea.Cmd) {
	if m.paused {
		return m.resumeWatch()
	}
	if !m.pauseAvailable() {
		// A toolbox chain waits for r. Nothing is running to pause, and the
		// notice names the key that starts it.
		return m, m.setNotice("press "+m.keys.label(ctxList, actRestart)+" to start the checks before pausing", false)
	}
	m.paused, m.pausedAt = true, m.incidentNow()
	// A tick armed before the pause must not start a pass after it.
	m.tickSeq++
	// A restart queued behind a running job would start a pass while paused, so
	// it is dropped here with a notice. A queued quit is kept: quitting starts nothing.
	if m.pending != nil && m.pending.kind == pendRestart {
		m.pending = nil
		return m, m.setNotice("paused: the queued restart was dropped", false)
	}
	return m, nil
}

// refusePaused is the notice for a restart asked for while paused. The session
// holds until it is resumed, so the restart is refused rather than queued.
func (m *model) refusePaused() tea.Cmd {
	return m.setNotice("paused: resume first", false)
}

// chainStarted reports whether the diagnostic chain has been started this
// session. A scheduleMsg has run, or a pass has dispatched probes. A toolbox
// session is not started until r starts it, and a tick must not start it.
func (m *model) chainStarted() bool {
	return m.begun || len(m.started) > 0
}

// pauseAvailable reports whether p can pause this session now. A session that is
// paused can always resume. Otherwise a check must be started or queued, so the
// pause has a pass to hold rather than a chain nobody has started.
func (m *model) pauseAvailable() bool {
	return m.paused || m.starting || m.chainStarted()
}

// passRunning reports whether a pass is in flight: a restart whose probes are
// not yet scheduled, or a pass that has dispatched probes and not finished them.
// A finished pass waiting to be confirmed is not running, and neither is an idle
// run that a held pass left behind.
func (m *model) passRunning() bool {
	return !m.allDone() && (m.starting || len(m.started) > 0)
}

// confirmedPlan reports whether the last confirmed results cover exactly the
// checks of the plan now set up. A count alone is not enough, because a rebuilt
// plan could name different checks.
func (m *model) confirmedPlan() bool {
	if len(m.published) != len(m.probes) {
		return false
	}
	for _, p := range m.probes {
		if _, ok := m.published[p.ID]; !ok {
			return false
		}
	}
	return true
}

// holdUnconfirmed runs while paused when a finished pass cannot be confirmed. The
// screen, the details and the exit code all read m.results, so they go back to
// the last confirmed pass rather than show the unconfirmed one. The run is left
// idle, and resume starts the next pass.
func (m *model) holdUnconfirmed() {
	results := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(m.published))
	maps.Copy(results, m.published)
	m.results = results
	m.started = map[diagnostic.ProbeID]bool{}
	m.scheduler = nil
	m.analysisReady = false
	m.refreshAnalysis()
}

// resumeWatch ends a pause. A pass still running was started before the pause:
// it finishes and is recorded, no unobserved span opens, and the pass after it
// is forced. Otherwise the gap runs from the last published pass to now, and
// the next pass starts through the same watchMsg path a tick takes, so a job
// that is still running defers it exactly as a tick does. That path also starts
// a run that is idle, such as a held pass with nothing confirmed before it.
func (m model) resumeWatch() (tea.Model, tea.Cmd) {
	m.paused = false
	m.tickSeq++
	if m.watchSession != nil {
		m.watchSession.Force()
	}
	if m.passRunning() {
		return m, nil
	}
	// Without a published pass the observed span never began, so the gap starts
	// at the pause, not at a zero time that would never close.
	from := m.lastPassAt
	if from.IsZero() {
		from = m.pausedAt
	}
	m.gapFrom, m.gapTo = from, time.Time{}
	gen, seq := m.generation, m.tickSeq
	// The spinner stops while paused, and its chain can end there. A resume re-seeds
	// it here. The spinner rejects a stale tick, so a second chain is harmless.
	return m, tea.Batch(func() tea.Msg { return watchMsg{gen: gen, seq: seq} }, m.spinner.Tick)
}
