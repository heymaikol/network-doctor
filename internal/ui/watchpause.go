// Watch pause: the session is held between passes. While paused no pass starts
// and no tick is armed. A pass already running finishes and is recorded, since
// it was observed. Resume starts a fresh pass that measures every check, so no
// sample from before the pause answers for the pass after it.

package ui

import (
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// observedNow is the clock an open incident's duration is measured on. While
// paused, nothing past the last published pass was observed, so the duration
// stops there rather than claiming the failure is still going on.
func (m model) observedNow() time.Time {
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

// resumeWatch ends a pause. A pass still running was started before the pause:
// it finishes and is recorded, no unobserved span opens, and the pass after it
// is forced. Otherwise the gap runs from the last published pass to now, and
// the next pass starts through the same watchMsg path a tick takes, so a job
// that is still running defers it exactly as a tick does.
func (m model) resumeWatch() (tea.Model, tea.Cmd) {
	m.paused = false
	m.tickSeq++
	if m.watchSession != nil {
		m.watchSession.Force()
	}
	if !m.allDone() {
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
	return m, func() tea.Msg { return watchMsg{gen: gen, seq: seq} }
}
