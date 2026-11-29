package ui

import (
	"strings"
	"testing"
	"time"
)

// Observation-integrity coverage for Watch pause, in groups committed one at a
// time. This file pins how a paused session may start or switch a run.

// pausedRefusalNotice is what a paused session says when asked to start a run.
const pausedRefusalNotice = "paused: resume first"

// pausedWatchModel is a settled Watch session that has just been paused.
func pausedWatchModel(t *testing.T) (model, *fakeWatchClock, *tuiLink) {
	t.Helper()
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	return togglePause(t, m), clock, link
}

// A pause must hold however the next run is asked for. R is a retest, and it is
// refused while paused with a notice: no pass starts, and the session waits for
// an explicit resume rather than treating the retest as one.
func TestRetestWhilePausedIsRefusedWithANotice(t *testing.T) {
	m, _, link := pausedWatchModel(t)
	before := link.targets.Load()
	u, cmd := m.Update(keyPress("R"))
	m = settleWatch(t, asModel(t, u), cmd)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("R while paused ran %d target connects: a pass started while paused", got)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("R while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}

// r while paused is refused with a notice and opens no restart prompt, so no
// target can be typed in behind the pause. The Enter commit is still refused if
// it is reached, which a prompt opened before the pause would do.
func TestRestartCommittedWhilePausedIsRefusedWithANotice(t *testing.T) {
	m, _, link := pausedWatchModel(t)
	before := link.targets.Load()
	u, _ := m.Update(keyPress("r"))
	m = asModel(t, u)
	if m.entering {
		t.Fatal("r opened the restart prompt while paused")
	}
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("r while paused ran %d target connects", got)
	}
	m.entering = true
	m.input.SetValue("example.com:443")
	u, cmd := m.Update(keyPress("enter"))
	m = settleWatch(t, asModel(t, u), cmd)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("committing a restart while paused ran %d target connects: a pass started while paused", got)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("committing a restart while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}

// A target switch while paused is refused, so the previous target's span and last
// pass stay exactly as they were, and nothing carries into a session that has not
// started. A switch that is allowed clears them: see TestTargetSwitchClearsThePauseSpans.
func TestTargetSwitchWhilePausedLeavesTheSpanAlone(t *testing.T) {
	m, clock, _ := pausedWatchModel(t)
	// Resume so a gap span exists, then pause again before the switch.
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)
	m = togglePause(t, m)
	clock.advance(time.Minute)
	from, to, last := m.gapFrom, m.gapTo, m.lastPassAt
	u, _ = m.restartWithTarget(mustTarget(t, "example.org:443"), true)
	m = asModel(t, u)
	if !m.gapFrom.Equal(from) || !m.gapTo.Equal(to) || !m.lastPassAt.Equal(last) {
		t.Fatalf("a refused target switch changed the span: gapFrom %v, gapTo %v, lastPassAt %v",
			m.gapFrom, m.gapTo, m.lastPassAt)
	}
}
