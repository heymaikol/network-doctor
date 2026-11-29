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

// r opens the restart prompt, and Enter commits it. Opening the prompt runs
// nothing. Committing a target while paused is refused with a notice, through the
// same Enter key path the prompt uses, so no pass starts.
func TestRestartCommittedWhilePausedIsRefusedWithANotice(t *testing.T) {
	m, _, link := pausedWatchModel(t)
	before := link.targets.Load()
	u, _ := m.Update(keyPress("r"))
	m = asModel(t, u)
	if !m.entering {
		t.Fatal("r did not open the restart prompt")
	}
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("opening the restart prompt while paused ran %d target connects", got)
	}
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

// A target switch while paused must not carry the previous target's observation
// span or last pass into the new session.
func TestTargetSwitchWhilePausedLeavesNoSpanBehind(t *testing.T) {
	m, clock, _ := pausedWatchModel(t)
	// Resume so a gap span exists, then pause again before the switch.
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)
	m = togglePause(t, m)
	clock.advance(time.Minute)
	u, _ = m.restartWithTarget(mustTarget(t, "example.org:443"), true)
	m = asModel(t, u)
	if !m.gapFrom.IsZero() || !m.gapTo.IsZero() || !m.lastPassAt.IsZero() {
		t.Fatalf("a target switch while paused kept the previous span: gapFrom %v, gapTo %v, lastPassAt %v",
			m.gapFrom, m.gapTo, m.lastPassAt)
	}
}
