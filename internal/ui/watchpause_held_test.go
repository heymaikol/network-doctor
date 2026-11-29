package ui

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestHeldDiscardShowsTheLastConfirmedPass: a pass that a status change holds
// while paused is not confirmed. The screen and the exit code keep showing the
// last confirmed pass, not the unconfirmed one.
func TestHeldDiscardShowsTheLastConfirmedPass(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m) // stable, so later rows are reused
	confirmed := m.results[diagnostic.ProbeTargetTCP].Status
	exit := ExitCode(m)

	link.down.Store(true)
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m = togglePause(t, m)
	m = settleWatch(t, m, cmd)

	if !m.allDone() {
		t.Fatal("the held pass did not finish")
	}
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != confirmed {
		t.Fatalf("a held pass shows the target as %v, want the last confirmed %v", got, confirmed)
	}
	if got := ExitCode(m); got != exit {
		t.Fatalf("a held pass gave exit code %d, want the last confirmed pass's %d", got, exit)
	}
}

// TestHeldPassWithNothingConfirmedResumesWithAPass: a session whose first pass
// was never confirmed holds with nothing to show, and resume starts the pass
// that confirms something. It does not stall.
func TestHeldPassWithNothingConfirmedResumesWithAPass(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	// The first pass was never confirmed. This sets that state directly, since a
	// real first pass is only refused by a window the test cannot easily cross.
	m.published = nil
	m = togglePause(t, m)
	m.holdUnconfirmed()
	if m.allDone() || m.passRunning() {
		t.Fatal("a held pass with nothing confirmed should be idle, not running")
	}

	before := link.targets.Load()
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)
	if !m.allDone() {
		t.Fatal("resume did not start a pass for a run with nothing confirmed")
	}
	if got := link.targets.Load() - before; got != 1 {
		t.Fatalf("resume connected the target %d times, want one confirming pass", got)
	}
}
