package ui

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestHeldDiscardWaitsForResumeWhilePaused: a pass that a status change discards
// is not confirmed while paused, because no pass may start then. Nothing is
// recorded until resume runs the confirmation.
func TestHeldDiscardWaitsForResumeWhilePaused(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m) // a stable pass, so later rows are reused
	history := len(m.runHistory[diagnostic.ProbeTargetTCP])
	observed := m.lastPassAt

	// The fault appears while the next pass is in flight. Its reused rows still
	// pass, so this pass is discarded when it finishes.
	link.down.Store(true)
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m = togglePause(t, m)
	before := link.targets.Load()
	m = settleWatch(t, m, cmd)

	if !m.allDone() {
		t.Fatal("the pass in flight at the pause did not finish")
	}
	if got := link.targets.Load() - before; got != 1 {
		t.Fatalf("the paused discard ran %d target connects, want only the pass in flight (1): no confirmation while paused", got)
	}
	if n := len(m.runHistory[diagnostic.ProbeTargetTCP]); n != history {
		t.Fatalf("a discarded pass was recorded while paused: history %d, want %d", n, history)
	}
	if !m.lastPassAt.Equal(observed) {
		t.Fatalf("the held discard moved the last observed pass to %v, want %v", m.lastPassAt, observed)
	}
	if m.watchCmd() != nil {
		t.Fatal("a paused session armed a tick after the held discard")
	}

	u, resume := m.toggleWatchPause()
	m = asModel(t, u)
	before = link.targets.Load()
	m = resumeWatchPass(t, m, resume)
	if got := link.targets.Load() - before; got != 1 {
		t.Fatalf("resume ran %d target connects, want the one confirmation", got)
	}
	if n := len(m.runHistory[diagnostic.ProbeTargetTCP]); n != history+1 {
		t.Fatalf("after resume, history %d, want the confirmed pass recorded (%d)", n, history+1)
	}
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
		t.Fatalf("after resume the shown target status is %v, want the confirmed failure", got)
	}
}
