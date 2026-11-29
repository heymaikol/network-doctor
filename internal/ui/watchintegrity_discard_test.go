package ui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// settleHeldDiscard runs the pass in flight when a fault appears, pauses while it
// runs, and returns the model once that pass has finished and been held.
func settleHeldDiscard(t *testing.T) model {
	t.Helper()
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	link.down.Store(true)
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m = togglePause(t, m)
	m = settleWatch(t, m, cmd)
	if !m.allDone() {
		t.Fatal("the pass in flight at the pause did not finish")
	}
	return m
}

// A pass that a status change discards is evidence to confirm, not a result. While
// paused it must not change the verdict on screen or the exit code.
func TestHeldDiscardLeavesShownResultsAndExitCodeAtTheConfirmedVerdict(t *testing.T) {
	m := settleHeldDiscard(t)
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
		t.Errorf("a held discarded pass is shown with target TCP %v, want the last confirmed pass", got)
	}
	if code := ExitCode(m); code != 0 {
		t.Errorf("exit code while paused on a held discard is %d, want 0 (the confirmed verdict)", code)
	}
}

// Quitting during the same held discard must exit on the confirmed verdict.
func TestQuitWhilePausedExitsWithTheConfirmedVerdict(t *testing.T) {
	m := settleHeldDiscard(t)
	u, cmd := m.Update(keyPress("q"))
	if _, ok := runCmd(cmd).(tea.QuitMsg); !ok {
		t.Fatal("q while paused did not quit")
	}
	if code := ExitCode(asModel(t, u)); code != 0 {
		t.Errorf("quitting while paused on a held discard exits %d, want 0 (the confirmed verdict)", code)
	}
}
