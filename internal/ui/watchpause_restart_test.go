package ui

import (
	"testing"
	"time"
)

// TestRetestWhilePausedIsRefused: a retest starts a pass, and no pass starts
// while paused. The key is refused with a notice and the run is left alone.
func TestRetestWhilePausedIsRefused(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = togglePause(t, m)
	gen := m.generation

	u, _ := m.retest()
	got := asModel(t, u)
	if !got.paused {
		t.Fatal("a refused retest resumed the session")
	}
	if got.generation != gen {
		t.Fatal("a refused retest restarted the run while paused")
	}
	if got.notice != "paused: resume first" {
		t.Fatalf("a refused retest gave notice %q", got.notice)
	}
}

// TestRestartPromptWhilePausedIsRefused: the restart prompt does not open while
// paused, so no target can be typed in and committed behind the pause.
func TestRestartPromptWhilePausedIsRefused(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = togglePause(t, m)

	u, _ := m.runAction(actRestart)
	got := asModel(t, u)
	if got.entering {
		t.Fatal("the restart prompt opened while paused")
	}
	if got.notice != "paused: resume first" {
		t.Fatalf("a refused restart prompt gave notice %q", got.notice)
	}
}

// TestQueuedRestartIsDroppedAtPause: a restart queued behind a running job would
// start a pass while paused, so pausing drops it with a notice. A queued quit is
// kept, since quitting starts nothing.
func TestQueuedRestartIsDroppedAtPause(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m.pending = &pendingAction{kind: pendRestart, target: mustTarget(t, "example.org:443"), newQuestion: true}

	u, _ := m.toggleWatchPause()
	got := asModel(t, u)
	if !got.paused {
		t.Fatal("pausing did not pause")
	}
	if got.pending != nil {
		t.Fatal("a queued restart survived the pause")
	}
	if got.notice != "paused: the queued restart was dropped" {
		t.Fatalf("a dropped restart gave notice %q", got.notice)
	}

	clock.advance(time.Second)
	m = tuiWatchSetup(t, clock, link)
	m.pending = &pendingAction{kind: pendQuit}
	u, _ = m.toggleWatchPause()
	if got := asModel(t, u); got.pending == nil || got.pending.kind != pendQuit {
		t.Fatal("pausing dropped a queued quit")
	}
}
