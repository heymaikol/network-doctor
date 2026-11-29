package ui

import (
	"strings"
	"testing"
	"time"
)

// startChain starts the run's first pass the way a toolbox r does, and lets it
// finish.
func startChain(t *testing.T, m model) model {
	t.Helper()
	cmd := m.restartRun()
	return settleWatch(t, m, cmd)
}

// TestHeldUnconfirmedPassKeepsTheConfirmedFailureInAToolboxRun: a confirmed
// failing pass is followed by a pass that the pause holds unconfirmed. The
// confirmed failure must still set the exit code and must not read as a chain
// that never ran.
func TestHeldUnconfirmedPassKeepsTheConfirmedFailureInAToolboxRun(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	link.down.Store(true)
	m := startupWatchModel(t, clock, link, true)
	m = startChain(t, m)
	if !m.allDone() {
		t.Fatal("the first pass did not finish")
	}
	if got := ExitCode(m); got != 1 {
		t.Fatalf("setup: the confirmed failing pass gave exit code %d, want 1", got)
	}

	// The next pass starts through a tick, as a real one does, so it gets a fresh
	// WatchPass. The pause lands while it is in flight, and the clock then runs past
	// the pass window, so the pass cannot be confirmed.
	u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	u, next := m.Update(scheduleMsg{gen: m.generation})
	m = asModel(t, u)
	u, _ = m.Update(keyPress("p"))
	m = asModel(t, u)
	clock.advance(time.Hour)
	m = settleWatch(t, m, next)

	if !m.paused {
		t.Fatal("the held pass resumed the session")
	}
	if got := ExitCode(m); got != 1 {
		t.Fatalf("a held pass gave exit code %d, want the confirmed failure's 1", got)
	}
	if !m.chainRan() {
		t.Fatal("a held pass made a running chain read as never run")
	}
	if banner := m.bannerFor(false); strings.Contains(banner, "Welcome") {
		t.Fatalf("a held pass showed the toolbox welcome banner: %q", banner)
	}
}
