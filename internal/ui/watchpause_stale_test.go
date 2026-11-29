package ui

import (
	"testing"
)

// TestStaleTickAfterAPauseAndResumeIsDropped: a tick armed before a pause
// arrives after the resume. It returns no command and starts no pass, while a
// tick from the current session still does, so the drop is not an accident of
// a dead run.
func TestStaleTickAfterAPauseAndResumeIsDropped(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	stale := watchMsg{gen: m.generation, seq: m.tickSeq}

	m = togglePause(t, m)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	before := link.targets.Load()
	u, next := m.Update(stale)
	if next != nil {
		t.Fatal("a tick from before the pause returned a command after the resume")
	}
	m = asModel(t, u)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("a tick from before the pause connected the target %d times", got)
	}

	live := watchMsg{gen: m.generation, seq: m.tickSeq}
	u, next = m.Update(live)
	m = settleWatch(t, asModel(t, u), next)
	if got := link.targets.Load() - before; got == 0 {
		t.Fatal("the current tick started no pass, so the stale drop proves nothing")
	}
}
