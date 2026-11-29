package ui

import (
	"testing"
)

// TestToolboxPauseBeforeRStartsNoProbe: a --toolbox Watch session waits for r.
// p and p before r must start no probe, pause nothing, and say how to start the
// checks. The menu and the cheatsheet do not offer pause either, since they
// would advertise a key the session refuses.
func TestToolboxPauseBeforeRStartsNoProbe(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, true)

	u, _ := m.Update(keyPress("p"))
	m = asModel(t, u)
	u, _ = m.Update(keyPress("p"))
	m = asModel(t, u)
	if m.paused {
		t.Fatal("p in a toolbox session paused a chain that has not started")
	}
	if got := link.targets.Load(); got != 0 {
		t.Fatalf("p and p before r connected the target %d times", got)
	}
	if want := "press r to start the checks before pausing"; m.notice != want {
		t.Fatalf("the refusal notice is %q, want %q", m.notice, want)
	}
	if m.actionAvailable(actPause) {
		t.Fatal("the Actions menu offers pause before the checks start")
	}
	if m.helpBound(ctxList, actPause) {
		t.Fatal("the cheatsheet lists pause before the checks start")
	}
}

// TestToolboxTickBeforeRStartsNoProbe: a watch tick that reaches a toolbox
// session before r must not start the chain. Only r does.
func TestToolboxTickBeforeRStartsNoProbe(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, true)

	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	if cmd != nil {
		t.Fatal("a tick before r returned a command")
	}
	if got := link.targets.Load(); got != 0 {
		t.Fatalf("a tick before r connected the target %d times", got)
	}
}

// TestToolboxPauseAfterRIsAvailable: once r has started the chain, pause is
// offered and works.
func TestToolboxPauseAfterRIsAvailable(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, true)
	cmd := m.restartRun()
	m = settleWatch(t, m, cmd)
	if !m.allDone() {
		t.Fatal("the chain started by r did not finish")
	}
	if !m.actionAvailable(actPause) || !m.helpBound(ctxList, actPause) {
		t.Fatal("pause is not offered once the chain has started")
	}

	u, _ := m.Update(keyPress("p"))
	m = asModel(t, u)
	if !m.paused {
		t.Fatal("p did not pause a toolbox chain that r started")
	}
}
