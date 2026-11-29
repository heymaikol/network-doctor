package ui

import (
	"testing"
)

// TestPauseLeavesADrillDownJobRunning: a tool job running when the session
// pauses is not cancelled, and the run stays a running run. Only passes stop.
func TestPauseLeavesADrillDownJobRunning(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	cancelled := false
	m.cur.active = &job{id: "drilldown", cancel: func() { cancelled = true }}
	m.cur.status = JobRunning

	u, _ := m.toggleWatchPause()
	got := asModel(t, u)
	if !got.paused {
		t.Fatal("pausing did not pause")
	}
	if cancelled {
		t.Fatal("pausing cancelled a running drill-down job")
	}
	if got.cur.active == nil || got.cur.status != JobRunning || !got.jobsRunning() {
		t.Fatal("pausing stopped a running drill-down job from running")
	}
}

// TestStaleResumeMessageAfterAnotherResumeDoesNothing: a resume's message that
// is delivered only after a later pause and resume returns no command and starts
// no pass. The session is running again, so only the sequence check drops it.
// The current resume's message still starts a pass.
func TestStaleResumeMessageAfterAnotherResumeDoesNothing(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = togglePause(t, m)
	u, firstResume := m.toggleWatchPause()
	m = asModel(t, u)
	stale, ok := runCmd(firstResume).(watchMsg)
	if !ok {
		t.Fatal("resume did not produce its watch message")
	}

	// A later pause and resume move the sequence on, and the session runs again.
	m = togglePause(t, m)
	u, currentResume := m.toggleWatchPause()
	m = asModel(t, u)
	if m.paused {
		t.Fatal("the second resume left the session paused")
	}

	before := link.targets.Load()
	u, next := m.Update(stale)
	if next != nil {
		t.Fatal("a resume message from before a later resume returned a command")
	}
	m = asModel(t, u)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("a stale resume message connected the target %d times", got)
	}

	m = resumeWatchPass(t, m, currentResume)
	if got := link.targets.Load() - before; got == 0 {
		t.Fatal("the current resume started no pass, so the stale drop proves nothing")
	}
}
