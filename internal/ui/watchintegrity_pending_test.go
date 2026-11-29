package ui

import "testing"

// A restart queued behind a running job was requested before the pause. The pause
// drops it with a notice, so resuming never carries it out and the target stays.
func TestQueuedRestartIsDroppedAtAPause(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	m.pending = &pendingAction{kind: pendRestart, target: mustTarget(t, "example.org:443"), newQuestion: true}

	m = togglePause(t, m)
	if m.pending != nil {
		t.Fatal("a restart queued before the pause survived it")
	}
	if m.notice == "" {
		t.Error("dropping a queued restart at the pause gave no notice")
	}
	if m.target.Raw != "example.com:443" {
		t.Errorf("the dropped restart changed the target to %q", m.target.Raw)
	}
}
