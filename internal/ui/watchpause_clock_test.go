package ui

import (
	"testing"
	"time"
)

// TestIncidentDurationStopsAtTheLastPassWhilePaused: an incident still open at
// the pause is not claimed to last through it. While paused, its duration is
// measured to the last published pass; once resumed, it follows the clock again.
func TestIncidentDurationStopsAtTheLastPassWhilePaused(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // a failing pass opens an incident
	open, ok := m.incidents.Active()
	if !ok {
		t.Fatal("a failing pass did not open an incident")
	}
	lastPass := m.lastPassAt

	m = togglePause(t, m)
	clock.advance(20 * time.Minute)
	if got := m.observedNow(); !got.Equal(lastPass) {
		t.Fatalf("while paused the observed clock reads %v, want the last pass %v", got, lastPass)
	}
	if got := open.Duration(m.observedNow()); got != 0 {
		t.Fatalf("while paused the open incident lasts %v, want nothing past its last observed pass", got)
	}

	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)
	if m.paused {
		t.Fatal("resume left the session paused")
	}
	if got := m.observedNow(); !got.Equal(clock.Now()) {
		t.Fatalf("after resume the observed clock reads %v, want the clock %v", got, clock.Now())
	}
}
