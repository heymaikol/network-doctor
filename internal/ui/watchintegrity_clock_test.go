package ui

import (
	"testing"
	"time"
)

// One completed pass is one observation, so the last-pass time and the time the
// incident is stamped with must be the same reading. A clock that advances on each
// read exposes two reads that disagree.
func TestPassStampsOneObservationTimeWhenTheClockAdvances(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	m.now = func() time.Time {
		clock.advance(time.Millisecond)
		return clock.now
	}
	clock.advance(5 * time.Second)
	link.down.Store(true)
	m = startWatchPass(t, m)
	open, ok := m.incidents.Active()
	if !ok {
		t.Fatal("the outage opened no incident")
	}
	if !open.Started.Equal(m.lastPassAt) {
		t.Errorf("the incident starts at %v but the last observed pass is %v: one pass was stamped with two times",
			open.Started, m.lastPassAt)
	}
}
