package ui

import (
	"testing"
	"time"
)

// pauseFor pauses a Watch session for d and resumes it, delivering the pass the
// resume starts. The pass's health is whatever the link is set to.
func pauseFor(t *testing.T, m model, clock *fakeWatchClock, d time.Duration) model {
	t.Helper()
	m = togglePause(t, m)
	clock.advance(d)
	u, cmd := m.toggleWatchPause()
	return resumeWatchPass(t, asModel(t, u), cmd)
}

// TestTargetSwitchClearsThePauseSpans: a new target observes nothing yet, so a
// pause of the old target must not name a gap in the new one's incidents.
func TestTargetSwitchClearsThePauseSpans(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	m = pauseFor(t, m, clock, time.Minute)
	if got := len(m.unobservedSpans()); got != 1 {
		t.Fatalf("want one pause span on the first target, got %d", got)
	}

	m.applyTarget(mustTarget(t, "other.example:443"), true)
	if got := m.unobservedSpans(); len(got) != 0 {
		t.Fatalf("a target switch kept the old target's pause spans: %v", got)
	}
}
