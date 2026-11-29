package ui

import (
	"testing"
	"time"
)

// TestResumeWithoutAPublishedPassStartsTheGapAtThePause: when no pass was ever
// published, the observed span never began, so the gap runs from the pause and
// closes at the first pass after resume.
func TestResumeWithoutAPublishedPassStartsTheGapAtThePause(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m.lastPassAt = time.Time{} // as if no pass had been published yet

	m = togglePause(t, m)
	pausedAt := m.pausedAt
	clock.advance(time.Minute)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	if !m.gapFrom.Equal(pausedAt) {
		t.Fatalf("gap starts at %v, want the pause %v", m.gapFrom, pausedAt)
	}
	if m.gapTo.IsZero() {
		t.Fatal("the first pass after resume did not close the gap")
	}
}
