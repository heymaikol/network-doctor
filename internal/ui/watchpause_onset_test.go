package ui

import (
	"strings"
	"testing"
	"time"
)

// TestIncidentOnsetInsideAPauseGapIsNamed: the last healthy pass before an
// incident is its baseline. Its onset can fall anywhere after that pass, so a
// pause between the baseline and the first failing pass covers the onset, even
// though the incident starts at that failing pass. The viewer and the header
// chip must both name the gap.
func TestIncidentOnsetInsideAPauseGapIsNamed(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	m = startWatchPass(t, m) // healthy: the baseline the incident will compare with
	m = togglePause(t, m)
	clock.advance(10 * time.Minute)
	link.down.Store(true)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd) // the first pass after resume fails

	items := m.incidents.Incidents()
	if len(items) != 1 || !items[0].Active() {
		t.Fatalf("want one open incident, got %d", len(items))
	}
	if items[0].Before == nil {
		t.Fatal("the incident has no healthy baseline, so the test does not exercise the gap")
	}

	note := unobservedNote(items[0], clock.Now(), m.unobservedSpans())
	if !strings.Contains(note, "Not observed while paused") {
		t.Fatalf("an onset inside a pause gap is not named:\n%q", note)
	}
	if !m.watchPauseState().includesPause(items[0]) {
		t.Fatal("the header chip and the incident viewer disagree about the pause")
	}
}
