package ui

import (
	"strings"
	"testing"
	"time"
)

// TestRecoveryBeforePauseHasNoGapMarker: a pass records one observation time,
// both as the last pass and as the incident's recovery. The clock here moves on
// every read, so two separate reads would differ. Then the recovery just before
// a pause is not tied to the pause by its time, so its report names no gap.
func TestRecoveryBeforePauseHasNoGapMarker(t *testing.T) {
	clock := newFakeWatchClock()
	clock.step = time.Millisecond
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // opens the incident
	link.down.Store(false)
	m = startWatchPass(t, m) // recovers it

	items := m.incidents.Incidents()
	if len(items) != 1 || items[0].Active() {
		t.Fatalf("want one recovered incident, got %d", len(items))
	}
	if !items[0].Ended.Equal(m.lastPassAt) {
		t.Fatalf("the recovery was recorded at %v but the last pass is %v: two observation times for one pass",
			items[0].Ended, m.lastPassAt)
	}

	m = togglePause(t, m)
	clock.advance(10 * time.Minute)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	if note := unobservedNote(items[0], clock.Now(), m.unobservedSpans()); strings.Contains(note, "Not observed") {
		t.Fatalf("a recovery just before a pause names the pause as unobserved:\n%q", note)
	}
}
