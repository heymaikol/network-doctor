package ui

import (
	"strings"
	"testing"
	"time"
)

// TestIncidentThatSpansAPauseSaysSo: an incident open when the session paused,
// and recovered by the first pass after resume, is recorded as recovered at that
// pass. Its span includes the pause, so its report names the unobserved stretch
// rather than reading as continuous observation.
func TestIncidentThatSpansAPauseSaysSo(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // opens the incident
	m = togglePause(t, m)
	clock.advance(10 * time.Minute)
	link.down.Store(false)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	items := m.incidents.Incidents()
	if len(items) != 1 || items[0].Active() {
		t.Fatalf("want one recovered incident, got %d", len(items))
	}
	note := unobservedNote(items[0], clock.Now(), m.unobservedSpans())
	if !strings.Contains(note, "Not observed while paused") {
		t.Fatalf("a recovered incident across a pause does not say so:\n%q", note)
	}
	if !strings.Contains(note, items[0].Started.UTC().Format(time.RFC3339)) {
		t.Fatalf("the unobserved stretch does not start where the incident does:\n%q", note)
	}
}

// TestNoPauseNoUnobservedNote: a session that never paused names no unobserved
// stretch, so its incidents read exactly as they did before pausing existed.
func TestNoPauseNoUnobservedNote(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m)
	link.down.Store(false)
	clock.advance(time.Minute)
	m = startWatchPass(t, m)

	items := m.incidents.Incidents()
	if len(items) != 1 {
		t.Fatalf("want one incident, got %d", len(items))
	}
	if note := unobservedNote(items[0], clock.Now(), m.unobservedSpans()); note != "" {
		t.Fatalf("a session that never paused named an unobserved stretch:\n%q", note)
	}
}
