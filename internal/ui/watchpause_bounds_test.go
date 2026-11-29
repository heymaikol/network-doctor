package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

// TestPauseSpansStayBounded: with no incident to name them, pauses are kept to
// the incident timeline's own bound, so a long session does not grow them
// without limit.
func TestPauseSpansStayBounded(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	for range incident.MaxIncidents + 2 {
		m = startWatchPass(t, m)
		m = pauseFor(t, m, clock, time.Minute)
	}
	if got := len(m.unobserved); got > incident.MaxIncidents {
		t.Fatalf("%d pause spans kept with no incident to name them, want at most %d", got, incident.MaxIncidents)
	}
}

// TestOpenIncidentKeepsEveryPauseThatOverlapsIt: one long outage with more
// pauses than the bound. Every pause overlaps the open incident, so the bound
// must not drop any of them: an incident that names only the last few pauses
// would read as observed through the earlier ones.
func TestOpenIncidentKeepsEveryPauseThatOverlapsIt(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // opens the incident, after the healthy baseline

	const pauses = incident.MaxIncidents + 2
	for range pauses {
		m = pauseFor(t, m, clock, time.Minute) // each resume's pass still fails
	}

	items := m.incidents.Incidents()
	if len(items) != 1 || !items[0].Active() {
		t.Fatalf("want one open incident, got %d", len(items))
	}
	note := unobservedNote(items[0], clock.Now(), m.unobservedSpans())
	if got := strings.Count(note, " to "); got != pauses {
		t.Fatalf("the open incident names %d pauses, want all %d:\n%s", got, pauses, note)
	}
}
