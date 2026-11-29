package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

// The span bound keeps every pause that can still overlap a retained incident. A
// count-only cap would drop the first of twelve pauses inside one outage, and the
// incident's note would then read as observed through that pause. The first pause
// must still be named while the incident is open, and again after it recovers.
func TestOpenIncidentNamesItsFirstPauseAfterTheBound(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	link.down.Store(true)
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // opens the incident after the healthy baseline

	m = pauseFor(t, m, clock, time.Minute)
	if got := len(m.unobservedSpans()); got != 1 {
		t.Fatalf("one resumed pause left %d spans, want 1", got)
	}
	first := m.unobservedSpans()[0]
	want := first.from.UTC().Format(time.RFC3339) + " to " + first.to.UTC().Format(time.RFC3339)

	for range incident.MaxIncidents + 1 {
		m = pauseFor(t, m, clock, time.Minute) // each resume's pass still fails
	}
	items := m.incidents.Incidents()
	if len(items) != 1 || !items[0].Active() {
		t.Fatalf("want one open incident, got %d", len(items))
	}
	if note := unobservedNote(items[0], clock.Now(), m.unobservedSpans()); !strings.Contains(note, want) {
		t.Fatalf("the open incident does not name its first pause %q:\n%s", want, note)
	}

	// Recovery closes the incident. Its window is unchanged, so the first pause is
	// still inside it.
	link.down.Store(false)
	clock.advance(time.Minute)
	// startWatchPass sends a tick without its seq, which a pause has moved on, so
	// the recovery pass is started the way a live tick is: with the current seq.
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = settleWatch(t, asModel(t, u), cmd)
	items = m.incidents.Incidents()
	if len(items) != 1 || items[0].Active() {
		t.Fatalf("the healthy pass did not close the incident: %d incidents", len(items))
	}
	if note := unobservedNote(items[0], clock.Now(), m.unobservedSpans()); !strings.Contains(note, want) {
		t.Fatalf("the recovered incident no longer names its first pause %q:\n%s", want, note)
	}
}
