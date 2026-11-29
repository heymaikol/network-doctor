package ui

import (
	"strings"
	"testing"
	"time"
)

// An interval with no completed pass is a gap in observation. Watch only
// records finished passes, so nothing may close or extend an incident during a
// gap. These tests pin that, using the same recording path a live session uses.
// They say nothing about whether the gap itself must be shown to the reader:
// that is an open maintainer decision, not a requirement these tests enforce.

// An incident that is open when no pass runs stays open, gains no pass, and
// is not recovered by the mere passage of time.
func TestWatchGapWithNoPassLeavesTheIncidentActive(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 40
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")

	before, ok := m.incidents.Active()
	if !ok {
		t.Fatal("the failing pass did not open an incident")
	}

	// The interval with no pass. Only the clock moves.
	m.now = func() time.Time { return start.Add(time.Hour) }
	after, ok := m.incidents.Active()
	if !ok {
		t.Fatal("an incident closed during an interval with no pass")
	}
	if after.Passes != before.Passes || len(after.Steps) != len(before.Steps) {
		t.Errorf("an interval with no pass changed the incident: passes %d to %d, steps %d to %d",
			before.Passes, after.Passes, len(before.Steps), len(after.Steps))
	}
	if !after.Ended.IsZero() || after.Recovered != nil {
		t.Errorf("an open incident gained a recovery during a gap: ended %v, recovered %v", after.Ended, after.Recovered)
	}
}

// Recovery is stamped with the time of the first healthy pass actually observed,
// not with the start of the gap before it or a time computed from the clock.
// The recovered incident's report then reads that same time and a duration that
// does not move as the clock continues.
func TestWatchGapRecoveryIsStampedWithTheObservedPass(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	onset := start.Add(5 * time.Second)
	recovery := start.Add(time.Hour)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 40
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, onset, true, "wg0")
	recordWatchPass(&m, recovery, false, "wlan0")

	latest, ok := m.incidents.Latest()
	if !ok {
		t.Fatal("no incident was retained")
	}
	if latest.Active() {
		t.Fatal("the healthy pass did not close the incident")
	}
	if !latest.Ended.Equal(recovery) {
		t.Errorf("recovery is stamped %v, want the observed healthy pass %v", latest.Ended, recovery)
	}
	if latest.Recovered == nil || !latest.Recovered.At.Equal(recovery) {
		t.Errorf("recovered state is stamped %v, want %v", latest.Recovered, recovery)
	}
	if d := latest.Duration(start.Add(24 * time.Hour)); d != recovery.Sub(onset) {
		t.Errorf("recovered duration is %v, want %v: the span between the two observations", d, recovery.Sub(onset))
	}

	report := incidentReport(latest, 1, 1, start.Add(24*time.Hour))
	if !strings.Contains(report, "recovered: "+recovery.UTC().Format(time.RFC3339)) {
		t.Errorf("report does not name the observed recovery time:\n%s", report)
	}
	if strings.Contains(report, "duration: 23h") {
		t.Errorf("a recovered incident's report followed the clock:\n%s", report)
	}
}
