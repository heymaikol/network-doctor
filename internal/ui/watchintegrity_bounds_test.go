package ui

import (
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// Repeated pause and resume cycles keep one gap span and no incident history. The
// run history stays at its cap however many cycles pass. A resume is delivered as
// the watch message it sends, so the cycles do not wait on the notice timer.
func TestRepeatedPauseResumeCyclesKeepRetainedStateBounded(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	for i := 0; i < watchRuns+2; i++ {
		m = togglePause(t, m)
		clock.advance(10 * time.Second)
		u, _ := m.toggleWatchPause()
		m = asModel(t, u)
		u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = settleWatch(t, asModel(t, u), cmd)
	}
	if n := len(m.runHistory[diagnostic.ProbeTargetTCP]); n > watchRuns {
		t.Fatalf("run history grew to %d entries after repeated cycles, cap is %d", n, watchRuns)
	}
	if n := len(m.incidents.Incidents()); n != 0 {
		t.Fatalf("healthy pause cycles opened %d incidents", n)
	}
	if m.gapFrom.IsZero() || !m.gapTo.Equal(m.lastPassAt) || m.gapFrom.After(m.gapTo) {
		t.Fatalf("after cycles the gap is %v to %v with last pass %v", m.gapFrom, m.gapTo, m.lastPassAt)
	}
}

// An incident opened by the first pass after a resume compares against the last
// pass measured before the pause, and the gap runs from that pass to the resumed one.
func TestIncidentOpenedAfterResumeKeepsItsPrePauseBeforeAndGapBounds(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	observed := m.lastPassAt
	m = togglePause(t, m)
	clock.advance(time.Minute)
	link.down.Store(true)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	if !m.gapFrom.Equal(observed) {
		t.Errorf("gap starts at %v, want the last pre-pause pass %v", m.gapFrom, observed)
	}
	if !m.gapTo.Equal(clock.now) {
		t.Errorf("gap ends at %v, want the resumed pass %v", m.gapTo, clock.now)
	}
	open, ok := m.incidents.Active()
	if !ok {
		t.Fatal("the outage after resume opened no incident")
	}
	if open.Before == nil || !open.Before.At.Equal(observed) {
		t.Errorf("incident Before is %v, want the last pre-pause pass %v", open.Before, observed)
	}
	if !open.Started.Equal(clock.now) {
		t.Errorf("incident starts at %v, want the resumed pass %v", open.Started, clock.now)
	}
}
