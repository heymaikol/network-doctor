package ui

import "testing"

// A retest whose pass is rejected for timing is remeasured at once, and the
// remeasurement is the retest's answer: it is compared with the run the retest
// repeats.
func TestAManualRetestCarriesItsIntentIntoTheRemeasurement(t *testing.T) {
	link := &tuiLink{}
	clock := newFakeWatchClock()
	m := tuiWatchSetup(t, clock, link)
	kept := m.accepted
	graph, left := agingGraph(m.target, link, clock)
	m.graph = graph
	left.Store(1)
	m = retestOf(t, m)
	if m.retestResult == nil {
		t.Fatal("the remeasured retest produced no comparison")
	}
	if m.retestResult.before != kept {
		t.Error("the remeasured retest repeats another run")
	}
	if m.retestResult.after != m.accepted {
		t.Error("the comparison does not name the remeasurement that was accepted")
	}
	if m.retesting != nil {
		t.Error("the carried retest kept its intent after it was answered")
	}
}

// A retest rejected a second time is over: the remeasurement that follows is an
// ordinary pass, so no comparison is made for it.
func TestASecondRejectionEndsTheCarriedRetest(t *testing.T) {
	link := &tuiLink{}
	clock := newFakeWatchClock()
	m := tuiWatchSetup(t, clock, link)
	kept := m.accepted
	graph, left := agingGraph(m.target, link, clock)
	m.graph = graph
	left.Store(2)
	m = retestOf(t, m)
	if m.retestResult != nil {
		t.Error("a retest rejected twice still produced a comparison")
	}
	if m.retesting != nil {
		t.Error("a retest rejected twice kept its intent")
	}
	if m.accepted == kept {
		t.Error("the pass after the second rejection was not accepted")
	}
}
