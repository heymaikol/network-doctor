package ui

import "testing"

// A healthy pass that straddles a route change is not accepted, and it leaves no
// older run as the baseline for a later retest.
func TestAHealthyStraddledPassIsNotAccepted(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m.watchSession.Invalidate()
	m = settleWatch(t, m, cmd)
	if m.accepted != nil {
		t.Error("a healthy straddled pass left the older accepted run as the baseline")
	}
}

// A healthy straddled retest gives no comparison, and its intent does not
// survive into the next pass.
func TestAHealthyStraddledRetestGivesNoComparison(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	u, cmd := m.Update(keyMsg("R"))
	m = asModel(t, u)
	m.watchSession.Invalidate()
	m = settleWatch(t, m, cmd)
	if m.retesting != nil {
		t.Error("a straddled retest kept its intent")
	}
	if m.retestResult != nil {
		t.Error("a straddled retest produced a comparison")
	}
	if m.accepted != nil {
		t.Error("a straddled retest left the older accepted run as the baseline")
	}
}

// A straddled pass with a failing row is still accepted, as the diagnostic
// layer records it.
func TestAFailingStraddledPassIsAccepted(t *testing.T) {
	link := &tuiLink{}
	m := tuiWatchSetup(t, newFakeWatchClock(), link)
	kept := m.accepted
	link.down.Store(true)
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m.watchSession.Invalidate()
	m = settleWatch(t, m, cmd)
	if m.accepted == kept {
		t.Error("a failing straddled pass was not accepted")
	}
}
