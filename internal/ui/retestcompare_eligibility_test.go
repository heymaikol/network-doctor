package ui

import "testing"

// A healthy pass that straddles a route change is not accepted, so it cannot
// become a baseline for a later retest.
func TestAHealthyStraddledPassIsNotAccepted(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	kept := m.accepted
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m.watchSession.Invalidate()
	m = settleWatch(t, m, cmd)
	if m.accepted != kept {
		t.Error("a healthy straddled pass replaced the accepted run")
	}
}

// A healthy straddled retest gives no comparison, and its intent does not
// survive into the next pass.
func TestAHealthyStraddledRetestGivesNoComparison(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	kept := m.accepted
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
	if m.accepted != kept {
		t.Error("a straddled retest replaced the accepted run")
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
