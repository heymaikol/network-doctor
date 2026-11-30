package ui

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestOf presses R and settles the run it starts, as the program does.
func retestOf(t *testing.T, m model) model {
	t.Helper()
	u, cmd := m.Update(keyMsg("R"))
	return settleWatch(t, asModel(t, u), cmd)
}

// R binds its intent to the generation it launched and names the run it repeats.
func TestRetestBindsItsIntentToTheRunItLaunches(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	kept := m.accepted
	u, _ := m.Update(keyMsg("R"))
	got := asModel(t, u)
	if got.retesting == nil {
		t.Fatal("R recorded no retest")
	}
	if got.retesting.gen != got.generation {
		t.Errorf("retest is bound to generation %d, want the launched %d", got.retesting.gen, got.generation)
	}
	if got.retesting.base != kept {
		t.Error("retest does not name the accepted run it followed")
	}
}

// With no run accepted yet there is nothing to compare with, and R says so.
func TestRetestWithNoAcceptedRunHasNoBaseline(t *testing.T) {
	target := mustTarget(t, "example.com:443")
	link := &tuiLink{}
	m := NewWithSelection(target, nil, false, false, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{}).(model)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()
	u, _ := m.Update(keyMsg("R"))
	got := asModel(t, u)
	if got.retesting == nil {
		t.Fatal("R recorded no retest")
	}
	if got.retesting.base != nil {
		t.Error("retest invented a baseline with no accepted run")
	}
}

// An accepted retest pairs the run it repeats with the run that answered it.
func TestAcceptedRetestPairsItsBaselineWithItsRun(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	base := m.accepted
	got := retestOf(t, m)
	if got.retestResult == nil {
		t.Fatal("an accepted retest kept no pair")
	}
	if got.retestResult.before != base {
		t.Error("pair does not name the run the retest repeated")
	}
	if got.retestResult.after != got.accepted {
		t.Error("pair does not name the accepted retest run")
	}
	if got.retesting != nil {
		t.Error("an accepted retest left its intent behind")
	}
}

// A probe result from an earlier generation cannot answer a retest, so the
// retest is still waiting and no pair exists.
func TestStaleResultsDoNotAnswerARetest(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	old := m.generation
	u, _ := m.Update(keyMsg("R"))
	m = asModel(t, u)
	for _, p := range m.probes {
		u, _ := m.Update(probeDoneMsg{id: p.ID, gen: old, res: diagnostic.ProbeResult{Status: diagnostic.StatusPass}})
		m = asModel(t, u)
	}
	if m.retesting == nil || m.retesting.gen != m.generation {
		t.Error("stale results consumed the retest's intent")
	}
	if m.retestResult != nil {
		t.Error("stale results produced a pair")
	}
}

// A new manual retest drops the pair the previous one left on screen.
func TestManualRetestDropsThePreviousPair(t *testing.T) {
	got := retestOf(t, completePlainRun(t, &tuiLink{}))
	if got.retestResult == nil {
		t.Fatal("the first retest kept no pair")
	}
	u, _ := got.Update(keyMsg("R"))
	next := asModel(t, u)
	if next.retestResult != nil {
		t.Error("a new retest kept the previous pair")
	}
	if next.retesting == nil || next.retesting.base != got.accepted {
		t.Error("the new retest does not repeat the run the previous one produced")
	}
}

// A different question forgets both the pending intent and the last pair.
func TestANewQuestionForgetsTheRetest(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	u, _ := m.Update(keyMsg("R"))
	m = asModel(t, u)
	m.applyTarget(mustTarget(t, "example.org:443"), true)
	if m.retesting != nil || m.retestResult != nil {
		t.Errorf("a new question kept retest state: intent %v, pair %v", m.retesting != nil, m.retestResult != nil)
	}
}
