package ui

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// completePlainRun is a plain run on the fake network, completed through the commands
// the program runs. Outside Watch, nothing publishes it.
func completePlainRun(t *testing.T, link *tuiLink) model {
	t.Helper()
	target := mustTarget(t, "example.com:443")
	clock := newFakeWatchClock()
	m := NewWithSelection(target, nil, false, false, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = clock.Now }).(model)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("the run did not finish")
	}
	return m
}

// A completed run is kept as the accepted run, outside Watch as well as in it.
func TestCompletedRunIsKeptAsTheAcceptedRun(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	if m.accepted == nil {
		t.Fatal("a completed run was not accepted")
	}
	if got := len(m.accepted.snap.Checks); got != len(m.probes) {
		t.Errorf("accepted run holds %d checks, want %d", got, len(m.probes))
	}
	if m.accepted.snap.Target == nil || m.accepted.snap.Target.Raw != m.target.Raw {
		t.Errorf("accepted run names target %v, want %s", m.accepted.snap.Target, m.target.Raw)
	}
}

// The accepted run is a copy: a result written to the live run afterwards does
// not reach it.
func TestAcceptedRunIsNotChangedByLaterResults(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	kept := m.accepted
	statusOf := func() string {
		for _, c := range kept.snap.Checks {
			if c.ID == string(diagnostic.ProbeTargetTCP) {
				return c.Status
			}
		}
		return ""
	}
	before := statusOf()
	m.results[diagnostic.ProbeTargetTCP] = diagnostic.ProbeResult{Status: diagnostic.StatusFail}
	if got := statusOf(); got != before {
		t.Errorf("accepted run changed to %v after the live run changed", got)
	}
}

// A run still in flight never replaces the run it follows.
func TestAnIncompleteRunDoesNotReplaceTheAcceptedRun(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	kept := m.accepted
	u, _ := m.Update(keyMsg("R"))
	after := asModel(t, u)
	if after.allDone() {
		t.Fatal("the retest finished without any probe being settled")
	}
	if after.accepted != kept {
		t.Error("an in-flight run replaced the accepted run")
	}
}

// A different question forgets the run it was measured against.
func TestAskingADifferentQuestionForgetsTheAcceptedRun(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	m.applyTarget(mustTarget(t, "example.org:443"), true)
	if m.accepted != nil {
		t.Error("a new target kept the accepted run of the old one")
	}
}

// Under Watch, a published pass is the accepted run.
func TestPublishedWatchPassIsTheAcceptedRun(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	if m.accepted == nil {
		t.Fatal("the first published pass was not accepted")
	}
}
