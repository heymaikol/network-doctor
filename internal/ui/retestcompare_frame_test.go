package ui

import (
	"slices"
	"strings"
	"testing"
)

// The Actions menu offers the comparison only once there is a completed retest.
func TestCompareRetestIsOfferedOnlyOnceAPairExists(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	if m.actionAvailable(actCompareRetest) {
		t.Fatal("the comparison is offered before any retest completed")
	}
	got := retestOf(t, m)
	if !got.actionAvailable(actCompareRetest) {
		t.Error("the comparison is not offered after a completed retest")
	}
	if !slices.Contains(menuNames(got), "Compare with last retest") {
		t.Errorf("the Actions menu does not list the comparison: %v", menuNames(got))
	}
}

// The menu opens the comparison, and esc closes it again.
func TestTheComparisonOpensFromTheMenuAndEscCloses(t *testing.T) {
	got := retestOf(t, completePlainRun(t, &tuiLink{}))
	got.width, got.height = 100, 40
	u, _ := got.openRetestCompare()
	open := asModel(t, u)
	if open.retestView == nil {
		t.Fatal("the comparison did not open")
	}
	if !strings.Contains(onScreen(open), retestViewerTitle) {
		t.Errorf("the open comparison does not show %q", retestViewerTitle)
	}
	u, _ = open.Update(keyPress("esc"))
	if closed := asModel(t, u); closed.retestView != nil {
		t.Error("esc did not close the comparison")
	}
}

// An automatic pass that starts while the comparison is open leaves it open, and
// it keeps showing the pair it was opened with.
func TestTheOpenComparisonSurvivesAnAutomaticPass(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	m.width, m.height = 100, 40
	got := retestOf(t, m)
	u, _ := got.openRetestCompare()
	open := asModel(t, u)
	pair := open.retestView
	after := startWatchPass(t, open)
	if after.retestView != pair {
		t.Error("an automatic pass changed or closed the open comparison")
	}
	if !strings.Contains(onScreen(after), retestViewerTitle) {
		t.Error("the open comparison is not on screen after an automatic pass")
	}
}

// The open comparison holds the pair it was opened with, so replacing the live
// pair underneath it changes nothing the reader sees.
func TestTheOpenComparisonHoldsItsPairWhenTheLiveOneChanges(t *testing.T) {
	got := retestOf(t, completePlainRun(t, &tuiLink{}))
	got.width, got.height = 100, 40
	u, _ := got.openRetestCompare()
	open := asModel(t, u)
	want := retestViewerOf(open.retestView, open.retestVP.Width)
	open.retestResult = &retestPair{before: open.retestView.before, after: open.retestView.after, gen: -1}
	open.refreshRetestCompare()
	if !strings.Contains(onScreen(open), retestViewerTitle) {
		t.Error("the open comparison lost its title after the live pair changed")
	}
	if got, wantLines := open.retestVP.TotalLineCount(), strings.Count(want, "\n")+1; got != wantLines {
		t.Errorf("the open comparison shows %d lines, want %d", got, wantLines)
	}
}
