package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// onScreen returns the plain text of a model's main screen at its own size.
func onScreen(m model) string {
	return ansi.Strip(m.View())
}

// A completed manual retest shows its summary under the answer.
func TestCompletedRetestShowsItsSummaryOnScreen(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	m.width, m.height = 100, 40
	got := retestOf(t, m)
	if !strings.Contains(onScreen(got), retestInlineTitle) {
		t.Errorf("the completed retest does not show %q on screen", retestInlineTitle)
	}
}

// A screen whose size is not known yet still shows the summary, since the layout
// clamps nothing until it knows the height.
func TestTheSummaryShowsOnAnUnsizedScreen(t *testing.T) {
	got := retestOf(t, completePlainRun(t, &tuiLink{}))
	if got.height != 0 {
		t.Fatalf("the screen has height %d, the test needs an unsized one", got.height)
	}
	if !strings.Contains(onScreen(got), retestInlineTitle) {
		t.Errorf("the summary is hidden on an unsized screen")
	}
}

// An automatic Watch pass that starts after the retest hides the summary from
// the screen, while the pair stays for the Actions menu.
func TestAnAutomaticPassHidesTheSummaryOnScreen(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	m.width, m.height = 100, 40
	got := retestOf(t, m)
	if !strings.Contains(onScreen(got), retestInlineTitle) {
		t.Fatalf("the completed retest does not show %q on screen", retestInlineTitle)
	}
	after := startWatchPass(t, got)
	if strings.Contains(onScreen(after), retestInlineTitle) {
		t.Error("the summary stayed on screen after an automatic pass began")
	}
	if after.retestResult == nil {
		t.Error("an automatic pass removed the pair the Actions menu needs")
	}
}

// On a short screen the summary gives way, and the screen never grows past its
// height.
func TestTheSummaryNeverGrowsTheScreenPastItsHeight(t *testing.T) {
	for _, h := range []int{8, 12, 16, 24} {
		m := completePlainRun(t, &tuiLink{})
		m.width, m.height = 60, h
		got := retestOf(t, m)
		got.width, got.height = 60, h
		if rows := strings.Count(got.View(), "\n") + 1; rows > h {
			t.Errorf("height %d: the screen is %d rows", h, rows)
		}
	}
}
