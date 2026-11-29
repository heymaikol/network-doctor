package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
)

// TestHeldFirstPassShowsNoVerdictWithoutASpinner: the first pass is held, so
// nothing was confirmed. A paused session with nothing in flight shows the
// neutral no-verdict state, and no spinner stays active.
func TestHeldFirstPassShowsNoVerdictWithoutASpinner(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, false)
	u, next := m.Update(scheduleMsg{gen: 0})
	m = asModel(t, u)
	u, _ = m.Update(keyPress("p"))
	m = asModel(t, u)
	clock.advance(time.Hour) // the first pass runs past its window
	m = settleWatch(t, m, next)

	if !m.paused {
		t.Fatal("the held first pass resumed the session")
	}
	if m.spinnerActive() {
		t.Fatal("a paused session with nothing in flight keeps its spinner active")
	}
	banner := m.bannerFor(false)
	if !strings.Contains(banner, "no verdict yet") {
		t.Fatalf("a held first pass does not say there is no verdict: %q", banner)
	}
	if strings.Contains(banner, "Checking your connection") {
		t.Fatalf("a held first pass shows the checking banner while paused: %q", banner)
	}
}

// TestResumeReseedsTheSpinner: the spinner stops while a paused session is idle,
// and its chain can end there. The resume must start it again, or the next pass
// would be checked with a frozen spinner.
func TestResumeReseedsTheSpinner(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, false)
	u, next := m.Update(scheduleMsg{gen: 0})
	m = asModel(t, u)
	u, _ = m.Update(keyPress("p"))
	m = asModel(t, u)
	clock.advance(time.Hour) // the first pass runs past its window and is held
	m = settleWatch(t, m, next)
	if m.spinnerActive() {
		t.Fatal("a paused session with nothing in flight keeps its spinner active")
	}

	u, cmd := m.Update(keyPress("p"))
	m = asModel(t, u)
	if m.paused {
		t.Fatal("the second p did not resume")
	}
	ticked := false
	for _, msg := range runCmds(cmd) {
		if _, ok := msg.(spinner.TickMsg); ok {
			ticked = true
		}
	}
	if !ticked {
		t.Fatal("resume did not re-seed the spinner, so the next pass would be checked with it frozen")
	}
}
