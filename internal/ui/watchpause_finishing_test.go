package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// answerOneCheck runs a scheduled pass until its first check answers, and leaves
// the rest dispatched and unanswered, so the pass is in flight when it returns.
func answerOneCheck(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	msg := cmd()
	if done, ok := msg.(probeDoneMsg); ok {
		u, _ := m.Update(done)
		return asModel(t, u)
	}
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("the scheduled pass produced %T, want checks", msg)
	}
	for _, c := range batch {
		if c == nil {
			continue
		}
		if done, ok := c().(probeDoneMsg); ok {
			u, _ := m.Update(done)
			return asModel(t, u)
		}
	}
	t.Fatal("no check of the scheduled pass answered")
	return m
}

// TestPausedFinishingPassKeepsTheConfirmedVerdict: the first pass fails and is
// confirmed. The next pass starts, one of its checks answers healthy, and the
// session is paused while that pass is still finishing. The banner keeps the
// confirmed verdict with the time of the pass that made it, and does not show the
// partial results of the pass in flight.
func TestPausedFinishingPassKeepsTheConfirmedVerdict(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	link.down.Store(true)
	m := startupWatchModel(t, clock, link, false)
	u, next := m.Update(scheduleMsg{gen: 0})
	m = settleWatch(t, asModel(t, u), next)
	if !m.allDone() || m.lastPassAt.IsZero() {
		t.Fatal("setup: the failing first pass was not confirmed")
	}
	m.width = 200
	confirmed := ansi.Strip(m.banner())
	headline := strings.SplitN(confirmed, "\n", 2)[0]

	link.down.Store(false)
	u, _ = m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	u, probes := m.Update(scheduleMsg{gen: m.generation})
	m = answerOneCheck(t, asModel(t, u), probes)
	if m.allDone() {
		t.Fatal("setup: the second pass finished, so nothing was in flight")
	}
	u, _ = m.Update(keyPress("p"))
	m = asModel(t, u)
	if !m.paused {
		t.Fatal("p did not pause the session")
	}
	if _, running := m.runProgress(); running == 0 {
		t.Fatal("setup: no check of the second pass is in flight")
	}

	banner := ansi.Strip(m.banner())
	if !strings.HasPrefix(banner, "Paused. Finishing the current pass") {
		t.Errorf("paused with a pass finishing: banner = %q", banner)
	}
	if !strings.Contains(banner, headline) {
		t.Errorf("paused with a pass finishing lost the confirmed verdict %q:\n%s", headline, banner)
	}
	if want := "Verdict from the pass at " + watchClock(m.lastPassAt); !strings.Contains(banner, want) {
		t.Errorf("verdict is not labelled with the time of the pass that made it, want %q:\n%s", want, banner)
	}
	if strings.Contains(banner, "Checking your connection") {
		t.Errorf("paused banner shows the spinner:\n%s", banner)
	}
}
