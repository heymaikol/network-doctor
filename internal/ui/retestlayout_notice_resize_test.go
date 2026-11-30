package ui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// TestRetestlayoutComparisonFitsAfterTheNoticeExpires: the comparison opened at
// 40x12, then Ctrl+C, then a resize to 40x11 while the quit notice shows, then the
// notice expiring. The frame must fit the terminal at every step. Red at c0fa56f8:
// the notice expires without the viewport being sized again, so the 11-row
// terminal draws a 12-row frame.
func TestRetestlayoutComparisonFitsAfterTheNoticeExpires(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	m := retestlayoutOpened(t, base, 40, 12)
	assertViewFits(t, m)

	u, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	m = asModel(t, u)
	if m.notice != ctrlCNotice {
		t.Fatalf("Ctrl+C set no quit notice: %q", m.notice)
	}
	assertViewFits(t, m)

	u, _ = m.Update(tea.WindowSizeMsg{Width: 40, Height: 11})
	m = asModel(t, u)
	assertViewFits(t, m)

	u, _ = m.Update(noticeDoneMsg{deadline: m.noticeDeadline})
	m = asModel(t, u)
	if m.notice != "" {
		t.Fatal("the quit notice did not expire, so the step proves nothing")
	}
	assertViewFits(t, m)
}
