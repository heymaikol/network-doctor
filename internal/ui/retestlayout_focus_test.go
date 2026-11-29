package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutFocusBase is a healthy Watch session, sized, with the reader's
// cursor never moved by a key: selMoved stays false, so a Watch pass is free to
// move the cursor to the check that changed.
func retestlayoutFocusBase(t *testing.T, link *tuiLink) model {
	t.Helper()
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
	base, _ = sized(t, base, 100, 40)
	if base.selMoved {
		t.Fatal("the reader's cursor was marked as moved before any key, so the focus rule cannot apply")
	}
	return base
}

// TestRetestlayoutStatusChangeMovesTheCursorWithNoViewer is the control for the
// test below. With no viewer open and the cursor untouched, a Watch status change
// moves the cursor to the check that changed. That is the move a viewer must stop.
func TestRetestlayoutStatusChangeMovesTheCursorWithNoViewer(t *testing.T) {
	link := &tuiLink{}
	base := retestlayoutFocusBase(t, link)
	start := base.selected
	link.down.Store(true)
	after := startWatchPass(t, base)
	if after.selected == start {
		t.Fatalf("the status change did not move the cursor from %s, so the viewer test proves nothing",
			base.probes[start].Name)
	}
	if got := after.probes[after.selected].Name; !strings.Contains(got, "TCP") {
		t.Errorf("the cursor went to %q, not the check that failed", got)
	}
}

// TestRetestlayoutOpenViewerKeepsCursorAcrossAStatusChange: the reader has not
// moved the cursor, opens the comparison, and an automatic Watch pass changes a
// status that would move the cursor with no viewer open. The cursor must not move,
// and closing the comparison leaves it on the same check, which is on screen.
func TestRetestlayoutOpenViewerKeepsCursorAcrossAStatusChange(t *testing.T) {
	link := &tuiLink{}
	base := retestlayoutFocusBase(t, link)
	selected := base.selected
	checksDrawn := 0
	t.Cleanup(func() {
		if checksDrawn == 0 {
			t.Error("the Checks section was never drawn, so the cursor row proves nothing")
		}
	})

	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				link.down.Store(false)
				opened := retestlayoutOpened(t, base, w, h)
				if opened.selMoved {
					t.Fatal("opening the comparison marked the cursor as moved")
				}
				link.down.Store(true)
				answerBefore := opened.answerBlockFor(false)
				after := startWatchPass(t, opened)
				if after.answerBlockFor(false) == answerBefore {
					t.Fatal("the pass changed no status, so the test proves nothing")
				}
				if after.selected != selected {
					t.Errorf("a Watch pass moved the cursor from %s to %s while the comparison was open",
						base.probes[selected].Name, after.probes[after.selected].Name)
				}
				closed := sendKey(t, after, "esc")
				if closed.retestView != nil {
					t.Fatal("esc did not close the comparison")
				}
				if closed.selected != selected {
					t.Errorf("closing the comparison moved the cursor from check %d (%s) to %d (%s)",
						selected, base.probes[selected].Name, closed.selected, closed.probes[closed.selected].Name)
				}
				if screen := closed.View(); strings.Contains(ansi.Strip(screen), "Checks") {
					checksDrawn++
					if !hasCursorRow(screen, closed.probes[closed.selected].Name) {
						t.Errorf("the cursor row is not on screen:\n%s", ansi.Strip(screen))
					}
				}
				link.down.Store(false)
			})
		}
	}
}
