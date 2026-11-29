package ui

import (
	"fmt"
	"testing"
)

// TestRetestlayoutOpenViewerIsStillDuringAWatchPass: a comparison left open
// while Watch measures again draws exactly the same frame. Its text is frozen
// and its scroll position does not move, so the reader sees nothing change. Esc
// then returns to the screen with the cursor where it was.
func TestRetestlayoutOpenViewerIsStillDuringAWatchPass(t *testing.T) {
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{}))
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m := retestlayoutOpened(t, base, w, h)
				m = sendKey(t, m, "pgdown")
				selected := m.selected
				before := m.View()

				after := startWatchPass(t, m)
				if after.generation == m.generation {
					t.Fatal("no Watch pass ran, so the frame proves nothing")
				}
				if got := after.View(); got != before {
					t.Errorf("the open comparison changed during a Watch pass:\nbefore:\n%s\nafter:\n%s", before, got)
				}

				closed := sendKey(t, after, "esc")
				if closed.retestView != nil {
					t.Error("esc did not close the comparison")
				}
				if closed.selected != selected {
					t.Errorf("closing the comparison moved the cursor from %d to %d", selected, closed.selected)
				}
			})
		}
	}
}

// TestRetestlayoutClosingTheComparisonRestoresTheScreen: with no Watch pass in
// between, opening and closing the comparison leaves the main screen as it was.
func TestRetestlayoutClosingTheComparisonRestoresTheScreen(t *testing.T) {
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{}))
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				main, _ := sized(t, base, w, h)
				before := main.View()
				closed := sendKey(t, retestlayoutOpened(t, base, w, h), "esc")
				if got := closed.View(); got != before {
					t.Errorf("closing the comparison changed the screen:\nbefore:\n%s\nafter:\n%s", before, got)
				}
			})
		}
	}
}

// TestRetestlayoutOpenViewerHoldsStillThroughARealRecovery: the comparison is
// opened over a real regression, then the link recovers and a Watch pass changes
// what the live screen says. The open comparison still draws the same frame.
func TestRetestlayoutOpenViewerHoldsStillThroughARealRecovery(t *testing.T) {
	link := &tuiLink{}
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
	link.down.Store(true)
	base = retestOf(t, base)
	link.down.Store(false)
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m := retestlayoutOpened(t, base, w, h)
				m = sendKey(t, m, "pgdown")
				before := m.View()
				answerBefore := m.answerBlockFor(false)

				after := startWatchPass(t, m)
				if after.answerBlockFor(false) == answerBefore {
					t.Fatal("the recovery pass changed nothing the answer says, so the frame proves nothing")
				}
				if got := after.View(); got != before {
					t.Errorf("the open comparison changed during the recovery pass:\nbefore:\n%s\nafter:\n%s", before, got)
				}
			})
		}
	}
}
