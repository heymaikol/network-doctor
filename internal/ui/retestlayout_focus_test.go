package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutOpenViewerKeepsCursorAcrossAStatusChange: the reader moves to a
// check, opens the comparison, and an automatic Watch pass changes that check's
// status underneath. Closing the comparison leaves the cursor on the same check,
// and that check is on screen.
func TestRetestlayoutOpenViewerKeepsCursorAcrossAStatusChange(t *testing.T) {
	link := &tuiLink{}
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
	base, _ = sized(t, base, 100, 40)
	for range 3 {
		base = sendKey(t, base, "down")
	}
	selected, name := base.selected, base.probes[base.selected].Name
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
				link.down.Store(true)
				answerBefore := opened.answerBlockFor(false)
				after := startWatchPass(t, opened)
				if after.answerBlockFor(false) == answerBefore {
					t.Fatal("the pass changed no status, so the test proves nothing")
				}
				closed := sendKey(t, after, "esc")
				if closed.retestView != nil {
					t.Fatal("esc did not close the comparison")
				}
				if closed.selected != selected {
					t.Errorf("closing the comparison moved the cursor from check %d (%s) to %d (%s)",
						selected, name, closed.selected, closed.probes[closed.selected].Name)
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
