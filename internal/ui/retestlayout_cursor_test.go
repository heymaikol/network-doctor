package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutCursorHoldsAcrossResizesAfterARetest: the reader moves the
// cursor down a few rows after a retest, and the cursor stays on that check at
// every approved size. Whenever the Checks section is drawn, its row is on screen.
func TestRetestlayoutCursorHoldsAcrossResizesAfterARetest(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	base, _ = sized(t, base, 100, 40)
	for range 3 {
		base = sendKey(t, base, "down")
	}
	selected := base.selected
	if selected == 0 {
		t.Fatal("the cursor did not move, so the test proves nothing")
	}
	checksDrawn := 0
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				if m.selected != selected {
					t.Errorf("the cursor moved from check %d to %d", selected, m.selected)
				}
				view := m.View()
				if strings.Contains(ansi.Strip(view), "Checks") {
					checksDrawn++
					if name := m.probes[selected].Name; !hasCursorRow(view, name) {
						t.Errorf("the cursor row %q is not on screen:\n%s", name, ansi.Strip(view))
					}
				}
			})
		}
	}
	t.Cleanup(func() {
		if checksDrawn == 0 {
			t.Error("the Checks section was never drawn, so the cursor check proves nothing")
		}
	})
}
