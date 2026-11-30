package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestAutomaticPassKeepsTheShortScreenUsable: an automatic Watch pass after a
// completed retest hides the summary at every approved size, and the screen still
// shows the answer, keeps the cursor on its row, keeps the same retest pair, and
// offers the comparison from Actions.
func TestAutomaticPassKeepsTheShortScreenUsable(t *testing.T) {
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{}))
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				pair, selected := m.retestResult, m.selected
				if h == 20 && !strings.Contains(ansi.Strip(m.View()), retestInlineTitle) {
					t.Fatal("the summary is not drawn before the pass, so hiding it proves nothing")
				}

				after := startWatchPass(t, m)
				assertViewFits(t, after)
				screen := ansi.Strip(after.View())
				if strings.Contains(screen, retestInlineTitle) {
					t.Errorf("the summary is still drawn after an automatic pass:\n%s", screen)
				}
				if lost := retestlayoutAnswerLost(after, screen); len(lost) > 0 {
					t.Errorf("the answer lost %q after an automatic pass:\n%s", lost, screen)
				}
				if after.selected != selected {
					t.Errorf("the pass moved the cursor from probe %d to %d", selected, after.selected)
				}
				if strings.Contains(screen, "Checks") && !hasCursorRow(after.View(), after.probes[after.selected].Name) {
					t.Errorf("the cursor row %q is not on screen after the pass:\n%s", after.probes[after.selected].Name, screen)
				}
				if after.retestResult != pair {
					t.Error("an automatic pass replaced the retest pair")
				}
				if !slices.Contains(menuNames(after), "Compare with last retest") {
					t.Fatalf("Actions lost the comparison after a pass: %v", menuNames(after))
				}
				opened := sendKey(t, selectMenu(t, after, "Compare with last retest"), "enter")
				if opened.retestView != pair {
					t.Error("the comparison opened from Actions does not show the retest pair")
				}
			})
		}
	}
}
