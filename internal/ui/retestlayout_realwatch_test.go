package ui

import (
	"fmt"
	"slices"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutAutomaticPassAfterARealRegression: a retest that really
// regressed (the link was down) is followed by an automatic pass after the link
// recovers, so the pass measures something different. The pass hides the summary,
// keeps the pair and the cursor, keeps every line of the answer it now shows, and
// leaves the comparison in Actions.
func TestRetestlayoutAutomaticPassAfterARealRegression(t *testing.T) {
	link := &tuiLink{}
	healthy := tuiWatchSetup(t, newFakeWatchClock(), link)
	link.down.Store(true)
	failed := retestOf(t, healthy)
	if failed.retestResult == nil {
		t.Fatal("the real regressed retest kept no comparison")
	}
	link.down.Store(false)

	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, failed, w, h)
				pair, selected := m.retestResult, m.selected
				answerBefore := m.answerBlockFor(false)
				after := startWatchPass(t, m)
				if after.answerBlockFor(false) == answerBefore {
					t.Fatal("the recovery pass changed nothing the answer says, so the test proves nothing")
				}
				assertViewFits(t, after)
				screen := ansi.Strip(after.View())
				if lost := retestlayoutAnswerLost(after, screen); len(lost) > 0 {
					t.Errorf("the answer lost %q after the recovery pass:\n%s", lost, screen)
				}
				if after.retestResult != pair {
					t.Error("the automatic pass replaced the regressed pair")
				}
				if after.selected != selected {
					t.Errorf("the pass moved the cursor from %d to %d", selected, after.selected)
				}
				if !slices.Contains(menuNames(after), "Compare with last retest") {
					t.Errorf("Actions lost the comparison after the pass: %v", menuNames(after))
				}
			})
		}
	}
}
