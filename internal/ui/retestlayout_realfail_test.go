package ui

import (
	"fmt"
	"slices"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutRealFailure is a completed healthy run followed by a retest with
// the link down, so the retest really fails and the answer is the failing one.
func retestlayoutRealFailure(t *testing.T) model {
	t.Helper()
	link := &tuiLink{}
	m := completePlainRun(t, link)
	link.down.Store(true)
	return retestOf(t, m)
}

// TestRetestlayoutRealFailureFitsAndKeepsItsAnswer: a real failing retest, with
// its failing answer, fits every approved size, keeps every answer line on screen,
// and leaves the comparison in Actions. At 40x10 the failing answer's last line
// ("Then press R to retest") is cut off. The pre-#444 base does the same with no
// retest at all, so that cell is a known red, not a #444 regression.
func TestRetestlayoutRealFailureFitsAndKeepsItsAnswer(t *testing.T) {
	base := retestlayoutRealFailure(t)
	if base.retestResult == nil {
		t.Fatal("the real failing retest kept no comparison")
	}
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				assertViewFits(t, m)
				screen := ansi.Strip(m.View())
				if lost := retestlayoutAnswerLost(m, screen); len(lost) > 0 {
					t.Errorf("the failing answer lost %q:\n%s", lost, screen)
				}
				if !slices.Contains(menuNames(m), "Compare with last retest") {
					t.Errorf("Actions has no comparison row: %v", menuNames(m))
				}
			})
		}
	}
}
