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
// and leaves the comparison in Actions. The 40x10 cell is not required: at that
// size the failing answer's last line ("Then press R to retest") may be cut. The
// owner ruled that line not essential there, and the pre-#444 base clips it too.
func TestRetestlayoutRealFailureFitsAndKeepsItsAnswer(t *testing.T) {
	base := retestlayoutRealFailure(t)
	if base.retestResult == nil {
		t.Fatal("the real failing retest kept no comparison")
	}
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			if w == 40 && h == 10 {
				continue
			}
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
