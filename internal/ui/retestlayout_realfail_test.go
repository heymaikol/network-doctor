package ui

import (
	"fmt"
	"slices"
	"strings"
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

// retestlayoutOptionalAnswerLine is the one answer line the owner ruled not
// essential at 40x10. Only that line may be cut there.
const retestlayoutOptionalAnswerLine = "Then press R to retest"

// retestlayoutAnswerLostExcept is retestlayoutAnswerLost without the lines that
// contain optional. An empty optional changes nothing.
func retestlayoutAnswerLostExcept(m model, screen, optional string) []string {
	var lost []string
	for _, line := range retestlayoutAnswerLost(m, screen) {
		if optional == "" || !strings.Contains(line, optional) {
			lost = append(lost, line)
		}
	}
	return lost
}

// TestRetestlayoutRealFailureFitsAndKeepsItsAnswer: a real failing retest, with
// its failing answer, fits every approved size, keeps every answer line on screen,
// and leaves the comparison in Actions. At 40x10 the one optional line ("Then press
// R to retest") may be cut, as the owner ruled. Every other answer line, the fit
// and the Actions entry are still checked there.
func TestRetestlayoutRealFailureFitsAndKeepsItsAnswer(t *testing.T) {
	base := retestlayoutRealFailure(t)
	if base.retestResult == nil {
		t.Fatal("the real failing retest kept no comparison")
	}
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			optional := ""
			if w == 40 && h == 10 {
				optional = retestlayoutOptionalAnswerLine
			}
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				assertViewFits(t, m)
				screen := ansi.Strip(m.View())
				if lost := retestlayoutAnswerLostExcept(m, screen, optional); len(lost) > 0 {
					t.Errorf("the failing answer lost %q:\n%s", lost, screen)
				}
				if !slices.Contains(menuNames(m), "Compare with last retest") {
					t.Errorf("Actions has no comparison row: %v", menuNames(m))
				}
			})
		}
	}
}
