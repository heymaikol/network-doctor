package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutWidths and retestlayoutHeights are the sizes a completed retest is
// held to: the approved widths, and the short heights where the inline summary
// has to give way.
var (
	retestlayoutWidths  = []int{40, 60, 70, 80, 100, 120}
	retestlayoutHeights = []int{10, 12, 16, 20}
)

// retestlayoutScreens are the two ways a completed retest reaches the screen: a
// plain run, and a Watch session whose first pass is the baseline.
func retestlayoutScreens(t *testing.T) map[string]model {
	t.Helper()
	return map[string]model{
		"plain": retestOf(t, completePlainRun(t, &tuiLink{})),
		"watch": retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})),
	}
}

// retestlayoutAnswerLost returns the non-empty answer lines that are not on the
// screen. The answer is the diagnosis the user came for, so none may go missing.
func retestlayoutAnswerLost(m model, screen string) []string {
	var lost []string
	for _, line := range strings.Split(ansi.Strip(m.answerBlockFor(false)), "\n") {
		if line != "" && !strings.Contains(screen, strings.TrimSpace(line)) {
			lost = append(lost, line)
		}
	}
	return lost
}

// TestRetestSummaryFitsTheRequestedSizes: at every approved size a completed
// retest fits the terminal, keeps the answer on screen, and leaves the
// comparison reachable from Actions, whether or not the summary is drawn.
func TestRetestSummaryFitsTheRequestedSizes(t *testing.T) {
	for name, base := range retestlayoutScreens(t) {
		for _, w := range retestlayoutWidths {
			for _, h := range retestlayoutHeights {
				t.Run(fmt.Sprintf("%s/%dx%d", name, w, h), func(t *testing.T) {
					m, _ := sized(t, base, w, h)
					assertViewFits(t, m)
					screen := ansi.Strip(m.View())
					if lost := retestlayoutAnswerLost(m, screen); len(lost) > 0 {
						t.Errorf("the answer lost %q:\n%s", lost, screen)
					}
					if !slices.Contains(menuNames(m), "Compare with last retest") {
						t.Errorf("Actions has no comparison row: %v", menuNames(m))
					}
				})
			}
		}
	}
}

// TestRetestSummaryYieldsOnShortTerminals: the summary is drawn on a 20-row
// terminal at every approved width, and on 10 and 12 rows the multi-line form
// gives way. A one-line form is allowed there, since it is not the multi-line
// summary this test pins.
func TestRetestSummaryYieldsOnShortTerminals(t *testing.T) {
	for name, base := range retestlayoutScreens(t) {
		for _, w := range retestlayoutWidths {
			for _, h := range []int{10, 12} {
				m, _ := sized(t, base, w, h)
				for _, line := range strings.Split(ansi.Strip(m.View()), "\n") {
					if strings.TrimSpace(line) == retestInlineTitle {
						t.Errorf("%s %dx%d: the multi-line summary is drawn on %d rows, where it has no room", name, w, h, h)
					}
				}
			}
			m, _ := sized(t, base, w, 20)
			if !strings.Contains(ansi.Strip(m.View()), retestInlineTitle) {
				t.Errorf("%s %dx20: the summary is missing on a 20-row terminal", name, w)
			}
		}
	}
}
