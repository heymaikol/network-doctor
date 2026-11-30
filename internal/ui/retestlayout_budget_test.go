package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestSummaryFitsAFiveRowBudgetBesideAFloorBody: on a 16-row terminal a
// retest that moved many checks leaves the Checks body at its one-row floor, and
// the screen above it uses 11 rows. That leaves exactly five rows, which is the
// five-row summary: a title, three moved rows and a count. The summary must be
// drawn. Red at c0fa56f8: the room is computed one row too large, the six-row
// summary overflows, and the whole summary is dropped instead of the five-row one.
func TestRetestSummaryFitsAFiveRowBudgetBesideAFloorBody(t *testing.T) {
	base := retestlayoutManyChanged(t, completePlainRun(t, &tuiLink{}))
	for _, w := range []int{80, 100, 120} {
		t.Run(fmt.Sprintf("%dx16", w), func(t *testing.T) {
			m, _ := sized(t, base, w, 16)
			assertViewFits(t, m)
			if screen := ansi.Strip(m.View()); !strings.Contains(screen, retestInlineTitle) {
				t.Errorf("a five-row summary fits 16 rows beside the one-row Checks body, but none is drawn:\n%s", screen)
			}
		})
	}
}
