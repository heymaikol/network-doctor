package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestSummaryShowsOnAStandardTerminalAfterAFailure: a real failing retest
// shows its summary on a 20-row terminal at every approved width. The failing
// answer must not take every row the summary could use. Red today: the summary
// first appears at 27 rows on a 120-column screen and at 30 rows on 40 and 80.
func TestRetestSummaryShowsOnAStandardTerminalAfterAFailure(t *testing.T) {
	base := retestlayoutRealFailure(t)
	for _, w := range retestlayoutWidths {
		t.Run(fmt.Sprintf("%dx20", w), func(t *testing.T) {
			m, _ := sized(t, base, w, 20)
			if screen := ansi.Strip(m.View()); !strings.Contains(screen, retestInlineTitle) {
				t.Errorf("a failed retest shows no summary on a 20-row terminal:\n%s", screen)
			}
		})
	}
}
