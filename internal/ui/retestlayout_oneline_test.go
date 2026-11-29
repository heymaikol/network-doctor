package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestOneLineSummaryReachableWhereTheMultiLineFormYields: on a screen too
// short for the multi-line summary, a completed retest still shows its one-line
// form, so the result is on screen and not only in Actions. Red today: the layout
// draws nothing below two rows.
func TestRetestOneLineSummaryReachableWhereTheMultiLineFormYields(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	for _, h := range []int{10, 12} {
		t.Run(fmt.Sprintf("80x%d", h), func(t *testing.T) {
			m, _ := sized(t, base, 80, h)
			if screen := ansi.Strip(m.View()); !strings.Contains(screen, retestInlineTitle+": ") {
				t.Errorf("no one-line retest summary on an 80x%d screen:\n%s", h, screen)
			}
		})
	}
}
