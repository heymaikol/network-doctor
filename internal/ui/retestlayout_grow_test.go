package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestSummaryStaysWhenTheTerminalGrows: at a fixed width, a completed
// retest's summary that is drawn on one height must still be drawn one row
// taller. A taller terminal never hides a summary a shorter one showed.
func TestRetestSummaryStaysWhenTheTerminalGrows(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	for w := 40; w <= 120; w++ {
		t.Run(fmt.Sprintf("%d", w), func(t *testing.T) {
			prev := false
			for h := 10; h <= 24; h++ {
				m, _ := sized(t, base, w, h)
				shown := strings.Contains(ansi.Strip(m.View()), retestInlineTitle)
				if prev && !shown {
					t.Fatalf("the summary is drawn at %dx%d and gone at %dx%d", w, h-1, w, h)
				}
				prev = shown
			}
		})
	}
}
