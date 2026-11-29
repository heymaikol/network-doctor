package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutMono is a completed run on the monochrome theme whose retest
// changed one row: DNS failed before and passes after. The pair is built for the
// viewer, so it is stamped with the current generation, which is what lets the
// summary draw.
func retestlayoutMono(t *testing.T) model {
	t.Helper()
	m := completePlainRun(t, &tuiLink{})
	before, after := viewerFlip()
	m.retestResult = viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)
	m.retestResult.gen = m.generation
	m.setTheme(themes[len(themes)-1])
	return m
}

// TestRetestlayoutMonochromeReadsTheSummaryAtEverySize: with no colour, the
// summary still says what moved in words, the answer stays on screen, the
// comparison stays reachable from Actions, and nothing overflows the terminal.
func TestRetestlayoutMonochromeReadsTheSummaryAtEverySize(t *testing.T) {
	base := retestlayoutMono(t)
	if base.theme.Name != "monochrome" {
		t.Fatalf("the test needs the monochrome theme, got %q", base.theme.Name)
	}
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				assertViewFits(t, m)
				screen := ansi.Strip(m.View())
				if lost := retestlayoutAnswerLost(m, screen); len(lost) > 0 {
					t.Errorf("the answer lost %q in monochrome:\n%s", lost, screen)
				}
				if !slices.Contains(menuNames(m), "Compare with last retest") {
					t.Errorf("Actions has no comparison row in monochrome: %v", menuNames(m))
				}
				if h == 20 {
					for _, want := range []string{"DNS", "FAIL -> PASS", "improved"} {
						if !strings.Contains(screen, want) {
							t.Errorf("monochrome 20-row summary does not say %q:\n%s", want, screen)
						}
					}
				}
			})
		}
	}
}

// TestRetestlayoutMonochromeViewerKeepsItsOrientation: the comparison in
// monochrome names its window, says how to scroll and leave, and fits.
func TestRetestlayoutMonochromeViewerKeepsItsOrientation(t *testing.T) {
	base := retestlayoutMono(t)
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m := retestlayoutOpened(t, base, w, h)
				assertViewFits(t, m)
				view := ansi.Strip(m.View())
				for _, want := range []string{retestViewerTitle, "scroll", "back"} {
					if !strings.Contains(view, want) {
						t.Errorf("monochrome viewer lost %q:\n%s", want, view)
					}
				}
				if first, last, total := retestlayoutWindow(t, view); first < 1 || first > last || last > total {
					t.Errorf("window lines %d-%d of %d is not a valid window", first, last, total)
				}
			})
		}
	}
}
