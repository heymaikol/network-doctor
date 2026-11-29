package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutOpened opens the comparison from the Actions menu at w by h.
func retestlayoutOpened(t *testing.T, base model, w, h int) model {
	t.Helper()
	m, _ := sized(t, base, w, h)
	opened := sendKey(t, selectMenu(t, m, "Compare with last retest"), "enter")
	if opened.retestView == nil {
		t.Fatalf("%dx%d: Actions did not open the comparison", w, h)
	}
	return opened
}

// retestlayoutWindow reads the "lines a-b of n" position from the viewer frame.
// The frame's position line is the last one that names it, so a comparison
// whose text happens to contain the words does not confuse the reading.
func retestlayoutWindow(t *testing.T, view string) (first, last, total int) {
	t.Helper()
	i := strings.LastIndex(view, "lines ")
	if i < 0 {
		t.Fatalf("the viewer shows no position:\n%s", view)
	}
	if _, err := fmt.Sscanf(view[i:], "lines %d-%d of %d", &first, &last, &total); err != nil {
		t.Fatalf("unreadable position: %v", err)
	}
	return first, last, total
}

// retestlayoutLastLine is the last non-blank line of the comparison wrapped to
// width, the one a reader reaches only by scrolling to the end.
func retestlayoutLastLine(m model) string {
	lines := strings.Split(retestViewerOf(m.retestView, m.width), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSpace(lines[i])
		}
	}
	return ""
}

// TestRetestlayoutViewerFitsAndScrollsEveryApprovedSize: the comparison opened
// from Actions fits every approved size, names its window correctly, and paging
// down reaches its final line.
func TestRetestlayoutViewerFitsAndScrollsEveryApprovedSize(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m := retestlayoutOpened(t, base, w, h)
				assertViewFits(t, m)
				view := ansi.Strip(m.View())
				if !strings.Contains(view, retestViewerTitle) || !strings.Contains(view, "scroll") || !strings.Contains(view, "back") {
					t.Errorf("the viewer does not say what it is or how to leave:\n%s", view)
				}
				if first, last, total := retestlayoutWindow(t, view); first < 1 || first > last || last > total {
					t.Errorf("window lines %d-%d of %d is not a valid window", first, last, total)
				}

				for range 200 {
					m = sendKey(t, m, "pgdown")
				}
				assertViewFits(t, m)
				view = ansi.Strip(m.View())
				if _, last, total := retestlayoutWindow(t, view); last != total {
					t.Errorf("paging down stopped at line %d of %d", last, total)
				}
				if line := retestlayoutLastLine(m); !strings.Contains(view, line) {
					t.Errorf("the final line %q is not on screen after paging down:\n%s", line, view)
				}
			})
		}
	}
}

// TestRetestlayoutViewerKeepsItsPlaceAcrossResizes: a reader who has scrolled
// the comparison keeps that place when the terminal shrinks and then grows
// back, and every size on the way still fits.
func TestRetestlayoutViewerKeepsItsPlaceAcrossResizes(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	m := retestlayoutOpened(t, base, 120, 40)
	m = sendKey(t, m, "pgdown")
	scrolled, _, _ := retestlayoutWindow(t, ansi.Strip(m.View()))
	if scrolled < 2 {
		t.Fatalf("the test needs a scrolled viewer, got window starting at line %d", scrolled)
	}

	for _, size := range [][2]int{{40, 12}, {120, 40}} {
		m, _ = sized(t, m, size[0], size[1])
		assertViewFits(t, m)
		view := ansi.Strip(m.View())
		if first, last, total := retestlayoutWindow(t, view); first < 1 || first > last || last > total {
			t.Errorf("%dx%d: window lines %d-%d of %d is not a valid window", size[0], size[1], first, last, total)
		}
	}
	if back, _, _ := retestlayoutWindow(t, ansi.Strip(m.View())); back < 2 {
		t.Errorf("growing back to 120x40 lost the reader's place: window starts at line %d, was %d", back, scrolled)
	}
}
