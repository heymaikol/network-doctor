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
// the comparison keeps the same place when the terminal shrinks and then grows
// back. The place is the comparison line under the top of the window. It is
// checked by offset and by text, and the window on screen must start there, with
// every size on the way still fitting.
func TestRetestlayoutViewerKeepsItsPlaceAcrossResizes(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	m := retestlayoutOpened(t, base, 120, 40)
	m = sendKey(t, m, "pgdown")
	// A blank separator line is no place to hold: step down until the line under the
	// top of the window is a comparison line with text on it.
	lineAt := func(m model) string {
		return strings.Split(retestViewerOf(m.retestView, m.width), "\n")[m.retestVP.YOffset]
	}
	for range 50 {
		if strings.TrimSpace(lineAt(m)) != "" {
			break
		}
		m = sendKey(t, m, "down")
	}
	offset, place := m.retestVP.YOffset, lineAt(m)
	if offset < 2 || strings.TrimSpace(place) == "" {
		t.Fatalf("the test needs a scrolled viewer on a text line, got offset %d with %q", offset, place)
	}

	for _, size := range [][2]int{{40, 12}, {120, 40}} {
		m, _ = sized(t, m, size[0], size[1])
		assertViewFits(t, m)
		view := ansi.Strip(m.View())
		if first, last, total := retestlayoutWindow(t, view); first < 1 || first > last || last > total {
			t.Errorf("%dx%d: window lines %d-%d of %d is not a valid window", size[0], size[1], first, last, total)
		}
	}
	if m.retestVP.YOffset != offset {
		t.Errorf("growing back to 120x40 moved the reader from line %d to %d", offset, m.retestVP.YOffset)
	}
	if got := lineAt(m); got != place {
		t.Errorf("growing back to 120x40 changed the place: %q is under the top, was %q", got, place)
	}
	if first, _, _ := retestlayoutWindow(t, ansi.Strip(m.View())); first != offset+1 {
		t.Errorf("the window starts at line %d on screen, want the reader's line %d", first, offset+1)
	}
}
