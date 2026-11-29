package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// frameModel is a finished comparison open in the viewer at a height that makes
// it scroll, under one key preset.
func frameModel(t *testing.T, km Keymap) model {
	t.Helper()
	before, after := viewerFlip()
	m := model{
		retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt),
		width:        80,
		height:       14,
		keys:         km,
	}
	u, _ := m.openRetestCompare()
	return asModel(t, u)
}

// TestRetestViewerHonorsItsKeyBindings: under every preset, the keys the viewer
// is bound to move and close it, the same keys the Check details viewer uses.
func TestRetestViewerHonorsItsKeyBindings(t *testing.T) {
	for _, preset := range KeyPresets() {
		t.Run(preset, func(t *testing.T) {
			km, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			m := frameModel(t, km)
			if m.retestView == nil {
				t.Fatal("the comparison did not open")
			}
			if m.retestVP.TotalLineCount() <= m.retestVP.Height {
				t.Fatalf("the comparison fits without scrolling: %d lines in %d rows", m.retestVP.TotalLineCount(), m.retestVP.Height)
			}
			press := func(act keyAction) model {
				for _, seq := range km.keysFor(ctxViewer, act)[:1] {
					for _, part := range splitSeq(seq) {
						m = sendKey(t, m, part)
					}
				}
				return m
			}
			bottom := m.retestVP.TotalLineCount() - m.retestVP.Height
			if got := press(actBottom).retestVP.YOffset; got != bottom {
				t.Errorf("bottom binding %v left the viewer at line %d, want %d", km.keysFor(ctxViewer, actBottom), got, bottom)
			}
			if got := press(actTop).retestVP.YOffset; got != 0 {
				t.Errorf("top binding %v left the viewer at line %d, want 0", km.keysFor(ctxViewer, actTop), got)
			}
			if got := press(actDown).retestVP.YOffset; got != 1 {
				t.Errorf("down binding %v left the viewer at line %d, want 1", km.keysFor(ctxViewer, actDown), got)
			}
			if press(actBack).retestView != nil {
				t.Errorf("back binding %v did not close the comparison", km.keysFor(ctxViewer, actBack))
			}
		})
	}
}

// frameSized is a finished comparison open in the viewer at one terminal size,
// under the default preset.
func frameSized(t *testing.T, width, height int) model {
	t.Helper()
	km, err := PresetKeymap("")
	if err != nil {
		t.Fatal(err)
	}
	before, after := viewerFlip()
	m := model{
		retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt),
		width:        width,
		height:       height,
		keys:         km,
	}
	u, _ := m.openRetestCompare()
	return asModel(t, u)
}

// TestRetestCompareFillsTheTerminal: the viewport takes exactly the rows the
// title, the position line and the wrapped footer leave, so the frame is as tall
// as the terminal and no taller.
func TestRetestCompareFillsTheTerminal(t *testing.T) {
	for _, size := range [][2]int{{80, 20}, {120, 40}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			m := frameSized(t, size[0], size[1])
			if got := lipgloss.Height(m.retestCompareView()); got != size[1] {
				t.Errorf("frame is %d rows on a %d-row terminal", got, size[1])
			}
		})
	}
}

// TestRetestCompareFitsNarrowTerminals: on terminals as small as 30x12, no line
// is wider than the terminal and the frame is no taller than it.
func TestRetestCompareFitsNarrowTerminals(t *testing.T) {
	for _, size := range [][2]int{{30, 12}, {24, 10}, {20, 8}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			m := frameSized(t, size[0], size[1])
			view := m.retestCompareView()
			if got := lipgloss.Height(view); got > size[1] {
				t.Errorf("frame is %d rows on a %d-row terminal:\n%s", got, size[1], ansi.Strip(view))
			}
			for _, line := range strings.Split(view, "\n") {
				if w := lipgloss.Width(line); w > size[0] {
					t.Errorf("line is %d columns on a %d-column terminal: %q", w, size[0], ansi.Strip(line))
				}
			}
		})
	}
}

// TestRetestCompareKeepsTheQuitNotice: the first Ctrl+C in the comparison shows
// the quit notice in its footer, where the reader can see it, and leaves the
// comparison open.
func TestRetestCompareKeepsTheQuitNotice(t *testing.T) {
	m := frameSized(t, 80, 20)
	u, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	m = asModel(t, u)
	if m.retestView == nil {
		t.Fatal("the first Ctrl+C closed the comparison instead of arming the quit notice")
	}
	if view := ansi.Strip(m.View()); !strings.Contains(view, ctrlCNotice) {
		t.Errorf("the comparison does not show %q:\n%s", ctrlCNotice, view)
	}
}

// TestRetestCompareShowsItsTitleOnce: the frame's title is the only one on the
// screen, so the comparison's first line does not repeat it.
func TestRetestCompareShowsItsTitleOnce(t *testing.T) {
	for _, size := range [][2]int{{80, 20}, {120, 40}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			m := frameSized(t, size[0], size[1])
			view := ansi.Strip(m.View())
			if n := strings.Count(view, retestViewerTitle); n != 1 {
				t.Errorf("the title appears %d times, want once:\n%s", n, view)
			}
		})
	}
}
