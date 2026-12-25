package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// TestHelpInATinyWindow: from two rows on, the list of keys opens, every line
// of it can be reached, and the way out stays on screen. In less than that it
// says no.
func TestHelpInATinyWindow(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	const leave = "other key close"
	for _, preset := range KeyPresets() {
		keys, err := PresetKeymap(preset)
		if err != nil {
			t.Fatal(err)
		}
		for height := 1; height <= 6; height++ {
			for _, width := range []int{8, 19, 20, 30, 40, 80, 200} {
				m := newModel(nil, false)
				m.keys = keys
				sized, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
				before := asModel(t, sized)
				m = typed(t, before, "?")
				if fits := width >= viewMinCols && height >= 2; m.helping != fits {
					t.Errorf("%s, %dx%d: help open %v, want %v", preset, width, height, m.helping, fits)
				}
				if !m.helping {
					if !strings.Contains(m.notice, "too small") {
						t.Errorf("%s, %dx%d: refused without a word", preset, width, height)
					}
					continue
				}
				seen := map[string]bool{}
				for range 1000 {
					lines := strings.Split(ansi.Strip(m.View()), "\n")
					if len(lines) > height || !strings.Contains(lines[len(lines)-1], leave) {
						t.Fatalf("%s, %dx%d: %q", preset, width, height, lines)
					}
					for _, line := range lines {
						if textWidth(line) > width {
							t.Fatalf("%s, %dx%d: a line is cut: %q", preset, width, height, line)
						}
						seen[strings.TrimSpace(line)] = true
					}
					if m.helpVP.AtBottom() {
						if strings.TrimSpace(lines[max(len(lines)-2, 0)]) == "" && height < 5 {
							t.Errorf("%s, %dx%d: the last line is empty", preset, width, height)
						}
						break
					}
					m = typed(t, m, "down")
				}
				for _, line := range strings.Split(ansi.Strip(m.helpContent()), "\n") {
					if line = strings.TrimSpace(line); line != "" && !seen[line] {
						t.Errorf("%s, %dx%d: %q is out of reach", preset, width, height, line)
					}
				}
				if m = typed(t, m, "esc"); m.helping || m.View() != before.View() {
					t.Errorf("%s, %dx%d: esc does not lead back", preset, width, height)
				}
			}
		}
	}
}

// The next key belongs to a sequence only while the screen says that one began.
func TestAResizeDropsASequenceItHides(t *testing.T) {
	vim, err := PresetKeymap("vim")
	if err != nil {
		t.Fatal(err)
	}
	sizes := [][2]int{{80, 24}, {80, 10}, {40, 5}, {20, 2}, {24, 1}, {120, 100}}
	kept, dropped := 0, 0
	for _, help := range []bool{true, false} {
		for _, from := range sizes {
			m := resolverExplanationModel(t)
			m.keys, m.width, m.height = vim, from[0], from[1]
			if help {
				m = sendKey(t, m, "?")
			}
			m = sendKey(t, m, "g")
			if len(m.pendingKeys) == 0 {
				continue
			}
			for _, to := range sizes {
				next, _ := m.Update(tea.WindowSizeMsg{Width: to[0], Height: to[1]})
				small := asModel(t, next)
				waits, shown := len(small.pendingKeys) > 0, strings.Contains(ansi.Strip(small.View()), "g…")
				if waits != shown {
					t.Errorf("help %v, %v to %v: waits %v, shown %v:\n%s", help, from, to, waits, shown, ansi.Strip(small.View()))
				}
				if waits {
					kept++
				} else {
					dropped++
				}
			}
		}
	}
	if kept == 0 || dropped == 0 {
		t.Fatalf("kept %d, dropped %d: one side was not tried", kept, dropped)
	}
}
