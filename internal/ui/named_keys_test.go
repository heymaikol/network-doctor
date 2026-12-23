package ui

import (
	"reflect"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// TestADialogNamesTheKeyThatActs: Enter keeps a theme and starts a run, so it
// does that only where the dialog says so, next to the way out.
func TestADialogNamesTheKeyThatActs(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	owners := keyboardOwners(t)
	for name, keys := range map[string][]string{
		"address": {"enter", "enter run"}, "address with an error": {"enter", "enter run"}, "themes": {"enter", "enter keep"},
		"question": {"y", "y run"}, "SSH form": {"enter", "enter "},
	} {
		if _, ok := owners[name]; !ok {
			t.Fatalf("no fixture for %q", name)
		}
		shown, hidden := 0, 0
		for height := 1; height <= 16; height++ {
			for width := 10; width <= 60; width++ {
				m := owners[name].m
				m.width, m.height = width, height
				view := ansi.Strip(m.View())
				if strings.Contains(view, keys[1]) {
					shown++
					for _, line := range strings.Split(view, "\n") {
						if strings.Contains(line, keys[1]) && textWidth(line) > width {
							t.Fatalf("%s at %dx%d cuts its keys: %q", name, width, height, line)
						}
					}
					if !strings.Contains(view, "esc") {
						t.Fatalf("%s at %dx%d names no way out:\n%s", name, width, height, view)
					}
					continue
				}
				hidden++
				next, cmd := m.handleKeyMsg(keyPress(keys[0]))
				if got := next.(model); cmd != nil || got.View() != m.View() || got.overlay() != m.overlay() || !reflect.DeepEqual(got.theme, m.theme) {
					t.Fatalf("%s at %dx%d: %q works and nothing names it:\n%s", name, width, height, keys[0], view)
				}
			}
		}
		if shown == 0 || hidden == 0 {
			t.Errorf("%s: %d sizes with the key and %d without", name, shown, hidden)
		}
	}
}

// TestAStartedKeyHidesNothing: the first key of two is on screen while it
// waits, in every view and size that takes it, and pushes no way out away.
func TestAStartedKeyHidesNothing(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	for _, first := range []string{"z", "ctrl+f", "ctrl+f z ctrl+f z ctrl+f"} {
		preset := clonePreset(defaultPreset)
		preset[ctxList][actDown], preset[ctxViewer][actDown] = []string{first + " x"}, []string{first + " x"}
		waited := 0
		for name, owner := range keyboardOwners(t) {
			for _, height := range []int{1, 2, 3, 5, 6, 8, 12, 13, 24, 40} {
				for _, width := range []int{20, 22, 25, 29, 30, 33, 40, 60, 80, 120} {
					m := owner.m
					m.keys, m.pendingKeys = newKeymap(preset), nil
					sized, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
					m = asModel(t, sized)
					if strings.HasPrefix(name, "result: vim") || name == "details: vim, half a chord" {
						continue // their own keys
					}
					before := ansi.Strip(m.View())
					for _, press := range strings.Fields(first) {
						next, _ := m.handleKeyMsg(keyPress(press))
						m = next.(model)
					}
					if strings.Join(m.pendingKeys, " ") != first {
						continue
					}
					waited++
					view := ansi.Strip(m.View())
					lines := strings.Split(view, "\n")
					if len(lines) > height {
						t.Errorf("%s at %dx%d, %q: %d rows", name, width, height, first, len(lines))
					}
					began := truncateText(displaySeq(first)+"…", width, "…")
					for _, line := range lines {
						if textWidth(line) > width && (strings.Contains(line, began) || owner.out != "" && strings.Contains(line, owner.out)) {
							t.Errorf("%s at %dx%d, %q: a line is cut: %q", name, width, height, first, line)
						}
					}
					if !strings.Contains(view, began) {
						t.Errorf("%s at %dx%d waits after %q without a word:\n%s", name, width, height, first, view)
					}
					if owner.out != "" && strings.Contains(before, owner.out) && !strings.Contains(view, owner.out) {
						t.Errorf("%s at %dx%d: %q hides the way out:\n%s", name, width, height, first, view)
					}
				}
			}
		}
		if waited < 100 {
			t.Errorf("%q waited only %d times", first, waited)
		}
	}
}
