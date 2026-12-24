package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestCompactHelpBoundaryAndResize(t *testing.T) {
	for _, preset := range []string{"default", "vim", "mapped"} {
		t.Run(preset, func(t *testing.T) {
			m := newModel(nil, false)
			keys := defaultPreset
			up, down := "↑", "↓"
			upKey, downKey := "up", "down"
			if preset == "vim" {
				keys = vimPreset
			}
			if preset == "mapped" {
				keys = clonePreset(defaultPreset)
				keys[ctxViewer][actUp] = []string{"u"}
				keys[ctxViewer][actDown] = []string{"d"}
				keys[ctxViewer][actPageDown] = []string{"x x x x", "pgdown"}
				up, down = "u", "d"
				upKey, downKey = "u", "d"
			}
			m.keys = newKeymap(keys)
			step := func(msg tea.Msg) {
				t.Helper()
				n, cmd := m.Update(msg)
				if cmd != nil {
					t.Fatal("unexpected command")
				}
				m = asModel(t, n)
			}
			step(tea.WindowSizeMsg{Width: 24, Height: 4})
			caller := m.View()
			step(keyMsg("?"))
			frame := func() string { return ansi.Strip(m.View()) }
			if !strings.Contains(frame(), down+" scroll") || strings.Contains(frame(), up+" scroll") {
				t.Fatalf("false top movement: %q", frame())
			}
			step(keyPress("end"))
			if !m.helpVP.AtBottom() || !strings.Contains(frame(), up+" scroll") || strings.Contains(frame(), down+" scroll") {
				t.Fatalf("false bottom movement: %q", frame())
			}
			offset := m.helpVP.YOffset
			step(keyPress(upKey))
			if m.helpVP.YOffset >= offset || !m.helping {
				t.Fatal("advertised upward scroll failed")
			}
			step(keyPress(downKey))
			if !m.helpVP.AtBottom() {
				t.Fatal("remembered downward binding failed")
			}
			step(keyPress("home"))
			if m.helpVP.YOffset != 0 || !strings.Contains(frame(), down+" scroll") {
				t.Fatal("top control failed")
			}
			if preset == "mapped" {
				step(keyMsg("x"))
				if len(m.pendingKeys) != 1 || !strings.Contains(frame(), "x…") {
					t.Fatalf("hidden chord %q", frame())
				}
				step(tea.WindowSizeMsg{Width: 24, Height: 1})
				if len(m.pendingKeys) != 0 || strings.Contains(frame(), "x…") {
					t.Fatalf("unshowable chord survived resize: %q", frame())
				}
				step(tea.WindowSizeMsg{Width: 24, Height: 4})
				if len(m.pendingKeys) != 0 || !strings.Contains(frame(), down+" scroll") {
					t.Fatal("expanded frame restored hidden prefix")
				}
			}
			step(keyPress("esc"))
			if m.helping || m.View() != caller {
				t.Fatal("exit did not restore caller")
			}
		})
	}
}
