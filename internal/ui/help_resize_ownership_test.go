package ui

import (
	"fmt"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"strings"
	"testing"
)

func TestIndependentHelpResizeOwnership(t *testing.T) {
	for _, dim := range [][2]int{{24, 1}, {24, 4}, {80, 24}} {
		t.Run(fmt.Sprintf("%dx%d", dim[0], dim[1]), func(t *testing.T) {
			m := newModel(nil, false)
			keys := clonePreset(defaultPreset)
			keys[ctxViewer][actPageDown] = []string{"x x", "pgdown"}
			m.keys = newKeymap(keys)
			step := func(msg tea.Msg) {
				u, c := m.Update(msg)
				if c != nil {
					t.Fatal("unexpected command")
				}
				m = asModel(t, u)
			}
			step(tea.WindowSizeMsg{Width: 24, Height: 4})
			step(keyMsg("?"))
			step(keyMsg("x"))
			t.Logf("before resize prefix=%v view=%q", m.pendingKeys, ansi.Strip(m.View()))
			step(tea.WindowSizeMsg{Width: dim[0], Height: dim[1]})
			t.Logf("after resize prefix=%v view=%q", m.pendingKeys, ansi.Strip(m.View()))
			if len(m.pendingKeys) > 0 && !strings.Contains(ansi.Strip(m.View()), "x…") {
				t.Error("resize retained invisible chord ownership")
			}
			old := m.helpVP.YOffset
			step(keyMsg("x"))
			t.Logf("second x helping=%v moved=%d->%d", m.helping, old, m.helpVP.YOffset)
		})
	}
}

func TestHelpVisiblePrefixAcrossResizeModes(t *testing.T) {
	for _, path := range [][2][2]int{{{24, 4}, {80, 24}}, {{80, 24}, {24, 4}}, {{80, 24}, {24, 1}}, {{24, 4}, {120, 100}}} {
		t.Run(fmt.Sprint(path), func(t *testing.T) {
			m := newModel(nil, false)
			keys := clonePreset(defaultPreset)
			keys[ctxViewer][actPageDown] = []string{"x x", "pgdown"}
			m.keys = newKeymap(keys)
			step := func(msg tea.Msg) {
				u, c := m.Update(msg)
				if c != nil {
					t.Fatal("unexpected command")
				}
				m = asModel(t, u)
			}
			step(tea.WindowSizeMsg{Width: path[0][0], Height: path[0][1]})
			step(keyMsg("?"))
			step(keyMsg("x"))
			if len(m.pendingKeys) != 1 || !strings.Contains(ansi.Strip(m.View()), "x…") {
				t.Fatal("initial chord not visible")
			}
			step(tea.WindowSizeMsg{Width: path[1][0], Height: path[1][1]})
			old := m.helpVP.YOffset
			if path[1][1] == 1 || !m.help.scrolls {
				if len(m.pendingKeys) != 0 {
					t.Fatal("unshowable chord retained")
				}
				step(keyMsg("x"))
				if len(m.pendingKeys) != 0 || m.helpVP.YOffset != old {
					t.Fatal("hidden prefix triggered movement")
				}
			} else {
				if len(m.pendingKeys) != 1 || !strings.Contains(ansi.Strip(m.View()), "x…") {
					t.Fatal("visible prefix lost or concealed on resize")
				}
				step(keyMsg("x"))
				if len(m.pendingKeys) != 0 || m.helpVP.YOffset <= old || !m.helping {
					t.Fatal("visible chord lost movement")
				}
			}
		})
	}
}
