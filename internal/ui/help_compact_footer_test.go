package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// TestHelpFooterShortNarrow drives the real model without Init or executing commands.
func TestHelpFooterShortNarrow(t *testing.T) {
	custom := clonePreset(vimPreset)
	custom[ctxViewer][actPageDown] = []string{"x x x x", "pgdown"}
	lanes := []struct {
		name     string
		bindings keyPreset
	}{{"default", defaultPreset}, {"vim", vimPreset}, {"custom", custom}}
	for _, lane := range lanes {
		for _, sz := range []struct {
			name   string
			w, h   int
			resize bool
		}{{"24x1", 24, 1, false}, {"24x2", 24, 2, false}, {"24x3", 24, 3, false}, {"24x4", 24, 4, false}, {"40x8", 40, 8, false}, {"80x24-to-24x4", 24, 4, true}} {
			t.Run(lane.name+"/"+sz.name, func(t *testing.T) {
				m := newModel(nil, false)
				m.keys = newKeymap(lane.bindings)
				step := func(msg tea.Msg) tea.Cmd {
					t.Helper()
					next, cmd := m.Update(msg)
					m = asModel(t, next)
					return cmd
				}
				if sz.resize {
					step(tea.WindowSizeMsg{Width: 80, Height: 24})
				} else {
					step(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
				}
				step(keyMsg("?"))
				if !m.helping {
					t.Fatal("stock Help key did not enter Help")
				}
				if sz.resize {
					step(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
				}
				report := func(stage string) {
					t.Helper()
					v := ansi.Strip(m.View())
					rows := strings.Split(v, "\n")
					maxWidth := 0
					for _, line := range rows {
						maxWidth = max(maxWidth, textWidth(line))
					}
					if maxWidth > sz.w || len(rows) > sz.h {
						t.Fatalf("Help exceeds geometry at %s: %dx%d\n%s", stage, maxWidth, len(rows), v)
					}
					if sz.h >= 2 && (!strings.Contains(v, "close") || !strings.Contains(v, "scroll")) {
						t.Fatalf("Help lost fitting scroll or close cue at %s:\n%s", stage, v)
					}
					if sz.w == 40 && m.help.compactFoot {
						t.Fatal("ordinary 40x8 stock footer changed")
					}
					if sz.h == 1 && (m.help.scrollFoot != "" || m.helpVP.Height != 1) {
						t.Fatal("one-row Help did not give its sole row to content")
					}
					first := min(len(rows), sz.h)
					t.Logf("%s terminal=%dx%d rendered=%dx%d overflow=%t/%t footer=%q visible-prefix=%q raw=%q",
						stage, sz.w, sz.h, maxWidth, len(rows), maxWidth > sz.w, len(rows) > sz.h,
						ansi.Strip(m.help.scrollFoot), strings.Join(rows[:first], "\n"), v)
				}
				report("open")
				initial := m.helpVP.YOffset
				page := keyPress("pgdown")
				if lane.name == "custom" {
					if sz.h == 1 {
						// The original fixture accepted an invisible chord in
						// a one-row terminal. Preserve movement via the
						// configured single-key alias, but deny hidden ownership.
						before := m.View()
						step(keyMsg("x"))
						if len(m.pendingKeys) != 0 || m.View() != before || m.helpVP.YOffset != initial {
							t.Fatal("one-row Help accepted a hidden chord")
						}
						step(page)
					} else {
						for i := range 4 {
							step(keyMsg("x"))
							if sz.w == 24 && i < 3 && !strings.Contains(ansi.Strip(m.View()), displaySeq(strings.TrimSpace(strings.Repeat("x ", i+1)))+"…") {
								t.Fatalf("compact custom prefix %d not visible: %q", i+1, ansi.Strip(m.View()))
							}
						}
					}
				} else {
					step(page) // Both stock presets resolve this physical key.
				}
				if !m.helping || m.helpVP.YOffset <= initial {
					t.Fatalf("active movement binding did not scroll: %d -> %d", initial, m.helpVP.YOffset)
				}
				report("scrolled")
				step(keyPress("end"))
				if !m.helping || m.helpVP.YOffset <= initial {
					t.Fatal("stock End did not preserve Help at its bottom")
				}
				report("end")
				if cmd := step(tea.KeyMsg{Type: tea.KeyEsc}); cmd != nil || m.helping || m.generation != 0 {
					t.Fatal("Esc did not restore the original generation without dispatch")
				}
			})
		}
	}
}

func TestHelpCompactFooterOnlyNamesDispatchableKeys(t *testing.T) {
	for _, seq := range []string{"x esc", "esc x", "esc"} {
		t.Run(seq, func(t *testing.T) {
			m := newModel(nil, false)
			keys := clonePreset(defaultPreset)
			delete(keys[ctxViewer], actClearFilter)
			// The shorter exact k binding shadows k x. Down is real.
			keys[ctxViewer][actDown] = []string{"k x", "down"}
			keys[ctxViewer][actPageDown] = []string{seq}
			m.keys = newKeymap(keys)
			step := func(msg tea.Msg) {
				t.Helper()
				u, _ := m.Update(msg)
				m = asModel(t, u)
			}
			step(tea.WindowSizeMsg{Width: 32, Height: 2})
			step(keyMsg("?"))
			foot := ansi.Strip(m.help.scrollFoot)
			if !strings.Contains(foot, "↓ scroll") || !strings.Contains(foot, "q close") || strings.Contains(foot, "Esc close") {
				t.Fatalf("misleading compact footer: %q", foot)
			}
			step(keyPress("down"))
			if m.helpVP.YOffset == 0 {
				t.Fatal("presented Down failed to scroll")
			}
			start := m.helpVP.YOffset
			for _, key := range splitSeq(seq) {
				step(keyPress(key))
			}
			if !m.helping || m.helpVP.YOffset <= start {
				t.Fatal("custom Esc route did not move within Help")
			}
			step(keyMsg("q"))
			if m.helping {
				t.Fatal("fresh other key did not close")
			}
		})
	}
}

func TestHelpOrdinaryFooterUsesExactStockComposition(t *testing.T) {
	for _, keys := range []keyPreset{defaultPreset, vimPreset} {
		for _, wh := range [][2]int{{40, 8}, {80, 24}} {
			m := newModel(nil, false)
			m.keys = newKeymap(keys)
			u, _ := m.Update(tea.WindowSizeMsg{Width: wh[0], Height: wh[1]})
			u, _ = asModel(t, u).Update(keyMsg("?"))
			m = asModel(t, u)
			foot := m.helpScrollFooter()
			height := max(wh[1]-1-(strings.Count(foot, "\n")+1), 1)
			stock := newTextViewport(wh[0], height)
			stock.SetContent(m.helpContent())
			first := 1
			last := min(height, stock.TotalLineCount())
			pos := fmt.Sprintf("lines %d-%d of %d", min(first, last), last, stock.TotalLineCount())
			want := stock.View() + "\n" + m.st.renderFaint(pos) + "\n" + foot
			if m.help.compactFoot || m.View() != want {
				t.Fatalf("ordinary Help differs from exact stock composition at %v", wh)
			}
		}
	}
}

func TestHelpCompactFooterAliasSurvivesPendingViewerChord(t *testing.T) {
	for _, seq := range []string{"x down", "x down y"} {
		t.Run(seq, func(t *testing.T) {
			m := newModel(nil, false)
			keys := clonePreset(defaultPreset)
			keys[ctxViewer][actBack] = []string{seq}
			m.keys = newKeymap(keys)
			step := func(msg tea.Msg) {
				t.Helper()
				u, _ := m.Update(msg)
				m = asModel(t, u)
			}
			step(tea.WindowSizeMsg{Width: 24, Height: 2})
			step(keyMsg("?"))
			footer := ansi.Strip(m.help.scrollFoot)
			if !strings.Contains(footer, "j scroll") || strings.Contains(footer, "↓ scroll") {
				t.Fatalf("footer failed to skip intercepted Down: %q", footer)
			}
			step(keyMsg("x"))
			if len(m.pendingKeys) != 1 || m.pendingKeys[0] != "x" || !strings.Contains(ansi.Strip(m.View()), "x…") {
				t.Fatalf("fixture did not enter the real viewer chord: %v", m.pendingKeys)
			}
			step(keyMsg("j"))
			if !m.helping || m.helpVP.YOffset <= 0 || len(m.pendingKeys) != 0 {
				t.Fatal("presented safe alias did not move via stock fallback")
			}
		})
	}
}
