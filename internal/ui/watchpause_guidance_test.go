package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestDeferredWatchPauseGuidance(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	for _, preset := range []string{"default", "vim"} {
		for _, size := range [][2]int{{40, 20}, {80, 24}} {
			m := newModel(nil, true)
			m.watch = true
			m.width, m.height = size[0], size[1]
			keys, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			m.keys = keys
			restart := m.keys.label(ctxList, actRestart)
			if restart == "" {
				t.Fatalf("%s: restart has no assigned key", preset)
			}
			next, noticeExpiry := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
			got := next.(model)
			if got.paused || got.starting || got.chainStarted() || got.cur.active != nil ||
				got.tickSeq != m.tickSeq || got.generation != m.generation {
				t.Fatalf("%s %dx%d: early pause changed Watch state", preset, size[0], size[1])
			}
			if noticeExpiry == nil || got.noticeDeadline.IsZero() {
				t.Fatalf("%s %dx%d: missing transient notice expiry", preset, size[0], size[1])
			}
			const guidance = "Start checks before pausing"
			if got.noticeView() != guidance {
				t.Fatalf("%s %dx%d: neutral notice = %q", preset, size[0], size[1], got.noticeView())
			}
			view := ansi.Strip(got.View())
			want := keys.label(ctxList, actActions) + " browse tools · " + restart + " start checks"
			if !strings.Contains(view, guidance) || !strings.Contains(view, want) {
				t.Fatalf("%s %dx%d: missing complete guidance or resolved restart shortcut:\n%s", preset, size[0], size[1], view)
			}
		}
	}
}
