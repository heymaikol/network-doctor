package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutCtrlCNoticeShowsInTheViewers: one Ctrl+C inside an open viewer
// shows the quit hint on screen, and the viewer still fits. The comparison and
// the Check details viewer are both checked, at a normal size and at 30x12.
// Red today: each viewer sets the notice but draws none of it.
func TestRetestlayoutCtrlCNoticeShowsInTheViewers(t *testing.T) {
	full := retestOf(t, completePlainRun(t, &tuiLink{}))
	viewers := map[string]func(w, h int) model{
		"comparison": func(w, h int) model { return retestlayoutOpened(t, full, w, h) },
		"details": func(w, h int) model {
			m, _ := sized(t, evidenceModel(t), w, h)
			return openCheckDetails(t, m)
		},
	}
	for name, open := range viewers {
		for _, size := range [][2]int{{80, 24}, {30, 12}} {
			t.Run(fmt.Sprintf("%s/%dx%d", name, size[0], size[1]), func(t *testing.T) {
				u, _ := open(size[0], size[1]).Update(tea.KeyMsg{Type: tea.KeyCtrlC})
				m := asModel(t, u)
				assertViewFits(t, m)
				if screen := ansi.Strip(m.View()); !strings.Contains(screen, ctrlCNotice) {
					t.Errorf("one Ctrl+C in the %s viewer shows no quit hint:\n%s", name, screen)
				}
			})
		}
	}
}
