package ui

import (
	"github.com/charmbracelet/x/ansi"
	"strings"
	"testing"
)

func TestDeferredToolboxDetailsRefusalUsesReachableRestart(t *testing.T) {
	const generic = "no details yet: nothing was checked"
	for _, tc := range []struct {
		name                  string
		restart, actions, top []string
		want                  string
	}{
		{"shadowed restart", []string{"g g"}, []string{" "}, []string{"g"}, generic},
		{"shadowed alias", []string{"g g", "r"}, []string{" "}, []string{"g"}, "no details yet: press r to check"},
		{"duplicate exact", []string{"r"}, []string{"r"}, []string{"home"}, generic},
		{"reserved interrupt", []string{"ctrl+c"}, nil, []string{"home"}, generic},
		{"reachable restart", []string{"r"}, []string{" "}, []string{"home"}, "no details yet: press r to check"},
		{"reachable chord", []string{"g x"}, []string{" "}, []string{"home"}, "no details yet: press gx to check"},
		{"restart unbound", nil, []string{" "}, []string{"home"}, generic},
	} {
		for _, dim := range []struct {
			name string
			w, h int
		}{{"40x8", 40, 8}, {"80x24", 80, 24}, {"120x40", 120, 40}} {
			t.Run(tc.name+"/"+dim.name, func(t *testing.T) {
				m := newModel(nil, true)
				m.tools = nil
				m.starting = false
				m.width, m.height = dim.w, dim.h
				p := clonePreset(defaultPreset)
				p[ctxList][actRestart], p[ctxList][actActions], p[ctxList][actTop] = tc.restart, tc.actions, tc.top
				m.keys = newKeymap(p)
				before := m.View()
				n, cmd := m.Update(keyPress("D"))
				got := asModel(t, n)
				if cmd == nil || got.notice != tc.want || !strings.Contains(strings.Join(strings.Fields(ansi.Strip(got.View())), " "), tc.want) {
					t.Errorf("refusal = %q, want visible %q; frame:\n%s", got.notice, tc.want, ansi.Strip(got.View()))
				}
				if got.detailsViewing || got.chainRan() || got.selected != m.selected || got.generation != m.generation || got.target != m.target || len(got.results) != len(m.results) || len(got.started) != len(m.started) || got.hasJob() || got.entering || got.pending != nil || len(got.pendingKeys) != 0 || len(got.history) != len(m.history) || got.input.Value() != m.input.Value() {
					t.Fatal("refusal changed diagnostic or interaction state")
				}
				n, _ = got.Update(noticeDoneMsg{deadline: got.noticeDeadline})
				if asModel(t, n).View() != before {
					t.Fatal("refusal did not restore its caller")
				}
			})
		}
	}
}
