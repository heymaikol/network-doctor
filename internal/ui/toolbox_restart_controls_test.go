package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestDeferredToolboxAdvertisedRestartCancelsWithoutRunning(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		restart, actions, top []string
		sequence              []string
	}{
		{"single", []string{"r"}, []string{" "}, []string{"home"}, []string{"r"}},
		{"chord", []string{"g x"}, []string{" "}, []string{"home"}, []string{"g", "x"}},
		{"shadowed alias", []string{"g g", "r"}, []string{" "}, []string{"g"}, []string{"r"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(nil, true)
			m.tools = nil
			m.starting = false
			m.width, m.height = 80, 24
			p := clonePreset(defaultPreset)
			p[ctxList][actRestart], p[ctxList][actActions], p[ctxList][actTop] = tc.restart, tc.actions, tc.top
			m.keys = newKeymap(p)
			u, _ := m.Update(keyPress("D"))
			got := asModel(t, u)
			for i, k := range tc.sequence {
				u, _ = got.Update(keyPress(k))
				got = asModel(t, u)
				if i+1 < len(tc.sequence) {
					if got.entering || len(got.pendingKeys) == 0 {
						t.Fatal("chord did not wait for its next key in the list dispatcher")
					}
					u, _ = got.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
					got = asModel(t, u)
				}
			}
			if !got.entering || !strings.Contains(ansi.Strip(got.View()), "Address:") || got.chainRan() || got.hasJob() {
				t.Fatal("advertised restart did not open visible address prompt without starting diagnostics")
			}
			u, _ = got.Update(keyPress("esc"))
			got = asModel(t, u)
			if got.entering || got.chainRan() || got.hasJob() || got.target != m.target || len(got.pendingKeys) != 0 {
				t.Fatal("Esc failed to cancel without changing diagnostic state")
			}
		})
	}
}
func TestDeferredToolboxRejectsMalformedRestartBindings(t *testing.T) {
	for _, seq := range []string{"g  x", "g \tx", "g \u2003x", " g x", "g x ", "g ctrl+c", "ctrl+c x", "z x"} {
		t.Run(seq, func(t *testing.T) {
			good := seq == "z x" // shows that the fixture installs what can be typed
			m := newModel(nil, true)
			p := clonePreset(defaultPreset)
			p[ctxList][actRestart] = []string{seq}
			m.keys = newKeymap(p)
			if act, ok := m.keys.lookupSeq(ctxList, seq); ok != good || good && act != actRestart {
				t.Fatalf("installed %v, want %v", ok, good)
			}
			if label := m.keys.label(ctxList, actRestart); (label != "") != good {
				t.Errorf("binding %q advertised as %q", seq, label)
			}
		})
	}
}
