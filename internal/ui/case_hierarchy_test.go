package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestCasePreviewKeepsTargetAndScopeWithItsNextStep(t *testing.T) {
	for _, preset := range KeyPresets() {
		t.Run(preset, func(t *testing.T) {
			m := casePilotFixture(t, "case-workbench.invalid.:443")
			m.width, m.height = 80, 24
			m.keys, _ = PresetKeymap(preset)
			orig := WithCasePreviewModel(m)
			next, cmd := orig.Update(keyPress("C"))
			if cmd != nil {
				t.Fatal("opening Case scheduled work")
			}
			frame := next.View()
			lines := strings.Split(ansi.Strip(frame), "\n")
			if len(lines) < 6 || lines[0] != "Couldn't look up the website name." ||
				lines[1] != "Target: case-workbench.invalid.:443" ||
				lines[2] != "Next step: Check the site name." ||
				strings.TrimSpace(lines[3]) != "Keep required VPN and DNS settings." ||
				lineWith(lines, "Website connection not tested. Cause not known.") < 4 ||
				lineWith(lines, "Separate lookup: same name, returned an address") <= lineWith(lines, "Website connection not tested. Cause not known.") {
				t.Fatal("Case lost the subject, next step, scope, or observed evidence\n" + ansi.Strip(frame))
			}
			e, cmd := next.Update(tea.KeyMsg{Type: tea.KeyRight})
			if cmd != nil || !strings.Contains(ansi.Strip(e.View()), "Stats for Nerds") {
				t.Fatal("Stats not reachable")
			}
			n, cmd := e.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || n.View() != frame {
				t.Fatal("Stats Back did not restore Case")
			}
			ret, cmd := n.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || ret.View() != orig.View() {
				t.Fatal("Case Back did not restore result")
			}
		})
	}
}

func TestCasePreviewKeepsTargetWithinFrame(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lenLabel int
	}{{"fits", 59}, {"too-wide", 60}} {
		t.Run(tc.name, func(t *testing.T) {
			subject := strings.Repeat("a", tc.lenLabel) + ".example.:443"
			m := casePilotFixture(t, subject)
			m.width, m.height = 80, 24
			p := WithCasePreviewModel(m).(casePreview)
			if tc.lenLabel == 60 {
				if p.entryAvailable() || strings.Contains(p.View(), casePreviewCue) {
					t.Fatal("overwide target offered a Case")
				}
				return
			}
			if !p.entryAvailable() {
				t.Fatal("fixture required at max supported subject width")
			}
			stamp, ok := p.makeStamp()
			if !ok {
				t.Fatal("fixture cannot make receipt")
			}
			p.panel, p.stamp = 1, stamp
			rows := strings.Split(p.View(), "\n")
			if rows[1] != "Target: "+subject || textWidth(rows[1]) != 80 || len(rows) > 24 {
				t.Fatal(rows[1])
			}
			for _, row := range rows {
				if textWidth(row) > 80 {
					t.Fatal("overwide verified case output", row)
				}
			}
		})
	}
}
