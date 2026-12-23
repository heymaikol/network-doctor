package ui

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"
)

// explainKeymaps are the presets and the ways a reader can move the explain
// action: another key, a sequence, a long name, a key the viewer uses too, and
// no key at all, which leaves the Actions menu.
func explainKeymaps(t *testing.T) map[string]Keymap {
	t.Helper()
	bind := func(seqs ...string) Keymap {
		keys := clonePreset(defaultPreset)
		if keys[ctxList][actExplain] = seqs; len(seqs) == 0 {
			delete(keys[ctxList], actExplain)
		}
		return newKeymap(keys)
	}
	kms := map[string]Keymap{
		"remapped": bind("x"), "sequence": bind("z e"), "long label": bind("ctrl+alt+shift+pgdown", "ctrl+u"),
		"scroll key": bind("down"), "unbound": bind(),
	}
	for _, name := range KeyPresets() {
		km, err := PresetKeymap(name)
		if err != nil {
			t.Fatal(err)
		}
		kms[name] = km
	}
	return kms
}

// TestTheExplainKeyNeverActsUnseen holds that asking for the reasons always
// shows them together with a way out: in place where the whole answer fits,
// and in Check details otherwise. The way out brings back the exact screen, at
// that size and at any other, so that nothing opens unseen and turns up after
// a resize. No result, evidence or advice changes, and no tool runs.
func TestTheExplainKeyNeverActsUnseen(t *testing.T) {
	sizes := [][2]int{{40, 8}, {39, 8}, {59, 8}, {60, 8}, {30, 8}, {24, 6}, {20, 3}, {40, 2}, {40, 1}, {80, 13}, {80, 24}, {120, 40}}
	resize := func(m model, size [2]int) model {
		u, cmd := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		if cmd != nil {
			t.Fatal("a resize started something")
		}
		return asModel(t, u)
	}
	press := func(m model, keys ...string) model {
		for _, key := range keys {
			u, cmd := m.Update(keyPress(key))
			if m = asModel(t, u); cmd != nil {
				t.Fatalf("%q started something: %q", key, m.notice)
			}
		}
		return m
	}
	inPlace, inDetails := 0, 0
	check := func(t *testing.T, base model, open func(model) model, again []string) {
		t.Helper()
		details := func(m model) string { m = press(m, "D"); return m.detailsContent() }
		frame, evidence := base.View(), details(base)
		state := func(m model) string { return fmt.Sprint(m.selected, m.explaining, m.reasons, m.detailsViewing) }
		same := func(when string, m, want model) {
			t.Helper()
			if m.View() != want.View() || state(m) != state(want) {
				t.Errorf("%s: %s, want %s\n%s\nwant\n%s", when, state(m), state(want), m.View(), want.View())
			}
		}
		results := maps.Clone(base.results)
		opened := open(base)
		if opened.View() == frame {
			t.Fatalf("nothing to see: %s became %s\n%s", state(base), state(opened), frame)
		}
		if !reflect.DeepEqual(opened.results, results) || !reflect.DeepEqual(opened.diagnosis(), base.diagnosis()) {
			t.Error("the result changed")
		}
		if !opened.detailsViewing {
			inPlace++
			if opened.reasons == base.reasons {
				// The account shows in any case, so the key is about the row.
				if !strings.Contains(opened.View(), "Why: ") || !strings.Contains(frame, "Technical: ") {
					t.Errorf("the reasons are not on the screen:\n%s", opened.View())
				}
			} else if !opened.reasons || !strings.HasPrefix(opened.View(), opened.answerBlockFor(true)+"\n") {
				t.Errorf("the account is not on the screen with its key:\n%s", opened.View())
			}
			if len(again) > 0 {
				same("the same key again", press(opened, again...), base)
			}
			return
		}
		inDetails++
		if opened.reasons != base.reasons || !strings.Contains(opened.View(), "Why: ") || !strings.Contains(opened.detailsContent(), opened.whyLines()[1]) {
			t.Errorf("Check details does not show the reasons: %s\n%s", state(opened), opened.View())
		}
		closed := press(opened, "esc")
		same("Esc", closed, base)
		if got := details(closed); got != evidence {
			t.Errorf("the evidence changed:\n%s\nwant\n%s", got, evidence)
		}
		if len(again) > 0 {
			same("the same key again", press(opened, again...), base)
			same("two more times", press(open(press(opened, again...)), again...), base)
		}
		for _, size := range [][2]int{{80, 24}, {40, 8}, {24, 6}} {
			same(fmt.Sprintf("Esc after a resize to %v", size), press(resize(opened, size), "esc"), resize(base, size))
			same(fmt.Sprintf("a resize to %v after Esc", size), resize(closed, size), resize(base, size))
		}
	}
	menu := func(m model) (model, bool) {
		m = press(m, " ")
		items := m.actionItems()
		i := slices.Index(menuNames(m), "Explain why")
		if i < 0 {
			return m, false
		}
		m.selectRow(items, i)
		m = press(m, "enter")
		return m, !m.actionsOpen
	}

	fixtures := map[string]model{"short DNS": shortDNSFixture(t), "resolver": resolverExplanationModel(t)}
	for name, km := range explainKeymaps(t) {
		seqs := km.keysFor(ctxList, actExplain)
		for kind, m := range fixtures {
			m.keys = km
			for _, size := range sizes {
				at := resize(m, size)
				t.Run(fmt.Sprintf("%s/%s/%dx%d", name, kind, size[0], size[1]), func(t *testing.T) {
					var again []string
					if len(seqs) > 0 && name != "scroll key" {
						again = splitSeq(seqs[len(seqs)-1])
					}
					if len(seqs) > 0 {
						check(t, at, func(m model) model { return press(m, splitSeq(seqs[len(seqs)-1])...) }, again)
					}
					opened, ran := menu(at)
					if ran {
						check(t, at, func(m model) model { m, _ = menu(m); return m }, again)
					} else if v := opened.View(); len(seqs) > 0 && size[0] >= 40 && size[1] >= 8 {
						t.Errorf("the menu does not explain:\n%s", v)
					}
				})
			}
		}
	}
	for _, profile := range []termenv.Profile{termenv.Ascii, termenv.TrueColor} {
		withTestRenderer(t, profile, true)
		cases := map[string]model{"short DNS": shortDNSFixture(t), "watch": watchSwitchFixture(t, "Failing")}
		for _, sc := range answerScenarios(t) {
			if m := sc.build(t); m.actionAvailable(actExplain) {
				cases[sc.name] = m
			}
		}
		for name, m := range cases {
			for _, size := range sizes {
				t.Run(fmt.Sprintf("%v/%s/%dx%d", profile, name, size[0], size[1]), func(t *testing.T) {
					check(t, resize(m, size), func(m model) model { return press(m, "e") }, []string{"e"})
				})
			}
		}
	}
	if inPlace == 0 || inDetails == 0 {
		t.Errorf("%d opened in place and %d in Check details: one way was not tested", inPlace, inDetails)
	}
}

// TestAnOpenAccountIsNotClosedUnseen holds the same for an account the reader
// opened on a larger screen: a screen without room for it neither closes it nor
// loses it.
func TestAnOpenAccountIsNotClosedUnseen(t *testing.T) {
	at := func(m model, w, h int) model {
		u, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return asModel(t, u)
	}
	m := pressed(t, at(shortDNSFixture(t), 80, 24), keyPress("e"))
	open := m.View()
	small := at(m, 40, 8)
	if !small.reasons || strings.Contains(small.View(), "Technical: ") {
		t.Fatalf("the short screen is not the one without the account:\n%s", small.View())
	}
	why := pressed(t, small, keyPress("e"))
	if !why.detailsViewing || !why.reasons {
		t.Fatalf("the key acted unseen:\n%s", why.View())
	}
	for _, key := range []string{"e", "esc"} {
		back := sendKey(t, why, key)
		if back.View() != small.View() || at(back, 80, 24).View() != open {
			t.Errorf("%s did not bring the result back:\n%s", key, back.View())
		}
	}

	// Moving on to another check ends the reasons, and the cursor stays there.
	u, _ := why.Update(tea.KeyMsg{Type: tea.KeyLeft})
	moved := asModel(t, u)
	row := moved.selected
	if moved = sendKey(t, moved, "esc"); row == small.selected || moved.selected != row || moved.explaining {
		t.Errorf("after browsing: selected %d, want %d; explaining = %v", moved.selected, row, moved.explaining)
	}
	if rows := moved.checkRows(); !slices.Contains(rows, moved.selected) {
		t.Errorf("the cursor left the list: %d of %v", moved.selected, rows)
	}
}
