package ui

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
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
		"remapped": bind("x"), "sequence": bind("z e"), "long label": bind("alt+ctrl+shift+home", "ctrl+u"),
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
			if m = asModel(t, u); cmd != nil && m.notice == "" {
				t.Fatalf("%q started something: %q", key, m.notice)
			}
		}
		return m
	}
	inPlace, inDetails, refused := 0, 0, 0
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
		if opened.notice != "" {
			refused++
			if base.width >= viewMinCols && base.height >= viewMinRows || !strings.Contains(opened.View(), "window too small") {
				t.Errorf("not a clear no for want of room:\n%s", opened.View())
			}
			opened.notice = ""
			same("a refusal", opened, base)
			same("a refusal and more room", resize(opened, [2]int{80, 24}), resize(base, [2]int{80, 24}))
			return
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
		if rows := strings.Count(opened.View(), "\n") + 1; rows > base.height || !strings.Contains(opened.View(), "back") {
			t.Errorf("%d rows in a window of %d, or no way out:\n%s", rows, base.height, opened.View())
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
	if inPlace == 0 || inDetails == 0 || refused == 0 {
		t.Errorf("%d opened in place, %d in Check details and %d were refused: one way was not tested", inPlace, inDetails, refused)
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

// TestDetailsOpenOnlyWhereTheyCanBeReadAndLeft holds the rule for windows of
// any size and for any keys that leave the viewer: the details never have more
// lines than the window, they name a key that closes them, that key brings back
// the exact screen, and where this cannot be they do not open at all.
func TestDetailsOpenOnlyWhereTheyCanBeReadAndLeft(t *testing.T) {
	leaveWith := func(clear, back []string) Keymap {
		keys := clonePreset(defaultPreset)
		keys[ctxViewer][actClearFilter], keys[ctxViewer][actBack] = clear, back
		return newKeymap(keys)
	}
	named := map[string]tea.KeyMsg{
		"f9": {Type: tea.KeyF9}, "alt+ctrl+shift+home": {Type: tea.KeyCtrlShiftHome, Alt: true}, "alt+ctrl+shift+end": {Type: tea.KeyCtrlShiftEnd, Alt: true},
	}
	for name, msg := range named {
		if msg.String() != name {
			t.Fatalf("%q is really %q", name, msg.String())
		}
	}
	vim, err := PresetKeymap("vim")
	if err != nil {
		t.Fatal(err)
	}
	at := func(m model, w, h int) model {
		u, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return asModel(t, u)
	}
	for name, km := range map[string]Keymap{
		"default": {}, "vim": vim, "remapped": leaveWith([]string{"x"}, []string{"f9"}),
		"long":     leaveWith([]string{"alt+ctrl+shift+home", "alt+ctrl+shift+end"}, []string{"q"}),
		"too long": leaveWith([]string{"alt+ctrl+shift+home"}, nil), "sequence": leaveWith([]string{"z q"}, nil), "none": leaveWith(nil, nil),
	} {
		m := resolverExplanationModel(t)
		m.keys = km
		leave := append(slices.Clone(km.keysFor(ctxViewer, actClearFilter)), km.keysFor(ctxViewer, actBack)...)
		for _, key := range []string{"D", "e"} {
			seqs := leave
			if key == "e" {
				seqs = append(slices.Clone(leave), "e")
			}
			open := sendKey(t, at(m, 40, 8), key)
			for _, w := range []int{1, 5, 12, 19, 20, 24, 30, 40, 59} {
				for _, h := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 12} {
					where := fmt.Sprintf("%s, %s at %dx%d", name, key, w, h)
					fits := slices.ContainsFunc(seqs, func(seq string) bool { return textWidth(displaySeq(seq)+" back") <= w })
					if open.detailsViewing {
						small := at(open, w, h)
						view := ansi.Strip(small.View())
						if strings.Count(view, "\n") >= h || fits && !strings.Contains(view, " back") {
							t.Errorf("%s, resized: too many lines or no way out:\n%s", where, view)
						}
						for _, line := range strings.Split(view, "\n") {
							if textWidth(line) > w {
								t.Errorf("%s, resized: %q is too wide", where, line)
							}
						}
						for _, key := range []tea.KeyType{tea.KeyDown, tea.KeyEnd, tea.KeyRight} {
							u, _ := small.Update(tea.KeyMsg{Type: key})
							if moved := asModel(t, u); moved.View() == small.View() && at(moved, 40, 8).View() != at(small, 40, 8).View() {
								t.Errorf("%s, resized: %v acts unseen", where, key)
							}
						}
					}
					base := at(m, w, h)
					got := sendKey(t, base, key)
					if !got.detailsViewing {
						if key == "e" && got.reasons {
							continue // in place, see TestTheExplainKeyNeverActsUnseen
						}
						if w >= viewMinCols && h >= viewMinRows && fits {
							t.Errorf("%s: refused although it fits: %q", where, got.notice)
						}
						want := "window too small"
						if len(seqs) == 0 {
							want = "no key is set"
						}
						if w >= 20 && !strings.Contains(ansi.Strip(got.View()), want) {
							t.Errorf("%s: the refusal is not on the screen:\n%s", where, got.View())
						}
						if got.notice = ""; got.View() != base.View() || got.selected != base.selected || got.explaining || got.reasons {
							t.Errorf("%s: a refusal changed something", where)
						}
						continue
					}
					view := ansi.Strip(got.View())
					if w < viewMinCols || h < viewMinRows || strings.Count(view, "\n") >= h || !strings.Contains(view, " back") {
						t.Errorf("%s: cannot be read or left:\n%s", where, view)
					}
					for _, seq := range seqs {
						back := got
						if msg, ok := named[seq]; ok {
							u, _ := back.Update(msg)
							back = asModel(t, u)
						} else {
							for _, k := range splitSeq(seq) {
								back = sendKey(t, back, k)
							}
						}
						if back.detailsViewing || back.View() != base.View() || at(back, 80, 24).View() != at(base, 80, 24).View() {
							t.Errorf("%s: %q does not bring the screen back", where, seq)
						}
					}
				}
			}
		}
	}
}
