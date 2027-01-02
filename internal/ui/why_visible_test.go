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
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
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
			} else if !opened.reasons || !strings.HasPrefix(opened.View(), ownColors(opened.answerBlockFor(true)+"\n")) {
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
		if m = press(m, " "); !m.actionsOpen {
			return m, false // refused, see TestATooSmallWindowSaysNo
		}
		items := m.actionItems()
		i := slices.Index(menuNames(m), "Explain why")
		if i < 0 {
			return m, false
		}
		m.selectRow(items, i)
		m = press(m, "enter")
		return m, !m.actionsOpen
	}

	fixtures := map[string]model{"short DNS": shortDNSFixture(t, "example.com:443"), "resolver": resolverExplanationModel(t)}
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
		cases := map[string]model{"short DNS": shortDNSFixture(t, "example.com:443"), "watch": watchSwitchFixture(t, "Failing")}
		for _, sc := range answerScenarios(t) {
			if m := sc.build(t); m.actionAvailable(actExplain) {
				cases[sc.name] = m
			}
		}
		for name, m := range cases {
			for _, size := range sizes {
				t.Run(fmt.Sprintf("%v/%s/%dx%d", profile, name, size[0], size[1]), func(t *testing.T) {
					check(t, resize(m, size), func(m model) model { return press(m, "e") }, []string{"e"})
					// With every check listed the key is about the row, and going
					// there is no answer by itself. The cursor stays there.
					away := resize(m, size)
					away.expanded = true
					rows := away.checkRows()
					if away.selected = rows[0]; away.selected == away.focusRow() {
						away.selected = rows[len(rows)-1]
					}
					check(t, away, func(m model) model { return press(m, "e") }, nil)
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
	m := pressed(t, at(shortDNSFixture(t, "example.com:443"), 80, 40), keyPress("e"))
	open := m.View()
	if m.detailsViewing {
		t.Fatalf("the account did not open beside the checks:\n%s", open)
	}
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
		if back.View() != small.View() || at(back, 80, 40).View() != open {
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

// TestTheFullScreenReasonsKeepTheWholeAccount holds that a small screen does not
// cost the reader anything: what the large one says, advises and rests on is
// also in the reasons that open full screen.
func TestTheFullScreenReasonsKeepTheWholeAccount(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	words := func(s string) string { return strings.Join(strings.Fields(ansi.Strip(s)), " ") }
	fixtures := map[string]model{"short DNS": shortDNSFixture(t, "example.com:443")}
	for _, sc := range answerScenarios(t) {
		fixtures[sc.name] = sc.build(t)
	}
	opened, commands, tools, quoted := 0, 0, 0, 0
	for name, m := range fixtures {
		m.width, m.height = 40, 8
		small := sendKey(t, m, "e")
		if !small.detailsViewing {
			continue
		}
		opened++
		m.width, m.height = 0, 0
		large, content := sendKey(t, m, "e"), words(small.detailsContent())
		if large.detailsViewing || !strings.Contains(large.View(), "Technical: ") {
			t.Fatalf("%s: not open in place without a limit", name)
		}
		for _, line := range strings.Split(ansi.Strip(large.answerBlockFor(true)), "\n") {
			line = words(line)
			for _, label := range []string{"Technical: ", "Do: ", "Run: ", "Fix: "} {
				if strings.HasPrefix(line, label) && !strings.Contains(content, line) {
					t.Errorf("%s: the full screen lacks %q:\n%s", name, line, content)
				}
			}
			// Once: the reasons may quote the same words.
			if evidence, ok := strings.CutPrefix(line, "Evidence: "); ok {
				if quoted++; strings.Count(content, evidence) != 1 {
					t.Errorf("%s: the full screen has %q %d times:\n%s", name, evidence, strings.Count(content, evidence), content)
				}
			}
			if strings.HasPrefix(line, "Run: ") {
				commands++
			}
			// The key for a tool does nothing in here, so the way out comes first.
			if next, ok := strings.CutPrefix(line, "Next: "); ok {
				tools++
				if want := "Next: esc/q, then " + next; !strings.Contains(content, want) {
					t.Errorf("%s: the full screen lacks %q:\n%s", name, want, content)
				}
			}
		}
		for _, line := range large.whyRows() {
			if !strings.Contains(content, words(line)) {
				t.Errorf("%s: the full screen lacks %q", name, line)
			}
		}
	}
	if opened < 3 || commands == 0 || tools == 0 || quoted == 0 {
		t.Fatalf("only %d results opened, %d with a command, %d with a tool, %d with evidence", opened, commands, tools, quoted)
	}
}

// TestAnArrowThatExplainsLeavesTheReasons holds that the key named as the way
// out is one, also where it is the arrow that would go to the next check.
func TestAnArrowThatExplainsLeavesTheReasons(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	for seq, presses := range map[string][]tea.KeyMsg{
		"right":   {{Type: tea.KeyRight}},
		"right x": {{Type: tea.KeyRight}, {Type: tea.KeyRunes, Runes: []rune("x")}},
	} {
		keys := clonePreset(defaultPreset)
		keys[ctxList][actExplain] = []string{seq}
		keys[ctxViewer][actClearFilter], keys[ctxViewer][actBack] = nil, nil
		m := resolverExplanationModel(t)
		m.keys, m.width, m.height = newKeymap(keys), 40, 8
		explain := func(m model) model {
			for _, press := range presses {
				next, _ := m.Update(press)
				m = asModel(t, next)
			}
			return m
		}
		open := explain(m)
		if view := ansi.Strip(open.View()); !open.detailsViewing || !strings.Contains(view, displaySeq(seq)+" back") || strings.Contains(view, "change check") {
			t.Fatalf("%s: not open with its way out:\n%s", seq, view)
		}
		if back := explain(open); back.detailsViewing || back.View() != m.View() {
			t.Errorf("%s: the key did not leave:\n%s", seq, back.View())
		}
	}
}

// TestTheSecondKeyThatLeavesTheReasonsIsNamed: the key that opened the reasons
// also closes them, so in a window of one row its second press is named too.
func TestTheSecondKeyThatLeavesTheReasonsIsNamed(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	keys := clonePreset(defaultPreset)
	keys[ctxList][actExplain], keys[ctxViewer][actClearFilter], keys[ctxViewer][actBack] = []string{"z j"}, nil, nil
	m := resolverExplanationModel(t)
	m.keys, m.width, m.height = newKeymap(keys), 40, 8
	next, _ := m.explainWhy()
	for _, w := range []int{19, 20, 40, 80} {
		row := updated(t, asModel(t, next), tea.WindowSizeMsg{Width: w, Height: 1})
		if view := ansi.Strip(row.View()); !strings.Contains(view, displaySeq("z j")+" back") {
			t.Errorf("%d columns: the way out is not named: %q", w, view)
		}
		first := typed(t, row, "z")
		if view := ansi.Strip(first.View()); !strings.HasPrefix(view, "z… ") || !strings.HasSuffix(view, " j back") {
			t.Errorf("%d columns, after the first key: %q", w, view)
		}
		if out := typed(t, first, "j"); out.overlay() != "" {
			t.Errorf("%d columns: the two keys do not leave %s", w, out.overlay())
		}
	}
}

// TestTheNamedWayOutIsNotTakenByTheView holds that a sequence the view names as
// its way out leaves it, also where its later keys scroll the view when they
// are pressed alone, and that these keys still scroll outside the sequence.
func TestTheNamedWayOutIsNotTakenByTheView(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	press := func(m model, seq string) model {
		for _, key := range splitSeq(seq) {
			msg := keyPress(key)
			switch key {
			case "right":
				msg = tea.KeyMsg{Type: tea.KeyRight}
			case "ctrl+x":
				msg = tea.KeyMsg{Type: tea.KeyCtrlX}
			}
			next, _ := m.Update(msg)
			m = asModel(t, next)
		}
		return m
	}
	named := 0
	for _, name := range KeyPresets() {
		preset, err := PresetKeymap(name)
		if err != nil {
			t.Fatal(err)
		}
		seqs := []string{"z", "z z", "z x", "ctrl+x z", "g z", "z g", "z right", "z enter"}
		for _, used := range preset.keys[ctxViewer] {
			for _, seq := range used {
				seqs = append(seqs, "z "+splitSeq(seq)[0], splitSeq(seq)[0]+" z", "z x "+splitSeq(seq)[0])
			}
		}
		slices.Sort(seqs)
		for _, seq := range slices.Compact(seqs) {
			for _, own := range []bool{true, false} {
				keys := clonePreset(preset.keys)
				keys[ctxList][actExplain] = []string{seq}
				if !own { // nothing but this sequence leaves
					keys[ctxViewer][actClearFilter], keys[ctxViewer][actBack] = nil, nil
				}
				m := resolverExplanationModel(t)
				m.keys, m.width, m.height = newKeymap(keys), 40, 8
				next, _ := m.explainWhy()
				open := asModel(t, next)
				exit, _ := open.overlayExit()
				if free := !m.keys.takes(ctxViewer, splitSeq(seq)[0]); !own && (exit == displaySeq(seq)) != free {
					t.Errorf("%s, %q: the way out is %q, the first key is free: %v", name, seq, exit, free)
				}
				if m.keys.takes(ctxViewer, splitSeq(seq)[0]) {
					continue
				}
				named++
				if back := press(open, seq); back.detailsViewing || back.View() != m.View() || len(back.pendingKeys) > 0 {
					t.Errorf("%s, %q does not leave:\n%s", name, seq, ansi.Strip(back.View()))
				}
				small, _ := open.Update(tea.WindowSizeMsg{Width: 40, Height: 2})
				if left := press(asModel(t, small), seq); left.detailsViewing {
					t.Errorf("%s, %q does not leave a view that waits for room:\n%s", name, seq, ansi.Strip(left.View()))
				}
				if parts := splitSeq(seq); len(parts) > 1 && parts[0] != parts[1] {
					if back := press(open, parts[0]+" "+seq); back.detailsViewing {
						t.Errorf("%s, %q does not leave after its first key was pressed twice", name, seq)
					}
				}
				u, _ := press(open, seq).Update(tea.WindowSizeMsg{Width: 80, Height: 24})
				w, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
				if u.View() != w.View() {
					t.Errorf("%s, %q leaves something behind after a resize", name, seq)
				}
				down := preset.keysFor(ctxViewer, actDown)[0]
				if first := splitSeq(seq)[0]; !strings.HasPrefix(seq+" ", first+" "+down+" ") {
					if got := press(open, first+" "+down); first != seq && !own && got.detailsVP.YOffset != open.detailsVP.YOffset+1 {
						t.Errorf("%s, %q: %s does not scroll after a sequence that ended", name, seq, down)
					}
				}
			}
		}
	}
	if named < 40 {
		t.Fatalf("only %d sequences were named", named)
	}
}

// TestAWatchPassUnderTheReasons holds that new results change what the reasons
// say and nothing about the way back: at every step of a pass, leaving shows
// the screen of somebody who never opened them, and the title says Why only
// over reasons.
func TestAWatchPassUnderTheReasons(t *testing.T) {
	failing, recovered := watchSwitchFixture(t, "Failing").results, watchSwitchFixture(t, "Recovered").results
	other := maps.Clone(recovered)
	other[diagnostic.ProbeTLS] = diagnostic.ProbeResult{ID: diagnostic.ProbeTLS, Status: diagnostic.StatusFail, Dur: 1e6, Detail: "certificate has expired"}
	at := func(m model, size [2]int) model {
		u, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		return asModel(t, u)
	}
	for name, passes := range map[string][]map[diagnostic.ProbeID]diagnostic.ProbeResult{
		"the same failure": {failing}, "recovered": {recovered}, "another failure": {other}, "and back": {recovered, failing, other},
		"the cursor moves": {other, recovered},
	} {
		for _, size := range [][2]int{{40, 8}, {60, 8}, {30, 6}, {24, 5}} {
			t.Run(fmt.Sprintf("%s/%dx%d", name, size[0], size[1]), func(t *testing.T) {
				control := at(watchSwitchFixture(t, "Failing"), size)
				why := at(watchSwitchFixture(t, "Failing"), size)
				if control.View() != why.View() {
					t.Fatal("the fixture is not the same twice")
				}
				start := control.selected
				if why = sendKey(t, why, "e"); !why.detailsViewing {
					t.Fatalf("the reasons did not open:\n%s", why.View())
				}
				step := func(msg func(model) tea.Msg) {
					t.Helper()
					u, _ := control.Update(msg(control))
					control = asModel(t, u)
					u, _ = why.Update(msg(why))
					why = asModel(t, u)
					view := ansi.Strip(why.View())
					if title := strings.HasPrefix(view, "Why: "); title != (why.whyRows() != nil) || !strings.Contains(view, "back") || strings.Count(view, "\n") >= size[1] {
						t.Errorf("title over the wrong text, no way out, or too many lines:\n%s", view)
					}
					now := why
					if now.refreshDetailsViewport(false); now.View() != why.View() {
						t.Errorf("the text is from before the update:\n%s\nwant\n%s", view, ansi.Strip(now.View()))
					}
					for _, key := range []string{"esc", "e"} {
						back := sendKey(t, why, key)
						if back.View() != control.View() || back.selected != control.selected || back.reasons != control.reasons || back.explaining != control.explaining {
							t.Fatalf("%s after an update: cursor %d, want %d\n%s\nwant\n%s", key, back.selected, control.selected, back.View(), control.View())
						}
						if large := [2]int{80, 24}; at(back, large).View() != at(control, large).View() {
							t.Errorf("%s after an update and a resize differs", key)
						}
					}
				}
				for _, results := range passes {
					step(func(m model) tea.Msg { return watchMsg{gen: m.generation, seq: m.tickSeq} })
					step(func(m model) tea.Msg { return scheduleMsg{gen: m.generation} })
					for _, p := range control.probes {
						if _, done := control.results[p.ID]; !done {
							step(func(m model) tea.Msg { return probeDoneMsg{gen: m.generation, id: p.ID, res: results[p.ID]} })
						}
					}
					if !control.allDone() || !why.allDone() {
						t.Fatal("the pass did not finish")
					}
				}
				if name == "the cursor moves" && control.selected == start {
					t.Error("the cursor did not move, so nothing was tested")
				}
			})
		}
	}
}

// TestTheReasonsOpenTheSameWayInColor holds that color decides nothing: the
// reasons open in place, full screen or not at all at the same sizes with it
// and without. A colored line that wraps is written differently on the screen
// than in the text it is compared with.
func TestTheReasonsOpenTheSameWayInColor(t *testing.T) {
	where := func(prof termenv.Profile) map[string]string {
		withTestRenderer(t, prof, true)
		models := map[string]model{"short DNS": shortDNSFixture(t, "example.com:443")}
		for _, sc := range answerScenarios(t) {
			models[sc.name] = sc.build(t)
		}
		got := map[string]string{}
		for name, m := range models {
			for _, size := range [][2]int{{120, 40}, {100, 30}, {80, 30}, {80, 24}, {60, 20}, {40, 12}, {40, 8}, {24, 5}, {20, 4}} {
				sized, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				after := sendKey(t, asModel(t, sized), "e")
				got[fmt.Sprintf("%s at %dx%d", name, size[0], size[1])] = fmt.Sprintf("in place %v, full screen %v\n%s", after.reasons, after.detailsViewing, ansi.Strip(after.View()))
			}
		}
		return got
	}
	plain, color, inPlace := where(termenv.Ascii), where(termenv.TrueColor), 0
	for at, want := range plain {
		if got := color[at]; got != want {
			t.Errorf("%s, with color:\n%s\nwithout:\n%s", at, got, want)
		}
		if strings.HasPrefix(want, "in place true, full screen false") {
			inPlace++
		}
	}
	if inPlace < 10 {
		t.Errorf("the reasons opened in place only %d times", inPlace)
	}
}

// TestTheReasonsAreWholeOrOnTheirOwnPage: beside the checks the reasons were cut at
// the bottom of the window without a word, down to a title with nothing under it.
func TestTheReasonsAreWholeOrOnTheirOwnPage(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	words := func(s string) string { return strings.Join(strings.Fields(ansi.Strip(s)), "") }
	beside, page := 0, 0
	for _, sc := range answerScenarios(t) {
		for height := viewMinRows; height <= 50; height++ {
			m := sc.build(t)
			m.width, m.height = 80, height
			if m = sendKey(t, m, "e"); m.whyRows() == nil {
				continue
			}
			if m.detailsViewing {
				page++
				continue
			}
			beside++
			lines := m.whyLines()
			_, column, ok := strings.Cut(m.View(), "Why: ")
			if last := strings.Fields(lines[len(lines)-1]); !ok || !strings.Contains(words(column), last[len(last)-1]) {
				t.Errorf("%s, %d rows: the reasons end before %q:\n%s", sc.name, height, lines[len(lines)-1], m.View())
			}
		}
	}
	if beside == 0 || page == 0 {
		t.Fatalf("%d beside the checks, %d on their own page: one way was not tested", beside, page)
	}
}
