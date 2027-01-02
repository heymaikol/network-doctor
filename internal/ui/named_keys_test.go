package ui

import (
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/sshverify"
	"github.com/muesli/termenv"
)

// TestADialogNamesTheKeyThatActs: Enter keeps a theme and starts a run, so it
// does that only where the dialog says so, next to the way out.
func TestADialogNamesTheKeyThatActs(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	owners := keyboardOwners(t)
	for name, keys := range map[string][]string{
		"address": {"enter", "enter run"}, "address with an error": {"enter", "enter run"}, "themes": {"enter", "enter keep"},
		"question": {"y", "y run"}, "SSH form": {"enter", "enter "},
	} {
		if _, ok := owners[name]; !ok {
			t.Fatalf("no fixture for %q", name)
		}
		shown, hidden := 0, 0
		for height := 1; height <= 16; height++ {
			for width := 10; width <= 60; width++ {
				m := owners[name].m
				m.width, m.height = width, height
				view := ansi.Strip(m.View())
				if strings.Contains(view, keys[1]) {
					shown++
					for _, line := range strings.Split(view, "\n") {
						if strings.Contains(line, keys[1]) && textWidth(line) > width {
							t.Fatalf("%s at %dx%d cuts its keys: %q", name, width, height, line)
						}
					}
					if !strings.Contains(view, "esc") {
						t.Fatalf("%s at %dx%d names no way out:\n%s", name, width, height, view)
					}
					continue
				}
				hidden++
				next, cmd := m.handleKeyMsg(keyPress(keys[0]))
				if got := next.(model); cmd != nil || got.View() != m.View() || got.overlay() != m.overlay() || !reflect.DeepEqual(got.theme, m.theme) {
					t.Fatalf("%s at %dx%d: %q works and nothing names it:\n%s", name, width, height, keys[0], view)
				}
			}
		}
		if shown == 0 || hidden == 0 {
			t.Errorf("%s: %d sizes with the key and %d without", name, shown, hidden)
		}
	}
}

// skipSweepUnderRace skips a test that draws at many sizes on one goroutine.
// The race detector has nothing to find there and multiplies its time, which
// counts against the package's limit. The runs without it keep the test.
func skipSweepUnderRace(t *testing.T) {
	t.Helper()
	if raceDetectorEnabled {
		t.Skip("one goroutine at many sizes: runs without -race")
	}
}

// TestAStartedKeyHidesNothing: the first key of two is on screen while it
// waits, in every view and size that takes it, and pushes no way out away. A
// message that was there first does not take its place.
func TestAStartedKeyHidesNothing(t *testing.T) {
	skipSweepUnderRace(t)
	withTestRenderer(t, termenv.Ascii, true)
	for _, tc := range []struct{ first, notice string }{
		{"z", ""}, {"ctrl+f", ""}, {"ctrl+f z ctrl+f z ctrl+f", ""},
		{"ctrl+f", "saved"}, {"ctrl+f z ctrl+f", strings.Repeat("a long message ", 12)},
	} {
		first := tc.first
		preset := clonePreset(defaultPreset)
		preset[ctxList][actDown], preset[ctxViewer][actDown] = []string{first + " x"}, []string{first + " x"}
		waited := 0
		for name, owner := range keyboardOwners(t) {
			for _, height := range []int{1, 2, 3, 5, 6, 8, 12, 13, 24, 40} {
				for _, width := range []int{20, 22, 25, 29, 30, 33, 40, 60, 80, 120} {
					m := owner.m
					m.keys, m.pendingKeys = newKeymap(preset), nil
					sized, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
					m = asModel(t, sized)
					if strings.HasPrefix(name, "result: vim") || name == "details: vim, half a chord" {
						continue // their own keys
					}
					if tc.notice != "" {
						m.setNotice(tc.notice, false)
					}
					before := ansi.Strip(m.View())
					for _, press := range strings.Fields(first) {
						next, _ := m.handleKeyMsg(keyPress(press))
						m = next.(model)
					}
					if strings.Join(m.pendingKeys, " ") != first {
						continue
					}
					waited++
					view := ansi.Strip(m.View())
					lines := strings.Split(view, "\n")
					if len(lines) > height {
						t.Errorf("%s at %dx%d, %q over %q: %d rows", name, width, height, first, tc.notice, len(lines))
					}
					began := truncateText(displaySeq(first)+"…", width, "…")
					for _, line := range lines {
						if textWidth(line) > width && (strings.Contains(line, began) || owner.out != "" && strings.Contains(line, owner.out)) {
							t.Errorf("%s at %dx%d, %q: a line is cut: %q", name, width, height, first, line)
						}
					}
					if !strings.Contains(view, began) {
						t.Errorf("%s at %dx%d waits after %q over %q without a word:\n%s", name, width, height, first, tc.notice, view)
					}
					if owner.out != "" && strings.Contains(before, owner.out) && !strings.Contains(view, owner.out) {
						t.Errorf("%s at %dx%d: %q over %q hides the way out:\n%s", name, width, height, first, tc.notice, view)
					}
				}
			}
		}
		if waited < 100 {
			t.Errorf("%q waited only %d times", first, waited)
		}
	}
}

// TestOneThingWaitsAtATime: a short window has one row to say what the next key
// completes. So the first key of two calls off an armed quit, and Ctrl+C calls
// off the first key of two. Neither is left to act unseen.
func TestOneThingWaitsAtATime(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	began, armed := 0, 0
	for name, owner := range keyboardOwners(t) {
		for _, height := range []int{1, 2, 3, 5, 6, 8, 12, 24, 40} {
			for _, width := range []int{20, 25, 30, 40, 60, 80, 120} {
				m := owner.m
				m.keys, m.pendingKeys = newKeymap(vimPreset), nil // g starts a key of two
				m = updated(t, m, tea.WindowSizeMsg{Width: width, Height: height})
				if quit := typed(t, m, "ctrl+c"); quit.notice == ctrlCNotice {
					if g := typed(t, quit, "g"); len(g.pendingKeys) > 0 {
						began++
						if view := ansi.Strip(g.View()); g.notice != "" || !strings.Contains(view, "g…") {
							t.Errorf("%s at %dx%d: g after Ctrl+C leaves %q armed:\n%s", name, width, height, g.notice, view)
						}
					}
				}
				if g := typed(t, m, "g"); len(g.pendingKeys) > 0 {
					if quit := typed(t, g, "ctrl+c"); quit.notice == ctrlCNotice {
						armed++
						if view := ansi.Strip(quit.View()); len(quit.pendingKeys) > 0 || !strings.Contains(strings.Join(strings.Fields(view), " "), "Press Ctrl+C") {
							t.Errorf("%s at %dx%d: Ctrl+C after g still waits for %q:\n%s", name, width, height, quit.pendingKeys, view)
						}
					}
				}
			}
		}
	}
	if began < 500 || armed < 500 {
		t.Errorf("tried %d times after Ctrl+C and %d times before it", began, armed)
	}
}

// updated sends one message the way the program does.
func updated(t *testing.T, m model, msg tea.Msg) model {
	t.Helper()
	next, _ := m.Update(msg)
	return asModel(t, next)
}

// TestAMessageHidesNoLineOfAView: while a message or a started key takes a row,
// the text of a view gives that row up, so its last line can still be reached.
func TestAMessageHidesNoLineOfAView(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	for name, owner := range keyboardOwners(t) {
		var body func(model) string
		switch strings.Split(name, ":")[0] {
		case "details":
			body = func(m model) string { return m.detailsVP.View() }
		case "incidents":
			body = func(m model) string { m.fitIncidentViewport(); return m.incidentVP.View() } // it measures before every key
		case "comparison":
			body = func(m model) string { return m.retestVP.View() }
		case "output", "output, filtered":
			body = func(m model) string { return m.vp.View() }
		default:
			continue
		}
		for _, height := range []int{5, 6, 8, 12, 24} {
			for _, width := range []int{20, 25, 40, 80} {
				for _, keys := range [][]string{{"ctrl+c", "end"}, {"end", "ctrl+c"}, {"end", "ctrl+c", "up"}, {"end"}} {
					m := owner.m
					m.keys, m.pendingKeys = newKeymap(defaultPreset), nil
					sized, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
					m = asModel(t, sized)
					if !m.overlayFits() {
						continue
					}
					for _, key := range keys {
						m = updated(t, m, keyPress(key))
					}
					view := ansi.Strip(m.View())
					last := ""
					for _, line := range strings.Split(ansi.Strip(body(m)), "\n") {
						if strings.TrimSpace(line) != "" {
							last = strings.TrimRight(line, " ")
						}
					}
					if last == "" || !strings.Contains(view, last) {
						t.Errorf("%s at %dx%d after %v: the view lost its line %q:\n%s", name, width, height, keys, last, view)
					}
				}
			}
		}
	}
}

// TestAViewShowsEveryLineItCounts: a view says which lines are on the screen,
// "lines 4-9 of 60". The last of them has to be there, whatever the row of keys
// was about before: an applied filter, a message, a started key.
func TestAViewShowsEveryLineItCounts(t *testing.T) {
	skipSweepUnderRace(t)
	withTestRenderer(t, termenv.Ascii, true)
	counts := regexp.MustCompile(`lines (\d+)[–-](\d+) of (\d+)`)
	owners := keyboardOwners(t)
	job := checkAndJob(t)
	job.width, job.height, job.cur.lines = 100, 40, nil
	for i := range 60 {
		job.cur.lines = append(job.cur.lines, fmt.Sprintf("match %02d", i+1))
	}
	open := typed(t, job, "enter")
	few := job
	few.cur.lines = job.cur.lines[:9]
	filters := []string{"", "/", "/ m", "/ m enter", "/ m enter end", "/ m enter up", "/ m enter g", "/ m enter g g", "/ m enter ctrl+c", "/ 5 enter end"}
	views := map[string]struct {
		m    model
		text func(*model) *textViewport
		keys []string
	}{
		"output":     {open, func(m *model) *textViewport { return &m.vp }, filters},
		"few lines":  {typed(t, few, "enter"), func(m *model) *textViewport { return &m.vp }, filters},
		"details":    {owners["details"].m, func(m *model) *textViewport { return &m.detailsVP }, nil},
		"incidents":  {owners["incidents"].m, func(m *model) *textViewport { return &m.incidentVP }, nil},
		"comparison": {owners["comparison"].m, func(m *model) *textViewport { return &m.retestVP }, nil},
	}
	counted, scrolled, paged := 0, 0, map[string]int{}
	for name, view := range views {
		for _, keys := range append([]string{"", "end", "end g", "g", "end up", "pgdown", "end ctrl+c", "ctrl+c end", "end ctrl+c over", "ctrl+c end over", "home end g"}, view.keys...) {
			for _, height := range []int{5, 6, 7, 8, 10, 12, 16, 24, 40} {
				for _, width := range []int{20, 25, 30, 40, 60, 80, 120} {
					m := view.m
					m.keys = newKeymap(vimPreset) // g starts a key of two
					if m = updated(t, m, tea.WindowSizeMsg{Width: width, Height: height}); !m.overlayFits() {
						continue
					}
					for _, key := range strings.Fields(keys) {
						if key == "over" {
							m = updated(t, m, noticeDoneMsg{deadline: m.noticeDeadline})
						} else {
							m = typed(t, m, key)
						}
					}
					screen, text := ansi.Strip(m.View()), view.text(&m)
					last := func(n int) string { return strings.TrimSpace(ansi.Strip(text.lineAt(n - 1))) }
					if rows := lipgloss.Height(screen); rows > height {
						t.Errorf("%s at %dx%d after %q: %d rows", name, width, height, keys, rows)
					}
					if at := counts.FindStringSubmatch(screen); at != nil {
						counted++
						from, _ := strconv.Atoi(at[1])
						to, _ := strconv.Atoi(at[2])
						if from > 1 {
							scrolled++
						}
						if !strings.Contains(screen, last(to)) || !strings.Contains(screen, last(from)) {
							t.Errorf("%s at %dx%d after %q does not show line %d %q or %d %q:\n%s", name, width, height, keys, from, last(from), to, last(to), screen)
						}
					}
					// A page further on, no line was left out between the two.
					if at := counts.FindStringSubmatch(screen); at != nil {
						next := counts.FindStringSubmatch(ansi.Strip(typed(t, m, "pgdown").View()))
						if to, _ := strconv.Atoi(at[2]); next != nil {
							paged[name]++
							if from, _ := strconv.Atoi(next[1]); from > to+1 {
								t.Errorf("%s at %dx%d after %q: a page after line %d begins with line %d", name, width, height, keys, to, from)
							}
						}
					}
					atEnd := strings.HasPrefix(keys, "end") && keys != "end up" || strings.HasSuffix(keys, "end") || strings.HasSuffix(keys, "enter") || keys == "/ m" || keys == "/ m enter ctrl+c" || keys == "/ m enter g"
					if !m.follow && text.YOffset == 0 && atEnd {
						m = typed(t, m, "end") // all of it was on screen: a row gives way and can be reached
						screen, text = ansi.Strip(m.View()), view.text(&m)
					}
					if n := text.TotalLineCount(); atEnd && !strings.Contains(screen, last(n)) {
						t.Errorf("%s at %dx%d after %q: the last of %d lines, %q, is not on the screen:\n%s", name, width, height, keys, n, last(n), screen)
					}
				}
			}
		}
	}
	for name := range views {
		if paged[name] < 50 {
			t.Errorf("%s: only %d pages were compared with the one after", name, paged[name])
		}
	}
	t.Logf("pages compared: %v", paged)
	if counted < 500 || scrolled < 200 {
		t.Errorf("%d screens count their lines, %d of them scrolled", counted, scrolled)
	}
}

// TestKeysReadTogetherLeaveATooSmallView: a terminal can deliver two quick
// presses in one read. A view that waits for room takes them one at a time.
func TestKeysReadTogetherLeaveATooSmallView(t *testing.T) {
	preset := clonePreset(defaultPreset)
	preset[ctxViewer][actBack] = []string{"x x"}
	bad := answerScenarios(t)[1].build(t)
	bad.keys, bad.width, bad.height = newKeymap(preset), 100, 40
	m := typed(t, bad, "D")
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 2})
	m = asModel(t, sized)
	if !m.detailsViewing || m.overlayFits() {
		t.Fatal("no view waits for room")
	}
	if next := updated(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("xx")}); next.detailsViewing {
		t.Error("two presses in one read do not leave the view, one after the other they do")
	}
	if next := updated(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("jj")}); !next.detailsViewing || next.detailsVP.YOffset != 0 {
		t.Error("keys that do not leave acted unseen")
	}
}

// TestAPickerThatIsUsedAgainIsSeen: the arrows move in the list of keys, so on a
// short form the list is what stays on screen, also after a key was chosen.
func TestAPickerThatIsUsedAgainIsSeen(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	form := pressed(t, sshModel(t), keyPress("S"))
	form, _, _ = form.handleVerifyMsg(verifyResolvedMsg{
		id: form.verify.id, seq: form.verify.resolveSeq,
		target: sshverify.Target{Host: "192.0.2.18", Port: 22, User: "sample"},
		keys:   []string{"/keys/first", "/keys/second"},
	})
	agent := []sshverify.AgentKey{{Comment: "first", Fingerprint: "SHA256:a", Type: "ED25519"}, {Comment: "second", Fingerprint: "SHA256:b", Type: "ED25519"}}
	for i, method := range verifyMethods {
		row := map[sshverify.Method]verifyRow{sshverify.MethodKey: vrKey, sshverify.MethodAgent: vrAgent}[method]
		if row == 0 {
			continue
		}
		for height := 10; height <= 30; height++ {
			m := form
			m.verify.method, m.verify.agentKeys = i, agent
			m.verify.keyIdx, m.verify.agentIdx, m.verify.keyChosen, m.verify.agentChosen = 1, 1, true, true
			m.verify.result = &sshverify.Result{Methods: []string{"publickey", "password"}}
			m.verify.focus(row)
			m.width, m.height = 60, height
			view := ansi.Strip(m.View())
			_, row, focused := strings.Cut(view, "▸ ")
			if row, _, _ = strings.Cut(row, "\n"); !focused || !strings.HasPrefix(row, "second") && !strings.Contains(row, "/second") || !strings.Contains(row, "✓") {
				t.Errorf("%s at 60x%d: the arrows move in a list that is not marked or not shown:\n%s", method, height, view)
			}
		}
	}
}

// TestTheLastLineOfDetailsStays: at the end of the evidence the last line is on
// screen before, while and after a key of two is started, and the view is then
// where it was. A key of two does what the single key does.
func TestTheLastLineOfDetailsStays(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	preset := clonePreset(defaultPreset)
	preset[ctxViewer][actTop], preset[ctxViewer][actBottom] = []string{"g g", "home"}, []string{"z ctrl+f z ctrl+f e", "z e", "end"}
	bad := answerScenarios(t)[1].build(t)
	bad.keys, bad.width, bad.height = newKeymap(preset), 100, 40
	open := typed(t, bad, "D")
	scrolled := 0
	for _, height := range []int{5, 6, 8, 10, 12, 16, 24} {
		for _, width := range []int{20, 21, 25, 40, 60, 80} {
			top := updated(t, open, tea.WindowSizeMsg{Width: width, Height: height})
			if !top.overlayFits() {
				t.Errorf("%dx%d: no details", width, height)
				continue
			}
			end := typed(t, top, "end")
			_, last, _ := strings.Cut(strings.TrimRight(ansi.Strip(strings.Join(end.detailsVP.lines, "\n")), "\n "), "\n")
			last = strings.TrimSpace(last[strings.LastIndex(last, "\n")+1:])
			for state, m := range map[string]model{"at the end": end, "a key started": typed(t, end, "z", "ctrl+f"), "a message": typed(t, end, "ctrl+c"), "started, then end": typed(t, top, "g", "end"),
				"both keys": typed(t, top, "z", "e"), "started, then another": typed(t, end, "g", "9")} {
				waits := state == "a key started" || state == "a message"
				if waits && end.detailsVP.YOffset == 0 {
					m = typed(t, m, "end") // all of it was on screen: a row gives way and can be reached
				}
				view := ansi.Strip(m.View())
				if !strings.Contains(view, last) {
					t.Errorf("%dx%d, %s: the last line %q is not on screen:\n%s", width, height, state, last, view)
				}
				if !waits && view != ansi.Strip(end.View()) {
					t.Errorf("%dx%d, %s: not the view at the end:\n%s", width, height, state, view)
				}
			}
			if typed(t, end, "g", "g").View() != typed(t, end, "home").View() || typed(t, end, "g", "g").View() != top.View() {
				t.Errorf("%dx%d: g g is not home", width, height)
			}
			if top.View() != end.View() {
				scrolled++
			}
		}
	}
	if scrolled < 20 {
		t.Errorf("only %d sizes scroll", scrolled)
	}
}

// TestARemappedWayOutWorksAtEverySize: a view opened in a large window leaves on
// the key that it names after the window changed, also with both presses in one
// read, and with room again the screen is the one it was opened from.
func TestARemappedWayOutWorksAtEverySize(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	owners := keyboardOwners(t)
	left := 0
	for _, way := range []string{"x", "x x", "x y", "ctrl+f x"} {
		preset := clonePreset(defaultPreset)
		preset[ctxViewer][actBack], preset[ctxViewer][actClearFilter] = []string{way}, nil
		for _, name := range []string{"details", "output", "comparison"} {
			m := owners[name].m
			m.keys, m.frame = newKeymap(preset), nil
			keys := strings.Fields(way)
			caller := typed(t, m, keys...)
			if caller.overlay() != "" {
				t.Fatalf("%s: %q does not leave", name, way)
			}
			for _, w := range []int{20, 21, 24, 40, 80, 120} {
				for _, h := range []int{1, 2, 3, 4, 5, 6, 8, 12, 24} {
					small := updated(t, m, tea.WindowSizeMsg{Width: w, Height: h})
					if view := ansi.Strip(small.View()); !strings.Contains(view, displaySeq(way)) {
						t.Errorf("%s at %dx%d does not name %q:\n%s", name, w, h, way, view)
					}
					outs := []model{typed(t, small, keys...)}
					if keys[0] == "x" && len(keys) == 2 {
						outs = append(outs, updated(t, small, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(strings.Join(keys, ""))}))
					}
					for _, out := range outs {
						left++
						if out.overlay() != "" {
							t.Errorf("%s at %dx%d: %q does not leave", name, w, h, way)
						}
						if back := updated(t, out, tea.WindowSizeMsg{Width: 100, Height: 40}); back.View() != caller.View() {
							t.Errorf("%s left at %dx%d with %q: not the screen it was opened from:\n%s", name, w, h, way, ansi.Strip(back.View()))
						}
					}
				}
			}
		}
	}
	if left < 900 {
		t.Errorf("only %d ways out tried", left)
	}
}

// TestTheFirstKeyOfTwoIsSeenInTheSmallestWindow: the first key of a way out
// shows in a window of one row, and it takes no message off the screen that was
// just given.
func TestTheFirstKeyOfTwoIsSeenInTheSmallestWindow(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	preset := clonePreset(defaultPreset)
	preset[ctxViewer][actBack], preset[ctxViewer][actClearFilter] = []string{"ctrl+f x"}, nil
	preset[ctxViewer][actDown] = []string{"ctrl+f y"}
	owners := keyboardOwners(t)
	for _, name := range []string{"details", "output", "comparison"} {
		m := owners[name].m
		m.keys, m.frame = newKeymap(preset), nil
		for _, w := range []int{16, 20, 24, 40, 80} {
			for _, h := range []int{1, 2, 3, 4, 5, 6, 8, 12, 24} {
				small := updated(t, m, tea.WindowSizeMsg{Width: w, Height: h})
				for _, message := range []string{"", "copied"} {
					if message != "" {
						small.setNotice(message, true)
					}
					fits := small.overlayFits()
					said := strings.Contains(ansi.Strip(small.View()), message)
					if name == "output" && fits && !said {
						t.Errorf("output at %dx%d does not say %q", w, h, message)
					}
					view := ansi.Strip(typed(t, small, "ctrl+f").View())
					if !strings.Contains(view, "ctrl+f…") || fits && !strings.Contains(view, displaySeq("ctrl+f x")) || said && !strings.Contains(view, message) {
						t.Errorf("%s at %dx%d after %q: the first key, the way out and the message are not all there:\n%s", name, w, h, message, view)
					}
					if rows := strings.Count(view, "\n") + 1; rows > h {
						t.Errorf("%s at %dx%d after %q: %d rows:\n%s", name, w, h, message, rows, view)
					}
				}
			}
		}
	}
}

// TestTheSecondKeyOfAWayOutIsNotCut: in a window of one row the first key is
// named once, so that the key still to press has room beside it.
func TestTheSecondKeyOfAWayOutIsNotCut(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	preset := clonePreset(defaultPreset)
	preset[ctxViewer][actBack], preset[ctxViewer][actClearFilter] = []string{"ctrl+f ctrl+b"}, nil
	owners := keyboardOwners(t)
	for _, name := range []string{"details", "output", "comparison"} {
		m := owners[name].m
		m.keys, m.frame = newKeymap(preset), nil
		// Down to the width of the second key alone it is whole, and the word
		// "back" is what goes.
		for w := textWidth("ctrl+b"); w < 19; w++ {
			small := updated(t, m, tea.WindowSizeMsg{Width: w, Height: 1})
			if view := ansi.Strip(small.View()); w >= textWidth(displaySeq("ctrl+f ctrl+b")) && !strings.Contains(view, displaySeq("ctrl+f ctrl+b")) {
				t.Errorf("%s, %d columns: the way out is cut: %q", name, w, view)
			}
			first := typed(t, small, "ctrl+f")
			view := ansi.Strip(first.View())
			if len(first.pendingKeys) == 0 || view == ansi.Strip(small.View()) || !strings.Contains(view, "ctrl+b") || textWidth(view) > w {
				t.Errorf("%s, %d columns, after the first key: %q", name, w, view)
			}
			if out := typed(t, first, "ctrl+b"); out.overlay() != "" {
				t.Errorf("%s, %d columns: the two keys do not leave %s", name, w, out.overlay())
			}
		}
		for _, w := range []int{19, 20, 24, 40, 80} {
			small := updated(t, m, tea.WindowSizeMsg{Width: w, Height: 1})
			if view := ansi.Strip(small.View()); !strings.Contains(view, displaySeq("ctrl+f ctrl+b")) {
				t.Errorf("%s, %d columns: the way out is not named: %q", name, w, view)
			}
			first := typed(t, small, "ctrl+f")
			if view := ansi.Strip(first.View()); !strings.HasPrefix(view, "ctrl+f… ") || !strings.HasSuffix(view, " ctrl+b back") {
				t.Errorf("%s, %d columns, after the first key: %q", name, w, view)
			}
			if out := typed(t, first, "ctrl+b"); out.overlay() != "" {
				t.Errorf("%s, %d columns: the two keys do not leave %s", name, w, out.overlay())
			}
		}
	}
}

// TestAKeptFrameIsNoOldFrame: the frame of the last key serves as the one before
// the next key. A line of a running tool replaces it, and a move at the end of
// the list can still close the reasons.
func TestAKeptFrameIsNoOldFrame(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	run := checkAndJob(t)
	run.cur.status, run.cur.active = JobRunning, &job{id: "1"}
	run = typed(t, updated(t, run, tea.WindowSizeMsg{Width: 100, Height: 40}), "down")
	if run.kept() == "" {
		t.Fatal("the frame of a key is not kept")
	}
	run = updated(t, run, ToolOutputMsg{JobID: "1", Generation: run.generation, Line: "a line that just came"})
	if view := ansi.Strip(run.View()); !strings.Contains(view, "a line that just came") {
		t.Errorf("the screen is the one of the last key:\n%s", view)
	}
	last := midRun(t)
	for _, probe := range last.probes {
		last.started[probe.ID] = true
		last.results[probe.ID] = diagnostic.ProbeResult{ID: probe.ID, Status: diagnostic.StatusPass}
	}
	end := last.probes[len(last.probes)-1].ID
	last.results[end] = diagnostic.ProbeResult{ID: end, Status: diagnostic.StatusFail, Detail: "timeout"}
	last.refreshAnalysis()
	why := typed(t, updated(t, last, tea.WindowSizeMsg{Width: 120, Height: 50}), "e")
	if rows := why.checkRows(); !why.explaining || why.selected != rows[len(rows)-1] {
		t.Fatal("the reasons are not open on the last check")
	}
	if got := typed(t, why, "down"); got.explaining || got.selected != why.selected || got.View() == why.View() {
		t.Error("the reasons are closed and still on screen")
	}
}

// TestAKeyThatOnlyClearsAFilterIsNoWayOut: with Back on a key of its own, the
// other action takes the filter away and stays, so no window calls it "back".
func TestAKeyThatOnlyClearsAFilterIsNoWayOut(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	preset := clonePreset(defaultPreset)
	preset[ctxViewer][actBack], preset[ctxViewer][actClearFilter] = []string{"q"}, []string{"ctrl+f x"}
	m := keyboardOwners(t)["output, filtered"].m
	m.keys, m.frame = newKeymap(preset), nil
	for _, w := range []int{19, 20, 24, 40, 80} {
		small := updated(t, m, tea.WindowSizeMsg{Width: w, Height: 1})
		first := typed(t, small, "ctrl+f")
		if view := ansi.Strip(first.View()); strings.Contains(view, "x back") || !strings.Contains(view, "q back") {
			t.Errorf("%d columns, after the first key: %q", w, view)
		}
		if both := typed(t, first, "x"); both.filter != m.filter || both.overlay() == "" {
			t.Errorf("%d columns: the two keys took the filter or the output away unseen", w)
		}
		if out := typed(t, first, "q"); out.overlay() != "" {
			t.Errorf("%d columns: the named key does not leave %s", w, out.overlay())
		}
	}
	// With room for the output the same two keys clear the filter and stay.
	if large := typed(t, updated(t, m, tea.WindowSizeMsg{Width: 80, Height: 24}), "ctrl+f", "x"); large.filter != "" || large.overlay() == "" {
		t.Errorf("filter %q, %q open", large.filter, large.overlay())
	}
}
