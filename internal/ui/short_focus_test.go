package ui

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestNothingOpensUnseen holds that a key never changes what the reader will
// see later without showing anything now. A long answer used to push the
// address prompt, the theme list, a question before a scan, the selected check
// and every message off a short screen, while they went on taking the keys.
func TestNothingOpensUnseen(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	at := func(m model, w, h int) model {
		u, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return asModel(t, u)
	}
	fixtures := map[string]model{"short DNS": shortDNSFixture(t, "example.com:443"), "watch": watchSwitchFixture(t, "Failing")}
	for _, sc := range answerScenarios(t) {
		fixtures[sc.name] = sc.build(t)
	}
	for name, m := range fixtures {
		for _, size := range [][2]int{{40, 8}, {59, 8}, {60, 8}, {39, 8}, {30, 8}, {24, 6}, {40, 12}, {80, 12}, {80, 16}, {80, 24}} {
			t.Run(fmt.Sprintf("%s/%dx%d", name, size[0], size[1]), func(t *testing.T) {
				base := at(m, size[0], size[1])
				headline, _, _ := strings.Cut(ansi.Strip(base.View()), " ") // its sign, some have a shorter one
				for key, want := range map[string]string{"r": "Address:", "T": "› ", "enter": "nothing", "i": "incident"} {
					got := sendKey(t, base, key)
					if got.incidentViewing {
						continue // a view of its own
					}
					if (key == "r" || key == "T") && got.notice != "" {
						t.Errorf("%s was refused: %q", key, got.notice)
					}
					view := ansi.Strip(got.View())
					if !strings.Contains(view, want) || !strings.HasPrefix(view, headline) || strings.Count(view, "\n") >= size[1] {
						t.Errorf("%s does not show %q under the headline in the window:\n%s", key, want, view)
					}
					if (key == "r" || key == "T") && !strings.Contains(view, "esc") {
						t.Errorf("%s shows no way out:\n%s", key, view)
					}
				}
				for _, key := range []string{"up", "down", "a", "T", "r"} {
					got := sendKey(t, base, key)
					if got.View() == base.View() && at(got, 80, 40).View() != at(base, 80, 40).View() {
						t.Errorf("%s acted unseen:\n%s", key, ansi.Strip(got.View()))
					}
				}
			})
		}
	}
}

// TestAScanAsksWhereItCanBeSeen holds that the question before an active scan,
// with the command it is about, is on the screen that takes the answer.
func TestAScanAsksWhereItCanBeSeen(t *testing.T) {
	m := menuModel(t)
	for i := range m.tools {
		if !m.tools[i].Confirm {
			continue
		}
		m.tools[i].Available = false // so that a yes starts nothing
		m.confirmTool = &m.tools[i]
		_, _, command := m.confirmTool.Build(m.target, m.selectedIP())
		for _, width := range []int{20, 24, 40, 80} {
			for height := 1; height <= 16; height++ {
				m.width, m.height = width, height
				view := strings.Join(strings.Fields(strings.ReplaceAll(ansi.Strip(m.View()), "│", "")), "")
				asked := strings.Contains(view, "Run"+strings.ReplaceAll(m.confirmTool.Name, " ", "")+"?") && strings.Contains(view, strings.ReplaceAll(command, " ", ""))
				if answered := sendKey(t, m, "y").confirmTool == nil; answered != asked {
					t.Errorf("%dx%d: a yes counts: %v, the whole question is shown: %v\n%s", width, height, answered, asked, ansi.Strip(m.View()))
				}
			}
		}
		for _, size := range [][2]int{{80, 24}, {80, 8}, {60, 8}, {40, 8}} {
			m.width, m.height = size[0], size[1]
			view := strings.Join(strings.Fields(ansi.Strip(m.View())), "")
			for _, want := range []string{"Run" + strings.ReplaceAll(m.confirmTool.Name, " ", "") + "?", strings.ReplaceAll(command, " ", ""), "yrun", "esccancel"} {
				if !strings.Contains(strings.ReplaceAll(view, "│", ""), want) {
					t.Errorf("%dx%d: the question lacks %q:\n%s", size[0], size[1], want, ansi.Strip(m.View()))
				}
			}
		}
		return
	}
	t.Fatal("no tool asks first")
}

// keyboardOwners is every state in which something takes the keyboard, with the
// keys that move something in it and a word of its way out.
func keyboardOwners(t *testing.T) map[string]keyboardOwner {
	t.Helper()
	list := []string{"up", "down", "home", "end", "tab", "esc", "v", "a", "e", "D", "i", " ", "T", "?", "r", "enter"}
	view := []string{"up", "down", "home", "end", "pgup", "pgdown", "tab", "esc", "q", "/", "left", "right"}
	mapped := []string{"up", "down", "home", "end", "v", "esc", " ", "?", "T", "r"}
	owners := map[string]keyboardOwner{}
	add := func(name string, m model, keys []string, out string) {
		m.width, m.height = 100, 40
		owners[name] = keyboardOwner{m, keys, out}
	}
	for _, sc := range answerScenarios(t) {
		add("result: "+sc.name, sc.build(t), list, "")
	}
	bad, menu := answerScenarios(t)[1].build(t), menuModel(t)
	bad.width, bad.height, menu.width, menu.height = 100, 40, 100, 40
	add("result: short DNS", shortDNSFixture(t, "example.com:443"), list, "")
	add("result: watch", watchSwitchFixture(t, "Failing"), list, "")
	add("result: no checks", noChecksModel(t), list, "")
	add("result: running", midRun(t), list, "")
	vim := bad
	vim.keys = newKeymap(vimPreset)
	add("result: vim", vim, []string{"g", "j", "k", "G", "e", "a"}, "")
	add("result: vim, half a chord", typed(t, vim, "g"), []string{"g", "j", "esc", "r"}, "")
	pairs := clonePreset(defaultPreset)
	pairs[ctxList][actDown], pairs[ctxViewer][actDown] = []string{"x x"}, []string{"x x"}
	two := bad
	two.keys = newKeymap(pairs)
	add("actions: a key of two", typed(t, two, " "), []string{"x", "up", "esc"}, "esc")
	add("details: a key of two", typed(t, two, "D"), []string{"x", "up", "esc"}, "back")
	add("details: vim, half a chord", typed(t, vim, "D", "g"), []string{"g", "j", "G", "esc"}, "back")
	job := checkAndJob(t)
	for i := range 60 {
		job.cur.lines = append(job.cur.lines, fmt.Sprintf("64 bytes from example.com: icmp_seq=%d time=11 ms", i+2))
	}
	job.width, job.height = 100, 40
	add("result: with output", job, list, "")
	add("output", typed(t, job, "enter"), view, "back")
	add("output, typing a filter", typed(t, job, "enter", "/", "6"), []string{"x", "backspace", "esc"}, "esc")
	add("output, filtered", typed(t, job, "enter", "/", "6", "enter"), view, "back")
	add("address", typed(t, bad, "r"), []string{"x", "backspace", "left", "esc", "up"}, "esc")
	add("address with an error", typed(t, bad, "r", ":", ":", "/", " ", "enter"), []string{"x", "esc"}, "esc")
	add("themes", typed(t, bad, "T"), []string{"up", "down", "esc"}, "esc")
	for i := range menu.tools {
		if menu.tools[i].Confirm {
			m := menu
			m.confirmTool = &menu.tools[i]
			add("question", m, []string{"n", "esc"}, "esc")
			break
		}
	}
	add("SSH form", typed(t, sshModel(t), "S"), []string{"up", "down", "tab", "left", "right", "x", "esc"}, "esc")
	seen := newModel(mustTarget(t, "example.com:443"), false)
	seen.watch, seen.width, seen.height = true, 100, 40
	for i, down := range []bool{false, true, false, true, false} {
		recordWatchPass(&seen, time.Date(2026, 12, 22, 9, 0, 5*i, 0, time.UTC), down, "wlan0")
	}
	add("result: watch with incidents", seen, list, "")
	add("incidents", typed(t, seen, "i"), view, "back")
	link := &tuiLink{} // synthetic checks: a retest runs them
	before := completePlainRun(t, link)
	link.down.Store(true)
	add("comparison", openRetestAt(t, retestOf(t, before), 100, 40), view, "back")
	add("map", mapModel(t), mapped, "")
	add("map with a device", openedDevice(t, mapModel(t)), mapped, "")
	add("actions", typed(t, menu, " "), []string{"up", "down", "home", "end", "esc", " "}, "esc")
	add("help", typed(t, bad, "?"), []string{"up", "down", "pgdown", "end", "esc"}, "close")
	add("details", typed(t, bad, "D"), view, "back")
	return owners
}

type keyboardOwner struct {
	m    model
	keys []string
	out  string
}

func typed(t *testing.T, m model, keys ...string) model {
	t.Helper()
	named := map[string]tea.KeyType{"left": tea.KeyLeft, "right": tea.KeyRight, "backspace": tea.KeyBackspace, "tab": tea.KeyTab}
	for _, key := range keys {
		msg := keyPress(key)
		if typ, ok := named[key]; ok {
			msg = tea.KeyMsg{Type: typ}
		}
		u, _ := m.Update(msg)
		m = asModel(t, u)
	}
	return m
}

// TestNoKeyActsUnseen holds one rule for every view, menu and dialog, at any
// size of the window: what has the keyboard fits the window and shows its way
// out, a message that answers a key is on the screen, and a key that changes
// what a larger window shows changes this one too.
func TestNoKeyActsUnseen(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	at := func(m model, w, h int) model {
		u, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return asModel(t, u)
	}
	for name, owner := range keyboardOwners(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, w := range []int{10, 19, 20, 24, 30, 39, 40, 59, 60, 80, 120} {
				for _, h := range []int{1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 40} {
					m := at(owner.m, w, h)
					frame := m.View()
					plain := ansi.Strip(frame)
					if strings.Count(strings.TrimSuffix(plain, "\n"), "\n") >= h {
						t.Errorf("%dx%d: more lines than the window:\n%s", w, h, plain)
					}
					if w >= 20 && !strings.Contains(plain, owner.out) {
						t.Errorf("%dx%d: no way out on the screen:\n%s", w, h, plain)
					}
					for _, key := range owner.keys {
						got := typed(t, m, key)
						view := got.View()
						fresh := got
						if fresh.frame = nil; !got.spinnerActive() && fresh.View() != view {
							t.Errorf("%dx%d: the frame kept after %q is not the screen:\n%s", w, h, key, ansi.Strip(view))
						}
						if more, again := typed(t, got, key), typed(t, fresh, key); !got.spinnerActive() && (more.notice != again.notice || more.selected != again.selected || more.View() != again.View()) {
							t.Errorf("%dx%d: a second %q does something else after a kept frame", w, h, key)
						}
						if got.notice != "" {
							if first, _, _ := strings.Cut(got.notice, " "); !strings.Contains(ansi.Strip(view), first) {
								t.Errorf("%dx%d: %q answers %q unseen:\n%s", w, h, key, got.notice, ansi.Strip(view))
							}
							refused := strings.Contains(got.notice, "too small")
							if refused && w >= 20 && !strings.Contains(ansi.Strip(view), got.notice) {
								t.Errorf("%dx%d: %q is refused in half a sentence, %q:\n%s", w, h, key, got.notice, ansi.Strip(view))
							}
							got.notice = ""
							if got.overlay() != "" && w >= 20 && !strings.Contains(ansi.Strip(view), owner.out) {
								t.Errorf("%dx%d: %q answers %q in place of the way out:\n%s", w, h, key, got.notice, ansi.Strip(view))
							}
							asked := m
							asked.pendingKeys = nil // a started chord ends with any other key
							if view = got.View(); refused && view != asked.View() {
								t.Errorf("%dx%d: %q was refused and changed something", w, h, key)
							}
						}
						if view == frame && at(got, 120, 60).View() != at(m, 120, 60).View() {
							t.Errorf("%dx%d: %q acts unseen:\n%s", w, h, key, plain)
						}
					}
				}
			}
		})
	}
}

// TestATooSmallWindowSaysNo holds the other half: where a view does not fit, the
// key that opens it says so and changes nothing, and with room again it opens.
func TestATooSmallWindowSaysNo(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	owners := keyboardOwners(t)
	watch, job := owners["result: watch with incidents"].m, owners["result: with output"].m
	for _, name := range []string{"actions: a key of two", "details: a key of two"} {
		u, _ := owners[name].m.Update(tea.WindowSizeMsg{Width: 40, Height: 2})
		if got := typed(t, asModel(t, u), "x"); len(got.pendingKeys) > 0 {
			t.Errorf("%s: a window too small for it keeps the first key %q", name, got.pendingKeys)
		}
	}
	for _, open := range []struct {
		key string
		m   model
	}{{"r", job}, {"T", job}, {"?", job}, {"D", job}, {" ", job}, {"enter", job}, {"i", watch}, {"S", typed(t, owners["SSH form"].m, "esc")}} {
		for _, size := range [][2]int{{40, 1}, {40, 2}, {40, 4}, {19, 12}, {120, 4}, {100, 0}, {0, 0}} {
			if open.key == "?" && size[0] >= viewMinCols && size[1] >= 2 {
				continue // TestHelpInATinyWindow
			}
			no := "window too"
			if size[1] == 0 {
				no = "window size unknown"
			}
			u, _ := open.m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
			base := asModel(t, u)
			got := typed(t, base, open.key)
			if got.overlay() != "" || got.actionsOpen || !strings.Contains(ansi.Strip(got.View()), no) {
				t.Errorf("%q at %dx%d is not a clear no:\n%s", open.key, size[0], size[1], ansi.Strip(got.View()))
			}
			if got.notice = ""; got.View() != base.View() {
				t.Errorf("%q at %dx%d changed something:\n%s", open.key, size[0], size[1], ansi.Strip(got.View()))
			}
			u, _ = got.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
			if large := typed(t, asModel(t, u), open.key); large.overlay() == "" && !large.actionsOpen {
				t.Errorf("%q does not open with room again", open.key)
			}
		}
	}
}

// A one-row window told that ctrl+c quits names both keys in that row.
func TestAnArmedQuitKeepsToOneRow(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	themes := typed(t, keyboardOwners(t)["result: with output"].m, "T")
	for _, width := range []int{20, 40} {
		u, _ := themes.Update(tea.WindowSizeMsg{Width: width, Height: 1})
		u, _ = asModel(t, u).Update(tea.KeyMsg{Type: tea.KeyCtrlC})
		view := ansi.Strip(asModel(t, u).View())
		if strings.Contains(view, "\n") || !strings.HasPrefix(view, "esc") || !strings.Contains(view, "ctrl+c quit") {
			t.Errorf("%d columns: %q", width, view)
		}
	}
}

// TestWhatAKeyDidIsSaid holds the cases in which a small window stays the same
// although the key did something, or was refused.
func TestWhatAKeyDidIsSaid(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	small := func() model {
		m := answerScenarios(t)[1].build(t)
		m.width, m.height = 40, 8
		return m
	}
	t.Run("a choice from the menu is refused like its key", func(t *testing.T) {
		// A warning keeps its answer when the checks open, so there is nothing to
		// see here. "Explain why" opens the reasons instead.
		m := answerScenarios(t)[3].build(t)
		m.width, m.height = 40, 8
		got := sendKey(t, selectMenu(t, m, "Expand checks"), "enter")
		if got.actionsOpen || !strings.Contains(got.notice, "too small") {
			t.Errorf("menu open %v, notice %q", got.actionsOpen, got.notice)
		}
		if got.notice = ""; got.View() != m.View() || got.expanded != m.expanded {
			t.Error("the choice changed something unseen")
		}
	})
	t.Run("a tool says that it runs", func(t *testing.T) {
		run := func(m model) (view string) {
			m.tools = []Tool{{Key: "z", Name: "slow tool", Bin: os.Args[0], Available: true,
				Build: func(*diagnostic.Target, net.IP) ([]string, []string, string) {
					return []string{"-test.run=TestHelperProcess"},
						append(os.Environ(), "GO_HELPER=1", "GO_HELPER_MODE=lines", "GO_HELPER_N=1"), "slow"
				}}}
			got := sendKey(t, m, "z")
			if got.cur.active == nil {
				t.Fatal("the tool did not start")
			}
			view = ansi.Strip(got.View())
			got.cur.active.cancel()
			_, _ = drain(t, got.cur.active.ch)
			return view
		}
		for _, sc := range answerScenarios(t) {
			for _, size := range [][2]int{{20, 6}, {24, 12}, {30, 14}, {40, 8}, {40, 13}, {40, 20}, {60, 8}, {60, 16}, {80, 12}, {80, 24}, {120, 40}} {
				m := sc.build(t)
				m.width, m.height = size[0], size[1]
				if view := run(m); !strings.Contains(view, "running slow tool") && !strings.Contains(view, "$ slow") {
					t.Errorf("%s at %dx%d: nothing says that it runs:\n%s", sc.name, size[0], size[1], view)
				}
			}
		}
	})
	t.Run("an old message is no answer to the next key", func(t *testing.T) {
		quiet := func(m model, w, h int) string {
			m.notice, m.width, m.height = "", w, h
			return m.View()
		}
		for _, h := range []int{1, 2, 4, 8, 12, 24} {
			for _, key := range []string{"a", "j", "k", "e", "G", "a a", "j j", "e e", "a j"} {
				m := small()
				m.height = h
				m.setNotice("nothing to view yet", false)
				for _, press := range strings.Fields(key) {
					got := sendKey(t, m, press)
					answered := !got.noticeDeadline.Equal(m.noticeDeadline)
					if changed := quiet(got, 120, 60) != quiet(m, 120, 60); changed && (answered || got.View() == m.View()) {
						t.Errorf("40x%d: %q of %q changed something unseen, answer %v:\n%s", h, press, key, answered, ansi.Strip(got.View()))
					}
					m = got
				}
			}
		}
	})
	t.Run("a refused key leaves the outputs in order", func(t *testing.T) {
		m := small()
		m.height = 5
		m.cur = jobState{name: "one", status: JobDone}
		m.otherJobs = []jobState{{name: lanDiscoveryName, status: JobDone}, {name: "three", status: JobDone}}
		m.height = 1 // with more rows the folded map shows its line
		got := typed(t, m, "v")
		if !strings.Contains(got.notice, "too small") {
			t.Fatalf("not refused: %q", got.notice)
		}
		if got.cur.name != "one" || got.otherJobs[0].name != lanDiscoveryName || got.otherJobs[1].name != "three" {
			t.Errorf("the order changed: %s, then %v", got.cur.name, got.otherJobs)
		}
	})
	t.Run("the first key of two is shown and waits", func(t *testing.T) {
		m := small()
		m.keys = newKeymap(vimPreset)
		for _, height := range []int{1, 2, 8, 12, 24, 40} {
			m.height = height
			got := sendKey(t, m, "g")
			if len(got.pendingKeys) != 1 || !strings.Contains(ansi.Strip(got.View()), "g…") {
				t.Errorf("%d rows: waiting for %v without a word:\n%s", height, got.pendingKeys, ansi.Strip(got.View()))
			}
		}
	})
	t.Run("an answer takes a quarter of the rows", func(t *testing.T) {
		m := small()
		m.height = 5
		before := strings.Split(ansi.Strip(m.View()), "\n")
		after := strings.Split(ansi.Strip(sendKey(t, m, "enter").View()), "\n")
		if len(after) != 5 || !slices.Equal(after[:4], before[:4]) || !strings.Contains(after[4], "nothing") {
			t.Errorf("the answer is cut for the message:\n%s", strings.Join(after, "\n"))
		}
	})
	t.Run("a message does not replace the way out", func(t *testing.T) {
		for name, owner := range keyboardOwners(t) {
			for _, size := range [][2]int{{24, 5}, {40, 8}, {80, 24}, {120, 40}} {
				if owner.m.overlay() == "" {
					continue
				}
				m := owner.m
				m.width, m.height = size[0], size[1]
				m.setNotice("saved it", true)
				view := ansi.Strip(m.View())
				if !strings.Contains(view, owner.out) || (name == "output" || name == "incidents") && !strings.Contains(view, "saved it") {
					t.Errorf("%s at %v shows not both:\n%s", name, size, view)
				}
			}
		}
	})
	t.Run("the quit message leaves the keys on the screen", func(t *testing.T) {
		for name, owner := range keyboardOwners(t) {
			for _, size := range [][2]int{{30, 5}, {40, 8}, {80, 24}, {120, 40}} {
				if owner.m.overlay() == "" || owner.m.helping {
					continue
				}
				m := owner.m
				m.width, m.height = size[0], size[1]
				m.notice, m.noticeDeadline = ctrlCNotice, time.Now().Add(time.Hour)
				view := ansi.Strip(m.View())
				if !strings.Contains(view, owner.out) || !strings.Contains(strings.Join(strings.Fields(view), " "), ctrlCNotice) ||
					name == "address" && !strings.Contains(view, "enter run") {
					t.Errorf("%s at %v shows not both:\n%s", name, size, view)
				}
			}
		}
	})
	t.Run("the short menu names the keys that move", func(t *testing.T) {
		for want, keys := range map[string][2][]string{"X/Z  enter": {{"X"}, {"Z"}}, "\nenter": {nil, nil}, "\nenter ": {{"alt+shift+up"}, {"alt+shift+down"}}, "↑/↓  enter": {{"up"}, {"down"}}} {
			preset := clonePreset(defaultPreset)
			preset[ctxList][actUp], preset[ctxList][actDown] = keys[0], keys[1]
			m := small()
			m.keys, m.width = newKeymap(preset), 29
			if view := ansi.Strip(sendKey(t, m, " ").View()); !strings.Contains(view, want) {
				t.Errorf("%v: the menu lacks %q:\n%s", keys, want, view)
			}
		}
	})
}

// TestAToolShowsItsOutputByItself: where the output has no room under the result it
// opens in full, says how the tool ended, and one key leads back to the same result.
func TestAToolShowsItsOutputByItself(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	run := func(m model, end JobStatus) model {
		m.tools = []Tool{{Key: "z", Name: "slow tool", Bin: os.Args[0], Available: true,
			Build: func(*diagnostic.Target, net.IP) ([]string, []string, string) {
				return []string{"-test.run=TestHelperProcess"},
					// A race build otherwise waits a second on its way out, at each of some two hundred starts.
					append(os.Environ(), "GO_HELPER=1", "GO_HELPER_MODE=lines", "GO_HELPER_N=2", "GORACE=atexit_sleep_ms=0"), "slow"
			}}}
		m = sendKey(t, m, "z")
		lines, done := drain(t, m.cur.active.ch)
		for _, line := range lines {
			m = asModel(t, must(m.Update(ToolOutputMsg{JobID: done.JobID, Generation: done.Generation, Line: line})))
		}
		done.Status = end
		return asModel(t, must(m.Update(done)))
	}
	for _, sc := range answerScenarios(t) {
		for _, size := range [][2]int{{20, 5}, {28, 6}, {24, 12}, {40, 8}, {60, 10}, {80, 12}, {80, 40}, {120, 40}} {
			m := sc.build(t)
			m.width, m.height = size[0], size[1]
			before := m.View()
			for end, glyph := range map[JobStatus]string{JobDone: "✓", JobFailed: "✗"} {
				got := run(m, end)
				view := ansi.Strip(got.View())
				if last := got.cur.lines[len(got.cur.lines)-1]; !strings.Contains(view, last) {
					t.Errorf("%s at %v: the last line %q is out of sight:\n%s", sc.name, size, last, view)
				}
				if !got.viewing {
					continue
				}
				if first, _, _ := strings.Cut(view, "\n"); size[1] < 9 && !strings.HasPrefix(first, glyph+" $ slow") {
					t.Errorf("%s at %v: %s: the title does not say how it ended: %q", sc.name, size, jobStatusNames[end], first)
				}
				if back := sendKey(t, got, "esc"); back.viewing || back.selected != m.selected || back.View() == "" {
					t.Errorf("%s at %v: esc does not lead back", sc.name, size)
				}
			}
			if m.View() != before {
				t.Errorf("%s at %v: the result changed", sc.name, size)
			}
			for reason, tool := range map[string]Tool{
				"not found": {Key: "z", Name: "slow tool", Bin: "slow"},
				"executable": {Key: "z", Name: "slow tool", Bin: "no-such-tool", Available: true,
					Build: func(*diagnostic.Target, net.IP) ([]string, []string, string) { return nil, nil, "slow" }},
			} {
				got := m
				got.tools = []Tool{tool}
				got = sendKey(t, got, "z")
				view := strings.Join(strings.Fields(ansi.Strip(got.View())), " ")
				if got.cur.status != JobFailed || !strings.Contains(view, reason) {
					t.Errorf("%s at %v: nothing says why the tool did not start (%s):\n%s", sc.name, size, reason, view)
				}
			}
		}
	}
	wide := answerScenarios(t)[1].build(t)
	wide.width, wide.height = 120, 40
	if run(wide, JobDone).viewing {
		t.Error("the output opens although it has room under the result")
	}
}
