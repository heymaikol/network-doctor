package ui

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

func TestPrivateWatchSwitchboardEvidence(t *testing.T) {
	for _, kind := range []string{"Failing", "Warning", "Passed"} {
		t.Run(kind, func(t *testing.T) {
			m := watchSwitchFixture(t, kind)
			if !m.gapFrom.Before(m.gapTo) || !m.gapTo.Equal(m.lastPassAt) {
				t.Fatal("no accepted separated observations")
			}
			for _, p := range []struct {
				width, height int
				wanted        bool
			}{{40, 8, false}, {60, 8, true}, {80, 8, true}, {80, 10, false}} {
				m.width, m.height = p.width, p.height
				out, ok := m.watchObservationSwitchboard()
				if ok != p.wanted {
					t.Fatalf("unexpected activation: %dx%d: %q", p.width, p.height, out)
				}
				if !ok {
					continue
				}
				out = ansi.Strip(out)
				for _, s := range []string{"What Watch knows", "Recorded: " + kind + " at 09:47:00", "No Watch result between 09:41:00 and 09:47:00", "Selected check:", "space actions"} {
					if !strings.Contains(out, s) {
						t.Fatalf("missing %q in %s", s, out)
					}
				}
				if strings.Contains(strings.ToLower(out), "recovered at") || strings.Count(out, "\n") >= p.height {
					t.Fatal("view infers recovery or exceeds height")
				}
				for _, row := range strings.Split(out, "\n") {
					if textWidth(row) > p.width {
						t.Fatal("clipped row", row)
					}
				}
			}
			m.width, m.height = 80, 8
			before := m.View()
			next, c := m.Update(keyPress("D"))
			details := asModel(t, next)
			if c != nil || !details.detailsViewing || !strings.Contains(ansi.Strip(details.detailsHeader()), m.probes[m.selected].Name) {
				t.Fatal("selected detail mismatch")
			}
			next, c = details.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if c != nil || next.View() != before {
				t.Fatal("return changed Watch evidence")
			}
			m.selected = -1
			noEntry, ok := m.watchObservationSwitchboard()
			if !ok || strings.Contains(ansi.Strip(noEntry), "D selected details") {
				t.Fatal("unavailable detail was offered")
			}
			m.gapFrom = m.gapTo
			if _, ok = m.watchObservationSwitchboard(); ok {
				t.Fatal("invalid zero-width interval admitted")
			}
		})
	}
}
func TestPrivateWatchSwitchboardDates(t *testing.T) {
	a := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	b := a.Add(time.Second)
	x := watchSwitchInterval(a, b)
	if !strings.Contains(x, "2026-12-31 23:59:59") || !strings.Contains(x, "2027-01-01 00:00:00") {
		t.Fatal(x)
	}
}

func TestPrivateWatchSwitchboardRequiresNewReliableEvidence(t *testing.T) {
	t.Run("later reused pass", func(t *testing.T) {
		m, clock := watchSwitchCase(t, "Passed")
		m.width, m.height = 80, 8
		if _, ok := m.watchObservationSwitchboard(); !ok {
			t.Fatal("fresh observation fixture did not enter the board")
		}
		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
		if m.pass == nil || m.pass.Fresh() || !anyReused(m) {
			t.Fatal("fixture did not reuse evidence")
		}
		if _, ok := m.watchObservationSwitchboard(); ok {
			t.Fatal("reused checks shown as a fresh recorded pass")
		}
	})
	t.Run("route invalidation", func(t *testing.T) {
		m := watchSwitchFixture(t, "Failing")
		m.width, m.height = 80, 8
		if _, ok := m.watchObservationSwitchboard(); !ok {
			t.Fatal("fresh observation fixture did not enter the board")
		}
		m.watchSession.Invalidate()
		if m.pass == nil || !m.pass.Straddled() {
			t.Fatal("fixture did not invalidate the in-scope pass")
		}
		if _, ok := m.watchObservationSwitchboard(); ok {
			t.Fatal("straddled checks shown as a coherent sample")
		}
	})
	t.Run("new question and open gap", func(t *testing.T) {
		m := watchSwitchFixture(t, "Warning")
		m.width, m.height = 80, 8
		paused := togglePause(t, m)
		n, cmd := paused.toggleWatchPause()
		reopened := asModel(t, n)
		if cmd == nil || reopened.gapFrom.IsZero() || !reopened.gapTo.IsZero() {
			t.Fatal("fixture did not open a new unobserved span")
		}
		if _, ok := reopened.watchObservationSwitchboard(); ok {
			t.Fatal("open gap claimed as closed")
		}
		m.applyTarget(mustTarget(t, "other.invalid:443"), true)
		if _, ok := m.watchObservationSwitchboard(); ok || !m.lastPassAt.IsZero() {
			t.Fatal("prior question leaked into a new question")
		}
	})
}

func watchSwitchFixture(t *testing.T, kind string) model {
	t.Helper()
	m, _ := watchSwitchCase(t, kind)
	return m
}

func watchSwitchCase(t *testing.T, kind string) (model, *fakeWatchClock) {
	t.Helper()
	c := newFakeWatchClock()
	c.now = time.Date(2026, 12, 21, 9, 40, 0, 0, time.UTC)
	link := &tuiLink{}
	m := tuiWatchSetup(t, c, link)
	warn := false
	graph := m.graph
	m.graph = func(target *diagnostic.Target) []diagnostic.Probe {
		rows := graph(target)
		for i := range rows {
			if rows[i].ID == diagnostic.ProbeIface {
				r := rows[i].Run
				rows[i].Run = func(ctx context.Context, deps map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					if warn {
						return diagnostic.ProbeResult{Status: diagnostic.StatusWarn, Dur: time.Millisecond, Detail: "Synthetic interface warning"}
					}
					return r(ctx, deps)
				}
			}
		}
		return rows
	}
	link.down.Store(true)
	c.advance(time.Minute)
	m = startWatchPass(t, m)
	c.advance(time.Minute)
	m = togglePause(t, m)
	c.advance(4 * time.Minute)
	if kind != "Failing" {
		link.down.Store(false)
		warn = kind == "Warning"
	}
	n, resume := m.toggleWatchPause()
	c.advance(time.Minute)
	return resumeWatchPass(t, asModel(t, n), resume), c
}

func TestWatchSwitchboardFirstEverAndLaterPauseAreSeparate(t *testing.T) {
	t.Run("first pause before any confirmed pass", func(t *testing.T) {
		clock := newFakeWatchClock()
		clock.now = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
		m := startupWatchModel(t, clock, &tuiLink{}, false)
		m.width, m.height = 80, 8
		paused := togglePause(t, m)
		if !paused.paused || !paused.lastPassAt.IsZero() {
			t.Fatal("fixture already accepted a Watch result")
		}
		if _, ok := paused.watchObservationSwitchboard(); ok {
			t.Fatal("open first pause implied two results")
		}
		clock.advance(time.Minute)
		n, resume := paused.toggleWatchPause()
		if resume != nil {
			t.Fatal("initial scheduled checks were unexpectedly restarted")
		}
		n, cmd := asModel(t, n).Update(scheduleMsg{gen: m.generation})
		m = settleWatch(t, asModel(t, n), cmd)
		if m.lastPassAt.IsZero() || !m.gapFrom.IsZero() || !m.gapTo.IsZero() {
			t.Fatal("queued initial check became a fictional completed gap")
		}
		if _, ok := m.watchObservationSwitchboard(); ok {
			t.Fatal("gap board appeared without a real closed gap")
		}
	})
	t.Run("second pause does not repeat an earlier gap", func(t *testing.T) {
		m, clock := watchSwitchCase(t, "Passed")
		m.width, m.height = 80, 8
		prior := m.gapFrom
		clock.advance(20 * time.Second)
		paused := togglePause(t, m)
		clock.advance(time.Minute)
		u, resume := paused.toggleWatchPause()
		m = resumeWatchPass(t, asModel(t, u), resume)
		view, ok := m.watchObservationSwitchboard()
		view = ansi.Strip(view)
		if !ok || m.gapFrom.Equal(prior) || !strings.Contains(view, "No Watch result between 09:47:00 and 09:48:20") ||
			strings.Contains(view, "09:41:00") {
			t.Fatal("later gap used prior record", view)
		}
	})
}

func TestWatchSwitchboardDoesNotReopenAnOlderGapOnLaterFreshPass(t *testing.T) {
	m, clock := watchSwitchCase(t, "Passed")
	m.width, m.height = 80, 8
	if _, ok := m.watchObservationSwitchboard(); !ok {
		t.Fatal("gap-closing observation was not shown")
	}
	closed := m.gapTo
	clock.advance(time.Second)
	n, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	pending := asModel(t, n)
	if pending.allDone() {
		t.Fatal("fixture did not enter checking")
	}
	if _, ok := pending.watchObservationSwitchboard(); ok {
		t.Fatal("gap board remained during checking")
	}
	settled := settleWatch(t, pending, cmd)
	if settled.pass == nil || settled.pass.Fresh() || !anyReused(settled) {
		t.Fatal("later cached fixture never reused evidence")
	}
	if _, ok := settled.watchObservationSwitchboard(); ok {
		t.Fatal("cached pass reopened gap")
	}
	clock.advance(time.Second)
	settled.watchSession.Force()
	fresh := startWatchPass(t, settled)
	if fresh.pass == nil || !fresh.pass.Fresh() || !fresh.gapTo.Equal(closed) || !fresh.lastPassAt.After(closed) {
		t.Fatal("later fresh fixture not proven")
	}
	if _, ok := fresh.watchObservationSwitchboard(); ok {
		t.Fatal("later fresh result resurrected prior gap board")
	}
}

func TestWatchSwitchboardDoesNotReopenAtIdenticalObservationTime(t *testing.T) {
	m, _ := watchSwitchCase(t, "Passed")
	m.width, m.height = 80, 8
	if _, ok := m.watchObservationSwitchboard(); !ok {
		t.Fatal("fixture did not show the real first accepted pass")
	}
	original := m.generation
	m.watchSession.Force()
	// Keep the exact same injected clock, including nanoseconds.
	later := startWatchPass(t, m)
	if later.pass == nil || !later.pass.Fresh() || later.generation <= original || !later.lastPassAt.Equal(m.gapTo) {
		t.Fatal("fixture did not produce a distinct fresh generation at the same timestamp")
	}
	if _, ok := later.watchObservationSwitchboard(); ok {
		t.Fatal("timestamp collision reopened an obsolete Gap view")
	}
}

func TestWatchSwitchboardFallsBackRatherThanCuttingVerdict(t *testing.T) {
	clock := newFakeWatchClock()
	host := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + ".example"
	target := mustTarget(t, host+":443")
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, false)
	m.target = target
	m.graph = func(t *diagnostic.Target) []diagnostic.Probe {
		rows := tuiFakeProbes(t, link)
		for i := range rows {
			if rows[i].ID == diagnostic.ProbeTargetTCP {
				rows[i].Run = func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "synthetic connection failure"}
				}
			}
		}
		return rows
	}
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	clock.advance(time.Second)
	m = togglePause(t, m)
	clock.advance(time.Minute)
	next, command := m.toggleWatchPause()
	clock.advance(time.Second)
	m = resumeWatchPass(t, asModel(t, next), command)
	m.width, m.height = 80, 8
	plainTop, _, _ := strings.Cut(m.bannerFor(false), "\n")
	if textWidth(plainTop) <= m.width || !strings.Contains(ansi.Strip(plainTop), "did not answer") {
		t.Fatal("fixture missing the long complete verdict", plainTop)
	}
	if v, ok := m.watchObservationSwitchboard(); ok {
		t.Fatal("incomplete headline should fall back, not be presented as the answer", ansi.Strip(v))
	}
}

func TestWatchSwitchboardShowsAnUnfinishedVimChord(t *testing.T) {
	m := watchSwitchFixture(t, "Warning")
	m.width, m.height = 80, 8
	m.keys, _ = PresetKeymap("vim")
	n, cmd := m.Update(keyPress("g"))
	pending := asModel(t, n)
	if cmd != nil || len(pending.pendingKeys) != 1 || pending.pendingKeys[0] != "g" {
		t.Fatal("fixture did not enter Vim chord")
	}
	screen, ok := pending.watchObservationSwitchboard()
	if !ok || !strings.Contains(ansi.Strip(screen), "g…") {
		t.Fatal("compact Watch does not acknowledge the first chord key", ansi.Strip(screen))
	}
	n, cmd = pending.Update(keyPress("g"))
	done := asModel(t, n)
	if cmd != nil || len(done.pendingKeys) != 0 || strings.Contains(ansi.Strip(done.View()), "g…") {
		t.Fatal("completed chord left stale feedback")
	}
}

// TestOnlyASecondCheckIsOfferedForSelection holds that no footer names keys
// for selecting a check where there is no other row to select, in every keymap
// and at every size, and that the keys, Check details and Esc work as named.
// The short Watch screen must show exactly its row of keys wherever it appears.
// SSID is part of the plan without a row of its own.
func TestOnlyASecondCheckIsOfferedForSelection(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	custom := clonePreset(defaultPreset)
	custom[ctxList][actUp], custom[ctxList][actDown], custom[ctxList][actCheckDetails] = []string{"u"}, []string{"n"}, []string{"z"}
	unbound, down := clonePreset(defaultPreset), clonePreset(defaultPreset)
	unbound[ctxList][actUp], unbound[ctxList][actDown], unbound[ctxList][actCheckDetails] = nil, nil, nil
	down[ctxList][actUp] = nil
	keymaps := map[string]Keymap{"default": newKeymap(defaultPreset), "vim": newKeymap(vimPreset), "custom": newKeymap(custom),
		"unbound": newKeymap(unbound), "only down": newKeymap(down)}
	// The whole row of keys of the short Watch screen, with and without a second check.
	rest := "D selected details p pause space actions"
	compact := map[string][2]string{
		"default":   {rest, "↑/↓ select " + rest},
		"vim":       {rest, "↑/↓ select " + rest},
		"custom":    {"z selected details p pause space actions", "u/n select z selected details p pause space actions"},
		"unbound":   {"p pause space actions", "p pause space actions"},
		"only down": {rest, "↓ select " + rest},
	}
	lanes := map[string]int{}
	plan := func(m model, ids ...diagnostic.ProbeID) model {
		m.probes, m.results, m.selected = nil, maps.Clone(m.results), 0
		for _, id := range ids {
			m.probes = append(m.probes, diagnostic.Probe{ID: id, Name: string(id)})
			m.results[id] = diagnostic.ProbeResult{ID: id, Status: diagnostic.StatusPass, Detail: "synthetic " + string(id)}
		}
		maps.DeleteFunc(m.results, func(id diagnostic.ProbeID, _ diagnostic.ProbeResult) bool { return !slices.Contains(ids, id) })
		return m
	}
	iface, ssid, dns := diagnostic.ProbeIface, diagnostic.ProbeSSID, diagnostic.ProbeDNS
	named := map[string]int{}
	for name, base := range map[string]model{"watch": watchSwitchFixture(t, "Recovered"), "result": wifiModel(t)} {
		for keys, keymap := range keymaps {
			for _, ids := range [][]diagnostic.ProbeID{{iface}, {iface, ssid}, {iface, dns}, {iface, ssid, dns}} {
				two := slices.Contains(ids, dns)
				for _, w := range []int{40, 60, 80, 120} {
					for h := 6; h <= 30; h++ {
						m := plan(base, ids...)
						m.keys, m.width, m.height = keymap, w, h
						at := fmt.Sprintf("%s, %s keys, %v at %dx%d", name, keys, ids, w, h)
						view, label := ansi.Strip(m.View()), keymap.pairLabel(ctxList, actUp, actDown)
						if board, ok := m.watchObservationSwitchboard(); ok {
							lanes[keys]++
							want := compact[keys][0]
							if two {
								want = compact[keys][1]
							}
							_, foot, _ := strings.Cut(ansi.Strip(board), "Selected check: "+string(iface)+"\n")
							if got := strings.Join(strings.Fields(strings.ReplaceAll(foot, "·", " ")), " "); got != want {
								t.Errorf("%s: the row of keys is %q, want %q", at, got, want)
							}
						}
						offered := label != "" && strings.Contains(view, label) || strings.Contains(view, label+" select") || strings.Contains(view, label+" move")
						if offered {
							if named[name+" "+keys]++; !two || label == "" {
								t.Errorf("%s offers a selection of one:\n%s", at, view)
							}
						}
						moved := m
						if key := keymap.keysFor(ctxList, actDown); len(key) > 0 {
							moved = sendKey(t, m, key[0])
							if two && !offered && moved.selected == m.selected && strings.Contains(moved.View(), "too small") {
								moved = m // the window has no room to show the second check, and says so
							} else if (moved.selected != m.selected) != two || two && moved.probes[moved.selected].ID != dns {
								t.Errorf("%s: the key selected row %d", at, moved.selected)
							}
						} else if sendKey(t, m, "down").selected != m.selected {
							t.Errorf("%s: a key that is not set selected a check", at)
						}
						if key := keymap.keysFor(ctxList, actUp); len(key) > 0 {
							if back := sendKey(t, moved, key[0]); back.selected != m.selected {
								t.Errorf("%s: no way back to the first check", at)
							}
						}
						details := keymap.keysFor(ctxList, actCheckDetails)
						if len(details) == 0 {
							if strings.Contains(view, "details") {
								t.Errorf("%s names details without a key:\n%s", at, view)
							}
							continue
						}
						open := sendKey(t, moved, details[0])
						if want := "synthetic " + string(moved.probes[moved.selected].ID); !open.detailsViewing || !strings.Contains(strings.Join(open.detailRows(false, w), " "), want) {
							t.Errorf("%s: the details are not those of the selected check", at)
						}
						if back := sendKey(t, open, "esc"); back.detailsViewing || back.selected != moved.selected || back.View() != moved.View() {
							t.Errorf("%s: Esc does not bring back the same screen", at)
						}
					}
				}
			}
		}
	}
	t.Logf("sizes that name the keys: %v, short Watch screens: %v", named, lanes)
	for _, name := range []string{"watch", "result"} {
		for keys := range keymaps {
			if keys != "unbound" && named[name+" "+keys] == 0 {
				t.Errorf("%s with %s keys never offered the second check", name, keys)
			}
			if lanes[keys] == 0 {
				t.Errorf("the short Watch screen was never there with %s keys", keys)
			}
		}
	}
}
