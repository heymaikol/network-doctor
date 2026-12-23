package ui

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestPrivate816InvisibleOwnershipEdgesV2(t *testing.T) {
	key := func(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }
	enter, esc := tea.KeyMsg{Type: tea.KeyEnter}, tea.KeyMsg{Type: tea.KeyEsc}
	wide := tea.WindowSizeMsg{Width: 96, Height: 32}
	fresh := func(km Keymap) model {
		m := model{
			begun: true, keys: km,
			target: mustTarget(t, "fixture.invalid:443"),
			graph: func(*diagnostic.Target) []diagnostic.Probe {
				panic("ownership fixture must not restart or construct probes")
			},
		}
		m.setTheme(resolveTheme("monochrome"))
		return m
	}
	step := func(t *testing.T, m model, msg tea.Msg, localCmdPermitted bool) model {
		t.Helper()
		raw, cmd := m.Update(msg)
		if cmd != nil && !localCmdPermitted {
			t.Fatalf("%T returned an unexpected command; not executed", msg)
		}
		next := asModel(t, raw)
		if next.target != m.target || next.generation != m.generation ||
			!slices.Equal(next.history, m.history) || next.histPath != "" || next.themePath != "" ||
			next.pending != nil || next.cur.active != nil || len(next.otherJobs) != 0 ||
			next.viewing || next.detailsViewing || next.helping || next.verifying ||
			next.theming || next.retestView != nil || next.incidentViewing || next.watch ||
			next.confirmTool != nil || len(next.tools) != 0 {
			t.Fatal("fixture escaped its inert caller/effect boundary")
		}
		return next
	}
	assertBinding := func(t *testing.T, m model, token string, want keyAction) {
		t.Helper()
		if got, ok := m.lookupKey(ctxList, []string{token}); !ok || got != want ||
			m.keys.isPrefix(ctxList, []string{token}) {
			t.Fatalf("fixture lacks unambiguous %q action %v", token, want)
		}
	}
	plain := func(m model) string { return strings.Join(strings.Fields(ansi.Strip(m.View())), " ") }
	visibleLine := func(m model, want string) bool {
		for i, raw := range strings.Split(ansi.Strip(m.View()), "\n") {
			if m.height > 0 && i >= m.height {
				break
			}
			if (m.width <= 0 || ansi.StringWidth(raw) <= m.width) && strings.TrimSpace(raw) == want {
				return true
			}
		}
		return false
	}
	promptControls := func(m model) (run, back bool) {
		rows := strings.Split(ansi.Strip(m.View()), "\n")
		// Match a visible Address field, then only complete footer chips on
		// later rows. Ignore frame chrome and text in the caller/field.
		field := false
		for i, raw := range rows {
			if m.height > 0 && i >= m.height {
				break
			}
			line := strings.TrimSpace(raw)
			if m.width > 0 && ansi.StringWidth(raw) > m.width {
				continue
			}
			bordered := strings.HasPrefix(line, "│") && strings.HasSuffix(line, "│")
			if bordered {
				line = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "│"), "│"))
			}
			if strings.HasPrefix(line, "Address:") {
				field = true
				continue
			}
			if !field || bordered {
				continue
			}
			for _, part := range strings.Split(line, " · ") {
				switch strings.Join(strings.Fields(part), " ") {
				case "enter run":
					run = true
				case "esc back":
					back = true
				}
			}
		}
		return
	}
	t.Run("first-size-does-not-arm-address", func(t *testing.T) {
		for _, w := range []int{0, 100} {
			t.Run(fmt.Sprintf("%dx0", w), func(t *testing.T) {
				m := fresh(Keymap{})
				m.width = w // 100×0 is the actual startup sentinel, without New or Init.
				assertBinding(t, m, "r", actRestart)
				got := step(t, m, key('r'), true) // stock blink or local notice, never run
				if got.entering || got.overlay() != "" || len(got.pendingKeys) != 0 ||
					!reflect.DeepEqual(got.input, m.input) || got.histIdx != m.histIdx || got.histDraft != m.histDraft {
					t.Error("unnegotiated terminal size changed target input ownership or draft")
				}
				deadline := got.noticeDeadline
				if got.notice != "" {
					if !visibleLine(got, ansi.Strip(got.noticeView())) || deadline.IsZero() {
						t.Error("unknown-size refusal was not actually visible and bounded")
					}
					got = step(t, got, noticeDoneMsg{deadline: deadline}, false)
				}
				if got.notice != "" || got.View() != m.View() {
					t.Error("unknown-size input did not leave exact neutral caller after local refusal expiry")
				}
				grown := step(t, got, wide, false)
				expected := step(t, m, wide, false)
				if grown.entering || !reflect.DeepEqual(grown.input, expected.input) || grown.View() != expected.View() {
					t.Error("opening at unknown size changed the neutral caller after resize")
				}
				control := step(t, expected, key('r'), true)
				run, back := promptControls(control)
				if !control.entering || !run || !back {
					t.Fatal("known-size target opener/controls did not work")
				}
				if back := step(t, control, esc, false); back.entering || back.View() != expected.View() {
					t.Fatal("wide target Esc did not restore the exact neutral caller")
				}
			})
		}
	})
	t.Run("armed-notice-cannot-cover-an-active-run-control", func(t *testing.T) {
		m := fresh(Keymap{})
		assertBinding(t, m, "r", actRestart)
		short := tea.WindowSizeMsg{Width: 40, Height: 8}
		m = step(t, m, short, false)
		opened := step(t, m, key('r'), true)
		if run, back := promptControls(opened); !opened.entering || !run || !back {
			t.Fatal("short prompt control fixture unavailable")
		}
		opened.input.SetValue("fixture.invalid:99999")
		opened.input.CursorEnd()
		opened.notice, opened.noticeDeadline = ctrlCNotice, time.Now().Add(time.Hour)
		if parsed, err := parseRunArgs(opened.input.Value()); parsed != nil || err == nil {
			t.Fatal("refuse unsafe Enter: fixture no longer parses as invalid")
		}
		runVisible, backVisible := promptControls(opened)
		if !visibleLine(opened, ansi.Strip(opened.noticeView())) {
			t.Fatal("armed-notice fixture is not visibly armed")
		}
		got := step(t, opened, enter, false) // proven invalid; cannot restart, save or probe
		if !got.entering || got.input.Value() != opened.input.Value() ||
			got.input.Position() != opened.input.Position() {
			t.Fatal("invalid-only Enter changed prompt ownership or draft")
		}
		if !runVisible && got.inputErr != opened.inputErr {
			t.Error("Enter validated while the actual Run control was hidden")
		}
		if runVisible && (!backVisible || got.inputErr == "") {
			t.Error("visible Run was offered without usable Back and validation")
		}
		got = step(t, got, noticeDoneMsg{deadline: opened.noticeDeadline}, false)
		if run, back := promptControls(got); got.notice != "" || !got.entering || !run || !back {
			t.Fatal("exact local notice expiry did not restore usable prompt ownership")
		}
		if back := step(t, got, esc, false); back.entering || back.View() != m.View() {
			t.Fatal("Esc after expiry did not restore the exact short caller")
		}
	})
	t.Run("suspended-actions-cannot-retain-an-invisible-prefix", func(t *testing.T) {
		preset := clonePreset(defaultPreset)
		preset[ctxList][actDown] = []string{"x x"}
		m := fresh(newKeymap(preset))
		// The actual Actions opener is space; use the binding that dispatch sees.
		assertBinding(t, m, " ", actActions)
		if _, ok := m.lookupKey(ctxList, []string{"x"}); ok {
			t.Fatal("fixture must not bind standalone x")
		}
		if got, ok := m.lookupKey(ctxList, []string{"x", "x"}); !ok || got != actDown ||
			!m.keys.isPrefix(ctxList, []string{"x"}) {
			t.Fatal("fixture custom chord was not admitted")
		}
		from := step(t, m, tea.WindowSizeMsg{Width: 40, Height: 8}, false)
		menu := step(t, from, key(' '), false)
		if !menu.actionsOpen || !menu.actionsCompact() || !strings.Contains(plain(menu), "Actions") ||
			!strings.Contains(plain(menu), "esc close") {
			t.Fatal("short wide-enough Actions control unavailable")
		}
		suspended := step(t, menu, tea.WindowSizeMsg{Width: 40, Height: 2}, false)
		if !suspended.actionsOpen || !suspended.actionsCompact() || suspended.compactActionsCanFit() ||
			!strings.Contains(plain(suspended), "esc close") {
			t.Fatal("fixture lost actual suspended Actions ownership or hard exit")
		}
		got := step(t, suspended, key('x'), false)
		if !got.actionsOpen || len(got.pendingKeys) != 0 ||
			got.actionsSel != suspended.actionsSel || got.actionsSelID != suspended.actionsSelID ||
			got.View() != suspended.View() {
			t.Error("suspended input changed an invisible chord or selection")
		}
		regrow := step(t, got, wide, false)
		control := step(t, suspended, wide, false)
		if regrow.View() != control.View() || !reflect.DeepEqual(regrow.pendingKeys, control.pendingKeys) {
			t.Error("growing revealed a hidden menu/chord state")
		}
		if back := step(t, regrow, esc, false); back.actionsOpen ||
			back.View() != step(t, from, wide, false).View() {
			t.Fatal("Esc did not restore the same-size neutral caller")
		}
	})
}
