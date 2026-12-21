package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestCompactActionsModalAndNoFit(t *testing.T) {
	for _, preset := range []string{"default", "vim"} {
		t.Run(preset, func(t *testing.T) {
			m := resolverExplanationModel(t)
			keys, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			m.keys = keys
			n, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 8})
			if cmd != nil {
				t.Fatal("resize emitted effect")
			}
			m = asModel(t, n)
			base := m.View()
			n, cmd = m.Update(keyPress(" "))
			menu := asModel(t, n)
			if cmd != nil || !menu.actionsOpen {
				t.Fatal("Space did not open Actions")
			}
			view := ansi.Strip(menu.View())
			if !strings.Contains(view, "Actions") || !strings.Contains(view, "›") || !strings.Contains(view, "esc close") || strings.Count(view, "\n") >= 8 {
				t.Fatalf("compact menu must visibly own input:\n%s", view)
			}
			n, cmd = menu.Update(tea.KeyMsg{Type: tea.KeyDown})
			moved := asModel(t, n)
			if cmd != nil || moved.actionsSelID == menu.actionsSelID {
				t.Fatal("expected keyboard focus move")
			}
			n, cmd = moved.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || asModel(t, n).View() != base {
				t.Fatal("Escape did not restore exact caller")
			}
			n, _ = moved.Update(tea.WindowSizeMsg{Width: 18, Height: 2})
			tiny := asModel(t, n)
			if strings.Contains(ansi.Strip(tiny.View()), "enter run") {
				t.Fatal("unfit menu advertised action")
			}
			for _, key := range []tea.KeyMsg{{Type: tea.KeyEnter}, keyPress("R"), keyPress("D"), keyPress("d")} {
				n, cmd = tiny.Update(key)
				after := asModel(t, n)
				if cmd != nil || after.actionsSelID != tiny.actionsSelID || !after.actionsOpen || after.detailsViewing || after.entering {
					t.Fatal("an unseen action ran at undersize viewport", key)
				}
			}
			n, cmd = tiny.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || asModel(t, n).actionsOpen {
				t.Fatal("Escape must remain available on unfit menu")
			}
		})
	}
}

func TestCompactActionsChangedDoesNotRunNeighbor(t *testing.T) {
	m := resolverExplanationModel(t)
	m.width, m.height, m.actionsOpen = 80, 8, true
	items := m.actionItems()
	neighbor := -1
	for i, row := range items {
		if row.act == actRestart {
			neighbor = i
			break
		}
	}
	if neighbor < 0 {
		t.Fatal("no stock restart trap")
	}
	m.actionsSel, m.actionsSelID = neighbor, actionID{key: "not-in-current-menu"}
	if !strings.Contains(m.View(), "Action changed.") || strings.Contains(m.View(), "enter run") {
		t.Fatal("stale slot visually advertised new effect")
	}
	n, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := asModel(t, n)
	if cmd != nil || got.entering || !got.actionsOpen || got.actionsSelID != m.actionsSelID {
		t.Fatal("stale Enter triggered adjacent restart")
	}
	n, cmd = got.Update(tea.KeyMsg{Type: tea.KeyUp})
	got = asModel(t, n)
	if cmd != nil || got.actionsSelID == m.actionsSelID || !strings.Contains(got.View(), "enter run") {
		t.Fatal("explicit focus move did not restore safe selection")
	}
}

func TestCompactActionsRetiresAcrossResize(t *testing.T) {
	m := selectMenu(t, menuModel(t), "Retest checks")
	m.width, m.height = 80, 8
	m.started = nil
	n, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	expanded := asModel(t, n)
	if cmd != nil || !expanded.actionsCompactOrigin || !strings.Contains(expanded.View(), "Action changed") {
		t.Fatal("resize revived stale row")
	}
	n, cmd = expanded.Update(tea.KeyMsg{Type: tea.KeyEnter})
	stayed := asModel(t, n)
	if cmd != nil || !stayed.actionsOpen || stayed.networkMap || !stayed.actionsCompactOrigin {
		t.Fatal("Enter crossed to substitute action")
	}
	n, cmd = stayed.Update(tea.KeyMsg{Type: tea.KeyDown})
	repaired := asModel(t, n)
	if cmd != nil || repaired.actionsCompactOrigin || !repaired.actionsOpen {
		t.Fatal("deliberate movement did not re-anchor")
	}
}

func TestCompactActionsQuitNoticeKeepsEscape(t *testing.T) {
	m := menuModel(t)
	m.width, m.height, m.actionsOpen = 30, 5, true
	n, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	got := asModel(t, n)
	v := ansi.Strip(got.View())
	if cmd == nil || !strings.Contains(v, "Ctrl+C") || !strings.Contains(v, "esc close") {
		t.Fatal(v)
	}
	n, cmd = got.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil || asModel(t, n).actionsOpen {
		t.Fatal("quit notice trapped Esc")
	}
}

func TestCompactActionsExpiresAfterExpansion(t *testing.T) {
	m := selectMenu(t, menuModel(t), "Retest checks")
	m.width, m.height = 80, 8
	n, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	expanded := asModel(t, n)
	if cmd != nil || !expanded.actionsCompactOrigin || strings.Contains(expanded.View(), "Action changed") {
		t.Fatal("valid expanded selection did not remain valid")
	}
	expanded.started = nil
	if !strings.Contains(expanded.View(), "Action changed") {
		t.Fatal("stale action after enlargement was not visibly disabled")
	}
	n, cmd = expanded.Update(tea.KeyMsg{Type: tea.KeyEnter})
	held := asModel(t, n)
	if cmd != nil || held.networkMap || !held.actionsOpen {
		t.Fatal("post-expansion Enter reached substitute action")
	}
	n, cmd = held.Update(tea.KeyMsg{Type: tea.KeyDown})
	valid := asModel(t, n)
	if cmd != nil || valid.actionsCompactOrigin || !valid.actionsOpen {
		t.Fatal("fresh selection didn't restore ordinary menu")
	}
}

func TestCompactActionsWatchPassCannotReviveRetest(t *testing.T) {
	clock := newFakeWatchClock()
	m := tuiWatchSetup(t, clock, &tuiLink{})
	m = selectMenu(t, m, "Retest checks")
	m.width, m.height = 80, 8
	if strings.Contains(m.View(), "Action changed") {
		t.Fatal("initial selected Retest missing")
	}
	clock.advance(time.Minute)
	m = startWatchPass(t, m) // exact watchMsg and only stock fake probe callbacks
	if !m.allDone() || !m.actionAvailable(actRetest) || !m.actionsCompactRetired ||
		!strings.Contains(m.View(), "Action changed") {
		t.Fatal("completion revived a compact selection from the previous Watch pass")
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := asModel(t, next)
	if cmd != nil || !got.actionsOpen || got.generation != m.generation {
		t.Fatal("stale Retest started a new pass")
	}
	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyDown})
	got = asModel(t, next)
	if cmd != nil || got.actionsCompactRetired {
		t.Fatal("deliberate new selection not armed")
	}
}

func TestCompactActionsSuccessfulEnterEndsOrigin(t *testing.T) {
	m := selectMenu(t, menuModel(t), "Theme")
	m.width, m.height = 80, 8
	n, cmd := m.Update(tea.WindowSizeMsg{Width: 79, Height: 8})
	compact := asModel(t, n)
	if cmd != nil || !compact.actionsCompactOrigin {
		t.Fatal("physical-size compact origin not armed")
	}
	n, cmd = compact.Update(tea.KeyMsg{Type: tea.KeyEnter})
	theme := asModel(t, n)
	if cmd != nil || theme.actionsOpen || theme.actionsCompactOrigin || theme.actionsCompactRetired || !theme.theming {
		t.Fatal("successful read-only Theme entry leaked compact state")
	}
	n, _ = theme.Update(tea.KeyMsg{Type: tea.KeyEsc})
	wide := asModel(t, n)
	n, _ = wide.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	wide = asModel(t, n)
	n, cmd = wide.Update(keyPress(" "))
	fresh := asModel(t, n)
	if cmd != nil || !fresh.actionsOpen || fresh.actionsCompactOrigin || fresh.actionsCompactRetired {
		t.Fatal("ordinary Actions reopened with stale compact ownership")
	}
}
