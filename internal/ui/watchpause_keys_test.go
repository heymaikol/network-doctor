package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
)

// p is pause in Watch Mode and ping everywhere else. These tests pin who owns
// the key in each mode, that no modal gives it up, and where the menu shows it.

// pauseRow is the index of the Actions menu's pause row, or -1.
func pauseRow(items []actionItem) int {
	for i, item := range items {
		if item.act == actPause {
			return i
		}
	}
	return -1
}

// toolRow is the drill-down row whose hotkey is key.
func toolRow(items []actionItem, key string) (actionItem, bool) {
	for _, item := range items {
		if item.act == actNone && item.hotkey == key {
			return item, true
		}
	}
	return actionItem{}, false
}

// withToolsAvailable lists every drill-down tool in the menu without starting one.
func withToolsAvailable(m model) model {
	for i := range m.tools {
		m.tools[i].Available = true
	}
	return m
}

func TestPauseKeyResolvesOnlyInWatchMode(t *testing.T) {
	if act, _ := watchModel(t).resolveKey(ctxList, "p"); act != actPause {
		t.Errorf("watch mode: p resolves to action %d, want pause", act)
	}
	oneShot := newModel(mustTarget(t, "example.com:443"), false)
	if act, pending := oneShot.resolveKey(ctxList, "p"); act != actNone || pending != nil {
		t.Errorf("one-shot: p resolves to action %d, want none so ping keeps the key", act)
	}
	for _, preset := range KeyPresets() {
		km, err := PresetKeymap(preset)
		if err != nil {
			t.Fatal(err)
		}
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.keys = km
		if act, _ := m.resolveKey(ctxList, "p"); act != actNone {
			t.Errorf("%s one-shot: p resolves to action %d, want none", preset, act)
		}
	}
}

func TestPauseKeyTogglesWatchModeWithoutStartingPing(t *testing.T) {
	m := withToolsAvailable(watchModel(t))
	before := m.cur.name
	m = pressed(t, m, keyPress("p"))
	if !m.paused {
		t.Fatal("p did not pause Watch Mode")
	}
	if m.cur.name != before {
		t.Errorf("p started %q as well as pausing", m.cur.name)
	}
	m = pressed(t, m, keyPress("p"))
	if m.paused {
		t.Error("second p did not resume Watch Mode")
	}
}

// Every modal keeps the key it uses for its own input or its own close, so p
// in one of them neither pauses nor runs anything.
func TestPauseKeyYieldsToEveryModal(t *testing.T) {
	tests := []struct {
		name string
		open func(*model)
	}{
		{"cheatsheet", func(m *model) { m.helping = true }},
		{"restart prompt", func(m *model) { m.entering, m.input = true, textinput.New() }},
		{"theme picker", func(m *model) { m.theming, m.themeWas = true, m.theme }},
		{"output viewer", func(m *model) { m.viewing = true }},
		{"check details", func(m *model) { m.detailsViewing = true }},
		{"incident viewer", func(m *model) { m.incidentViewing = true }},
		{"tool confirmation", func(m *model) {
			tool := Tool{Key: "n", Name: "port scan", Bin: "nmap"}
			m.confirmTool = &tool
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := watchModel(t)
			tt.open(&m)
			m = asModel(t, must(m.Update(keyPress("p"))))
			if m.paused {
				t.Errorf("p paused Watch Mode through the %s", tt.name)
			}
		})
	}
}

func TestPauseMenuRowIsWatchOnly(t *testing.T) {
	items := watchModel(t).actionItems()
	i := pauseRow(items)
	if i < 0 {
		t.Fatal("Watch Mode's Actions menu has no pause row")
	}
	if items[i].name != "Pause watch" || items[i].key != "p" || items[i].group != groupSession {
		t.Errorf("pause row = {%q %q group %d}, want {%q %q group %d}",
			items[i].name, items[i].key, items[i].group, "Pause watch", "p", groupSession)
	}
	oneShot := newModel(mustTarget(t, "example.com:443"), false)
	if pauseRow(oneShot.actionItems()) >= 0 {
		t.Error("one-shot Actions menu offers pause")
	}
}

func TestPauseMenuLabelFollowsThePauseState(t *testing.T) {
	m := watchModel(t)
	m.paused = true
	items := m.actionItems()
	i := pauseRow(items)
	if i < 0 {
		t.Fatal("paused Watch Mode menu has no pause row")
	}
	if items[i].name != "Resume watch" {
		t.Errorf("paused menu row = %q, want %q", items[i].name, "Resume watch")
	}
}

func TestPauseMenuRowRunsThePause(t *testing.T) {
	m := watchModel(t)
	items := m.actionItems()
	m.actionsOpen = true
	m.selectRow(items, pauseRow(items))
	m = asModel(t, must(m.Update(keyPress("enter"))))
	if !m.paused || m.actionsOpen {
		t.Errorf("enter on Pause watch: paused=%v actionsOpen=%v, want paused with the menu closed", m.paused, m.actionsOpen)
	}
}

// Outside Watch Mode the ping row keeps the key it has always shown.
func TestPingRowKeepsItsKeyOutsideWatchMode(t *testing.T) {
	m := withToolsAvailable(newModel(mustTarget(t, "example.com:443"), false))
	row, ok := toolRow(m.actionItems(), "p")
	if !ok || row.key != "p" {
		t.Errorf("one-shot ping row = {key %q found %v}, want key p", row.key, ok)
	}
}

// In Watch Mode p pauses, so the ping row shows no key. Enter still reaches
// the tool through its hotkey, which keeps the row identity separate.
func TestPingRowHasNoKeyInWatchMode(t *testing.T) {
	m := withToolsAvailable(watchModel(t))
	row, ok := toolRow(m.actionItems(), "p")
	if !ok {
		t.Fatal("Watch Mode menu lost the ping row")
	}
	if row.key != "" {
		t.Errorf("watch-mode ping row shows key %q, want none", row.key)
	}
	tool, ok := m.toolForKey(row.hotkey)
	if !ok || tool.Bin != "ping" {
		t.Errorf("ping row's hotkey %q does not find the ping tool", row.hotkey)
	}
	if !strings.Contains(row.name, "Ping") {
		t.Errorf("ping row name = %q", row.name)
	}
}
