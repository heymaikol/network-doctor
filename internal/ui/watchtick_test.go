package ui

import (
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// watchTickModel is a TUI Watch run on the fake network. The tick interval is
// shrunk so a tick a test runs returns at once. The first pass has finished, and
// the tick that pass armed is not run: each test decides which tick lands and
// when.
func watchTickModel(t *testing.T) model {
	t.Helper()
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })

	target := mustTarget(t, "example.com:443")
	link := &tuiLink{}
	m := watchModel(t)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("first pass did not finish")
	}
	return m
}

// A tick queued before the run restarted must not start a pass. Its generation
// is stale, so it is ignored once the new pass has finished. Without the
// generation check this tick would restart a finished pass.
func TestWatchTickQueuedBeforeARestartIsInert(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart func(*testing.T, model) (tea.Model, tea.Cmd)
	}{
		{"retest", func(_ *testing.T, m model) (tea.Model, tea.Cmd) { return m.retest() }},
		{"target switch", func(t *testing.T, m model) (tea.Model, tea.Cmd) {
			return m.restartWithTarget(mustTarget(t, "other.test:443"), true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := watchTickModel(t)
			stale := m.generation
			u, cmd := tc.restart(t, m)
			m = settleWatch(t, asModel(t, u), cmd)
			if !m.allDone() || m.generation != stale+1 {
				t.Fatalf("restart did not finish a fresh pass: generation %d, want %d, done %v",
					m.generation, stale+1, m.allDone())
			}
			u, cmd = m.Update(watchMsg{gen: stale})
			got := asModel(t, u)
			if cmd != nil || got.generation != m.generation || !got.allDone() {
				t.Fatalf("a tick from before the restart started a pass: generation %d -> %d, cmd %v",
					m.generation, got.generation, cmd != nil)
			}
		})
	}
}

// A tick that lands while the pass is still running must not start a second
// pass. The pass keeps its results and its in-flight rows.
func TestWatchTickDuringAPassIsDropped(t *testing.T) {
	m := watchTickModel(t)
	u, _ := m.Update(watchMsg{gen: m.generation})
	m = asModel(t, u)
	u, _ = m.Update(scheduleMsg{gen: m.generation})
	m = asModel(t, u)
	t.Cleanup(m.clearCancel)
	if m.allDone() || len(m.started) == 0 {
		t.Fatal("setup: no pass is in flight")
	}

	gen := m.generation
	u, cmd := m.Update(watchMsg{gen: gen})
	got := asModel(t, u)
	if cmd != nil || got.generation != gen || got.allDone() || len(got.started) == 0 {
		t.Fatalf("a tick during a pass changed it: generation %d -> %d, cmd %v, started %d",
			gen, got.generation, cmd != nil, len(got.started))
	}
}
