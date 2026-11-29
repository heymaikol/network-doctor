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

// finishWatchPass reports a passing result for every row of the running pass.
// The last row goes through probeDoneMsg, which is where a pass completes, and
// the update it returns is the one under test. The other rows are set directly,
// as TestWatchRecordsAndRestarts does, so no probe command is dispatched.
func finishWatchPass(t *testing.T, m model) (model, tea.Cmd) {
	t.Helper()
	last := m.probes[len(m.probes)-1]
	for _, p := range m.probes[:len(m.probes)-1] {
		m.started[p.ID] = true
		m.results[p.ID] = diagnostic.ProbeResult{ID: p.ID, Status: diagnostic.StatusPass}
	}
	m.started[last.ID] = true
	res := diagnostic.ProbeResult{ID: last.ID, Status: diagnostic.StatusPass}
	u, cmd := m.Update(probeDoneMsg{id: last.ID, gen: m.generation, res: res})
	return asModel(t, u), cmd
}

// watchTicksIn runs cmd and returns the Watch ticks it emits. A single command
// comes back bare, and several come back in a tea.BatchMsg. Other messages are
// not ticks and are not counted. Each tick is awaited by its own message, not by
// a sleep.
func watchTicksIn(t *testing.T, cmd tea.Cmd) []watchMsg {
	t.Helper()
	if cmd == nil {
		return nil
	}
	msg := runCmd(cmd)
	if msg == nil {
		t.Fatal("a command from the completed pass did not finish")
	}
	switch msg := msg.(type) {
	case watchMsg:
		return []watchMsg{msg}
	case tea.BatchMsg:
		var ticks []watchMsg
		for _, c := range msg {
			ticks = append(ticks, watchTicksIn(t, c)...)
		}
		return ticks
	}
	return nil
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
			// The same literal is live at the current generation. Without this
			// control, the inert result above could come from a message the
			// handler ignores for any reason.
			u, cmd = got.Update(watchMsg{gen: got.generation})
			live := asModel(t, u)
			if cmd == nil || live.generation != got.generation+1 {
				t.Fatalf("a current-generation tick did not start a pass: generation %d -> %d, cmd %v",
					got.generation, live.generation, cmd != nil)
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

// A tick that lands while a job runs is held, not dropped. It re-arms at the
// same generation and starts the pass once the job has ended. Restarting during
// the job would replace results the user may be reading next to the job.
func TestWatchTickHeldWhileAJobRunsStartsAfterIt(t *testing.T) {
	m := watchTickModel(t)
	m.cur = jobState{name: "ping the host", status: JobRunning, active: &job{}}
	gen := m.generation

	u, cmd := m.Update(watchMsg{gen: gen})
	held := asModel(t, u)
	if held.generation != gen || !held.allDone() {
		t.Fatalf("a tick while a job runs restarted the pass: generation %d -> %d",
			gen, held.generation)
	}
	if cmd == nil {
		t.Fatal("the held tick was dropped, not re-armed")
	}
	tick, ok := runCmd(cmd).(watchMsg)
	if !ok || tick.gen != gen {
		t.Fatalf("re-armed tick = %#v, want a watchMsg at generation %d", tick, gen)
	}

	held.cur = jobState{}
	u, _ = held.Update(tick)
	if got := asModel(t, u); got.generation != gen+1 {
		t.Fatalf("held tick after the job ended: generation %d, want %d", got.generation, gen+1)
	}
}

// Each completed pass arms exactly one tick, and that tick is what starts the
// next pass. Repeating the cycle must not accumulate ticks or skip a generation.
func TestEachCompletedPassArmsOneTick(t *testing.T) {
	m := watchTickModel(t)
	startGen := m.generation
	next := watchMsg{gen: m.generation}
	for cycle := 1; cycle <= 5; cycle++ {
		u, _ := m.Update(next)
		m = asModel(t, u)
		if m.generation != startGen+cycle {
			t.Fatalf("cycle %d: generation %d, want %d", cycle, m.generation, startGen+cycle)
		}
		var cmd tea.Cmd
		m, cmd = finishWatchPass(t, m)
		ticks := watchTicksIn(t, cmd)
		if len(ticks) != 1 {
			t.Fatalf("cycle %d: the completed pass armed %d ticks, want 1", cycle, len(ticks))
		}
		if ticks[0].gen != m.generation {
			t.Fatalf("cycle %d: tick gen %d, want the pass generation %d", cycle, ticks[0].gen, m.generation)
		}
		next = ticks[0]
	}
}
