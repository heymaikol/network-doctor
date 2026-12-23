package ui

import (
	"context"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// These tests run Watch on fake clocks. On Windows the session would otherwise
// read the real unbiased counter, which advances in real time and would show a
// fake minute as a suspend.
func init() {
	diagnostic.SystemUnbiasedClock = nil
}

// fakeWatchClock is the clock TUI Watch tests run on. The session reads it from
// probe goroutines, so it locks. step, when set, advances the clock on each read.
type fakeWatchClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func newFakeWatchClock() *fakeWatchClock {
	return &fakeWatchClock{now: time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeWatchClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.now
	c.now = c.now.Add(c.step)
	return t
}

func (c *fakeWatchClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// tuiLink is the fake network under a TUI Watch test. While down, target TCP
// fails and downstream rows skip; while tlsDown, only TLS fails.
type tuiLink struct {
	down    atomic.Bool
	tlsDown atomic.Bool
	targets atomic.Int32
	runs    atomic.Int64
}

func tuiFakeProbes(target *diagnostic.Target, link *tuiLink) []diagnostic.Probe {
	probes := diagnostic.ProbePlan(target, diagnostic.DefaultPublicDNS, true)
	for i := range probes {
		id := probes[i].ID
		probes[i].Run = func(_ context.Context, _ map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
			link.runs.Add(1)
			if id == diagnostic.ProbeTargetTCP {
				link.targets.Add(1)
				if link.down.Load() {
					return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
				}
			}
			if id == diagnostic.ProbeTLS && link.tlsDown.Load() {
				return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "tls-handshake", Dur: time.Millisecond}
			}
			return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond}
		}
	}
	return probes
}

const settleWait = 500 * time.Millisecond

func runCmd(c tea.Cmd) tea.Msg {
	done := make(chan tea.Msg, 1)
	go func() { done <- c() }()
	select {
	case msg := <-done:
		return msg
	case <-time.After(settleWait):
		return nil
	}
}

// settleWatch runs Update commands and feeds scheduleMsg/probeDoneMsg back
// until no work remains, dropping timers and spinner frames.
func settleWatch(t *testing.T, m model, cmds ...tea.Cmd) model {
	t.Helper()
	queue := append([]tea.Cmd(nil), cmds...)
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 1000 {
			t.Fatal("commands did not settle")
		}
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := runCmd(c).(type) {
		case tea.BatchMsg:
			queue = append(queue, msg...)
		case scheduleMsg, probeDoneMsg:
			u, next := m.Update(msg)
			m = asModel(t, u)
			queue = append(queue, next)
		}
	}
	return m
}

func startWatchPass(t *testing.T, m model) model {
	t.Helper()
	if !m.allDone() {
		t.Fatal("previous pass is still running")
	}
	u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	return settleWatch(t, asModel(t, u), cmd)
}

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

func watchModel(t *testing.T) model {
	t.Helper()
	return NewWithSelection(mustTarget(t, "example.com:443"), nil, false, true, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.height = 200 }).(model) // nothing opens in a window of unknown size
}

func watchModelOn(t *testing.T, clock *fakeWatchClock) model {
	t.Helper()
	return NewWithSelection(mustTarget(t, "example.com:443"), nil, false, true, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now, m.height = clock.Now, 200 }).(model)
}

func tuiWatchSetup(t *testing.T, clock *fakeWatchClock, link *tuiLink) model {
	t.Helper()
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })

	target := mustTarget(t, "example.com:443")
	m := watchModelOn(t, clock)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("first pass did not finish")
	}
	return m
}

func anyReused(m model) bool {
	for _, r := range m.results {
		if _, reused := r.ReusedFrom(); reused {
			return true
		}
	}
	return false
}

func exportedIncident(t *testing.T, m model) ndoc.Snapshot {
	t.Helper()
	items := m.incidents.Incidents()
	if len(items) == 0 {
		t.Fatal("no incident was recorded")
	}
	oldWriteFile, oldUserHomeDir := incidentWriteFile, reportUserHomeDir
	t.Cleanup(func() {
		incidentWriteFile, reportUserHomeDir = oldWriteFile, oldUserHomeDir
	})
	reportUserHomeDir = func() (string, error) { return t.TempDir(), nil }
	var data []byte
	incidentWriteFile = func(_ string, content []byte, _ os.FileMode) error {
		data = append([]byte(nil), content...)
		return nil
	}
	if notice, ok := exportIncident(items[len(items)-1], time.Now()); !ok {
		t.Fatalf("export failed: %s", notice)
	}
	s, err := ndoc.Decode(data)
	if err != nil {
		t.Fatalf("exported incident does not decode: %v", err)
	}
	return s
}

func statusOr(status map[diagnostic.ProbeID]diagnostic.Status, id diagnostic.ProbeID) diagnostic.Status {
	if s, ok := status[id]; ok {
		return s
	}
	return diagnostic.StatusPass
}

func watchRun(t *testing.T, m model, status map[diagnostic.ProbeID]diagnostic.Status) model {
	t.Helper()
	if m.allDone() {
		u, _ := m.Update(watchMsg{gen: m.generation})
		m = asModel(t, u)
	}
	last := m.probes[len(m.probes)-1]
	for _, p := range m.probes {
		m.started[p.ID] = true
		if p.ID == last.ID {
			continue
		}
		m.results[p.ID] = diagnostic.ProbeResult{ID: p.ID, Status: statusOr(status, p.ID), Detail: "detail", Fix: "fix"}
	}
	u, _ := m.Update(probeDoneMsg{id: last.ID, gen: m.generation,
		res: diagnostic.ProbeResult{ID: last.ID, Status: statusOr(status, last.ID), Detail: "detail", Fix: "fix"}})
	return asModel(t, u)
}

func watchRow(t *testing.T, m model, v string, id diagnostic.ProbeID) string {
	t.Helper()
	name := m.probes[probeIndex(t, m, id)].Name
	for _, row := range checksRows(v) {
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(row), "›"))
		if _, rest, ok := strings.Cut(text, " "); ok && (rest == name || strings.HasPrefix(rest, name+"  ")) {
			return row
		}
	}
	return ""
}

var dnsOutage = map[diagnostic.ProbeID]diagnostic.Status{
	diagnostic.ProbeDNS:       diagnostic.StatusFail,
	diagnostic.ProbeTargetTCP: diagnostic.StatusSkip,
	diagnostic.ProbePMTU:      diagnostic.StatusSkip,
	diagnostic.ProbeTLS:       diagnostic.StatusSkip,
	diagnostic.ProbeHTTP:      diagnostic.StatusSkip,
	diagnostic.ProbeHTTPS:     diagnostic.StatusSkip,
}

func outage(extra map[diagnostic.ProbeID]diagnostic.Status) map[diagnostic.ProbeID]diagnostic.Status {
	status := map[diagnostic.ProbeID]diagnostic.Status{
		diagnostic.ProbeInternet: diagnostic.StatusFail,
		diagnostic.ProbeProxy:    diagnostic.StatusNA,
	}
	for id, s := range extra {
		status[id] = s
	}
	return status
}

func TestWatchSessionReuseConfirmationAndIncidents(t *testing.T) {
	t.Run("stable reuse, fault confirmation, incident export, and recovery", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		measured := clock.now
		measuredLabel := measured.UTC().Format(time.RFC3339)

		if got := m.runHistory[diagnostic.ProbeTargetTCP]; !reflect.DeepEqual(got, []diagnostic.Status{diagnostic.StatusPass}) {
			t.Fatalf("first pass target history = %v, want [PASS]", got)
		}

		// Stable pass reuses passing rows and labels reused timestamps in the report.
		beforeRuns := link.runs.Load()
		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
		if ran := link.runs.Load() - beforeRuns; ran >= int64(len(m.probes)) || !anyReused(m) {
			t.Fatalf("stable pass ran %d/%d rows, reused=%v; want partial reuse", ran, len(m.probes), anyReused(m))
		}
		if rep := m.report(); !strings.Contains(rep, "reused: measured "+measuredLabel+" on an earlier pass") {
			t.Errorf("report missing reuse provenance %q", measuredLabel)
		}
		if len(m.incidents.Incidents()) != 0 {
			t.Fatalf("stable passes opened %d incidents", len(m.incidents.Incidents()))
		}

		// Fault on a reused pass is discarded once and confirmed with a fresh pass.
		clock.advance(5 * time.Second)
		link.down.Store(true)
		beforeTargets := link.targets.Load()
		m = startWatchPass(t, m)
		if ran := link.targets.Load() - beforeTargets; ran != 2 {
			t.Errorf("fault confirmation took %d target connects, want 2 (discard + confirm)", ran)
		}
		wantFault := []diagnostic.Status{diagnostic.StatusPass, diagnostic.StatusPass, diagnostic.StatusFail}
		if got := m.runHistory[diagnostic.ProbeTargetTCP]; !reflect.DeepEqual(got, wantFault) {
			t.Errorf("target history = %v, want %v", got, wantFault)
		}
		if anyReused(m) {
			t.Error("confirmed failing pass reused a row")
		}

		// Incident Before is the last fully measured healthy pass, with no synthetic .ran diff.
		open, ok := m.incidents.Active()
		if !ok || open.Before == nil || !open.Before.At.Equal(measured) {
			t.Fatalf("incident Before = %v, want last measured pass %v", open.Before, measured)
		}
		onsetStatus := map[string]string{}
		for _, c := range open.Onset.Snap.Checks {
			onsetStatus[c.ID] = c.Status
		}
		for _, c := range open.OnsetChanges {
			if strings.HasSuffix(c.Path, ".ran") && onsetStatus[c.Check] != ndoc.StatusSkip {
				t.Errorf("onset recorded spurious reuse change %q for %s (%s)", c.Path, c.Check, onsetStatus[c.Check])
			}
		}
		exp := exportedIncident(t, m)
		if exp.Incident == nil || exp.Incident.Before == nil || !exp.Incident.Before.OK || exp.OK {
			t.Fatalf("exported failing incident invalid: ok=%v before=%v", exp.OK, exp.Incident)
		}

		// Failing stretch and recovery both run every scheduled row with no reuse.
		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
		if anyReused(m) {
			t.Error("second failing pass reused a row")
		}
		link.down.Store(false)
		clock.advance(5 * time.Second)
		beforeTargets, beforeRuns = link.targets.Load(), link.runs.Load()
		m = startWatchPass(t, m)
		if ran := link.targets.Load() - beforeTargets; ran != 1 {
			t.Errorf("recovery took %d target connects, want 1", ran)
		}
		if anyReused(m) {
			t.Error("recovery pass reused a row")
		}
		if got := link.runs.Load() - beforeRuns; got != int64(len(m.probes)) {
			t.Errorf("recovery pass ran %d/%d rows, want all", got, len(m.probes))
		}
		exp = exportedIncident(t, m)
		if exp.Incident == nil || exp.Incident.Recovered == nil || !exp.Incident.Recovered.OK {
			t.Error("recovered incident export missing healthy Recovered state")
		}
	})

	t.Run("session opening during failure omits Before and keeps clean repeats", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		link.down.Store(true)
		m := tuiWatchSetup(t, clock, link)
		m = startWatchPass(t, m)

		items := m.incidents.Incidents()
		if len(items) != 1 || items[0].Passes != 2 || items[0].During != nil || len(items[0].Steps) != 0 {
			t.Fatalf("open incident = %+v, want 1 incident with 2 passes, no During, 0 steps", items)
		}
		link.down.Store(false)
		m = startWatchPass(t, m)
		s := exportedIncident(t, m)
		if s.Incident == nil || s.Incident.Before != nil || s.Incident.Recovered == nil || !s.Incident.Recovered.OK {
			t.Fatalf("exported incident = %+v, want nil Before and healthy Recovered", s.Incident)
		}
	})

	t.Run("retest and target switch run every row fresh", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
		if !anyReused(m) {
			t.Fatal("precondition: stable pass reused no row")
		}

		beforeRuns := link.runs.Load()
		u, cmd := m.retest()
		m = settleWatch(t, asModel(t, u), cmd)
		if got := link.runs.Load() - beforeRuns; got != int64(len(m.probes)) || anyReused(m) {
			t.Errorf("retest ran %d/%d rows (reused=%v), want all fresh", got, len(m.probes), anyReused(m))
		}

		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
		m.graph = func(target *diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
		beforeRuns = link.runs.Load()
		u, cmd = m.restartWithTarget(mustTarget(t, "other.test:443"), true)
		m = settleWatch(t, asModel(t, u), cmd)
		if got := link.runs.Load() - beforeRuns; got != int64(len(m.probes)) || anyReused(m) {
			t.Errorf("target switch ran %d/%d rows (reused=%v), want all fresh", got, len(m.probes), anyReused(m))
		}
		m = startWatchPass(t, m)
		link.down.Store(true)
		m = startWatchPass(t, m)
		if s := exportedIncident(t, m); s.Incident == nil || s.Incident.Before == nil || !s.Incident.Before.OK {
			t.Fatal("incident after target switch missing healthy Before")
		}
	})
}

func TestWatchSilentFaultSurfacesAtMaxAge(t *testing.T) {
	const maxAge = 60 * time.Second
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	started := clock.now

	link.tlsDown.Store(true)
	for i := 0; i < 30 && len(m.incidents.Incidents()) == 0; i++ {
		clock.advance(5 * time.Second)
		m = startWatchPass(t, m)
	}
	open, ok := m.incidents.Active()
	if !ok {
		t.Fatal("silent TLS fault never opened an incident")
	}
	if lag := open.Started.Sub(started); lag > maxAge {
		t.Errorf("silent TLS fault surfaced after %v, want <= %v", lag, maxAge)
	}
	if open.Latest().Snap.OK {
		t.Error("incident latest state reads OK")
	}
}

func TestWatchCancelledPassLeavesNoEvidence(t *testing.T) {
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })

	settlePartly := func(t *testing.T, m model, stopAfter int, cmds ...tea.Cmd) (model, []tea.Cmd) {
		t.Helper()
		queue := append([]tea.Cmd(nil), cmds...)
		for reported := 0; len(queue) > 0 && reported < stopAfter; {
			c := queue[0]
			queue = queue[1:]
			if c == nil {
				continue
			}
			switch msg := runCmd(c).(type) {
			case tea.BatchMsg:
				queue = append(queue, msg...)
			case scheduleMsg, probeDoneMsg:
				if _, ok := msg.(probeDoneMsg); ok {
					reported++
				}
				u, next := m.Update(msg)
				m = asModel(t, u)
				queue = append(queue, next)
			}
		}
		return m, queue
	}

	for _, tc := range []struct {
		name  string
		start func(model) (tea.Model, tea.Cmd)
	}{
		{"reused pass", func(m model) (tea.Model, tea.Cmd) { return m.Update(watchMsg{gen: m.generation}) }},
		{"forced retest pass", func(m model) (tea.Model, tea.Cmd) { return m.retest() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeWatchClock()
			link := &tuiLink{}
			var cancelled atomic.Int32
			target := mustTarget(t, "example.com:443")
			m := watchModelOn(t, clock)
			m.graph = func(*diagnostic.Target) []diagnostic.Probe {
				probes := tuiFakeProbes(target, link)
				for i := range probes {
					run := probes[i].Run
					probes[i].Run = func(ctx context.Context, prev map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
						if ctx.Err() != nil {
							cancelled.Add(1)
							return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "canceled", Dur: time.Millisecond}
						}
						return run(ctx, prev)
					}
				}
				return probes
			}
			m.buildPass()
			m = settleWatch(t, m, m.Init())
			clock.advance(5 * time.Second)
			m = startWatchPass(t, m)

			histBefore, incBefore := len(m.runHistory[diagnostic.ProbeTargetTCP]), len(m.incidents.Incidents())
			clock.advance(5 * time.Second)
			u, cmd := tc.start(m)
			m, rest := settlePartly(t, asModel(t, u), 3, cmd)
			if m.allDone() {
				t.Fatal("pass finished before cancel")
			}
			cancelledBefore := cancelled.Load()

			clock.advance(5 * time.Second)
			link.down.Store(true)
			u, cmd = m.retest()
			m = settleWatch(t, asModel(t, u), append(rest, cmd)...)
			if !m.allDone() || cancelled.Load()-cancelledBefore == 0 {
				t.Fatalf("done=%v cancelled=%d", m.allDone(), cancelled.Load()-cancelledBefore)
			}
			history := m.runHistory[diagnostic.ProbeTargetTCP]
			if len(history) != histBefore+1 {
				t.Fatalf("history len = %d, want %d", len(history), histBefore+1)
			}
			if got := history[len(history)-1]; got != diagnostic.StatusFail {
				t.Errorf("replacement pass recorded %v, want failed target", got)
			}
			if got := len(m.incidents.Incidents()); got != incBefore+1 {
				t.Errorf("incidents = %d, want %d", got, incBefore+1)
			}
			if m.results[diagnostic.ProbeTargetTCP].Cause == "canceled" || anyReused(m) {
				t.Errorf("stale or reused result leaked: cause=%q reused=%v", m.results[diagnostic.ProbeTargetTCP].Cause, anyReused(m))
			}
		})
	}
}

func TestWatchTickDiscipline(t *testing.T) {
	t.Run("stale tick before restart is inert while current tick starts pass", func(t *testing.T) {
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
				m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
				stale := m.generation
				u, cmd := tc.restart(t, m)
				m = settleWatch(t, asModel(t, u), cmd)
				u, cmd = m.Update(watchMsg{gen: stale})
				got := asModel(t, u)
				if cmd != nil || got.generation != m.generation || !got.allDone() {
					t.Fatalf("stale tick started pass: gen %d -> %d", m.generation, got.generation)
				}
				u, cmd = got.Update(watchMsg{gen: got.generation})
				if live := asModel(t, u); cmd == nil || live.generation != got.generation+1 {
					t.Fatalf("live tick did not start pass: gen %d -> %d", got.generation, live.generation)
				}
			})
		}
	})

	t.Run("tick during pass is dropped", func(t *testing.T) {
		m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
		u, _ := m.Update(watchMsg{gen: m.generation})
		m = asModel(t, u)
		u, _ = m.Update(scheduleMsg{gen: m.generation})
		m = asModel(t, u)
		t.Cleanup(m.clearCancel)
		gen := m.generation
		u, cmd := m.Update(watchMsg{gen: gen})
		if got := asModel(t, u); cmd != nil || got.generation != gen || got.allDone() {
			t.Fatalf("tick during pass disturbed it: gen %d -> %d", gen, got.generation)
		}
	})

	t.Run("tick held while job runs starts after job ends", func(t *testing.T) {
		m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
		m.cur = jobState{name: "ping the host", status: JobRunning, active: &job{}}
		gen := m.generation
		u, cmd := m.Update(watchMsg{gen: gen})
		held := asModel(t, u)
		if held.generation != gen || cmd == nil {
			t.Fatalf("held tick gen=%d cmd=%v", held.generation, cmd != nil)
		}
		tick, ok := runCmd(cmd).(watchMsg)
		if !ok || tick.gen != gen {
			t.Fatalf("re-armed tick = %#v, want gen %d", tick, gen)
		}
		held.cur = jobState{}
		u, _ = held.Update(tick)
		if got := asModel(t, u); got.generation != gen+1 {
			t.Fatalf("tick after job ended: gen %d, want %d", got.generation, gen+1)
		}
	})

	t.Run("each completed pass arms exactly one tick", func(t *testing.T) {
		m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
		startGen := m.generation
		next := watchMsg{gen: m.generation}
		for cycle := 1; cycle <= 3; cycle++ {
			u, _ := m.Update(next)
			m = asModel(t, u)
			if m.generation != startGen+cycle {
				t.Fatalf("cycle %d: gen %d, want %d", cycle, m.generation, startGen+cycle)
			}
			var cmd tea.Cmd
			m, cmd = finishWatchPass(t, m)
			ticks := watchTicksIn(t, cmd)
			if len(ticks) != 1 || ticks[0].gen != m.generation {
				t.Fatalf("cycle %d: ticks=%+v, want 1 at gen %d", cycle, ticks, m.generation)
			}
			next = ticks[0]
		}
	})
}

func TestWatchIntervalValidationTimerAndHeader(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, 999 * time.Millisecond} {
		if err := ValidateWatchInterval(d); err == nil {
			t.Errorf("ValidateWatchInterval(%v) = nil, want error", d)
		}
	}
	for _, d := range []time.Duration{time.Second, 1500 * time.Millisecond, time.Minute} {
		if err := ValidateWatchInterval(d); err != nil {
			t.Errorf("ValidateWatchInterval(%v) = %v, want nil", d, err)
		}
	}
	for _, d := range []time.Duration{0, -time.Second} {
		var m model
		WithWatchInterval(d)(&m)
		if got := m.watchInterval(); got != WatchEvery {
			t.Errorf("WithWatchInterval(%v) = %v, want default %v", d, got, WatchEvery)
		}
	}

	prev := WatchEvery
	WatchEvery = 7 * time.Second
	t.Cleanup(func() { WatchEvery = prev })
	for _, tc := range []struct {
		name string
		m    model
		want time.Duration
	}{
		{"configured", model{watch: true, watchEvery: 30 * time.Second, generation: 4}, 30 * time.Second},
		{"default", model{watch: true, generation: 4}, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				msg := tc.m.watchCmd()()
				if got := time.Since(start); got != tc.want {
					t.Errorf("tick delay = %v, want %v", got, tc.want)
				}
				if wm, ok := msg.(watchMsg); !ok || wm.gen != 4 {
					t.Errorf("tick msg = %#v, want watchMsg{gen: 4}", msg)
				}
			})
		})
	}

	const target = "edge-router-observability-control-plane.documentation.example:8443"
	for _, tc := range []struct {
		every time.Duration
		want  string
	}{
		{30 * time.Second, "watch 30s"},
		{1500 * time.Millisecond, "watch 1.5s"},
		{0, "watch 7s"},
	} {
		m := contextHierarchyModel(t, target, 3, true, true)
		m.width, m.height = 100, 40
		m.watchEvery = tc.every
		lines := strings.Split(ansi.Strip(m.headerView()), "\n")
		if len(lines) < 2 || !strings.Contains(lines[1], tc.want) {
			t.Errorf("every=%v operational row = %q, want %q", tc.every, lines[1], tc.want)
		}
	}
}

func TestWatchStraddledGapAndSlowPassInvariants(t *testing.T) {
	t.Run("healthy straddled pass is not baseline; failing straddled pass opens incident", func(t *testing.T) {
		start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 100, 40
		session := diagnostic.NewWatchSession(func() time.Time { return start })
		m.watchSession = session

		recordWatchPass(&m, start, false, "wlan0")
		m.pass = session.Begin(m.probes, m.probeTimeout)
		session.Invalidate()
		recordWatchPass(&m, start.Add(5*time.Second), false, "wg0")
		m.pass = nil
		recordWatchPass(&m, start.Add(10*time.Second), true, "wlan0")

		active, ok := m.incidents.Active()
		if !ok || active.Before == nil || !active.Before.At.Equal(start) {
			t.Fatalf("Before = %v, want pre-straddle healthy pass %v", active.Before, start)
		}

		// Failing straddled pass directly opens an incident.
		m2 := newModel(mustTarget(t, "example.com:443"), false)
		m2.watch, m2.width, m2.height = true, 100, 40
		s2 := diagnostic.NewWatchSession(func() time.Time { return start })
		m2.watchSession = s2
		recordWatchPass(&m2, start, false, "wlan0")
		m2.pass = s2.Begin(m2.probes, m2.probeTimeout)
		s2.Invalidate()
		recordWatchPass(&m2, start.Add(5*time.Second), true, "wg0")
		if _, ok := m2.incidents.Active(); !ok {
			t.Fatal("failing straddled pass opened no incident")
		}
	})

	t.Run("observation gap keeps incident open and stamps recovery at observed pass", func(t *testing.T) {
		start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
		onset := start.Add(5 * time.Second)
		recovery := start.Add(time.Hour)
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 100, 40
		recordWatchPass(&m, start, false, "wlan0")
		recordWatchPass(&m, onset, true, "wg0")
		before, ok := m.incidents.Active()
		if !ok {
			t.Fatal("failing pass did not open incident")
		}

		m.now = func() time.Time { return recovery }
		after, ok := m.incidents.Active()
		if !ok || after.Passes != before.Passes || len(after.Steps) != len(before.Steps) || !after.Ended.IsZero() {
			t.Fatalf("gap altered open incident: %+v", after)
		}

		recordWatchPass(&m, recovery, false, "wlan0")
		latest, ok := m.incidents.Latest()
		if !ok || latest.Active() || !latest.Ended.Equal(recovery) || latest.Recovered == nil || !latest.Recovered.At.Equal(recovery) {
			t.Fatalf("recovery = %+v, want observed %v", latest, recovery)
		}
		if d := latest.Duration(start.Add(24 * time.Hour)); d != recovery.Sub(onset) {
			t.Errorf("recovered duration = %v, want %v", d, recovery.Sub(onset))
		}
		report := incidentReport(latest, 1, 1, start.Add(24*time.Hour))
		if !strings.Contains(report, "recovered: "+recovery.UTC().Format(time.RFC3339)) || strings.Contains(report, "duration: 23h") {
			t.Errorf("report misstated recovery/duration:\n%s", report)
		}
	})

	t.Run("slow passes within widened window publish cleanly", func(t *testing.T) {
		prevEvery := WatchEvery
		WatchEvery = time.Millisecond
		t.Cleanup(func() { WatchEvery = prevEvery })

		target := mustTarget(t, "example.com:443")
		link := &tuiLink{}
		clock := newFakeWatchClock()
		m := NewWithSelection(target, nil, false, true, "", "test",
			diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
			func(m *model) { m.now = clock.Now }, WithProbeTimeout(20*time.Second)).(model)
		m.graph = func(*diagnostic.Target) []diagnostic.Probe {
			probes := tuiFakeProbes(target, link)
			for i := range probes {
				if probes[i].ID != diagnostic.ProbeIface {
					continue
				}
				run := probes[i].Run
				probes[i].Run = func(ctx context.Context, deps map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					clock.advance(61 * time.Second)
					return run(ctx, deps)
				}
			}
			return probes
		}
		m.buildPass()
		m = settleWatch(t, m, m.Init())
		for range 3 {
			m = startWatchPass(t, m)
		}
		if got := len(m.runHistory[diagnostic.ProbeTargetTCP]); got != 4 {
			t.Fatalf("after 4 slow passes history = %d, want 4", got)
		}
	})
}

func TestWatchChangeMarkersAndCursorFocus(t *testing.T) {
	t.Run("first, identical, in-progress, and one-shot runs mark nothing changed", func(t *testing.T) {
		first := watchRun(t, watchModel(t), dnsOutage)
		nm, v := renderAt(t, first)
		if strings.Contains(ansi.Strip(v), changedLabel) {
			t.Errorf("first pass marked changed:\n%s", v)
		}
		if want := probeIndex(t, nm, diagnostic.ProbeDNS); nm.selected != want {
			t.Errorf("first pass selected = %d, want blamed DNS %d", nm.selected, want)
		}

		same := watchRun(t, first, dnsOutage)
		if same.changedRow(diagnostic.ProbeDNS) {
			t.Error("unchanged failure marked changed")
		}
		if _, v := renderAt(t, same); strings.Contains(ansi.Strip(v), changedLabel) {
			t.Errorf("identical pass marked changed:\n%s", v)
		}

		// Transition to in-progress clears markers.
		changed := watchRun(t, watchRun(t, watchModel(t), nil), dnsOutage)
		u, _ := changed.Update(watchMsg{gen: changed.generation})
		running := asModel(t, u)
		running.results[diagnostic.ProbeIface] = diagnostic.ProbeResult{ID: diagnostic.ProbeIface, Status: diagnostic.StatusPass}
		if running.changedRow(diagnostic.ProbeDNS) {
			t.Error("in-progress pass claimed changed")
		}
		if _, v := renderAt(t, running); strings.Contains(ansi.Strip(v), changedLabel) {
			t.Errorf("in-progress pass drew changed marker:\n%s", v)
		}

		// One-shot run never marks changed.
		oneShot := offlineRun(t, nil)
		for _, p := range oneShot.probes {
			oneShot.runHistory[p.ID] = []diagnostic.Status{diagnostic.StatusPass, oneShot.results[p.ID].Status}
		}
		if _, v := renderAt(t, oneShot); strings.Contains(ansi.Strip(v), changedLabel) {
			t.Errorf("one-shot run drew changed marker:\n%s", v)
		}
	})

	t.Run("status transitions, recovered visibility, and coexisting consequence label", func(t *testing.T) {
		for _, tc := range []struct {
			from, to diagnostic.Status
			want     bool
		}{
			{diagnostic.StatusPass, diagnostic.StatusFail, true},
			{diagnostic.StatusFail, diagnostic.StatusPass, true},
			{diagnostic.StatusPass, diagnostic.StatusWarn, true},
			{diagnostic.StatusFail, diagnostic.StatusSkip, true},
			{diagnostic.StatusFail, diagnostic.StatusFail, false},
			{diagnostic.StatusNA, diagnostic.StatusNA, false},
		} {
			id := diagnostic.ProbeQUIC
			m := watchRun(t, watchModel(t), map[diagnostic.ProbeID]diagnostic.Status{id: tc.from})
			m = watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{id: tc.to})
			if got := m.changedRow(id); got != tc.want {
				t.Errorf("%v->%v changedRow = %v, want %v", tc.from, tc.to, got, tc.want)
			}
		}

		// Recovered row stays visible while other passing rows collapse, then collapses next pass.
		m := watchRun(t, watchModel(t), map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeQUIC: diagnostic.StatusFail})
		m = press(t, m, "j")
		m = watchRun(t, m, nil)
		nm, v := renderAt(t, m)
		if nm.expanded || !strings.Contains(ansi.Strip(watchRow(t, nm, v, diagnostic.ProbeQUIC)), changedLabel) || collapsedRow(v) == "" {
			t.Fatalf("recovered row handling wrong (expanded=%v):\n%s", nm.expanded, v)
		}
		next := watchRun(t, nm, nil)
		if _, v := renderAt(t, next); strings.Contains(ansi.Strip(v), changedLabel) {
			t.Errorf("changed marker outlived its pass:\n%s", v)
		}

		// Change + consequence coexist with sparkline and fit narrow width.
		offline := map[diagnostic.ProbeID]diagnostic.Status{
			diagnostic.ProbeInternet:     diagnostic.StatusFail,
			diagnostic.ProbeQUIC:         diagnostic.StatusFail,
			diagnostic.ProbeDNS:          diagnostic.StatusFail,
			diagnostic.ProbeDNSEncrypted: diagnostic.StatusFail,
			diagnostic.ProbeTargetTCP:    diagnostic.StatusSkip,
			diagnostic.ProbePMTU:         diagnostic.StatusSkip,
			diagnostic.ProbeTLS:          diagnostic.StatusSkip,
			diagnostic.ProbeHTTP:         diagnostic.StatusSkip,
			diagnostic.ProbeHTTPS:        diagnostic.StatusSkip,
		}
		m = watchRun(t, watchRun(t, watchModel(t), nil), offline)
		nm, v = renderAt(t, m)
		row := ansi.Strip(watchRow(t, nm, v, diagnostic.ProbeQUIC))
		spark := ansi.Strip(nm.statusSparkline(diagnostic.ProbeQUIC, 8))
		if !strings.Contains(row, changedLabel) || !strings.Contains(row, consequenceLabel) || !strings.Contains(row, spark) {
			t.Fatalf("QUIC row %q missing changed, consequence, or sparkline %q", row, spark)
		}
		narrow, _ := sized(t, m, 60, 24)
		assertViewFits(t, narrow)
	})

	t.Run("cursor focus picks causal row, skips consequences, respects user and open views", func(t *testing.T) {
		// Causal row focused over downstream skipped rows.
		m := watchRun(t, watchRun(t, watchModel(t), nil), dnsOutage)
		if want := probeIndex(t, m, diagnostic.ProbeDNS); m.selected != want {
			t.Errorf("selected = %d, want causal DNS %d", m.selected, want)
		}
		if !m.changedRow(diagnostic.ProbeTargetTCP) {
			t.Error("downstream skipped row not marked changed")
		}

		// Independent change (PMTU) preferred over consequence (QUIC) of already-down egress.
		m = watchRun(t, watchModel(t), outage(map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbePMTU: diagnostic.StatusWarn}))
		m = watchRun(t, m, outage(map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeQUIC: diagnostic.StatusFail}))
		if want := probeIndex(t, m, diagnostic.ProbePMTU); m.selected != want {
			t.Errorf("selected = %d, want independent PMTU %d", m.selected, want)
		}

		// All changed rows are consequences -> falls back to first changed consequence.
		m = watchRun(t, watchModel(t), outage(nil))
		m = watchRun(t, m, outage(map[diagnostic.ProbeID]diagnostic.Status{
			diagnostic.ProbeQUIC:         diagnostic.StatusFail,
			diagnostic.ProbeDNSEncrypted: diagnostic.StatusFail,
		}))
		if want := probeIndex(t, m, diagnostic.ProbeQUIC); m.selected != want {
			t.Errorf("fallback selected = %d, want first changed %d", m.selected, want)
		}

		// Unchanged repeats leave cursor where the change placed it.
		m = watchRun(t, watchModel(t), nil)
		m = watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeQUIC: diagnostic.StatusFail})
		quic := probeIndex(t, m, diagnostic.ProbeQUIC)
		m = watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeQUIC: diagnostic.StatusFail})
		if m.selected != quic {
			t.Errorf("unchanged repeat moved cursor from %d to %d", quic, m.selected)
		}

		// User-moved cursor stays put across changes.
		m = press(t, watchRun(t, watchModel(t), nil), "j")
		where := m.selected
		m = watchRun(t, m, dnsOutage)
		if !m.selMoved || m.selected != where {
			t.Errorf("user cursor moved: sel=%d moved=%v, want %d", m.selected, m.selMoved, where)
		}

		// Open viewer, map, and selected device survive Watch pass undisturbed.
		m = watchRun(t, watchModel(t), nil)
		m.viewing, m.follow = true, true
		m.networkMap, m.mapSelected, m.cur.networkCIDR = true, 2, "192.168.1.0/24"
		m.svc = serviceChoice{host: "192.168.1.5", name: "printer", done: true}
		where = m.selected
		m = watchRun(t, m, dnsOutage)
		if !m.viewing || !m.networkMap || m.mapSelected != 2 || m.svc.host != "192.168.1.5" || m.selected != where {
			t.Fatalf("Watch pass disturbed open state: viewing=%v map=%v sel=%d", m.viewing, m.networkMap, m.selected)
		}
	})
}
