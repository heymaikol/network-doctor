package ui

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func probeIDs(m model) []diagnostic.ProbeID {
	ids := make([]diagnostic.ProbeID, len(m.probes))
	for i, p := range m.probes {
		ids[i] = p.ID
	}
	return ids
}

func pinnedRun(t *testing.T, target *diagnostic.Target) model {
	t.Helper()
	m := newModel(target, false)
	for _, p := range m.probes {
		status := diagnostic.StatusSkip
		switch p.ID {
		case diagnostic.ProbeIface:
			status = diagnostic.StatusPass
		case diagnostic.ProbeInternet, diagnostic.ProbeDNS:
			status = diagnostic.StatusFail
		}
		r := diagnostic.ProbeResult{ID: p.ID, Status: status, Detail: "detail", Fix: "fix"}
		if p.ID == diagnostic.ProbeInternet {
			r.Cause = diagnostic.RouteCauseNoDefaultRoute
		}
		m.results[p.ID] = r
	}
	diagnostic.Finalize(m.results)
	if i := m.focusRow(); i >= 0 {
		m.selected = i
	}
	m.width, m.height = 120, 40
	return m
}

func completePlainRun(t *testing.T, link *tuiLink) model {
	t.Helper()
	target := mustTarget(t, "example.com:443")
	clock := newFakeWatchClock()
	m := NewWithSelection(target, nil, false, false, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = clock.Now }).(model)
	m.width, m.height = 120, 40
	m.graph = func(tg *diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(tg, link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("plain run did not finish")
	}
	return m
}

func retestOf(t *testing.T, m model) model {
	t.Helper()
	u, cmd := m.Update(keyMsg("R"))
	return settleWatch(t, asModel(t, u), cmd)
}

func checkStatus(run *acceptedRun, id diagnostic.ProbeID) string {
	if run == nil {
		return ""
	}
	for _, c := range run.snap.Checks {
		if c.ID == string(id) {
			return c.Status
		}
	}
	return ""
}

func expectComparisonOf(t *testing.T, m model, id diagnostic.ProbeID, before, after diagnostic.Status) {
	t.Helper()
	p := m.retestResult
	if p == nil || p.before == nil || p.after == nil {
		t.Error("completed retest recorded no pair")
		return
	}
	if checkStatus(p.before, id) != before.String() || checkStatus(p.after, id) != after.String() {
		t.Errorf("pair %s = %q -> %q, want %s -> %s", id, checkStatus(p.before, id), checkStatus(p.after, id), before, after)
	}
	screen := ansi.Strip(m.View())
	if !strings.Contains(screen, retestInlineTitle) || !strings.Contains(screen, before.String()+" -> "+after.String()) {
		t.Errorf("screen missing summary or %s -> %s:\n%s", before, after, screen)
	}
}

func noComparisonShown(t *testing.T, m model) {
	t.Helper()
	if m.retestResult != nil {
		t.Error("unexpected comparison recorded")
	}
	screen := ansi.Strip(m.View())
	if strings.Contains(screen, retestInlineTitle) || strings.Contains(screen, "FAIL -> PASS") || strings.Contains(screen, "PASS -> FAIL") {
		t.Errorf("screen unexpectedly showed a comparison:\n%s", screen)
	}
}

func startPartialRun(t *testing.T, link *tuiLink, done int) (model, []tea.Cmd) {
	t.Helper()
	target := mustTarget(t, "example.com:443")
	m := newModel(target, false)
	m.width, m.height = 120, 40
	m.graph = func(tg *diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(tg, link) }
	m.buildPass()
	u, cmd := m.Update(scheduleMsg{gen: m.generation})
	m = asModel(t, u)
	queue, fed := []tea.Cmd{cmd}, 0
	for fed < done && len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := runCmd(c).(type) {
		case tea.BatchMsg:
			queue = append(queue, msg...)
		case probeDoneMsg:
			u, next := m.Update(msg)
			m = asModel(t, u)
			queue = append(queue, next)
			fed++
		}
	}
	if fed != done || m.allDone() {
		t.Fatalf("partial run completed %d probes (done=%v), want %d and running", fed, m.allDone(), done)
	}
	return m, queue
}

func commitTarget(t *testing.T, m model, line string) model {
	t.Helper()
	prompt := asModel(t, must(m.Update(keyMsg("r"))))
	if !prompt.entering {
		t.Fatal("r did not open restart prompt")
	}
	prompt.input.SetValue(line)
	u, cmd := prompt.Update(tea.KeyMsg{Type: tea.KeyEnter})
	return settleWatch(t, asModel(t, u), cmd)
}

func agingGraph(target *diagnostic.Target, link *tuiLink, clock *fakeWatchClock) (func(*diagnostic.Target) []diagnostic.Probe, *atomic.Int32) {
	left := &atomic.Int32{}
	graph := func(*diagnostic.Target) []diagnostic.Probe {
		probes := tuiFakeProbes(target, link)
		for i := range probes {
			if probes[i].ID != diagnostic.ProbeTargetTCP {
				continue
			}
			run := probes[i].Run
			probes[i].Run = func(ctx context.Context, done map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
				if left.Add(-1) >= 0 {
					clock.advance(time.Hour)
				}
				return run(ctx, done)
			}
		}
		return probes
	}
	return graph, left
}

func TestRetestConfigurationAndDiscoverability(t *testing.T) {
	sources := &diagnostic.SourceAddresses{IPv4: net.ParseIP("10.7.0.2"), Iface: "wg0"}
	selection := diagnostic.ProbeSelection{Skip: map[diagnostic.ProbeID]struct{}{diagnostic.ProbeQUIC: {}}}
	target := mustTarget(t, "example.com:443")
	m := NewWithSelection(target, sources, false, false, "", "test", "9.9.9.9", false, selection, WithProbeTimeout(1234)).(model)
	before := probeIDs(m)
	m.results[diagnostic.ProbeIface] = diagnostic.ProbeResult{Status: diagnostic.StatusFail}
	m.started[diagnostic.ProbeIface] = true
	m.scheduleStep()

	after := asModel(t, pressed(t, m, keyMsg("R")))
	if after.target != target || after.publicDNS != "9.9.9.9" || after.probeTimeout != 1234 || after.sources != sources {
		t.Fatalf("retest altered config: target=%v dns=%q timeout=%v", after.target, after.publicDNS, after.probeTimeout)
	}
	if !slices.Equal(probeIDs(after), before) || len(after.results) != 0 || len(after.started) != 0 || after.scheduler != nil || after.generation != m.generation+1 {
		t.Fatalf("retest state invalid: gen=%d results=%d", after.generation, len(after.results))
	}
	if !strings.Contains(after.notice, "retesting example.com:443") || len(after.runHistory) != 0 || len(after.incidents.Incidents()) != 0 {
		t.Errorf("retest notice=%q or unexpected watch state", after.notice)
	}

	// Targetless retest preserves nil target and probe set.
	generic := pinnedRun(t, nil)
	gAfter := asModel(t, pressed(t, generic, keyMsg("R")))
	if gAfter.target != nil || !slices.Equal(probeIDs(gAfter), probeIDs(generic)) || !strings.Contains(gAfter.notice, "retesting the general checks") {
		t.Errorf("targetless retest failed: target=%v notice=%q", gAfter.target, gAfter.notice)
	}

	// Repeated retests cancel prior contexts and leave no stale state.
	rep := pinnedRun(t, target)
	var contexts []context.Context
	for range 4 {
		rep.ctx, rep.cancel = context.WithCancel(context.Background())
		contexts = append(contexts, rep.ctx)
		rep = asModel(t, pressed(t, rep, keyMsg("R")))
		if len(rep.results) != 0 || rep.ctx != nil || rep.cur.active != nil {
			t.Fatal("repeated retest leaked state")
		}
	}
	for i, ctx := range contexts {
		if ctx.Err() == nil {
			t.Errorf("context %d not canceled", i)
		}
	}

	// Discoverable in Actions menu and cheatsheet without cluttering footer.
	generic.started[diagnostic.ProbeIface] = true
	if strings.Contains(ansi.Strip(generic.helpView(false)), "retest") || strings.Contains(ansi.Strip(newModel(nil, false).helpView(false)), "retest") {
		t.Error("footer advertised retest")
	}
	if !slices.Contains(menuNames(generic), "Retest checks") || !strings.Contains(ansi.Strip(generic.helpOverlay()), "rerun the same checks on the same target") {
		t.Error("Actions menu or cheatsheet missing retest")
	}
}

func TestRetestBaselineBindingDeferralAndIsolation(t *testing.T) {
	t.Run("immediate retest, healthy repeat, regression, incomparable baseline, and generation tracking", func(t *testing.T) {
		link := &tuiLink{}
		m := completePlainRun(t, link)
		firstAccepted := m.accepted

		// Healthy repeat classifies all rows unchanged and remembers generation.
		healthy := retestOf(t, m)
		if healthy.retestResult == nil || healthy.retestResult.before != firstAccepted || healthy.retestResult.after != healthy.accepted || healthy.retestResult.gen != healthy.generation || healthy.retesting != nil {
			t.Fatalf("healthy retest pair invalid: %+v", healthy.retestResult)
		}
		if len(healthy.retestResult.rows) != len(healthy.probes) {
			t.Fatalf("rows=%d, want %d", len(healthy.retestResult.rows), len(healthy.probes))
		}
		for _, r := range healthy.retestResult.rows {
			if r.Kind != retestUnchanged {
				t.Errorf("healthy repeat row %s = %v, want unchanged", r.ID, r.Kind)
			}
		}

		// New manual retest drops prior pair while in flight and keeps prior accepted run until completion.
		link.down.Store(true)
		u, cmd := healthy.Update(keyMsg("R"))
		inFlight := asModel(t, u)
		if inFlight.retestResult != nil || inFlight.accepted != healthy.accepted || inFlight.retesting == nil || inFlight.retesting.base != healthy.accepted {
			t.Fatal("in-flight retest did not drop previous pair or bind baseline")
		}
		regressed := settleWatch(t, inFlight, cmd)
		expectComparisonOf(t, regressed, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)

		// Incomparable baseline graph keeps no pair.
		cut := *regressed.accepted
		cut.snap.Checks = cut.snap.Checks[:1]
		regressed.accepted = &cut
		if got := retestOf(t, regressed); got.retestResult != nil {
			t.Error("incomparable baseline produced a pair")
		}
	})

	t.Run("retest before initial run completes has no baseline and drops late initial results", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m, held := startPartialRun(t, link, 1)
		before := m.generation
		link.down.Store(false)

		u, cmd := m.Update(keyMsg("R"))
		m = asModel(t, u)
		if m.retesting == nil || m.retesting.base != nil {
			t.Fatal("retest before accepted run invented a baseline")
		}
		m = settleWatch(t, m, held...)
		if len(m.results) != 0 {
			t.Fatalf("%d stale initial results leaked into retest", len(m.results))
		}
		m = settleWatch(t, m, cmd)
		if !m.allDone() || m.generation != before+1 || m.results[diagnostic.ProbeTargetTCP].Status != diagnostic.StatusPass {
			t.Fatal("retest did not finish cleanly")
		}
		noComparisonShown(t, m)
	})

	t.Run("repeated retest keeps last accepted baseline and drops stale probe results", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := completePlainRun(t, link)
		before := m.generation
		link.down.Store(false)

		// Second R before first finishes discards first's late start and compares against original baseline.
		u, firstCmd := m.Update(keyMsg("R"))
		u, secondCmd := asModel(t, u).Update(keyMsg("R"))
		second := settleWatch(t, asModel(t, u), firstCmd)
		if len(second.results) != 0 || second.generation != before+2 {
			t.Fatal("stale first retest disturbed second retest")
		}
		// Inject a completion from the retest that was just replaced.
		stale := asModel(t, must(second.Update(probeDoneMsg{id: diagnostic.ProbeTargetTCP, gen: before + 1, res: diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusFail}})))
		if len(stale.results) != 0 || stale.retesting == nil {
			t.Fatal("stale probeDoneMsg entered retest")
		}
		done := settleWatch(t, stale, secondCmd)
		expectComparisonOf(t, done, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)

		// Control: current-generation probeDoneMsg is accepted.
		u, _ = m.Update(keyMsg("R"))
		live := asModel(t, u)
		live = asModel(t, must(live.Update(probeDoneMsg{id: diagnostic.ProbeTargetTCP, gen: live.generation, res: diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusPass}})))
		if r, ok := live.results[diagnostic.ProbeTargetTCP]; !ok || r.Status != diagnostic.StatusPass {
			t.Fatal("current-generation probeDoneMsg was not applied")
		}
	})

	t.Run("deferred retest binds baseline at launch and is overwritten by target restart", func(t *testing.T) {
		// Deferred behind a tool while initial run finishes during deferral -> compares against that newly finished run.
		link := &tuiLink{}
		link.down.Store(true)
		m, inFlight := startPartialRun(t, link, 1)
		before := m.generation
		m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

		held := asModel(t, must(m.Update(keyMsg("R"))))
		if held.pending == nil || held.pending.kind != pendRestart || !held.pending.retest || held.retesting != nil || held.generation != before {
			t.Fatal("deferred retest did not wait cleanly")
		}
		held = settleWatch(t, held, inFlight...)
		if !held.allDone() || held.pending == nil {
			t.Fatal("in-flight run did not finish while keeping deferred retest")
		}
		link.down.Store(false)
		u, cmd := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
		ran := settleWatch(t, asModel(t, u), cmd)
		expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)

		// A queued second retest lets the first finish and compares against its result.
		link.down.Store(true)
		u, firstCmd := ran.Update(keyMsg("R"))
		first := asModel(t, u)
		first.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}
		first = asModel(t, must(first.Update(keyMsg("R"))))
		first = settleWatch(t, first, firstCmd)
		expectComparisonOf(t, first, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
		link.down.Store(false)
		u, cmd = first.Update(ToolDoneMsg{JobID: "scan", Generation: first.generation, Status: JobCanceled})
		expectComparisonOf(t, settleWatch(t, asModel(t, u), cmd), diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)

		// Overwriting a deferred retest with another target drops retest intent and produces no comparison.
		link.down.Store(true)
		m2 := completePlainRun(t, link)
		m2.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}
		held2 := asModel(t, must(m2.Update(keyMsg("R"))))
		link.down.Store(false)
		prompt := asModel(t, must(held2.Update(keyMsg("r"))))
		prompt.input.SetValue("other.example:443")
		held2 = asModel(t, must(prompt.Update(tea.KeyMsg{Type: tea.KeyEnter})))
		u, cmd = held2.Update(ToolDoneMsg{JobID: "scan", Generation: held2.generation, Status: JobCanceled})
		switched := settleWatch(t, asModel(t, u), cmd)
		if switched.target == nil || switched.target.Host != "other.example" {
			t.Fatalf("overwritten restart target = %v", switched.target)
		}
		noComparisonShown(t, switched)
	})

	t.Run("target switch, restart prompt, and targetless isolation", func(t *testing.T) {
		for _, line := range []string{"other.example:443", "example.com:443"} {
			link := &tuiLink{}
			link.down.Store(true)
			m := completePlainRun(t, link)
			link.down.Store(false)
			switched := commitTarget(t, m, line)
			noComparisonShown(t, switched)

			// Retest within the new question compares normally.
			link.down.Store(true)
			ran := retestOf(t, switched)
			expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
		}

		// Targeted -> targetless never compares; targetless -> targetless does compare.
		link := &tuiLink{}
		link.down.Store(true)
		targeted := completePlainRun(t, link)
		link.down.Store(false)
		general := commitTarget(t, targeted, "")
		if general.target != nil {
			t.Fatal("blank prompt did not switch to targetless")
		}
		noComparisonShown(t, general)

		link.down.Store(true)
		gm := newModel(nil, false)
		gm.width, gm.height = 120, 40
		gm.graph = func(*diagnostic.Target) []diagnostic.Probe {
			probes := diagnostic.ProbePlan(nil, diagnostic.DefaultPublicDNS, true)
			for i := range probes {
				id := probes[i].ID
				probes[i].Run = func(_ context.Context, _ map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					if id == diagnostic.ProbeDNS && link.down.Load() {
						return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
					}
					return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond}
				}
			}
			return probes
		}
		gm.buildPass()
		gm = settleWatch(t, gm, gm.Init())
		link.down.Store(false)
		ran := retestOf(t, gm)
		expectComparisonOf(t, ran, diagnostic.ProbeDNS, diagnostic.StatusFail, diagnostic.StatusPass)
	})
}

func TestRetestWatchSessionPreservation(t *testing.T) {
	failingWatch := func(t *testing.T, passes int) (model, time.Time) {
		t.Helper()
		start := time.Date(2026, 9, 13, 9, 0, 0, 0, time.UTC)
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 100, 40
		for i := range passes {
			recordWatchPass(&m, start.Add(time.Duration(i)*5*time.Second), true, "wlan0")
		}
		return m, start
	}

	// R preserves Watch history, incident Start/Passes, probe plan, and cursor (repeated and deferred).
	m, start := failingWatch(t, 4)
	tcpRow := probeIndex(t, m, diagnostic.ProbeTargetTCP)
	m.selected = tcpRow
	beforePlan := probeIDs(m)

	for range 3 {
		m = asModel(t, must(m.Update(keyMsg("R"))))
		if len(m.runHistory[diagnostic.ProbeTargetTCP]) != 4 || m.selected != tcpRow || !slices.Equal(probeIDs(m), beforePlan) {
			t.Fatal("R lost watch history, cursor, or probe plan")
		}
		items := m.incidents.Incidents()
		if len(items) != 1 || !items[0].Active() || !items[0].Started.Equal(start) || items[0].Passes != 4 {
			t.Fatalf("R disturbed incident: %+v", items)
		}
	}

	// Deferred R behind running tool also preserves the session.
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{cancel: func() {}}}
	held := asModel(t, must(m.Update(keyMsg("R"))))
	held.cur.active, held.cur.status = nil, JobCanceled
	m = asModel(t, must(held.runPending(held.pending)))
	if len(m.runHistory[diagnostic.ProbeTargetTCP]) != 4 || m.incidents.Incidents()[0].Passes != 4 {
		t.Fatal("deferred R lost watch session")
	}

	// Continuing failure increments the same incident; recovery closes it; next failure opens a second incident.
	recordWatchPass(&m, start.Add(40*time.Second), true, "wlan0")
	if items := m.incidents.Incidents(); len(items) != 1 || items[0].Passes != 5 || !strings.Contains(ansi.Strip(m.historyLine(diagnostic.ProbeTargetTCP)), "failed 5 of 5 runs") {
		t.Fatalf("post-retest pass broke continuity: %+v", items)
	}
	settled := watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
	if settled.selected != tcpRow {
		t.Errorf("repeating failure moved cursor from %d to %d", tcpRow, settled.selected)
	}
	recordWatchPass(&m, start.Add(45*time.Second), false, "wlan0")
	recordWatchPass(&m, start.Add(50*time.Second), true, "wlan0")
	if items := m.incidents.Incidents(); len(items) != 2 || items[0].Active() || !items[1].Active() {
		t.Fatalf("recovery + new outage incidents = %+v", items)
	}

	// New target and same-target restart prompt both reset session, incident viewer, and cursor.
	m.incidentViewing, m.selected = true, tcpRow
	switched := asModel(t, must(m.restartWithTarget(mustTarget(t, "other.test:443"), true)))
	if len(switched.runHistory[diagnostic.ProbeTargetTCP]) != 0 || len(switched.incidents.Incidents()) != 0 || switched.incidentViewing || switched.selected != 0 {
		t.Fatal("new target did not reset watch session")
	}
	m2, _ := failingWatch(t, 3)
	prompt := asModel(t, must(m2.Update(keyMsg("r"))))
	restarted := asModel(t, must(prompt.Update(keyPress("enter"))))
	if len(restarted.runHistory[diagnostic.ProbeTargetTCP]) != 0 || len(restarted.incidents.Incidents()) != 0 {
		t.Fatal("restart prompt did not reset watch session")
	}
}

func TestRetestWatchEligibilityRejectionsAndStraddledPasses(t *testing.T) {
	t.Run("automatic passes never compare, move generation, and reused passes serve as baseline", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		m.width, m.height = 120, 40

		// Automatic pass (status flip and recovery) never compares.
		auto := watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		noComparisonShown(t, auto)
		auto = watchRun(t, auto, nil)
		noComparisonShown(t, auto)

		// Accepted reused pass is a valid baseline for R.
		freshClock := newFakeWatchClock()
		freshLink := &tuiLink{}
		m2 := tuiWatchSetup(t, freshClock, freshLink)
		m2.width, m2.height = 120, 40
		reused := startWatchPass(t, m2)
		if reused.pass.Fresh() {
			t.Fatal("second Watch pass reused no row")
		}
		freshLink.down.Store(true)
		ran := retestOf(t, reused)
		expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
		doneGen := ran.retestResult.gen

		// Following automatic pass moves generation on while keeping retestResult for Actions.
		freshLink.down.Store(false)
		after := startWatchPass(t, ran)
		if after.retestResult == nil || after.generation == doneGen || after.retestResult.gen != doneGen {
			t.Fatalf("automatic pass after retest: pair=%v gen=%d pairGen=%d", after.retestResult != nil, after.generation, doneGen)
		}
	})

	t.Run("paused Watch drops deferred retest and held unconfirmed retest drops intent", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		link.down.Store(true)
		m := tuiWatchSetup(t, clock, link)
		m.width, m.height = 120, 40
		before := m.generation
		m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

		held := asModel(t, must(m.Update(keyMsg("R"))))
		held = togglePause(t, held)
		if held.pending != nil || held.retesting != nil {
			t.Fatal("pausing kept deferred retest")
		}
		link.down.Store(false)
		u, _ := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
		held = asModel(t, u)
		if held.generation != before {
			t.Fatal("dropped deferred retest ran after tool ended")
		}
		u, resume := held.toggleWatchPause()
		resumed := resumeWatchPass(t, asModel(t, u), resume)
		noComparisonShown(t, resumed)

		// Paused retest held unconfirmed drops intent and keeps prior accepted run.
		clock = newFakeWatchClock()
		link = &tuiLink{}
		m2 := tuiWatchSetup(t, clock, link)
		kept := m2.accepted
		graph, left := agingGraph(m2.target, link, clock)
		m2.graph = graph
		left.Store(1)
		u, cmd := m2.Update(keyMsg("R"))
		m2 = togglePause(t, asModel(t, u))
		m2 = settleWatch(t, m2, cmd)
		if !m2.paused || m2.retesting != nil || m2.retestResult != nil || m2.accepted != kept {
			t.Fatal("paused held retest kept intent or altered accepted run")
		}
	})

	t.Run("rejected Watch retest carries intent once and drops on second rejection", func(t *testing.T) {
		for _, tc := range []struct {
			rejections int32
			wantPair   bool
		}{
			{1, true},
			{2, false},
		} {
			clock := newFakeWatchClock()
			link := &tuiLink{}
			link.down.Store(true)
			m := tuiWatchSetup(t, clock, link)
			m.width, m.height = 120, 40
			kept := m.accepted
			link.down.Store(false)

			graph, left := agingGraph(m.target, link, clock)
			m.graph = graph
			left.Store(tc.rejections)
			got := retestOf(t, m)
			if got.retesting != nil {
				t.Errorf("rejections=%d left retesting intent", tc.rejections)
			}
			if tc.wantPair {
				if got.retestResult == nil || got.retestResult.before != kept || got.retestResult.after != got.accepted {
					t.Errorf("1 rejection did not compare against original baseline")
				}
				expectComparisonOf(t, got, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)
			} else {
				if got.accepted == kept {
					t.Error("pass after 2 rejections was not accepted")
				}
				noComparisonShown(t, got)
			}
		}
	})

	t.Run("healthy straddled pass invalidates baseline; failing straddled pass remains baseline", func(t *testing.T) {
		straddled := func(t *testing.T, m model, status map[diagnostic.ProbeID]diagnostic.Status) model {
			t.Helper()
			u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
			m = asModel(t, u)
			m.watchSession.Invalidate()
			return watchRun(t, m, status)
		}

		// Healthy straddled pass clears accepted baseline; next R has no comparison and becomes new baseline for later R.
		clock := newFakeWatchClock()
		link := &tuiLink{}
		link.down.Store(true)
		m := tuiWatchSetup(t, clock, link)
		m.width, m.height = 120, 40
		if r, ok := m.published[diagnostic.ProbeTargetTCP]; !ok || r.Status != diagnostic.StatusFail {
			t.Fatal("fixture has no published TCP failure")
		}
		m = straddled(t, m, nil)
		if m.accepted != nil {
			t.Fatal("healthy straddled pass left prior accepted baseline")
		}
		if r, ok := m.published[diagnostic.ProbeTargetTCP]; !ok || r.Status != diagnostic.StatusPass {
			t.Fatal("healthy straddled pass did not publish TCP recovery")
		}
		m = sendKey(t, m, "a")
		if row := watchRow(t, m, m.View(), diagnostic.ProbeTargetTCP); !strings.Contains(ansi.Strip(row), "✓ TCP") {
			t.Fatalf("healthy straddled pass did not render TCP recovery: %q", row)
		}
		link.down.Store(false)
		y := retestOf(t, m)
		noComparisonShown(t, y)
		if y.accepted == nil {
			t.Fatal("clean retest after straddled pass was not accepted")
		}
		link.down.Store(true)
		z := retestOf(t, y)
		expectComparisonOf(t, z, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)

		// Healthy straddled manual retest itself gives no comparison and drops intent.
		link.down.Store(false)
		w := tuiWatchSetup(t, newFakeWatchClock(), link)
		u, cmd := w.Update(keyMsg("R"))
		w = asModel(t, u)
		w.watchSession.Invalidate()
		w = settleWatch(t, w, cmd)
		if w.retesting != nil || w.retestResult != nil || w.accepted != nil {
			t.Fatal("healthy straddled retest produced comparison or kept baseline")
		}

		// Failing straddled pass is still accepted as baseline.
		link.down.Store(false)
		f := tuiWatchSetup(t, newFakeWatchClock(), link)
		f.width, f.height = 120, 40
		f = straddled(t, f, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		if f.accepted == nil {
			t.Fatal("failing straddled pass was not accepted")
		}
		ran := retestOf(t, f)
		expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)
	})
}
