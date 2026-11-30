// Lifecycle regressions for the manual retest comparison (issue #444).
//
// Every case drives the real Update path: a key press, a tool's terminal event,
// and the probe completions the scheduler feeds back through settleWatch. The
// assertions read the screen and the lifecycle fields that already exist. The
// comparison wording is presentation's, so it is named once, below.

package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestHeading opens the summary a completed manual retest shows.
const retestHeading = "Retest complete"

// screenText is what the terminal shows, with styling removed.
func screenText(m model) string { return ansi.Strip(m.View()) }

// showsChange reports whether the screen carries a before -> after row. The
// check's label is not part of the contract, only the two statuses.
func showsChange(screen, before, after string) bool {
	return strings.Contains(screen, before+" -> "+after)
}

// lifecycleModel is a finished, non-Watch run on the fake network. The target
// connect fails while link is down, so the first run is the baseline a retest
// compares against.
func lifecycleModel(t *testing.T, link *tuiLink) model {
	t.Helper()
	target := mustTarget(t, "example.com:443")
	m := newModel(target, false)
	m.width, m.height = 120, 40
	m.graph = func(tg *diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(tg, link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("the first run did not finish")
	}
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
		t.Fatalf("baseline target connect = %v, want FAIL", got)
	}
	if !strings.Contains(screenText(m), "example.com") {
		t.Fatal("the finished run does not render its target: negative assertions would be vacuous")
	}
	return m
}

// TestRetestCompareAfterADeferredRetest is the first regression. A retest
// pressed while a tool runs is held until the tool's terminal event. The run on
// screen when R was pressed is the accepted baseline, so the held retest, once
// it completes, must compare against it. The immediate case is the control: the
// same comparison without the deferral, so a failure in the deferred case that
// the control shares points at the comparison, not at the deferral.
func TestRetestCompareAfterADeferredRetest(t *testing.T) {
	t.Run("immediate control", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := lifecycleModel(t, link)
		before := m.generation
		link.down.Store(false)

		u, cmd := m.Update(keyMsg("R"))
		ran := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, ran, before)
		requireTargetFlipped(t, ran)
		expectComparison(t, ran)
	})

	t.Run("deferred behind a tool", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := lifecycleModel(t, link)
		before := m.generation
		m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

		u, _ := m.Update(keyMsg("R"))
		held := asModel(t, u)
		if held.pending == nil || held.pending.kind != pendRestart {
			t.Fatal("a retest with a tool running must be deferred, not dropped")
		}
		if held.generation != before {
			t.Fatal("the deferred retest bumped the generation before the tool finished")
		}

		// The network recovers while the tool is still running. The held retest
		// reruns after that, through the same terminal event a tool sends.
		link.down.Store(false)
		u, cmd := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
		ran := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, ran, before)
		requireTargetFlipped(t, ran)
		expectComparison(t, ran)
	})
}

// requireRetestRan fails the test when the retest did not run to a fresh,
// complete generation. These are harness preconditions, so a failure here is a
// broken test, not a missing feature.
func requireRetestRan(t *testing.T, m model, before int) {
	t.Helper()
	if !m.allDone() {
		t.Fatal("the retest did not finish every check")
	}
	if m.generation != before+1 {
		t.Fatalf("generation = %d, want %d: the retest did not start one fresh run", m.generation, before+1)
	}
}

// requireTargetFlipped pins the change the comparison is supposed to describe.
// If the target connect did not go from FAIL to PASS, there is nothing to compare.
func requireTargetFlipped(t *testing.T, m model) {
	t.Helper()
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
		t.Fatalf("retest target connect = %v, want PASS", got)
	}
}

// The two halves of a comparison are checked apart. The recorded pair is the
// lifecycle contract, so it is asserted from state, and it can pass before any
// wording exists. The summary and rows on screen belong to presentation and fail
// until it lands. A failure names the half that is missing.

// checkStatus is the status the frozen record gives a probe's row, or "" when
// the record has no such row. The lifecycle tests read a recorded run only
// through its snapshot, so the record's storage can change under them.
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

// expectRecordedPair asserts the state contract alone: the completed manual
// retest records the run it repeats and the run it produced, and the probe has
// the given statuses in each.
func expectRecordedPair(t *testing.T, m model, id diagnostic.ProbeID, before, after diagnostic.Status) {
	t.Helper()
	p := m.retestResult
	if p == nil || p.before == nil || p.after == nil {
		t.Error("the completed retest records no before and after pair")
		return
	}
	if got := checkStatus(p.before, id); got != before.String() {
		t.Errorf("recorded before %s = %q, want %q", id, got, before.String())
	}
	if got := checkStatus(p.after, id); got != after.String() {
		t.Errorf("recorded after %s = %q, want %q", id, got, after.String())
	}
}

// expectComparisonOf is the positive assertion for one check: the state pair
// and the screen's summary and before -> after row.
func expectComparisonOf(t *testing.T, m model, id diagnostic.ProbeID, before, after diagnostic.Status) {
	t.Helper()
	expectRecordedPair(t, m, id, before, after)
	screen := screenText(m)
	if !strings.Contains(screen, retestHeading) {
		t.Errorf("the completed retest shows no %q summary", retestHeading)
	}
	if !showsChange(screen, before.String(), after.String()) {
		t.Errorf("the completed retest shows no %s -> %s change", before, after)
	}
}

// expectComparison is the positive assertion for the target connect's FAIL to
// PASS change, the case most tests here turn on.
func expectComparison(t *testing.T, m model) {
	t.Helper()
	expectComparisonOf(t, m, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusPass)
}

// noComparisonShown is the negative assertion: nothing in this session may
// compare. No pair is recorded, and the screen shows no summary and no
// before -> after row in either direction.
func noComparisonShown(t *testing.T, m model) {
	t.Helper()
	if m.retestResult != nil {
		t.Error("a comparison was recorded where none may compare")
	}
	screen := screenText(m)
	if strings.Contains(screen, retestHeading) {
		t.Error("the screen shows a comparison summary where none may compare")
	}
	if showsChange(screen, "FAIL", "PASS") || showsChange(screen, "PASS", "FAIL") {
		t.Error("the screen shows a before -> after row where none may compare")
	}
}

// startPartialRun starts a fresh non-Watch run and completes only the first
// done probes it dispatches. The rest come back unrun, so the test decides
// whether they land, and when. The run is incomplete: it has no accepted result.
func startPartialRun(t *testing.T, link *tuiLink, done int) (model, []tea.Cmd) {
	t.Helper()
	target := mustTarget(t, "example.com:443")
	m := newModel(target, false)
	m.width, m.height = 120, 40
	m.graph = func(tg *diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(tg, link) }
	m.buildPass()
	u, cmd := m.Update(scheduleMsg{gen: m.generation})
	m = asModel(t, u)
	// A batch of one probe comes back as that probe, already run, so the
	// queue is walked by message type rather than by shape.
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
		t.Fatalf("the run completed %d probes and finished=%v, want %d and still running", fed, m.allDone(), done)
	}
	return m, queue
}

// TestRetestBeforeTheInitialRunCompletes: a retest pressed while the first run
// is still incomplete has no accepted baseline to compare against. Its
// evidence has to stand alone, and the initial run's probes that land after the
// retest started must not be counted toward it.
func TestRetestBeforeTheInitialRunCompletes(t *testing.T) {
	t.Run("no baseline, no change row", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m, held := startPartialRun(t, link, 1)
		before := m.generation
		link.down.Store(false)

		u, cmd := m.Update(keyMsg("R"))
		m = asModel(t, u)
		if m.generation != before+1 {
			t.Fatalf("generation = %d, want %d after the retest", m.generation, before+1)
		}
		// The initial run's probes land now, after the retest began. Their
		// generation is stale, so none of them may enter the retest's results.
		m = settleWatch(t, m, held...)
		if len(m.results) != 0 {
			t.Fatalf("%d results from the initial run landed in the retest", len(m.results))
		}
		m = settleWatch(t, m, cmd)
		requireRetestRan(t, m, before)
		requireTargetFlipped(t, m)
		noComparisonShown(t, m)
	})

	t.Run("control: a complete first run is the baseline", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := lifecycleModel(t, link)
		before := m.generation
		link.down.Store(false)

		u, cmd := m.Update(keyMsg("R"))
		m = settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, m, before)
		requireTargetFlipped(t, m)
		expectComparison(t, m)
	})
}

// TestDeferredRetestComparesAgainstARunFinishedDuringTheDeferral: R is pressed
// while a tool runs and the first run is still in flight. The deferral does not
// cancel that run, so it finishes and is accepted while the retest waits. The
// retest then launches and repeats it, so the run accepted at launch is the
// baseline.
func TestDeferredRetestComparesAgainstARunFinishedDuringTheDeferral(t *testing.T) {
	link := &tuiLink{}
	link.down.Store(true)
	m, inFlight := startPartialRun(t, link, 1)
	before := m.generation
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

	held := asModel(t, must(m.Update(keyMsg("R"))))
	if held.pending == nil || held.pending.kind != pendRestart {
		t.Fatal("a retest with a tool running must be deferred, not dropped")
	}
	if held.generation != before {
		t.Fatal("the deferred retest bumped the generation before the tool finished")
	}

	// The link is still down while the first run finishes, so that run's
	// target connect is the FAIL the retest will be compared against.
	held = settleWatch(t, held, inFlight...)
	if !held.allDone() || held.generation != before {
		t.Fatalf("the in-flight run did not finish during the deferral: done %v, generation %d", held.allDone(), held.generation)
	}
	if held.pending == nil {
		t.Fatal("the deferred retest was dropped when the run it waited behind finished")
	}
	if got := held.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
		t.Fatalf("in-flight run target connect = %v, want FAIL", got)
	}

	link.down.Store(false)
	u, cmd := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
	ran := settleWatch(t, asModel(t, u), cmd)
	requireRetestRan(t, ran, before)
	requireTargetFlipped(t, ran)
	expectComparison(t, ran)
}

// TestRepeatedRetestKeepsTheAcceptedBaseline: pressing R again while a retest is
// still in flight restarts it. The baseline is the last accepted run, so the
// incomplete retest is never a side of the comparison, and its messages arriving
// late are stale.
func TestRepeatedRetestKeepsTheAcceptedBaseline(t *testing.T) {
	link := &tuiLink{}
	link.down.Store(true)
	m := lifecycleModel(t, link)
	before := m.generation
	link.down.Store(false)

	u, firstCmd := m.Update(keyMsg("R"))
	first := asModel(t, u)
	if first.generation != before+1 {
		t.Fatalf("generation = %d after the first retest, want %d", first.generation, before+1)
	}
	// The second press lands before the first retest has measured anything.
	u, secondCmd := first.Update(keyMsg("R"))
	second := asModel(t, u)
	if second.generation != before+2 || second.allDone() {
		t.Fatalf("second retest: generation %d (want %d), done %v", second.generation, before+2, second.allDone())
	}
	// The first retest's start arrives after the second press and is stale.
	second = settleWatch(t, second, firstCmd)
	if second.generation != before+2 || len(second.results) != 0 {
		t.Fatalf("the first retest's start disturbed the second: generation %d, %d results",
			second.generation, len(second.results))
	}
	second = settleWatch(t, second, secondCmd)
	requireRetestRan(t, second, before+1)
	requireTargetFlipped(t, second)
	expectComparison(t, second)
}

// TestStaleProbeResultsNeverEnterARetest: a probe result from the run a retest
// replaced, arriving while the retest is in flight, must not land in it. The
// control applies a result at the current generation to its own copy of the run,
// so the drop is the generation check and nothing else. Update-owned state such
// as the scheduler is shared between value copies, so the control cannot share a
// copy with the stale message.
func TestStaleProbeResultsNeverEnterARetest(t *testing.T) {
	t.Run("a stale PASS does not turn a FAIL retest into a change", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		_, before, running, cmd := staleRetest(t, link)
		stale := asModel(t, must(running.Update(probeDoneMsg{
			id: diagnostic.ProbeTargetTCP, gen: before, res: diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusPass}})))
		if _, ok := stale.results[diagnostic.ProbeTargetTCP]; ok {
			t.Fatal("a result from the replaced run entered the retest")
		}
		m := settleWatch(t, stale, cmd)
		requireRetestRan(t, m, before)
		if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
			t.Fatalf("retest target connect = %v, want FAIL: the stale PASS was kept", got)
		}
		expectRecordedPair(t, m, diagnostic.ProbeTargetTCP, diagnostic.StatusFail, diagnostic.StatusFail)
		if showsChange(screenText(m), "FAIL", "PASS") {
			t.Error("a stale PASS produced a FAIL -> PASS change")
		}
	})

	t.Run("a stale FAIL does not hide a real PASS comparison", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		_, before, running, cmd := staleRetest(t, link)
		link.down.Store(false)
		stale := asModel(t, must(running.Update(probeDoneMsg{
			id: diagnostic.ProbeTargetTCP, gen: before, res: diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusFail}})))
		if _, ok := stale.results[diagnostic.ProbeTargetTCP]; ok {
			t.Fatal("a result from the replaced run entered the retest")
		}
		m := settleWatch(t, stale, cmd)
		requireRetestRan(t, m, before)
		requireTargetFlipped(t, m)
		expectComparison(t, m)
	})

	t.Run("control: a result at the current generation is applied", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		_, _, running, _ := staleRetest(t, link)
		live := asModel(t, must(running.Update(probeDoneMsg{
			id: diagnostic.ProbeTargetTCP, gen: running.generation, res: diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusPass}})))
		if got, ok := live.results[diagnostic.ProbeTargetTCP]; !ok || got.Status != diagnostic.StatusPass {
			t.Fatal("control: a result at the current generation was not applied")
		}
	})
}

// staleRetest is a baseline run whose retest has just been pressed. It returns
// the baseline's generation, the retest in flight, and the command that starts it.
func staleRetest(t *testing.T, link *tuiLink) (model, int, model, tea.Cmd) {
	t.Helper()
	m := lifecycleModel(t, link)
	before := m.generation
	u, cmd := m.Update(keyMsg("R"))
	running := asModel(t, u)
	if running.generation != before+1 {
		t.Fatalf("generation = %d after R, want %d", running.generation, before+1)
	}
	return m, before, running, cmd
}

// TestDeferredRetestOverwrittenByATargetRestart: a retest held behind a tool is
// replaced when another target is committed at the restart prompt. The target
// changes the question, so the run that starts has no baseline from the old
// target. The control is the same deferral with nothing typed over it.
func TestDeferredRetestOverwrittenByATargetRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		overwrite bool
	}{
		{"overwritten by another target", true},
		{"control: the deferred retest runs alone", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := &tuiLink{}
			link.down.Store(true)
			m := lifecycleModel(t, link)
			before := m.generation
			m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

			held := asModel(t, must(m.Update(keyMsg("R"))))
			if held.pending == nil || held.pending.kind != pendRestart {
				t.Fatal("a retest with a tool running must be deferred, not dropped")
			}
			link.down.Store(false)

			if tc.overwrite {
				u, _ := held.Update(keyMsg("r"))
				prompt := asModel(t, u)
				if !prompt.entering {
					t.Fatal("r did not open the restart prompt while the tool ran")
				}
				prompt.input.SetValue("other.example:443")
				u, _ = prompt.Update(tea.KeyMsg{Type: tea.KeyEnter})
				held = asModel(t, u)
				if held.pending == nil || held.pending.target == nil || held.pending.target.Host != "other.example" || !held.pending.newQuestion {
					t.Fatalf("committing a target did not replace the held retest: pending %+v", held.pending)
				}
			}

			u, cmd := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
			ran := settleWatch(t, asModel(t, u), cmd)
			requireRetestRan(t, ran, before)
			if tc.overwrite {
				if ran.target == nil || ran.target.Host != "other.example" {
					t.Fatalf("the run started against %v, want other.example", ran.target)
				}
				if got := ran.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
					t.Fatalf("other target connect = %v, want PASS", got)
				}
				noComparisonShown(t, ran)
				return
			}
			requireTargetFlipped(t, ran)
			expectComparison(t, ran)
		})
	}
}

// commitTarget types line at the restart prompt and commits it, the way a user
// asks a different question. A blank line is a targetless run.
func commitTarget(t *testing.T, m model, line string) model {
	t.Helper()
	u, _ := m.Update(keyMsg("r"))
	prompt := asModel(t, u)
	if !prompt.entering {
		t.Fatal("r did not open the restart prompt")
	}
	prompt.input.SetValue(line)
	u, cmd := prompt.Update(tea.KeyMsg{Type: tea.KeyEnter})
	return settleWatch(t, asModel(t, u), cmd)
}

// TestRetestNeverComparesAcrossATargetSwitch: a target switch starts a new
// question, and so does typing the same host and port again at the restart
// prompt. Neither may compare against the run before it. The control is a retest
// of the new target, which compares within its own question.
func TestRetestNeverComparesAcrossATargetSwitch(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
	}{
		{"another target", "other.example:443"},
		{"same host and port typed again", "example.com:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := &tuiLink{}
			link.down.Store(true)
			m := lifecycleModel(t, link)
			link.down.Store(false)

			switched := commitTarget(t, m, tc.line)
			if !switched.allDone() || switched.target == nil {
				t.Fatalf("the switch did not finish a run against %q", tc.line)
			}
			noComparisonShown(t, switched)

			// The new question's own retest compares within that question.
			before := switched.generation
			link.down.Store(true)
			u, cmd := switched.Update(keyMsg("R"))
			ran := settleWatch(t, asModel(t, u), cmd)
			requireRetestRan(t, ran, before)
			if got := ran.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
				t.Fatalf("retest target connect = %v, want FAIL", got)
			}
			expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
		})
	}
}

// genericFakeProbes is the targetless plan with every row replaced by a fake
// that passes, except the system DNS row while link is down. There is no target
// connect in a targetless run, so DNS is the row that can change.
func genericFakeProbes(link *tuiLink) []diagnostic.Probe {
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

// genericModel is a finished targetless run whose DNS row fails while link is down.
func genericModel(t *testing.T, link *tuiLink) model {
	t.Helper()
	m := newModel(nil, false)
	m.width, m.height = 120, 40
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return genericFakeProbes(link) }
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	if !m.allDone() {
		t.Fatal("the targetless run did not finish")
	}
	if got := m.results[diagnostic.ProbeDNS].Status; got != diagnostic.StatusFail {
		t.Fatalf("baseline system DNS = %v, want FAIL", got)
	}
	return m
}

// TestTargetlessRetestComparesOnlyWithATargetless: a targetless run compares
// with another targetless run, since both ask the same general question. A
// targeted run never compares with a targetless one, in either direction.
func TestTargetlessRetestComparesOnlyWithATargetless(t *testing.T) {
	t.Run("targetless to targetless compares", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := genericModel(t, link)
		before := m.generation
		link.down.Store(false)

		u, cmd := m.Update(keyMsg("R"))
		ran := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, ran, before)
		if got := ran.results[diagnostic.ProbeDNS].Status; got != diagnostic.StatusPass {
			t.Fatalf("retest system DNS = %v, want PASS", got)
		}
		expectComparisonOf(t, ran, diagnostic.ProbeDNS, diagnostic.StatusFail, diagnostic.StatusPass)
	})

	t.Run("targeted to targetless never compares", func(t *testing.T) {
		link := &tuiLink{}
		link.down.Store(true)
		m := lifecycleModel(t, link)
		link.down.Store(false)

		general := commitTarget(t, m, "")
		if general.target != nil || !general.allDone() {
			t.Fatalf("a blank prompt did not finish a targetless run: target %v, done %v", general.target, general.allDone())
		}
		noComparisonShown(t, general)
	})
}

// TestPausedWatchDropsADeferredRetest: a retest held behind a tool is intent to
// measure now. Pausing drops it, so when the tool ends nothing runs, and the pass
// that resume starts is automatic, which never shows a manual comparison. The
// control lets the same held retest run when the tool ends.
func TestPausedWatchDropsADeferredRetest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pause bool
	}{
		{"paused: the held retest is dropped", true},
		{"control: the held retest runs when the tool ends", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeWatchClock()
			link := &tuiLink{}
			link.down.Store(true)
			m := sizedWatch(t, clock, link)
			before := m.generation
			m.cur = jobState{name: "port scan", status: JobRunning, active: &job{id: "scan", cancel: func() {}}}

			u, _ := m.Update(keyMsg("R"))
			held := asModel(t, u)
			if held.pending == nil || held.pending.kind != pendRestart {
				t.Fatal("a retest with a tool running must be deferred, not dropped")
			}
			link.down.Store(false)

			if tc.pause {
				u, _ = held.toggleWatchPause()
				held = asModel(t, u)
				if held.pending != nil {
					t.Fatal("pausing kept the held retest")
				}
			}
			u, cmd := held.Update(ToolDoneMsg{JobID: "scan", Generation: held.generation, Status: JobCanceled})
			held = asModel(t, u)

			if !tc.pause {
				ran := settleWatch(t, held, cmd)
				requireRetestRan(t, ran, before)
				requireTargetFlipped(t, ran)
				expectComparison(t, ran)
				return
			}
			if held.generation != before {
				t.Fatalf("the dropped retest still ran: generation %d, want %d", held.generation, before)
			}
			u, resume := held.toggleWatchPause()
			resumed := resumeWatchPass(t, asModel(t, u), resume)
			if !resumed.allDone() {
				t.Fatal("the resumed pass did not finish")
			}
			if got := resumed.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
				t.Fatalf("resumed target connect = %v, want PASS", got)
			}
			noComparisonShown(t, resumed)
		})
	}
}

// sizedWatch is a Watch run after its first pass, sized like the other
// lifecycle screens. The inline summary is drawn only with room below the
// answer, so an unsized Watch screen would hide a summary that is recorded.
func sizedWatch(t *testing.T, clock *fakeWatchClock, link *tuiLink) model {
	t.Helper()
	m := tuiWatchSetup(t, clock, link)
	m.width, m.height = 120, 40
	return m
}

// failedWatchBaseline is a Watch session whose first pass failed, which makes
// it the accepted baseline a retest compares against. The link is back up when
// it returns.
func failedWatchBaseline(t *testing.T, clock *fakeWatchClock, link *tuiLink) model {
	t.Helper()
	link.down.Store(true)
	m := sizedWatch(t, clock, link)
	if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
		t.Fatalf("baseline target connect = %v, want FAIL", got)
	}
	link.down.Store(false)
	return m
}

// TestRejectedWatchRetestIsRemeasuredBeforeItCompares: a retest whose pass
// outlives its window is rejected, not recorded. The rejected pass shows no
// comparison, and the remeasure that follows carries the manual intent, so its
// accepted result compares against the baseline.
func TestRejectedWatchRetestIsRemeasuredBeforeItCompares(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := failedWatchBaseline(t, clock, link)
	before := m.generation

	u, _ := m.Update(keyMsg("R"))
	running := asModel(t, u)
	clock.advance(2 * time.Minute)
	rejected, remeasure := finishWatchPass(t, running)
	if rejected.generation != before+2 {
		t.Fatalf("generation = %d after the rejection, want %d: the pass was not rejected and remeasured",
			rejected.generation, before+2)
	}
	noComparisonShown(t, rejected)

	m = settleWatch(t, rejected, remeasure)
	requireRetestRan(t, m, before+1)
	requireTargetFlipped(t, m)
	expectComparison(t, m)
}

// TestRepeatedRejectionsSuppressTheComparison: each rejected pass is shown as
// nothing, and the one accepted after a single rejection compares. A second
// rejection of the same retest drops the manual intent, so the pass accepted
// after two rejections does not compare. That second rule is the reading the
// implementation takes of the owner's "only"; the owner has not ruled on it.
func TestRepeatedRejectionsSuppressTheComparison(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rejections int
		compares   bool
	}{
		{"one rejection, then accepted: compares", 1, true},
		{"two rejections, then accepted: the intent is dropped", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeWatchClock()
			link := &tuiLink{}
			m := failedWatchBaseline(t, clock, link)
			before := m.generation

			u, _ := m.Update(keyMsg("R"))
			m = asModel(t, u)
			var remeasure tea.Cmd
			for i := range tc.rejections {
				clock.advance(2 * time.Minute)
				m, remeasure = finishWatchPass(t, m)
				if m.generation != before+2+i {
					t.Fatalf("rejection %d left generation %d, want %d", i+1, m.generation, before+2+i)
				}
				noComparisonShown(t, m)
			}

			// No clock advance: this pass is inside its window and is accepted.
			m = settleWatch(t, m, remeasure)
			requireRetestRan(t, m, before+tc.rejections)
			requireTargetFlipped(t, m)
			if tc.compares {
				expectComparison(t, m)
				return
			}
			noComparisonShown(t, m)
		})
	}
}

// TestAutomaticWatchPassesNeverCompare: an automatic pass that changes a verdict
// is shown as the watch session shows changes, never as a manual comparison. The
// control is the same change made by hand with R, which does compare.
func TestAutomaticWatchPassesNeverCompare(t *testing.T) {
	t.Run("automatic failure and recovery never compare", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := sizedWatch(t, clock, link)
		m = watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
			t.Fatalf("automatic pass target connect = %v, want FAIL", got)
		}
		noComparisonShown(t, m)
		m = watchRun(t, m, nil)
		if got := m.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
			t.Fatalf("automatic recovery target connect = %v, want PASS", got)
		}
		noComparisonShown(t, m)
	})

	t.Run("control: the same change, retested by hand, compares", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := sizedWatch(t, clock, link)
		before := m.generation
		link.down.Store(true)
		u, cmd := m.Update(keyMsg("R"))
		ran := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, ran, before)
		if got := ran.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
			t.Fatalf("retest target connect = %v, want FAIL", got)
		}
		expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
	})
}

// TestAcceptedReusedWatchPassIsTheBaseline: a Watch pass that reuses rows and is
// accepted is a valid baseline, and a manual retest compares against it. The
// control is the same comparison with a fresh first pass as the baseline.
func TestAcceptedReusedWatchPassIsTheBaseline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reused bool
	}{
		{"accepted reused pass is the baseline", true},
		{"control: a fresh first pass is the baseline", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeWatchClock()
			link := &tuiLink{}
			m := sizedWatch(t, clock, link)
			if tc.reused {
				m = startWatchPass(t, m)
				if m.pass.Fresh() {
					t.Fatal("the automatic pass measured every row: no row was reused")
				}
				if m.published == nil || m.published[diagnostic.ProbeTargetTCP].Status != diagnostic.StatusPass {
					t.Fatal("the reused automatic pass was not accepted")
				}
			}
			before := m.generation

			link.down.Store(true)
			u, cmd := m.Update(keyMsg("R"))
			ran := settleWatch(t, asModel(t, u), cmd)
			requireRetestRan(t, ran, before)
			if got := ran.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
				t.Fatalf("retest target connect = %v, want FAIL", got)
			}
			expectComparisonOf(t, ran, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
		})
	}
}

// TestWatchBaselineSkipsOnlyHealthyStraddledPasses: a pass whose route changed
// mid-flight is not a baseline when it is healthy, since its rows describe two
// network states. A failing one still counts. Each subtest compares the retest
// against a baseline that only the right rule picks: the wrong one shows no change.
func TestWatchBaselineSkipsOnlyHealthyStraddledPasses(t *testing.T) {
	straddled := func(t *testing.T, m model, status map[diagnostic.ProbeID]diagnostic.Status) model {
		t.Helper()
		u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = asModel(t, u)
		m.watchSession.Invalidate()
		if !m.pass.Straddled() {
			t.Fatal("the route change did not straddle the pass")
		}
		return watchRun(t, m, status)
	}

	t.Run("healthy straddled pass invalidates the older baseline", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := failedWatchBaseline(t, clock, link)

		// 1. W fails and is accepted: the baseline a retest would compare against.
		if m.accepted == nil || checkStatus(m.accepted, diagnostic.ProbeTargetTCP) != diagnostic.StatusFail.String() {
			t.Fatal("precondition: the failing Watch pass W was not accepted as the baseline")
		}

		// 2. X is a healthy pass that straddles a route change and is published.
		m = straddled(t, m, nil)
		if !m.allDone() || m.published == nil || m.published[diagnostic.ProbeTargetTCP].Status != diagnostic.StatusPass {
			t.Fatal("precondition: the healthy straddled pass X was not published as PASS")
		}

		// 3. X is what the user sees: the target row on screen reads PASS.
		_, v := renderAt(t, m)
		// The row's status glyph is the verdict; its sparkline is history, so the
		// glyph is read right after the name rather than anywhere in the row.
		if row := watchRow(t, m, v, diagnostic.ProbeTargetTCP); !strings.Contains(row, "✓ TCP") || strings.Contains(row, "✗ TCP") {
			t.Fatalf("precondition: the screen does not show X's target row as PASS: %q", row)
		}

		// 4. X invalidates W. Nothing may compare against the run the user no
		// longer sees, so the accepted baseline must be cleared.
		if m.accepted != nil {
			t.Error("the healthy straddled pass left the older accepted baseline in place")
		}

		// 5. A manual retest Y passes. It has no valid baseline, so it records no
		// comparison and shows the ordinary answer for a healthy run.
		before := m.generation
		link.down.Store(false)
		u, cmd := m.Update(keyMsg("R"))
		y := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, y, before)
		if got := y.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass {
			t.Fatalf("retest Y target connect = %v, want PASS", got)
		}
		noComparisonShown(t, y)
		if !strings.Contains(screenText(y), "No obvious problem found") {
			t.Error("retest Y does not show the ordinary answer for a healthy run")
		}

		// 6. Y is now the accepted baseline, since it is a complete pass that
		// nothing straddled.
		if y.accepted == nil || checkStatus(y.accepted, diagnostic.ProbeTargetTCP) != diagnostic.StatusPass.String() {
			t.Fatal("retest Y did not become the accepted baseline")
		}

		// 7. A later manual retest Z compares against Y, not against W. Y is PASS
		// and W is FAIL, so a before of PASS names Y.
		before = y.generation
		link.down.Store(true)
		u, cmd = y.Update(keyMsg("R"))
		z := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, z, before)
		expectComparisonOf(t, z, diagnostic.ProbeTargetTCP, diagnostic.StatusPass, diagnostic.StatusFail)
	})

	t.Run("failing straddled pass is the baseline", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := sizedWatch(t, clock, link)
		m = straddled(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		before := m.generation

		u, cmd := m.Update(keyMsg("R"))
		ran := settleWatch(t, asModel(t, u), cmd)
		requireRetestRan(t, ran, before)
		requireTargetFlipped(t, ran)
		expectComparison(t, ran)
	})
}
