package ui

import (
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
	"github.com/muesli/termenv"
)

func togglePause(t *testing.T, m model) model {
	t.Helper()
	u, _ := m.toggleWatchPause()
	return asModel(t, u)
}

func resumeMessage(cmd tea.Cmd) (watchMsg, bool) {
	for _, msg := range runCmds(cmd) {
		if w, ok := msg.(watchMsg); ok {
			return w, true
		}
	}
	return watchMsg{}, false
}

func resumeWatchPass(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	w, ok := resumeMessage(cmd)
	if !ok {
		t.Fatal("resume did not start a pass")
	}
	u, next := m.Update(w)
	return settleWatch(t, asModel(t, u), next)
}

func pauseFor(t *testing.T, m model, clock *fakeWatchClock, d time.Duration) model {
	t.Helper()
	m = togglePause(t, m)
	clock.advance(d)
	u, cmd := m.toggleWatchPause()
	return resumeWatchPass(t, asModel(t, u), cmd)
}

func startupWatchModel(t *testing.T, clock *fakeWatchClock, link *tuiLink, toolbox bool) model {
	t.Helper()
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })

	target := mustTarget(t, "example.com:443")
	m := NewWithSelection(target, nil, toolbox, true, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = clock.Now }).(model)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()
	return m
}

func answerOneCheck(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	msg := cmd()
	if done, ok := msg.(probeDoneMsg); ok {
		u, _ := m.Update(done)
		return asModel(t, u)
	}
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("scheduled pass produced %T, want checks", msg)
	}
	for _, c := range batch {
		if c == nil {
			continue
		}
		if done, ok := c().(probeDoneMsg); ok {
			u, _ := m.Update(done)
			return asModel(t, u)
		}
	}
	t.Fatal("no check of the scheduled pass answered")
	return m
}

func TestWatchPauseSchedulingAndResume(t *testing.T) {
	t.Run("queued and stale ticks dropped; resume forces fresh pass and closes gap", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		lastBefore := m.lastPassAt

		// Queued tick ignored while paused and watchCmd returns nil.
		queued := watchMsg{gen: m.generation, seq: m.tickSeq}
		m = togglePause(t, m)
		if !m.paused || m.watchCmd() != nil {
			t.Fatalf("paused=%v watchCmd=%v", m.paused, m.watchCmd() != nil)
		}
		beforeTargets, gen := link.targets.Load(), m.generation
		u, _ := m.Update(queued)
		m = asModel(t, u)
		if link.targets.Load() != beforeTargets || m.generation != gen {
			t.Fatal("queued tick ran a pass while paused")
		}

		// Repeated toggles invalidate earlier resume messages even once running again.
		u, firstResume := m.toggleWatchPause()
		m = asModel(t, u)
		staleResume, ok := resumeMessage(firstResume)
		if !ok {
			t.Fatal("first resume returned no watchMsg")
		}
		m = togglePause(t, m)
		clock.advance(30 * time.Second)
		u, secondResume := m.toggleWatchPause()
		m = asModel(t, u)
		if m.paused {
			t.Fatal("second resume left session paused")
		}
		u, next := m.Update(staleResume)
		if next != nil || link.targets.Load() != beforeTargets {
			t.Fatal("superseded resume message ran a pass")
		}
		// Pre-pause queued tick is still dropped after resume too.
		u, next = asModel(t, u).Update(queued)
		if next != nil || link.targets.Load() != beforeTargets {
			t.Fatal("pre-pause tick ran a pass after resume")
		}

		// Current resume forces a fresh pass measuring every check and closes the gap.
		m = resumeWatchPass(t, asModel(t, u), secondResume)
		if link.targets.Load() != beforeTargets+1 || m.pass == nil || !m.pass.Fresh() {
			t.Fatalf("resumed pass targets=%d fresh=%v", link.targets.Load()-beforeTargets, m.pass != nil && m.pass.Fresh())
		}
		if !m.gapFrom.Equal(lastBefore) || m.gapTo.Sub(m.gapFrom) != 30*time.Second {
			t.Fatalf("gap = %v..%v, want %v + 30s", m.gapFrom, m.gapTo, lastBefore)
		}
	})

	t.Run("resume without a published pass anchors gap at pausedAt", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		m.lastPassAt = time.Time{}

		m = togglePause(t, m)
		pausedAt := m.pausedAt
		clock.advance(time.Minute)
		u, cmd := m.toggleWatchPause()
		m = resumeWatchPass(t, asModel(t, u), cmd)
		if !m.gapFrom.Equal(pausedAt) || m.gapTo.IsZero() {
			t.Fatalf("gap = %v..%v, want from pausedAt %v and closed", m.gapFrom, m.gapTo, pausedAt)
		}
	})

	t.Run("pause during pass lets it finish without arming tick; resume during pass opens no gap", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := startupWatchModel(t, clock, link, false)
		u, cmd := m.Update(scheduleMsg{gen: m.generation})
		m = togglePause(t, asModel(t, u))
		m = settleWatch(t, m, cmd)
		if !m.allDone() || m.lastPassAt.IsZero() || m.watchCmd() != nil || link.targets.Load() != 1 {
			t.Fatalf("in-flight pause: done=%v lastPass=%v watchCmd=%v targets=%d",
				m.allDone(), m.lastPassAt, m.watchCmd() != nil, link.targets.Load())
		}

		// Resume during an in-flight pass opens no gap, starts no duplicate pass, forces next pass.
		m = tuiWatchSetup(t, clock, link)
		u, startCmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = togglePause(t, asModel(t, u))
		gen, gapFrom := m.generation, m.gapFrom
		u, resumeCmd := m.toggleWatchPause()
		m = asModel(t, u)
		if m.generation != gen || !m.gapFrom.Equal(gapFrom) || resumeCmd != nil {
			t.Fatal("resume during pass altered generation/gap or started a duplicate pass")
		}
		m = settleWatch(t, m, startCmd)
		if !m.allDone() || m.watchCmd() == nil {
			t.Fatal("pass finishing after resume did not arm next tick")
		}
		beforeRuns := link.runs.Load()
		m = startWatchPass(t, m)
		if got := link.runs.Load() - beforeRuns; got != int64(len(m.probes)) || m.pass == nil || !m.pass.Fresh() {
			t.Fatalf("next pass after in-flight resume ran %d/%d rows fresh=%v", got, len(m.probes), m.pass != nil && m.pass.Fresh())
		}
	})

	t.Run("pause leaves running drill-down job active", func(t *testing.T) {
		m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
		cancelled := false
		m.cur.active = &job{id: "drilldown", cancel: func() { cancelled = true }}
		m.cur.status = JobRunning
		m = togglePause(t, m)
		if !m.paused || cancelled || !m.jobsRunning() {
			t.Fatalf("pause disturbed drill-down job: paused=%v cancelled=%v running=%v", m.paused, cancelled, m.jobsRunning())
		}
	})
}

func TestWatchPauseStartupAndToolbox(t *testing.T) {
	t.Run("pause and resume before initial scheduleMsg runs one pass with no gap", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := startupWatchModel(t, clock, link, false)
		m = asModel(t, must(m.Update(keyPress("p"))))
		if !m.paused {
			t.Fatal("p did not pause queued initial pass")
		}
		u, cmd := m.Update(keyPress("p"))
		m = asModel(t, u)
		if m.paused || cmd != nil {
			t.Fatalf("resume before scheduleMsg: paused=%v cmd=%v", m.paused, cmd != nil)
		}
		u, cmd = m.Update(scheduleMsg{gen: 0})
		m = settleWatch(t, asModel(t, u), cmd)
		if !m.allDone() || len(m.unobservedSpans()) != 0 || link.targets.Load() != 1 {
			t.Fatalf("done=%v spans=%v targets=%d", m.allDone(), m.unobservedSpans(), link.targets.Load())
		}
	})

	t.Run("pause before initial scheduleMsg finishes queued pass then resumes fresh", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := startupWatchModel(t, clock, link, false)
		m = asModel(t, must(m.Update(keyPress("p"))))
		u, cmd := m.Update(scheduleMsg{gen: 0})
		m = settleWatch(t, asModel(t, u), cmd)
		if !m.allDone() || link.targets.Load() != 1 {
			t.Fatalf("queued first pass: done=%v targets=%d", m.allDone(), link.targets.Load())
		}
		for _, s := range m.unobservedSpans() {
			if s.from.Before(m.lastPassAt) {
				t.Fatalf("span starts before first pass: %v < %v", s.from, m.lastPassAt)
			}
		}
		u, cmd = m.Update(keyPress("p"))
		m = resumeWatchPass(t, asModel(t, u), cmd)
		if link.targets.Load() != 2 {
			t.Fatalf("targets after resume = %d, want 2", link.targets.Load())
		}
	})

	t.Run("toolbox waits for r before offering or accepting pause", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := startupWatchModel(t, clock, link, true)

		m = asModel(t, must(m.Update(keyPress("p"))))
		m = asModel(t, must(m.Update(keyPress("p"))))
		if m.paused || link.targets.Load() != 0 {
			t.Fatalf("p before r: paused=%v targets=%d", m.paused, link.targets.Load())
		}
		if want := "Start checks before pausing"; m.notice != want {
			t.Errorf("notice = %q, want %q", m.notice, want)
		}
		if m.actionAvailable(actPause) || m.helpBound(ctxList, actPause) {
			t.Error("pause offered before toolbox chain started")
		}

		// Tick before r does nothing.
		u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		if cmd != nil || link.targets.Load() != 0 {
			t.Fatal("tick before r started probes")
		}

		// After r starts the chain, pause is offered and works.
		m = asModel(t, u)
		m = settleWatch(t, m, m.restartRun())
		if !m.actionAvailable(actPause) || !m.helpBound(ctxList, actPause) {
			t.Fatal("pause not offered after r started chain")
		}
		m = asModel(t, must(m.Update(keyPress("p"))))
		if !m.paused {
			t.Fatal("p did not pause started toolbox chain")
		}
	})
}

func TestWatchPauseRefusesRestartsAndDropsQueuedRestart(t *testing.T) {
	const refused = "paused: resume first"

	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	m = pauseFor(t, m, clock, time.Minute) // establish an existing span

	// R and r refused while paused.
	paused := togglePause(t, m)
	before := link.targets.Load()
	u, cmd := paused.Update(keyPress("R"))
	got := settleWatch(t, asModel(t, u), cmd)
	if link.targets.Load() != before || !strings.Contains(got.notice, refused) {
		t.Fatalf("R while paused: targets=%d notice=%q", link.targets.Load()-before, got.notice)
	}
	u, cmd = paused.Update(keyPress("r"))
	got = settleWatch(t, asModel(t, u), cmd)
	if got.entering || link.targets.Load() != before || !strings.Contains(got.notice, refused) {
		t.Fatalf("r while paused: entering=%v targets=%d notice=%q", got.entering, link.targets.Load()-before, got.notice)
	}

	// So the menu does not offer them, and everything it offers does something.
	for _, item := range paused.actionItems() {
		if item.act == actRetest || item.act == actRestart {
			t.Errorf("%q offered while paused, and refused when chosen", item.name)
		}
	}
	if !m.actionAvailable(actRetest) || !m.actionAvailable(actRestart) {
		t.Error("a retest or another address is not offered on a running watch")
	}

	// Open restart prompt before pause, commit same target and new target while paused: both refused, target and spans preserved.
	for _, input := range []string{"example.com:443", "example.org:443"} {
		openPrompt := asModel(t, must(m.Update(keyPress("r"))))
		if !openPrompt.entering {
			t.Fatal("r did not open prompt on live run")
		}
		openPrompt.input.SetValue(input)
		openPrompt = togglePause(t, openPrompt)
		spans, target, gen, last := len(openPrompt.unobservedSpans()), openPrompt.target.Raw, openPrompt.generation, openPrompt.lastPassAt
		u, cmd = openPrompt.Update(keyPress("enter"))
		got = settleWatch(t, asModel(t, u), cmd)
		if !got.paused || got.target.Raw != target || got.generation != gen || !got.lastPassAt.Equal(last) || len(got.unobservedSpans()) != spans {
			t.Fatalf("commit %q while paused altered session state", input)
		}
		if link.targets.Load() != before || !strings.Contains(got.notice, refused) {
			t.Fatalf("commit %q while paused: targets=%d notice=%q", input, link.targets.Load()-before, got.notice)
		}
	}

	// Queued restart behind running job is dropped at pause; queued quit is kept.
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{cancel: func() {}}}
	m.pending = &pendingAction{kind: pendRestart}
	u, _ = m.toggleWatchPause()
	got = asModel(t, u)
	if !got.paused || got.pending != nil || !strings.Contains(got.notice, "queued restart was dropped") {
		t.Fatalf("pause with queued restart: paused=%v pending=%v notice=%q", got.paused, got.pending, got.notice)
	}

	m.pending = &pendingAction{kind: pendQuit}
	u, _ = m.toggleWatchPause()
	if got = asModel(t, u); got.pending == nil || got.pending.kind != pendQuit {
		t.Error("pause dropped a queued quit")
	}
}

func TestWatchPauseHeldUnconfirmedPasses(t *testing.T) {
	t.Run("held discard preserves confirmed verdict, exit code, quit exit, and confirms on resume", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		m = startWatchPass(t, m)
		histBefore, observedBefore := len(m.runHistory[diagnostic.ProbeTargetTCP]), m.lastPassAt

		link.down.Store(true)
		u, cmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = togglePause(t, asModel(t, u))
		before := link.targets.Load()
		m = settleWatch(t, m, cmd)

		if !m.allDone() || link.targets.Load()-before != 1 || m.watchCmd() != nil {
			t.Fatalf("held discard: done=%v connects=%d watchCmd=%v", m.allDone(), link.targets.Load()-before, m.watchCmd() != nil)
		}
		if len(m.runHistory[diagnostic.ProbeTargetTCP]) != histBefore || !m.lastPassAt.Equal(observedBefore) {
			t.Fatal("held discard modified history or lastPassAt")
		}
		if m.results[diagnostic.ProbeTargetTCP].Status != diagnostic.StatusPass || ExitCode(m) != 0 {
			t.Fatalf("held discard changed shown status=%v exit=%d", m.results[diagnostic.ProbeTargetTCP].Status, ExitCode(m))
		}

		// Quitting while paused on a held discard exits with the confirmed verdict.
		qu, qcmd := m.Update(keyPress("q"))
		if _, ok := runCmd(qcmd).(tea.QuitMsg); !ok || ExitCode(asModel(t, qu)) != 0 {
			t.Fatalf("quit during held discard: exit=%d", ExitCode(asModel(t, qu)))
		}

		// Resume runs the single confirmation pass and publishes the failure.
		u, resume := m.toggleWatchPause()
		before = link.targets.Load()
		m = resumeWatchPass(t, asModel(t, u), resume)
		if link.targets.Load()-before != 1 || len(m.runHistory[diagnostic.ProbeTargetTCP]) != histBefore+1 || m.results[diagnostic.ProbeTargetTCP].Status != diagnostic.StatusFail {
			t.Fatalf("resume confirmation failed: connects=%d status=%v", link.targets.Load()-before, m.results[diagnostic.ProbeTargetTCP].Status)
		}
	})

	t.Run("toolbox held unconfirmed pass keeps confirmed failure exit code and chainRan", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		link.down.Store(true)
		m := startupWatchModel(t, clock, link, true)
		m = settleWatch(t, m, m.restartRun())
		if ExitCode(m) != 1 {
			t.Fatalf("setup exit code = %d, want 1", ExitCode(m))
		}
		u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = asModel(t, u)
		u, next := m.Update(scheduleMsg{gen: m.generation})
		m = asModel(t, must(asModel(t, u).Update(keyPress("p"))))
		clock.advance(time.Hour)
		m = settleWatch(t, m, next)

		if !m.paused || ExitCode(m) != 1 || !m.chainRan() || strings.Contains(m.bannerFor(false), "Welcome") {
			t.Fatalf("toolbox held pass corrupted state: paused=%v exit=%d ran=%v", m.paused, ExitCode(m), m.chainRan())
		}
	})

	t.Run("held first pass stops spinner, shows no verdict, and resume reseeds spinner and runs pass", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := startupWatchModel(t, clock, link, false)
		u, next := m.Update(scheduleMsg{gen: 0})
		m = asModel(t, must(asModel(t, u).Update(keyPress("p"))))
		clock.advance(time.Hour)
		m = settleWatch(t, m, next)

		if !m.paused || m.spinnerActive() || m.allDone() || m.passRunning() {
			t.Fatalf("held first pass state: paused=%v spinner=%v done=%v running=%v", m.paused, m.spinnerActive(), m.allDone(), m.passRunning())
		}
		if banner := m.bannerFor(false); !strings.Contains(banner, "no verdict yet") || strings.Contains(banner, "Checking your connection") {
			t.Fatalf("held first pass banner = %q", banner)
		}

		before := link.targets.Load()
		u, cmd := m.Update(keyPress("p"))
		m = asModel(t, u)
		if m.paused {
			t.Fatal("second p did not resume")
		}
		ticked := false
		for _, msg := range runCmds(cmd) {
			if _, ok := msg.(spinner.TickMsg); ok {
				ticked = true
			}
		}
		if !ticked {
			t.Fatal("resume did not re-seed the spinner")
		}
		m = resumeWatchPass(t, m, cmd)
		if !m.allDone() || link.targets.Load()-before != 1 {
			t.Fatalf("resume after held first pass: done=%v connects=%d", m.allDone(), link.targets.Load()-before)
		}
	})

	t.Run("paused while pass finishing keeps confirmed verdict headline without spinner", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		link.down.Store(true)
		m := startupWatchModel(t, clock, link, false)
		u, next := m.Update(scheduleMsg{gen: 0})
		m = settleWatch(t, asModel(t, u), next)
		m.width = 200
		headline := strings.SplitN(ansi.Strip(m.banner()), "\n", 2)[0]

		link.down.Store(false)
		u, _ = m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		m = asModel(t, u)
		u, probes := m.Update(scheduleMsg{gen: m.generation})
		m = answerOneCheck(t, asModel(t, u), probes)
		m = asModel(t, must(m.Update(keyPress("p"))))

		banner := ansi.Strip(m.banner())
		if !strings.HasPrefix(banner, "Paused. Finishing the current pass") || !strings.Contains(banner, headline) ||
			!strings.Contains(banner, "This is the result from "+watchClock(m.lastPassAt)) || strings.Contains(banner, "Checking your connection") {
			t.Fatalf("finishing paused banner unexpected:\n%s", banner)
		}
		if header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " "); !strings.Contains(header, "finishing the current pass") {
			t.Errorf("header missing finishing chip:\n%s", header)
		}
		// Paused before any dispatch is not finishing.
		idle := press(t, watchModelOn(t, newFakeWatchClock()), "p")
		if idle.watchPauseState().finishing {
			t.Error("paused before dispatch reported finishing=true")
		}
	})
}

func TestWatchPauseUnobservedSpansAndIncidentClock(t *testing.T) {
	t.Run("incident duration freezes at lastPassAt while paused and resumes after", func(t *testing.T) {
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		link.down.Store(true)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		open, ok := m.incidents.Active()
		if !ok {
			t.Fatal("failing pass did not open incident")
		}
		lastPass := m.lastPassAt

		m = togglePause(t, m)
		clock.advance(20 * time.Minute)
		if !m.observedNow().Equal(lastPass) || open.Duration(m.observedNow()) != 0 {
			t.Fatalf("paused observedNow=%v dur=%v, want %v / 0", m.observedNow(), open.Duration(m.observedNow()), lastPass)
		}
		u, cmd := m.toggleWatchPause()
		m = resumeWatchPass(t, asModel(t, u), cmd)
		if !m.observedNow().Equal(clock.Now()) {
			t.Fatalf("resumed observedNow=%v, want clock %v", m.observedNow(), clock.Now())
		}
	})

	t.Run("single observation timestamp per pass prevents false gap on pre-pause recovery", func(t *testing.T) {
		clock := newFakeWatchClock()
		clock.step = time.Millisecond
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)

		link.down.Store(true)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		open, ok := m.incidents.Active()
		if !ok || !open.Started.Equal(m.lastPassAt) {
			t.Fatalf("onset %v != lastPassAt %v", open.Started, m.lastPassAt)
		}

		link.down.Store(false)
		m = startWatchPass(t, m)
		items := m.incidents.Incidents()
		if len(items) != 1 || items[0].Active() || !items[0].Ended.Equal(m.lastPassAt) {
			t.Fatalf("recovery %v != lastPassAt %v", items[0].Ended, m.lastPassAt)
		}

		m = pauseFor(t, m, clock, 10*time.Minute)
		if note := unobservedNote(items[0], clock.Now(), m.unobservedSpans()); note != "" {
			t.Errorf("recovery before pause falsely named gap:\n%s", note)
		}
	})

	t.Run("incident spanning pause or starting inside pause gap names unobserved time", func(t *testing.T) {
		// No pause -> no note.
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		link.down.Store(true)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		link.down.Store(false)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		if note := unobservedNote(m.incidents.Incidents()[0], clock.Now(), m.unobservedSpans()); note != "" {
			t.Errorf("unpaused incident named gap:\n%s", note)
		}

		// Incident spanning a pause.
		clock = newFakeWatchClock()
		link = &tuiLink{}
		m = tuiWatchSetup(t, clock, link)
		link.down.Store(true)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		link.down.Store(false)
		m = pauseFor(t, m, clock, 10*time.Minute)
		inc := m.incidents.Incidents()[0]
		note := unobservedNote(inc, clock.Now(), m.unobservedSpans())
		if !strings.Contains(note, "Not observed while paused") || !strings.Contains(note, inc.Started.UTC().Format(time.RFC3339)) {
			t.Errorf("incident spanning pause missing note/start:\n%s", note)
		}

		// Onset inside a pause gap between healthy baseline and failing resumed pass.
		clock = newFakeWatchClock()
		link = &tuiLink{}
		m = tuiWatchSetup(t, clock, link)
		m = startWatchPass(t, m)
		observed := m.lastPassAt
		link.down.Store(true)
		m = pauseFor(t, m, clock, 10*time.Minute)
		open, ok := m.incidents.Active()
		if !ok || open.Before == nil || !open.Before.At.Equal(observed) || !open.Started.Equal(clock.now) {
			t.Fatalf("onset-in-gap bounds wrong: before=%v started=%v", open.Before, open.Started)
		}
		if !m.gapFrom.Equal(observed) || !m.gapTo.Equal(clock.now) {
			t.Fatalf("gap = %v..%v, want %v..%v", m.gapFrom, m.gapTo, observed, clock.now)
		}
		if note := unobservedNote(open, clock.Now(), m.unobservedSpans()); !strings.Contains(note, "Not observed while paused") || !m.watchPauseState().includesPause(open) {
			t.Errorf("onset inside pause gap omitted from viewer or header: %q", note)
		}
	})

	t.Run("pause spans stay bounded, keep spans overlapping retained incidents, and clear on target switch", func(t *testing.T) {
		// Healthy cycles keep spans <= MaxIncidents and runHistory <= watchRuns.
		clock := newFakeWatchClock()
		link := &tuiLink{}
		m := tuiWatchSetup(t, clock, link)
		for range max(incident.MaxIncidents, watchRuns) + 2 {
			m = pauseFor(t, m, clock, 10*time.Second)
		}
		if len(m.unobserved) > incident.MaxIncidents || len(m.runHistory[diagnostic.ProbeTargetTCP]) > watchRuns || len(m.incidents.Incidents()) != 0 {
			t.Fatalf("bounds violated: spans=%d history=%d incidents=%d",
				len(m.unobserved), len(m.runHistory[diagnostic.ProbeTargetTCP]), len(m.incidents.Incidents()))
		}

		// Target switch clears old pause spans.
		m.applyTarget(mustTarget(t, "other.example:443"), true)
		if len(m.unobservedSpans()) != 0 {
			t.Fatalf("target switch kept pause spans: %v", m.unobservedSpans())
		}

		// Long outage with > MaxIncidents pauses retains every overlapping pause through recovery.
		clock = newFakeWatchClock()
		link = &tuiLink{}
		m = tuiWatchSetup(t, clock, link)
		link.down.Store(true)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)

		const pauses = incident.MaxIncidents + 2
		m = pauseFor(t, m, clock, time.Minute)
		first := m.unobservedSpans()[0]
		wantFirst := first.from.UTC().Format(time.RFC3339) + " to " + first.to.UTC().Format(time.RFC3339)
		for range pauses - 1 {
			m = pauseFor(t, m, clock, time.Minute)
		}
		open, ok := m.incidents.Active()
		if !ok {
			t.Fatal("expected open incident")
		}
		note := unobservedNote(open, clock.Now(), m.unobservedSpans())
		if got := strings.Count(note, " to "); got != pauses || !strings.Contains(note, wantFirst) {
			t.Fatalf("open incident named %d/%d pauses (first=%v):\n%s", got, pauses, strings.Contains(note, wantFirst), note)
		}

		link.down.Store(false)
		clock.advance(time.Minute)
		m = startWatchPass(t, m)
		closed := m.incidents.Incidents()[0]
		if closed.Active() || !strings.Contains(unobservedNote(closed, clock.Now(), m.unobservedSpans()), wantFirst) {
			t.Fatal("recovered incident dropped its first overlapping pause")
		}
	})
}

func TestWatchPauseKeysMenuAndPresentation(t *testing.T) {
	pauseRow := func(items []actionItem) int {
		for i, item := range items {
			if item.act == actPause {
				return i
			}
		}
		return -1
	}
	toolRow := func(items []actionItem, key string) (actionItem, bool) {
		for _, item := range items {
			if item.act == actNone && item.hotkey == key {
				return item, true
			}
		}
		return actionItem{}, false
	}
	withTools := func(m model) model {
		for i := range m.tools {
			m.tools[i].Available = true
		}
		return m
	}

	t.Run("p key resolves only in Watch Mode, yields to modals, and updates menu/cheatsheet/hints", func(t *testing.T) {
		oldLookPath := toolLookPath
		toolLookPath = func(bin string) (string, error) { return bin, nil }
		t.Cleanup(func() { toolLookPath = oldLookPath })

		if act, _ := watchModel(t).resolveKey(ctxList, "p"); act != actPause {
			t.Fatalf("watch p resolved to %v, want actPause", act)
		}
		for _, preset := range KeyPresets() {
			km, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			oneShot := newModel(mustTarget(t, "example.com:443"), false)
			oneShot.keys = km
			if act, pending := oneShot.resolveKey(ctxList, "p"); act != actNone || pending != nil {
				t.Errorf("%s one-shot: p resolved to %v, want actNone", preset, act)
			}
		}

		// Toggling p pauses/resumes without launching ping.
		m := withTools(watchModel(t))
		m = pressed(t, m, keyPress("p"))
		if !m.paused || m.cur.name != "" {
			t.Fatalf("p pause: paused=%v job=%q", m.paused, m.cur.name)
		}
		m = pressed(t, m, keyPress("p"))
		if m.paused {
			t.Fatal("second p did not resume")
		}

		// Every modal consumes p rather than pausing.
		for _, tc := range []struct {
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
				m.confirmTool = &Tool{Key: "n", Name: "port scan", Bin: "nmap",
					Build: func(*diagnostic.Target, net.IP) ([]string, []string, string) { return nil, nil, "nmap" }}
			}},
		} {
			mm := watchModel(t)
			tc.open(&mm)
			mm = asModel(t, must(mm.Update(keyPress("p"))))
			if mm.paused {
				t.Errorf("p paused through %s modal", tc.name)
			}
		}

		// Actions menu: Watch-only pause row toggles label & runs; ping hides key in Watch and keeps it in one-shot.
		wm := withTools(watchModel(t))
		items := wm.actionItems()
		idx := pauseRow(items)
		if idx < 0 || items[idx].name != "Pause watch" || items[idx].key != "p" || items[idx].group != groupSession {
			t.Fatalf("watch pause menu row = %+v", items)
		}
		if ping, ok := toolRow(items, "p"); !ok || ping.key != "" {
			t.Fatalf("watch ping row = %+v, want empty visible key", ping)
		}
		wm.actionsOpen = true
		wm.selectRow(items, idx)
		wm = asModel(t, must(wm.Update(keyPress("enter"))))
		if !wm.paused || wm.actionsOpen {
			t.Fatal("enter on Pause watch did not pause and close menu")
		}
		if items2 := wm.actionItems(); items2[pauseRow(items2)].name != "Resume watch" {
			t.Errorf("paused menu label = %q, want Resume watch", items2[pauseRow(items2)].name)
		}

		om := withTools(newModel(mustTarget(t, "example.com:443"), false))
		if pauseRow(om.actionItems()) >= 0 {
			t.Error("one-shot Actions menu offered pause")
		}
		if ping, ok := toolRow(om.actionItems(), "p"); !ok || ping.key != "p" {
			t.Fatalf("one-shot ping row = %+v, want key p", ping)
		}

		// Help sheet and next-step hint steer away from p in Watch Mode, keep p in one-shot.
		wm.width, om.width = 200, 200
		if sheet := ansi.Strip(wm.helpContent()); !strings.Contains(sheet, "pause or resume watching") || !strings.Contains(sheet, "(in Actions)") {
			t.Errorf("watch cheatsheet missing pause/ping notes:\n%s", sheet)
		}
		if sheet := ansi.Strip(om.helpContent()); strings.Contains(sheet, "pause or resume watching") || strings.Contains(sheet, "(in Actions)") {
			t.Errorf("one-shot cheatsheet leaked watch notes:\n%s", sheet)
		}

		internetDown := map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusFail}
		reasons := func(m model) string { m.reasons = true; return ansi.Strip(m.banner()) }
		wBanner := reasons(watchRun(t, watchModelOn(t, newFakeWatchClock()), internetDown))
		if !strings.Contains(wBanner, "Actions menu, then run ping the host (ping)") || strings.Contains(wBanner, "press p ") {
			t.Errorf("watch failing banner should point to Actions menu, not p:\n%s", wBanner)
		}
		oBanner := reasons(watchRun(t, newModel(mustTarget(t, "example.com:443"), false), internetDown))
		if !strings.Contains(oBanner, "Next: press p for ping the host (ping)") {
			t.Errorf("one-shot failing banner lost direct ping hint:\n%s", oBanner)
		}
	})

	t.Run("header chips, verdict note, non-breaking UTC, and incident-across-pause header", func(t *testing.T) {
		clock := newFakeWatchClock() // 12:00:00 UTC
		m := watchModelOn(t, clock)
		m.width = 200
		failing := map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail}
		m = watchRun(t, m, failing)

		clock.advance(2 * time.Minute)
		m = press(t, m, "p")
		header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " ")
		for _, want := range []string{"PAUSED since 12:02:00 UTC", "not observed since 12:00:00 UTC", "incident active at last pass 12:00:00 UTC"} {
			if !strings.Contains(header, want) {
				t.Errorf("paused header missing %q:\n%s", want, header)
			}
		}
		if view := ansi.Strip(m.View()); !strings.Contains(view, "This is the result from 12:00:00\u00a0UTC") {
			t.Errorf("paused view missing verdict qualification:\n%s", view)
		}

		clock.advance(7 * time.Minute)
		m = press(t, m, "p")
		clock.advance(7 * time.Second)
		m = watchRun(t, m, nil)
		m = watchRun(t, m, nil) // confirmation pass records recovery
		header = strings.Join(strings.Fields(ansi.Strip(m.headerView())), " ")
		if strings.Contains(header, "PAUSED") ||
			!strings.Contains(header, "not observed 12:00:00 UTC to 12:09:07 UTC") ||
			!strings.Contains(header, "last incident recovered at 12:09:07 UTC, includes time not observed") {
			t.Errorf("resumed header unexpected:\n%s", header)
		}

		// Non-breaking space keeps UTC attached to its timestamp on narrow wrap, and narrow header drops optional chips before session chips.
		closed := watchPause{
			lastPassAt: clock.Now(),
			gapFrom:    time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC),
			gapTo:      clock.Now(),
			asOf:       clock.Now(),
		}
		bareTime := regexp.MustCompile(`\d\d:\d\d:\d\d\s*$`)
		group := strings.Join(watchRecordChips(closed), "  ·  ")
		for _, width := range []int{40, 50, 60} {
			out := joinChips(width, "  │  ", []string{group})
			if strings.Contains(out, "\nUTC") {
				t.Errorf("width %d wrapped UTC onto its own line:\n%s", width, out)
			}
			for _, line := range strings.Split(out, "\n") {
				if bareTime.MatchString(line) {
					t.Errorf("width %d split time from UTC: %q", width, line)
				}
			}
		}
		session, record, optional := watchHeaderChips(watchPause{paused: true, pausedAt: clock.Now(), lastPassAt: clock.Now()}, 5*time.Second, incident.Incident{Started: clock.Now().Add(-time.Minute), Ended: clock.Now()}, true, 2)
		if len(session) < 2 || !slices.Equal(record, []string{"not observed since " + watchClock(clock.Now())}) || len(optional) < 2 {
			t.Fatalf("unexpected chip grouping: session=%v record=%v optional=%v", session, record, optional)
		}
	})
}

// TestPausedWatchNamesTheWayBack: a paused screen says once what it shows and names
// the key that ends the pause, in every layout and with the reader's own key.
func TestPausedWatchNamesTheWayBack(t *testing.T) {
	own := clonePreset(defaultPreset)
	own[ctxList][actPause] = []string{"z"}
	for _, keys := range []keyPreset{defaultPreset, own} {
		for _, size := range [][2]int{{100, 30}, {80, 24}, {80, 14}, {40, 12}, {32, 20}, {40, 8}, {24, 12}, {28, 6}} {
			clock := newFakeWatchClock()
			m := watchModelOn(t, clock)
			m.keys, m.width, m.height = newKeymap(keys), size[0], size[1]
			m = watchRun(t, m, nil)
			clock.advance(2 * time.Minute)
			key := m.keys.label(ctxList, actPause)
			if view := ansi.Strip(m.View()); strings.Contains(view, "Paused") {
				t.Errorf("%v: a running Watch offers to resume:\n%s", size, view)
			}
			// The next pass has begun, and none of its checks yet.
			u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
			queued := togglePause(t, asModel(t, u))
			if queued.allDone() || queued.watchPauseState().finishing || !queued.confirmedPlan() {
				t.Fatal("the pass is not queued")
			}
			m = togglePause(t, m)
			view := ansi.Strip(m.View())
			flat := strings.Join(strings.Fields(view), " ")
			wants := []string{"Paused until you press " + key + ".", "This is the result from 12:00:00 UTC; nothing is observed now.", "PAUSED since 12:02:00 UTC"}
			if size[0] < 30 {
				wants = wants[:1]
			}
			for _, want := range wants {
				if strings.Count(flat, want) != 1 {
					t.Errorf("%v: %q is there %d times:\n%s", size, want, strings.Count(flat, want), view)
				}
			}
			if rows := strings.Count(view, "\n") + 1; rows > size[1] {
				t.Errorf("%v: %d rows", size, rows)
			}
			onMap := m
			onMap.networkMap, onMap.cur.networkCIDR = true, "192.0.2.0/24"
			onMap.cur.name, onMap.cur.status = lanDiscoveryName, JobDone
			setLANHosts(&onMap, "192.0.2.1 router.lan", "192.0.2.50 printer.lan")
			onDevice := onMap
			onDevice.svc.host, onDevice.svc.name = "192.0.2.50", "printer.lan"
			for name, m := range map[string]model{"result": m, "queued pass": queued, "map": onMap, "device": onDevice} {
				m, _ = sized(t, m, size[0], size[1])
				if view := ansi.Strip(m.View()); strings.Count(strings.Join(strings.Fields(view), " "), "until you press "+key+".") != 1 {
					t.Errorf("%v: the %s does not name %s once:\n%s", size, name, key, view)
				}
				if m = sendKey(t, m, keys[ctxList][actPause][0]); m.paused {
					t.Errorf("%v: %s did not resume on the %s", size, key, name)
				}
			}
		}
	}
}

// TestALongAnswerLeavesTheWayBack: a name that fills the screen does not push the key
// that ends the pause off it.
func TestALongAnswerLeavesTheWayBack(t *testing.T) {
	host := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".example.com"
	for _, size := range [][2]int{{24, 4}, {24, 6}, {24, 7}, {24, 8}, {28, 6}, {32, 5}, {40, 5}, {40, 8}, {80, 24}} {
		clock := newFakeWatchClock()
		m := NewWithSelection(mustTarget(t, host+":443"), nil, false, true, "", "test", diagnostic.DefaultPublicDNS, true,
			diagnostic.ProbeSelection{}, func(m *model) { m.now = clock.Now }).(model)
		m.width, m.height = size[0], size[1]
		m = watchRun(t, m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
		for name, m := range map[string]model{"result": togglePause(t, m), "queued pass": togglePause(t, asModel(t, u))} {
			view := ansi.Strip(m.View())
			if strings.Count(strings.Join(strings.Fields(view), " "), "until you press p.") != 1 {
				t.Errorf("%v: the %s does not name the key once:\n%s", size, name, view)
			}
			if !strings.Contains(view, "aaaa") {
				t.Errorf("%v: the %s has no answer:\n%s", size, name, view)
			}
		}
	}
}

// TestTheResumeKeyStandsOut: the sentence that names the key is quiet, the key is not.
func TestTheResumeKeyStandsOut(t *testing.T) {
	orig := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(orig) })
	lipgloss.SetColorProfile(termenv.ANSI256)
	fresh := watchModelOn(t, newFakeWatchClock())
	for name, m := range map[string]model{"no result yet": fresh, "result": watchRun(t, fresh, nil)} {
		m.width, m.height = 100, 30
		if view := togglePause(t, m).View(); !strings.Contains(view, m.st.renderSel("p")) {
			t.Errorf("%s: the key looks like the text around it:\n%s", name, view)
		}
	}
}
