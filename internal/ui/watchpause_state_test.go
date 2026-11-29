package ui

import (
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// togglePause runs the pause key's action on m, as the Watch key does.
func togglePause(t *testing.T, m model) model {
	t.Helper()
	u, _ := m.toggleWatchPause()
	return asModel(t, u)
}

// resumeWatchPass runs a resume's commands the way the program does, and
// delivers the watch message the resume starts. settleWatch drops watch
// messages, because a tick is a timer; a resume's message is not a timer, so it
// is delivered here.
func resumeWatchPass(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	w, ok := resumeMessage(cmd)
	if !ok {
		t.Fatal("resume did not start a pass")
	}
	u, next := m.Update(w)
	return settleWatch(t, asModel(t, u), next)
}

// resumeMessage runs a resume's command and returns the watch message that starts
// its pass. A resume batches that message with the spinner's tick, so the batch is
// run and the message is picked out of it.
func resumeMessage(cmd tea.Cmd) (watchMsg, bool) {
	for _, msg := range runCmds(cmd) {
		if w, ok := msg.(watchMsg); ok {
			return w, true
		}
	}
	return watchMsg{}, false
}

// TestPausedWatchStartsNoPassFromAQueuedTick: a tick armed before the pause
// fires while paused, and it must not start a pass. Nothing is armed while
// paused either, so the gate is checked directly as well.
func TestPausedWatchStartsNoPassFromAQueuedTick(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	queued := m.tickSeq // the tick the first pass armed when it completed
	m = togglePause(t, m)
	if !m.paused {
		t.Fatal("pause did not take")
	}
	if m.watchCmd() != nil {
		t.Fatal("a paused session armed a tick")
	}
	before, gen := link.targets.Load(), m.generation
	u, _ := m.Update(watchMsg{gen: gen, seq: queued})
	m = asModel(t, u)
	if got := link.targets.Load(); got != before {
		t.Fatalf("a queued tick started a pass while paused: target connects %d, want %d", got, before)
	}
	if m.generation != gen {
		t.Fatal("a queued tick restarted the run while paused")
	}
}

// TestStaleTickAfterRepeatedToggleIsDropped: each pause and resume invalidates
// the tick armed before it. Two toggles leave two resume messages in flight, and
// only the current one may start a pass.
func TestStaleTickAfterRepeatedToggleIsDropped(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	m = togglePause(t, m) // pause
	u, first := m.toggleWatchPause()
	m = asModel(t, u) // resume: its message carries seq 2
	m = togglePause(t, m)
	u, second := m.toggleWatchPause()
	m = asModel(t, u) // resume again: seq 4
	if m.paused {
		t.Fatal("second resume left the session paused")
	}

	before := link.targets.Load()
	msg, ok := resumeMessage(first)
	if !ok {
		t.Fatal("the first resume did not return its tick message")
	}
	u, _ = m.Update(msg)
	if got := link.targets.Load(); got != before {
		t.Fatalf("a superseded resume message ran a pass: %d connects, want %d", got, before)
	}
	m = asModel(t, u)
	m = resumeWatchPass(t, m, second)
	if link.targets.Load() == before {
		t.Fatal("the current resume did not start a pass")
	}
}

// TestResumeStartsAFreshPassMeasuringEveryCheck: a resume after a completed pass
// opens a gap from the last published pass to the resume, and the pass it starts
// measures every row, even though the rows would still be inside the reuse age.
func TestResumeStartsAFreshPassMeasuringEveryCheck(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	lastBefore := m.lastPassAt
	if lastBefore.IsZero() {
		t.Fatal("the first pass did not record a last pass time")
	}

	m = togglePause(t, m)
	clock.advance(30 * time.Second)
	u, cmd := m.toggleWatchPause()
	m = asModel(t, u)
	before := link.targets.Load()
	m = resumeWatchPass(t, m, cmd)

	if m.paused {
		t.Fatal("resume left the session paused")
	}
	if got := link.targets.Load(); got != before+1 {
		t.Fatalf("the resumed pass connected the target %d times, want a fresh measurement", got-before)
	}
	if m.pass == nil || !m.pass.Fresh() {
		t.Fatal("the resumed pass reused a row; it must measure every check")
	}
	if !m.gapFrom.Equal(lastBefore) {
		t.Fatalf("gap starts at %v, want the last published pass %v", m.gapFrom, lastBefore)
	}
	if got := m.gapTo.Sub(m.gapFrom); got != 30*time.Second {
		t.Fatalf("gap spans %v, want the 30s the session was paused", got)
	}
}

// TestPauseDuringAPassLetsItFinishWithoutArmingAnother: a pass in flight at the
// pause completes and is recorded, and it arms no tick while paused.
func TestPauseDuringAPassLetsItFinishWithoutArmingAnother(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	target := mustTarget(t, "example.com:443")
	m := watchModelOn(t, clock)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe { return tuiFakeProbes(target, link) }
	m.buildPass()

	u, cmd := m.Update(scheduleMsg{gen: m.generation})
	m = asModel(t, u)
	m = togglePause(t, m) // the pass has been started, its probes have not run
	m = settleWatch(t, m, cmd)

	if !m.allDone() {
		t.Fatal("the pass in flight at the pause did not finish")
	}
	if m.lastPassAt.IsZero() {
		t.Fatal("the pass that finished during the pause was not recorded as observed")
	}
	if m.watchCmd() != nil {
		t.Fatal("the pass that finished during the pause armed another tick")
	}
	if got := link.targets.Load(); got != 1 {
		t.Fatalf("the pause started %d passes' worth of target connects, want the one in flight", got)
	}
}

// TestResumeDuringAPassOpensNoGapAndForcesTheNextPass: a pass started before the
// pause is still running at resume. Resume starts no second pass, opens no gap,
// and the pass after it measures every row.
func TestResumeDuringAPassOpensNoGapAndForcesTheNextPass(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	u, startCmd := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m = togglePause(t, m)
	gen, gapFrom := m.generation, m.gapFrom
	u, resumeCmd := m.toggleWatchPause()
	m = asModel(t, u)
	if m.generation != gen {
		t.Fatal("resume during a pass restarted the run")
	}
	if !m.gapFrom.Equal(gapFrom) {
		t.Fatal("resume during a pass opened a gap")
	}
	if resumeCmd != nil {
		t.Fatal("resume during a pass started a second pass")
	}
	m = settleWatch(t, m, startCmd)
	if !m.allDone() {
		t.Fatal("the pass started before the pause did not finish")
	}
	if m.watchCmd() == nil {
		t.Fatal("the pass that finished after resume did not arm the next tick")
	}

	before, runs := link.targets.Load(), link.runs.Load()
	u, next := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = settleWatch(t, asModel(t, u), next)
	if got := link.targets.Load(); got != before+1 {
		t.Fatalf("the pass after resume connected the target %d times, want a fresh measurement", got-before)
	}
	// The target connect runs on every pass, so it cannot show reuse. Every row
	// must run, and the pass must say it measured them all.
	if got := link.runs.Load() - runs; got != int64(len(m.probes)) {
		t.Fatalf("the pass after resume ran %d rows, want all %d measured afresh", got, len(m.probes))
	}
	if m.pass == nil || !m.pass.Fresh() {
		t.Fatal("the pass after resume reused a measurement from an earlier pass")
	}
}

// TestTargetSwitchWhilePausedIsRefused: a switch starts a pass for the new
// target, and no pass starts while paused. It is refused with a notice, and the
// target, the pause and the last observed pass stay as they were.
func TestTargetSwitchWhilePausedIsRefused(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = togglePause(t, m)
	clock.advance(time.Minute)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)
	m = togglePause(t, m)
	target, last, gen := m.target, m.lastPassAt, m.generation

	u, _ = m.restartWithTarget(mustTarget(t, "example.org:443"), true)
	got := asModel(t, u)
	if !got.paused {
		t.Fatal("a refused target switch resumed the session")
	}
	if got.target != target {
		t.Fatal("a refused target switch changed the target")
	}
	if got.generation != gen {
		t.Fatal("a refused target switch restarted the run while paused")
	}
	if !got.lastPassAt.Equal(last) {
		t.Fatalf("a refused target switch moved the last pass to %v, want %v", got.lastPassAt, last)
	}
	if got.notice != "paused: resume first" {
		t.Fatalf("a refused target switch gave notice %q", got.notice)
	}
}
