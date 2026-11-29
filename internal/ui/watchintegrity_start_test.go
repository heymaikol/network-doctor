package ui

import (
	"strings"
	"testing"
	"time"
)

// Observation-integrity coverage for Watch pause, in groups committed one at a
// time. This file pins how a paused session refuses a run it was asked for.

// pausedRefusalNotice is what a paused session says when asked to start a run.
const pausedRefusalNotice = "paused: resume first"

// pausedWatchModel is a settled Watch session that has just been paused.
func pausedWatchModel(t *testing.T) (model, *fakeWatchClock, *tuiLink) {
	t.Helper()
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	return togglePause(t, m), clock, link
}

// R is a retest. While paused it is refused with a notice: no pass starts, and the
// session waits for an explicit resume.
func TestRetestWhilePausedIsRefusedWithANotice(t *testing.T) {
	m, _, link := pausedWatchModel(t)
	before := link.targets.Load()
	u, cmd := m.Update(keyPress("R"))
	m = settleWatch(t, asModel(t, u), cmd)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("R while paused ran %d target connects: a pass started while paused", got)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("R while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}

// The restart key does not open its prompt while paused. It is refused with the
// notice, so there is nothing to commit.
func TestRestartKeyWhilePausedOpensNoPrompt(t *testing.T) {
	m, _, link := pausedWatchModel(t)
	before := link.targets.Load()
	u, cmd := m.Update(keyPress("r"))
	m = settleWatch(t, asModel(t, u), cmd)
	if m.entering {
		t.Fatal("r opened the restart prompt while paused")
	}
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("r while paused ran %d target connects", got)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("r while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}

// Enter commits a prompt that was open on a live run before the pause. The commit
// is refused with the notice, through the same Enter key path the prompt uses, and
// no pass starts.
func TestRestartCommittedWhilePausedIsRefusedWithANotice(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	u, _ := m.Update(keyPress("r"))
	m = asModel(t, u)
	if !m.entering {
		t.Fatal("r did not open the restart prompt on a live run")
	}
	m.input.SetValue("example.com:443")
	m = togglePause(t, m)
	before := link.targets.Load()
	u, cmd := m.Update(keyPress("enter"))
	m = settleWatch(t, asModel(t, u), cmd)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("committing a restart while paused ran %d target connects: a pass started while paused", got)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("committing a restart while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}

// A target switch committed while paused is refused. The target stays, and the
// unobserved spans the session already holds stay as they were.
func TestTargetSwitchWhilePausedIsRefusedAndKeepsItsSpans(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	m = startWatchPass(t, m)
	// One resumed pause, so a span exists before the switch is attempted.
	m = togglePause(t, m)
	clock.advance(time.Minute)
	u, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, u), cmd)

	// The prompt is opened on the live run, then the session is paused with it open.
	u, _ = m.Update(keyPress("r"))
	m = asModel(t, u)
	if !m.entering {
		t.Fatal("r did not open the prompt on a live run")
	}
	m.input.SetValue("example.org:443")
	m = togglePause(t, m)
	spans := len(m.unobservedSpans())
	target := m.target.Raw
	before := link.targets.Load()
	u, cmd = m.Update(keyPress("enter"))
	m = settleWatch(t, asModel(t, u), cmd)
	if got := link.targets.Load() - before; got != 0 {
		t.Fatalf("a target switch while paused ran %d target connects", got)
	}
	if m.target.Raw != target {
		t.Fatalf("a target switch while paused changed the target to %q, want %q", m.target.Raw, target)
	}
	if got := len(m.unobservedSpans()); got != spans {
		t.Fatalf("a refused target switch changed the spans: %d, want %d", got, spans)
	}
	if !strings.Contains(m.notice, pausedRefusalNotice) {
		t.Fatalf("a target switch while paused set notice %q, want %q", m.notice, pausedRefusalNotice)
	}
}
