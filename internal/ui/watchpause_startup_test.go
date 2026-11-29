package ui

import (
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// startupWatchModel is a Watch session that has not started its first check:
// Init has queued the initial scheduleMsg, and nothing has been dispatched yet.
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

// TestPauseBeforeTheFirstCheckRunsOneCheck, ordering one: p, p, then the initial
// scheduleMsg. The first check is queued, so the pair pauses and resumes while
// it is still in flight. Resume starts nothing, and exactly one check runs with
// no span: a pause that cut no observation names no gap.
func TestPauseBeforeTheFirstCheckRunsOneCheck(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, false)

	u, _ := m.Update(keyPress("p"))
	m = asModel(t, u)
	if !m.paused {
		t.Fatal("p did not pause a session whose first check is queued")
	}
	u, cmd := m.Update(keyPress("p"))
	m = asModel(t, u)
	if m.paused {
		t.Fatal("the second p did not resume")
	}
	if cmd != nil {
		t.Fatal("resume started a pass while the first check was still queued")
	}

	u, cmd = m.Update(scheduleMsg{gen: 0})
	m = settleWatch(t, asModel(t, u), cmd)
	if !m.allDone() {
		t.Fatal("the first check did not finish")
	}
	if spans := m.unobservedSpans(); len(spans) != 0 {
		t.Fatalf("a pause before the first check named an unobserved span: %v", spans)
	}
	if got := link.targets.Load(); got != 1 {
		t.Fatalf("the first check connected the target %d times, want one pass", got)
	}
}

// TestPauseWhileTheFirstCheckIsQueuedRunsItOnce, ordering two: p, then the
// initial scheduleMsg while paused. The queued check is the pass in flight, so
// it runs and finishes during the pause. Nothing observed before the pause is
// claimed, and the next resume measures afresh.
func TestPauseWhileTheFirstCheckIsQueuedRunsItOnce(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := startupWatchModel(t, clock, link, false)

	u, _ := m.Update(keyPress("p"))
	m = asModel(t, u)
	u, cmd := m.Update(scheduleMsg{gen: 0})
	m = settleWatch(t, asModel(t, u), cmd)
	if !m.allDone() {
		t.Fatal("the queued first check did not finish during the pause")
	}
	if got := link.targets.Load(); got != 1 {
		t.Fatalf("the queued first check connected the target %d times, want one pass", got)
	}
	firstPass := m.lastPassAt
	for _, s := range m.unobservedSpans() {
		if s.from.Before(firstPass) {
			t.Fatalf("a span starts before the first observed pass: %v before %v", s.from, firstPass)
		}
	}

	u, cmd = m.Update(keyPress("p"))
	m = resumeWatchPass(t, asModel(t, u), cmd)
	if got := link.targets.Load(); got != 2 {
		t.Fatalf("after resume the target has %d connects, want one fresh pass more", got)
	}
}
