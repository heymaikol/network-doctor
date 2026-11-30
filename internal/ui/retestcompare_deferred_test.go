package ui

import (
	"testing"
)

// R under a running job queues the retest restart and binds nothing yet.
func TestDeferredRetestWaitsForItsLaunch(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	gen := m.generation
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{cancel: func() {}}}
	u, _ := m.Update(keyMsg("R"))
	got := asModel(t, u)
	if got.pending == nil || got.pending.kind != pendRestart || !got.pending.retest {
		t.Fatal("a deferred retest is not queued as a retest restart")
	}
	if got.retesting != nil {
		t.Error("a deferred retest was bound before its restart ran")
	}
	if got.generation != gen {
		t.Error("a deferred retest moved the generation before it ran")
	}
}

// The baseline of a deferred retest is the run accepted when it launches. Here
// the run R started first finishes while the second R waits behind a job, so
// that run, not the one before it, is what the deferred retest repeats.
func TestDeferredRetestRepeatsTheRunAcceptedAtItsLaunch(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	u, cmd := m.Update(keyMsg("R"))
	m = asModel(t, u)
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{cancel: func() {}}}
	u, _ = m.Update(keyMsg("R"))
	m = asModel(t, u)
	if m.pending == nil || !m.pending.retest {
		t.Fatal("the second R did not queue a retest")
	}
	m = settleWatch(t, m, cmd)
	accepted := m.accepted
	if accepted == nil || m.retestResult == nil {
		t.Fatal("the run R started first was not accepted")
	}
	m.cur.active, m.cur.status = nil, JobCanceled
	u, _ = m.runPending(m.pending)
	got := asModel(t, u)
	if got.retesting == nil {
		t.Fatal("the deferred retest bound no intent when it launched")
	}
	if got.retesting.base != accepted {
		t.Error("the deferred retest repeats a run other than the one accepted when it launched")
	}
}

// Pausing drops a queued restart, so the retest it carried goes with it.
func TestPausingDropsADeferredRetest(t *testing.T) {
	m := tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{})
	m.cur = jobState{name: "port scan", status: JobRunning, active: &job{cancel: func() {}}}
	u, _ := m.Update(keyMsg("R"))
	m = asModel(t, u)
	if m.pending == nil {
		t.Fatal("R was not queued behind the running job")
	}
	m = togglePause(t, m)
	if m.pending != nil {
		t.Error("pausing kept the queued retest")
	}
	if m.retesting != nil {
		t.Error("a dropped retest left an intent behind")
	}
}
