package ui

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// agingGraph is the fake network with the target connect moving the clock past
// the pass window on each of the next runs that *left allows. Publish refuses a
// pass that finishes outside its window, and that is the only way a forced
// retest is refused.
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

// A pass held unconfirmed while paused answers nothing, so the retest that
// started it loses its intent and no comparison is made.
func TestAPausedRetestHeldUnconfirmedDropsItsIntent(t *testing.T) {
	link := &tuiLink{}
	clock := newFakeWatchClock()
	m := tuiWatchSetup(t, clock, link)
	kept := m.accepted
	graph, left := agingGraph(m.target, link, clock)
	m.graph = graph
	left.Store(1)
	u, cmd := m.Update(keyMsg("R"))
	m = asModel(t, u)
	if m.retesting == nil {
		t.Fatal("R recorded no intent")
	}
	m = togglePause(t, m)
	m = settleWatch(t, m, cmd)
	if !m.paused {
		t.Fatal("the session was not paused when the pass finished")
	}
	if m.retesting != nil {
		t.Error("a held retest kept its intent")
	}
	if m.retestResult != nil {
		t.Error("a held retest produced a comparison")
	}
	if m.accepted != kept {
		t.Error("a held pass replaced the accepted run")
	}
}
