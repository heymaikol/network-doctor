//go:build integration

package diagnostic

import "testing"

// These tests show on real sockets that the controls the one-hour benchmark
// reports really change what a pass publishes. The lockstep hour checks every
// pass against the fresh oracle, but its events schedule cannot show Invalidate
// at work: the route change at pass 250 realigns the max-age grid, so pass 370
// is a whole measurement with or without the call.

// TestRealWatchInvalidateRestartsTheWholeMeasurementGrid moves the whole
// measurement grid off the max-age boundary. Passes 1 to 6 reuse rows. Invalidate
// before pass 7 makes pass 7 whole, and the next max-age whole pass falls 12
// passes later, at 19. Without the call, pass 7 would reuse rows and pass 12 would
// be whole instead.
func TestRealWatchInvalidateRestartsTheWholeMeasurementGrid(t *testing.T) {
	const invalidateAt = 7
	h := newHourRun(t, scheduleStable)
	for i := 0; i <= invalidateAt+12; i++ {
		h.advance(i)
		if i == invalidateAt {
			h.s.Invalidate()
		}
		inc := h.n.watchStep(h.s)
		want := h.n.freshStep()
		if masked, differs := h.n.checkEquivalent(i, h.clock.Now(), inc, want); len(masked) != 0 || differs {
			t.Errorf("pass %d: masked %v, diagnosis differs %v; a stable hour must never mask a pass", i, masked, differs)
		}
		switch i {
		case invalidateAt - 1:
			if inc.fresh {
				t.Errorf("pass %d was whole; the test needs it to reuse rows, or Invalidate has nothing to refuse", i)
			}
		case invalidateAt:
			if !inc.fresh || inc.attempts != 1 {
				t.Errorf("pass %d after Invalidate: fresh %v attempts %d, want a whole measurement on attempt 1", i, inc.fresh, inc.attempts)
			}
			if got := inc.traffic; got.clientHellos != 1 || got.requests != 1 || got.plainRequests != 1 {
				t.Errorf("pass %d traffic %+v, want one handshake and one request on each endpoint", i, got)
			}
		case invalidateAt + 5:
			if inc.fresh || inc.traffic.clientHellos != 0 {
				t.Errorf("pass %d: fresh %v ClientHellos %d, want reuse to resume with no handshake", i, inc.fresh, inc.traffic.clientHellos)
			}
		case invalidateAt + 12:
			if !inc.fresh {
				t.Errorf("pass %d was reused; the grid should restart at the Invalidate pass, 12 passes earlier", i)
			}
		}
	}
}

// TestRealWatchForcedPassesMeasureEveryRow pins the forced arm, which the benchmark
// reports as the reuse negative control. With Force before every pass, no row is
// reused, so the network counts match a fresh pass. Without Force, passes 1 to 11
// would reuse rows, so the test fails if Force stops working. Two max-age windows
// are enough to show that.
func TestRealWatchForcedPassesMeasureEveryRow(t *testing.T) {
	const passes = 2*realCadence + 1
	h := newHourRun(t, scheduleStable)
	for i := 0; i < passes; i++ {
		h.advance(i)
		h.pass(armForced)
	}
	tot := h.result()
	if tot.published != passes || tot.full != passes || tot.incremental != 0 || tot.discarded != 0 {
		t.Errorf("forced run published %d (full %d, incremental %d, discarded %d), want %d whole passes", tot.published, tot.full, tot.incremental, tot.discarded, passes)
	}
	if got := tot.traffic.clientHellos; got != int64(passes) {
		t.Errorf("forced run made %d ClientHellos, want %d: every pass handshakes", got, passes)
	}
	for _, id := range []ProbeID{ProbeTLS, ProbeHTTPS, ProbeHTTP} {
		if tot.runs[id] != int64(passes) {
			t.Errorf("forced run ran %s %d times, want %d", id, tot.runs[id], passes)
		}
	}
}
