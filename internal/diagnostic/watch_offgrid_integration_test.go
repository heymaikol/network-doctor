//go:build integration

package diagnostic

import (
	"maps"
	"slices"
	"testing"
)

// The off-grid pair runs one short window of the stable schedule, once without
// Invalidate and once with it before a pass the max-age grid does not already make
// whole. It is not an hour: the 721-pass schedule in watch_hour_realnet_integration_test.go
// is unchanged.

const (
	// offGridPasses is one max-age window plus the pass after it, so the restarted
	// grid's whole pass shows up inside the window.
	offGridPasses = 20
	// offGridInvalidateAt is off the grid: the control makes passes 0 and 12 whole.
	offGridInvalidateAt = 7
)

// stepOffGrid runs the window's passes and returns the indices of the passes that
// published whole. Invalidate runs before pass offGridInvalidateAt when invalidate is set.
func stepOffGrid(h *hourRun, invalidate bool) []int {
	var whole []int
	for i := 0; i < offGridPasses; i++ {
		h.advance(i)
		if invalidate && i == offGridInvalidateAt {
			h.s.Invalidate()
		}
		if h.pass(armIncremental).fresh {
			whole = append(whole, i)
		}
	}
	return whole
}

// newWindowRun returns the run for one window on a network the caller shares. Its
// session, clock and run counts are new, so no Watch state carries over from an
// earlier window. Traffic is read as per-pass deltas, so the fixture's cumulative
// server counters do not leak into a later window's totals.
func newWindowRun(n *realNet) *hourRun {
	n.runs = newRunCounts()
	clock := newWatchClock()
	return &hourRun{sched: scheduleStable, n: n, clock: clock, s: NewWatchSession(clock.Now)}
}

// runWindow runs one window on n. It returns the whole passes and the run's totals.
func runWindow(n *realNet, invalidate bool) ([]int, *hourRun) {
	h := newWindowRun(n)
	return stepOffGrid(h, invalidate), h
}

// TestRealWatchInvalidateAddsOneWholePass runs the pair on real sockets. The control
// makes passes 0 and 12 whole. The invalidated arm makes pass 7 whole and restarts
// the grid, so pass 19 is whole as well: exactly one more whole pass than control.
func TestRealWatchInvalidateAddsOneWholePass(t *testing.T) {
	control := stepOffGrid(newHourRun(t, scheduleStable), false)
	invalidated := stepOffGrid(newHourRun(t, scheduleStable), true)
	if want := []int{0, 12}; !slices.Equal(control, want) {
		t.Fatalf("control whole passes %v, want %v: the pass Invalidate targets must be off the grid", control, want)
	}
	if want := []int{0, 7, 19}; !slices.Equal(invalidated, want) {
		t.Errorf("invalidated whole passes %v, want %v", invalidated, want)
	}
	if len(invalidated) != len(control)+1 {
		t.Errorf("invalidated arm made %d whole passes, control %d: want exactly one more", len(invalidated), len(control))
	}
}

// TestRealWatchWindowsShareNoWatchState runs the arms in alternation on one fixture.
// Every window of an arm must make the same whole passes, the same connection counts
// and the same run counts as the first window of that arm. A session or server counter
// left over from an earlier window would show up as a difference.
func TestRealWatchWindowsShareNoWatchState(t *testing.T) {
	n := newRealNet(t)
	// The run's counts read the shared network's live state, so each window's totals
	// are taken right after it runs and kept as values.
	var first [2]hourTotals
	var seen [2]bool
	for _, invalidate := range []bool{false, true, false, true, false, true} {
		whole, h := runWindow(n, invalidate)
		want, idx := 2, 0
		if invalidate {
			want, idx = 3, 1
		}
		if len(whole) != want {
			t.Errorf("window invalidate=%v made %d whole passes, want %d", invalidate, len(whole), want)
		}
		got := h.result()
		if !seen[idx] {
			first[idx], seen[idx] = got, true
			continue
		}
		base := first[idx]
		// Byte totals vary by a few bytes between runs, so they are not compared.
		base.traffic.bytesIn, base.traffic.plainBytesIn = 0, 0
		got.traffic.bytesIn, got.traffic.plainBytesIn = 0, 0
		if got.traffic != base.traffic || got.published != base.published || got.full != base.full || got.discarded != base.discarded {
			t.Errorf("invalidate=%v window totals %+v differ from its first window %+v", invalidate, got, base)
		}
		if !maps.Equal(got.runs, base.runs) {
			t.Errorf("invalidate=%v window run counts %v differ from its first window %v", invalidate, got.runs, base.runs)
		}
	}
}

// BenchmarkRealWatchInvalidate times the window under each arm of the pair. The
// fixture is built once per sub-benchmark, before the timer starts, and every op reuses
// it with a new session, clock and run counts. So ns/op covers the window's passes
// only, and the live servers and goroutines do not grow with b.N. Each op asserts its
// whole-pass count directly: 2 for control, 3 for invalidate. Run with -benchtime=20x
// and -count=1, one arm per process.
func BenchmarkRealWatchInvalidate(b *testing.B) {
	for _, arm := range []struct {
		name       string
		invalidate bool
		want       int
	}{{"control", false, 2}, {"invalidate", true, 3}} {
		b.Run(arm.name, func(b *testing.B) {
			n := newRealNet(b)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				whole, _ := runWindow(n, arm.invalidate)
				if len(whole) != arm.want {
					b.Fatalf("op %d made %d whole passes, want %d", i, len(whole), arm.want)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(arm.want), "whole/window")
		})
	}
}
