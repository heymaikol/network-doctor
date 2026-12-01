//go:build integration

package diagnostic

import (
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

// BenchmarkRealWatchInvalidate times the window under each arm of the pair. Each op
// builds its network outside the timer, so ns/op covers the window's passes only
// (divide by offGridPasses for ns per pass). Run with -benchtime=Nx and -count=1 as
// the driver does, once per arm per process, so the arms do not share a heap.
// whole/window reports the whole passes, and every op must agree.
func BenchmarkRealWatchInvalidate(b *testing.B) {
	for _, arm := range []struct {
		name       string
		invalidate bool
	}{{"control", false}, {"invalidate", true}} {
		b.Run(arm.name, func(b *testing.B) {
			b.ReportAllocs()
			var whole int
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				h := newHourRun(b, scheduleStable)
				b.StartTimer()
				got := len(stepOffGrid(h, arm.invalidate))
				if i > 0 && got != whole {
					b.Fatalf("op %d made %d whole passes, op 0 made %d", i, got, whole)
				}
				whole = got
			}
			b.ReportMetric(float64(whole), "whole/window")
		})
	}
}
