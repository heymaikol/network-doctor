// Deterministic allocation budgets for hot TUI rendering paths.
//
// Everything here counts heap allocations and allocated bytes under a pinned
// TrueColor Lip Gloss renderer and fixed tool inventory rather than measuring
// wall-clock latency, so CI runner load and host PATH/OS differences cannot
// turn a gate into a flake. Ceilings include portable headroom over measured
// baselines while paired scaling assertions catch O(visible) views reverting
// to O(total) work or cache invalidation regressions.

package ui

import (
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

// Package-level sink prevents the compiler from optimizing away rendered frames.
var allocBudgetSink string

// Fixed tool inventory isolates allocation budgets from host PATH lookups and
// OS-specific tool availability (e.g., whether traceroute is installed).
var fixedBudgetTools = []Tool{
	{Key: "I", Name: "route table", Available: true},
	{Key: "s", Name: "open sockets", Available: true},
	{Key: "p", Name: "ping the host", Available: true},
	{Key: "d", Name: "DNS lookup", Available: true},
	{Key: "t", Name: "trace the path", Available: true},
}

func pinBudgetTools(m model) model {
	m.tools = fixedBudgetTools
	return m
}

// measureAllocsAndBytes counts allocations and allocated bytes per call.
// Callers must stay sequential (never t.Parallel) while reading global MemStats.
func measureAllocsAndBytes(t *testing.T, name string, runs uint64, maxAllocs float64, fn func()) (allocs, bytes float64) {
	t.Helper()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	// A collection in the middle would empty the pools that fn draws from.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer func(rate int) { runtime.MemProfileRate = rate }(runtime.MemProfileRate)
	runtime.MemProfileRate = 1 // record every allocation, with its stack
	bytesBefore := bytesOfDraws()
	fn() // warm up one-time lazy initializers before counting
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	drawAll(runs, fn)
	runtime.ReadMemStats(&after)
	// Match testing.AllocsPerRun's integer division so a single stray runtime
	// or background allocation cannot turn a 0-alloc check into 0.02 > 0.
	allocs = float64((after.Mallocs - before.Mallocs) / runs)
	// A stray one of 300 bytes would still be 6 B/op, so bytes count by origin.
	bytes = math.Floor(float64(bytesOfDraws()-bytesBefore) / float64(runs))
	t.Logf("%s: %.0f allocs/op, %.0f B/op (budget <= %.0f allocs/op)", name, allocs, bytes, maxAllocs)
	if allocs > maxAllocs {
		t.Errorf("%s allocated %.0f times/op, over budget %.0f", name, allocs, maxAllocs)
	}
	return allocs, bytes
}

// drawAll is the mark in a stack by which bytesOfDraws knows the measured draws.
func drawAll(runs uint64, fn func()) {
	for range runs {
		fn()
	}
}

// bytesOfDraws returns the bytes allocated under drawAll so far. A stack that
// was cut off counts as well. The profile leaves out an allocation of less than
// 16 bytes that fits into a block already begun; the allocation count has it.
func bytesOfDraws() (bytes int64) {
	runtime.GC() // the profile shows an allocation
	runtime.GC() // after the second collection
	var records []runtime.MemProfileRecord
	n, ok := runtime.MemProfile(nil, true)
	for !ok {
		records = make([]runtime.MemProfileRecord, n+100)
		n, ok = runtime.MemProfile(records, true)
	}
	for _, record := range records[:n] {
		stack := record.Stack()
		drawn := len(stack) == len(record.Stack0)
		frames := runtime.CallersFrames(stack)
		for more := true; more && !drawn; {
			var frame runtime.Frame
			frame, more = frames.Next()
			drawn = strings.HasSuffix(frame.Function, "/ui.drawAll")
		}
		if drawn {
			bytes += record.AllocBytes
		}
	}
	return bytes
}

var allocControlSink []byte

// What a draw allocates has to show, even if only the first one does. Both
// numbers are rounded down per draw, so less than a byte per draw does not. What
// another goroutine allocates in the meantime must not be blamed on the draws.
func TestMeasuredBytesAreThoseOfTheDraws(t *testing.T) {
	allocate := func() { allocControlSink = make([]byte, 320) }
	ask, done := make(chan bool), make(chan bool)
	defer close(ask)
	go func() {
		for stray := range ask {
			if stray {
				allocate()
			}
			done <- true
		}
	}()
	never := func(int) bool { return false }
	first := func(draw int) bool { return draw == 1 }
	always := func(int) bool { return true }
	for _, tc := range []struct {
		name          string
		drawn, stray  func(draw int) bool
		allocs, bytes float64
	}{
		{"nothing", never, never, 0, 0},
		{"first draw", first, never, 0, 320 / 50},
		{"two of three draws", func(draw int) bool { return draw%3 != 0 }, never, 0, 34 * 320 / 50},
		{"every draw", always, never, 1, 320},
		{"one stray", never, first, 0, 0},
		{"stray in every draw", never, always, 1, 0},
		{"first draw and one stray", first, first, 0, 320 / 50},
	} {
		draw := 0 // the warm-up
		allocs, bytes := measureAllocsAndBytes(t, tc.name, 50, 1, func() {
			ask <- tc.stray(draw)
			<-done
			if tc.drawn(draw) {
				allocate()
			}
			draw++
		})
		if allocs != tc.allocs || bytes != tc.bytes {
			t.Errorf("%s: %.0f allocs/op, %.0f B/op, want %.0f and %.0f", tc.name, allocs, bytes, tc.allocs, tc.bytes)
		}
	}
}

// assertScalingBytes enforces a TotalAlloc bytes/op delta on non-race runs.
// Under -race, Go's sync.Pool.Put randomly drops 25% of pooled buffers
// (fastrandn(4) == 0), injecting +/-20 KB/op noise into TotalAlloc; allocs/op
// ceilings and alloc-count scaling deltas still run under -race.
func assertScalingBytes(t *testing.T, label string, smallBytes, largeBytes, maxDelta float64) {
	t.Helper()
	if raceDetectorEnabled {
		return
	}
	if delta := largeBytes - smallBytes; delta > maxDelta {
		t.Errorf("%s bytes grew by %.0f B/op (%.0f -> %.0f), over O(visible) delta %.0f",
			label, delta, smallBytes, largeBytes, maxDelta)
	}
}

// TestRenderAllocBudgets bounds the cost of a frame. The smaller size of each
// scaling pair already fills the 40 rows of the screen, so both sizes show as
// many rows and only the cost of what is not shown can differ.
func TestRenderAllocBudgets(t *testing.T) {
	withTestRenderer(t, termenv.TrueColor, true)

	t.Run("ChecksUnchanged", func(t *testing.T) {
		m := pinBudgetTools(renderBenchModel(t))
		measureAllocsAndBytes(t, "ChecksUnchanged/120x40", 50, 130, func() {
			allocBudgetSink = m.View()
		})
	})

	t.Run("ChecksCursorStep", func(t *testing.T) {
		var tm tea.Model = pinBudgetTools(renderBenchModel(t))
		down, up := tea.KeyMsg{Type: tea.KeyDown}, tea.KeyMsg{Type: tea.KeyUp}
		step := 0
		measureAllocsAndBytes(t, "ChecksCursorStep/120x40", 50, 140, func() {
			key := down
			if step%2 == 1 {
				key = up
			}
			step++
			tm, _ = tm.Update(key)
			allocBudgetSink = tm.View()
		})
	})

	// Without a site the path strip gives way on a short screen. Then it must
	// not have been drawn either: that takes 5 allocations or more. A frame takes
	// the same number each time, so the limit stays below what a frame with a strip
	// drawn in vain takes. A race build takes up to 8 percent more: it keeps fewer
	// values on the stack, and its sync.Pool drops one printer in four. There the
	// limit is a tenth more, and only the normal build notices a single strip.
	for _, tc := range []struct {
		name                  string
		failed                diagnostic.ProbeID
		width, height, allocs int
	}{
		{"InternetFails", diagnostic.ProbeInternet, 80, 24, 78},
		{"InternetFails", diagnostic.ProbeInternet, 40, 12, 144},
		{"NamesFail", diagnostic.ProbeDNS, 80, 24, 78},
		{"NamesFail", diagnostic.ProbeDNS, 40, 12, 146},
	} {
		t.Run(fmt.Sprintf("PathThatDoesNotFit/%s/%dx%d", tc.name, tc.width, tc.height), func(t *testing.T) {
			m := pinBudgetTools(newModel(nil, false))
			finishedRun(&m, map[diagnostic.ProbeID]diagnostic.Status{tc.failed: diagnostic.StatusFail})
			m.refreshAnalysis()
			m.width, m.height = tc.width, tc.height
			if v := ansi.Strip(m.View()); strings.Contains(v, "→ ") {
				t.Fatalf("the strip fits, so this measures nothing:\n%s", v)
			}
			drawn := testing.AllocsPerRun(50, func() { allocBudgetSink = m.pathView() })
			planned := testing.AllocsPerRun(50, func() { m.drawPath(nil) })
			t.Logf("strip drawn %.0f, only planned %.0f", drawn, planned)
			if planned > 0 {
				t.Errorf("planning the strip takes %.0f allocations", planned)
			}
			budget := float64(tc.allocs + 3)
			if raceDetectorEnabled {
				budget = float64(tc.allocs + tc.allocs/10)
			}
			measureAllocsAndBytes(t, t.Name(), 50, budget, func() { allocBudgetSink = m.View() })
		})
	}

	t.Run("NetworkMapVisibleScaling", func(t *testing.T) {
		// setLANBenchN exercises both dotted-domain stripping and SSH-alias rows.
		m40 := pinBudgetTools(renderBenchModel(t))
		setLANBenchN(&m40, 40)
		a40, b40 := measureAllocsAndBytes(t, "NetworkMap/40hosts", 50, 160, func() {
			allocBudgetSink = m40.View()
		})

		m254 := pinBudgetTools(renderBenchModel(t))
		setLANBenchN(&m254, 254)
		a254, b254 := measureAllocsAndBytes(t, "NetworkMap/254hosts", 50, 160, func() {
			allocBudgetSink = m254.View()
		})

		const maxScalingAllocs = 10
		if delta := a254 - a40; delta > maxScalingAllocs {
			t.Errorf("NetworkMap allocs grew by %.1f from 40 hosts (%.1f) to 254 hosts (%.1f), over O(visible) delta %d",
				delta, a40, a254, maxScalingAllocs)
		}
		assertScalingBytes(t, "NetworkMap (40 -> 254 hosts)", b40, b254, 4096)
	})

	t.Run("HelpOverlay", func(t *testing.T) {
		baseFit := pinBudgetTools(renderBenchModel(t))
		baseFit.width, baseFit.height = 120, 60
		openKey := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}}

		measureAllocsAndBytes(t, "HelpOverlay/OpenAndRenderFit", 50, 40, func() {
			u, _ := baseFit.Update(openKey)
			allocBudgetSink = u.View()
		})

		openedFit, _ := baseFit.Update(openKey)
		_, redrawBytes := measureAllocsAndBytes(t, "HelpOverlay/RedrawFitCached", 50, 0, func() {
			allocBudgetSink = openedFit.View()
		})
		if redrawBytes > 0 {
			t.Errorf("HelpOverlay/RedrawFitCached allocated %.0f B/op, want 0", redrawBytes)
		}

		baseScroll := pinBudgetTools(renderBenchModel(t))
		baseScroll.width, baseScroll.height = 80, 24
		openedScroll, _ := baseScroll.Update(openKey)
		down, up := tea.KeyMsg{Type: tea.KeyDown}, tea.KeyMsg{Type: tea.KeyUp}
		step := 0
		measureAllocsAndBytes(t, "HelpOverlay/ScrollStep", 50, 20, func() {
			key := down
			if step%2 == 1 {
				key = up
			}
			step++
			openedScroll, _ = openedScroll.Update(key)
			allocBudgetSink = openedScroll.View()
		})
	})

	t.Run("OutputViewerStreamingScaling", func(t *testing.T) {
		// Over-width lines (>120 cols) ensure any regression back to full-buffer
		// wrapping explodes both allocations and allocated bytes with buffer size.
		m500, msg500 := benchStreamingOutputModel(t, 500, true, true)
		m500 = pinBudgetTools(m500)
		a500, b500 := measureAllocsAndBytes(t, "OutputViewer/StreamAppend/500lines", 30, 150, func() {
			tm, _ := m500.Update(msg500)
			allocBudgetSink = tm.View()
		})

		m5000, msg5000 := benchStreamingOutputModel(t, maxJobLines, true, true)
		m5000 = pinBudgetTools(m5000)
		a5000, b5000 := measureAllocsAndBytes(t, "OutputViewer/StreamAppend/5000lines", 30, 150, func() {
			tm, _ := m5000.Update(msg5000)
			allocBudgetSink = tm.View()
		})

		const maxScalingAllocs = 15
		if delta := a5000 - a500; delta > maxScalingAllocs {
			t.Errorf("OutputViewer streaming allocs grew by %.1f from 500 lines (%.1f) to %d lines (%.1f), over O(visible) delta %d",
				delta, a500, maxJobLines, a5000, maxScalingAllocs)
		}
		assertScalingBytes(t, "OutputViewer streaming (500 -> 5000 lines)", b500, b5000, 16384)
	})

	t.Run("JobPaneVisibleScaling", func(t *testing.T) {
		const smallJob = 40
		mSmall := pinBudgetTools(benchJobPaneModel(t, smallJob, true))
		aSmall, bSmall := measureAllocsAndBytes(t, "JobPane/40lines", 50, 200, func() {
			allocBudgetSink = mSmall.View()
		})

		mStress := pinBudgetTools(benchJobPaneModel(t, maxJobLines, true))
		aStress, bStress := measureAllocsAndBytes(t, "JobPane/5000lines", 50, 200, func() {
			allocBudgetSink = mStress.View()
		})

		const maxScalingAllocs = 15
		if delta := aStress - aSmall; delta > maxScalingAllocs {
			t.Errorf("JobPane allocs grew by %.1f from %d lines (%.1f) to %d lines (%.1f), over O(visible) delta %d",
				delta, smallJob, aSmall, maxJobLines, aStress, maxScalingAllocs)
		}
		assertScalingBytes(t, "JobPane (40 -> 5000 lines)", bSmall, bStress, 4096)
	})

	t.Run("WatchChecksVisibleScaling", func(t *testing.T) {
		m40 := pinBudgetTools(benchWatchChecksModel(t, 40))
		a40, b40 := measureAllocsAndBytes(t, "WatchChecks/40rows", 30, 380, func() {
			allocBudgetSink = m40.View()
		})

		m100 := pinBudgetTools(benchWatchChecksModel(t, 100))
		a100, b100 := measureAllocsAndBytes(t, "WatchChecks/100rows", 30, 380, func() {
			allocBudgetSink = m100.View()
		})

		const maxScalingAllocs = 20
		if delta := a100 - a40; delta > maxScalingAllocs {
			t.Errorf("WatchChecks allocs grew by %.1f from 40 rows (%.1f) to 100 rows (%.1f), over O(visible) delta %d",
				delta, a40, a100, maxScalingAllocs)
		}
		assertScalingBytes(t, "WatchChecks (40 -> 100 rows)", b40, b100, 8192)
	})
}
