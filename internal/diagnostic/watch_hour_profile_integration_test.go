//go:build integration

package diagnostic

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"testing"
)

// hourProfileDirEnv names the directory that receives the window profiles of
// BenchmarkRealWatchPasses. Unset, nothing is written and the benchmark runs as
// before. Do not combine it with -test.cpuprofile: the CPU profiler is process
// wide, so the second StartCPUProfile fails.
const hourProfileDirEnv = "NETDOC_HOUR_PROFILE_DIR"

// profileWindow holds the profiles of one timed region. The CPU profile covers
// the region on every goroutine, loopback servers included. The allocation
// profiles are taken just before and just after it, so `pprof -base` leaves the
// allocations made inside it.
type profileWindow struct {
	b    *testing.B
	base string
	cpu  *os.File
}

// startProfileWindow opens a window for the current run. The file names carry
// b.N, so the calibration run of a benchmark (b.N=1) and the timed run (b.N=720)
// do not overwrite each other. It returns nil when no directory is set.
func startProfileWindow(b *testing.B, label string) *profileWindow {
	b.Helper()
	dir := os.Getenv(hourProfileDirEnv)
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		b.Fatal(err)
	}
	w := &profileWindow{b: b, base: filepath.Join(dir, fmt.Sprintf("%s-n%d", label, b.N))}
	w.writeAllocs("-allocs-before.prof")
	cpu, err := os.Create(filepath.Clean(w.base + "-cpu.prof"))
	if err != nil {
		b.Fatal(err)
	}
	if err := pprof.StartCPUProfile(cpu); err != nil {
		_ = cpu.Close()
		b.Fatalf("start CPU profile: %v", err)
	}
	w.cpu = cpu
	return w
}

// stop ends the window. Call it after the timed region's MemStats are read, so
// the profile writes below are not counted in the region.
func (w *profileWindow) stop() {
	if w == nil {
		return
	}
	pprof.StopCPUProfile()
	if err := w.cpu.Close(); err != nil {
		w.b.Fatal(err)
	}
	w.writeAllocs("-allocs-after.prof")
}

// writeAllocs writes the allocation profile as of the last completed collection,
// which is why it collects first, as the testing package does for -test.memprofile.
func (w *profileWindow) writeAllocs(suffix string) {
	w.b.Helper()
	runtime.GC()
	f, err := os.Create(filepath.Clean(w.base + suffix))
	if err != nil {
		w.b.Fatal(err)
	}
	defer f.Close()
	if err := pprof.Lookup("allocs").WriteTo(f, 0); err != nil {
		w.b.Fatal(err)
	}
}
