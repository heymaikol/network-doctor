package ui

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// Redraw benchmarks for issue #413. Each one times model.View(), and where the
// frame changes it also times the Update that produces the new state. The
// fixture is fixed: 120x40 geometry, the default theme, a pinned clock through
// m.now, and analysis stored before the timer starts, as production does after
// each write. None of them touch the network, a process, a file, or the
// terminal. Bubble Tea's renderer flush sits outside View, so ns/op here is
// synthetic redraw cost, not perceived UI latency. The lipgloss color profile
// is whatever stdout detects, and piped go test output reports Ascii; the
// benchmark logs the profile it ran under (run with -v to see it).

// renderBenchModel is a finished run with one failing probe, so the answer,
// the Checks section and the help line all render with real content.
func renderBenchModel(b *testing.B) model {
	b.Helper()
	tgt, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		b.Fatal(err)
	}
	m := newModel(tgt, false)
	doneResults(&m, diagnostic.ProbeTargetTCP)
	m.width, m.height = 120, 40
	m.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	m.refreshAnalysis()
	b.Logf("lipgloss color profile: %s", lipgloss.ColorProfile().Name())
	return m
}

// BenchmarkRenderChecks redraws an unchanged frame: a finished run, cursor
// where it was. It is the cost of a redraw that changes nothing on screen.
func BenchmarkRenderChecks(b *testing.B) {
	m := renderBenchModel(b)
	b.ReportAllocs()
	for b.Loop() {
		_ = m.View()
	}
}

// BenchmarkRenderChecksCursor redraws a changed frame. Each message moves the
// cursor one row and then redraws, so the timing includes the Update that
// makes the new state and the boxing of the model back into tea.Model.
func BenchmarkRenderChecksCursor(b *testing.B) {
	var m tea.Model = renderBenchModel(b)
	down, up := tea.KeyMsg{Type: tea.KeyDown}, tea.KeyMsg{Type: tea.KeyUp}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		key := down
		if i%2 == 1 {
			key = up
		}
		m, _ = m.Update(key)
		_ = m.View()
	}
}

// BenchmarkRenderStaleAnalysis renders with no stored analysis, so View first
// recomputes the diagnosis. Update stores it in production, so a normal redraw
// does not pay this. The number is diagnosis compute inside View, not drawing.
func BenchmarkRenderStaleAnalysis(b *testing.B) {
	m := renderBenchModel(b)
	m.analysisReady = false
	b.ReportAllocs()
	for b.Loop() {
		_ = m.View()
	}
}

// setLANBench fills the map with hosts addresses in one /24, the most a
// discovery sweep can list. Every third host carries a label, so both row
// shapes are drawn.
func setLANBench(m *model, hosts int) {
	m.networkMap = true
	m.cur.networkCIDR = "192.168.12.0/24"
	m.cur.lanNames = make(map[string]lanName)
	m.cur.lanHosts = make([]diagnostic.LANObservation, 0, hosts)
	for i := range hosts {
		ip := netip.AddrFrom4([4]byte{192, 168, 12, byte(i + 1)})
		m.cur.lanHosts = append(m.cur.lanHosts, diagnostic.LANObservation{IP: ip, Evidence: diagnostic.LANTCP})
		if i%3 == 0 {
			m.cur.lanNames[ip.String()] = lanName{label: fmt.Sprintf("device-%d", i)}
		}
	}
}

func benchmarkRenderNetworkMap(b *testing.B, hosts int) {
	m := renderBenchModel(b)
	setLANBench(&m, hosts)
	b.ReportAllocs()
	for b.Loop() {
		_ = m.View()
	}
}

// Small is a quiet segment, representative a home or small-office LAN, and
// stress a full /24 sweep (254 usable hosts).
func BenchmarkRenderNetworkMapSmall(b *testing.B) { benchmarkRenderNetworkMap(b, 4) }
func BenchmarkRenderNetworkMapRepresentative(b *testing.B) {
	benchmarkRenderNetworkMap(b, 24)
}
func BenchmarkRenderNetworkMapStress(b *testing.B) { benchmarkRenderNetworkMap(b, 254) }

// benchmarkRenderJobPane draws a running tool whose buffer holds lines output
// lines. The pane shows only the tail that fits the terminal height, so its
// cost should follow the visible rows, not the buffer length.
func benchmarkRenderJobPane(b *testing.B, lines int) {
	m := renderBenchModel(b)
	out := make([]string, lines)
	for i := range out {
		out[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: 3 ms", i, i%254+1)
	}
	m.cur = jobState{name: "ping", display: "ping example.com", status: JobRunning, lines: out}
	b.ReportAllocs()
	for b.Loop() {
		_ = m.View()
	}
}

// Small is the 14-line tail the pane falls back to without a height, and
// stress the ring buffer's own cap (maxJobLines).
func BenchmarkRenderJobPaneSmall(b *testing.B)          { benchmarkRenderJobPane(b, jobTailLines) }
func BenchmarkRenderJobPaneRepresentative(b *testing.B) { benchmarkRenderJobPane(b, 200) }
func BenchmarkRenderJobPaneStress(b *testing.B)         { benchmarkRenderJobPane(b, maxJobLines) }
