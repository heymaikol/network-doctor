package ui

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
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
func renderBenchModel(tb testing.TB) model {
	tb.Helper()
	tgt, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		tb.Fatal(err)
	}
	m := newModel(tgt, false)
	doneResults(&m, diagnostic.ProbeTargetTCP)
	m.width, m.height = 120, 40
	m.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	m.refreshAnalysis()
	tb.Logf("lipgloss color profile: %s", lipgloss.ColorProfile().Name())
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

func benchJobPaneModel(tb testing.TB, lines int, wide bool) model {
	tb.Helper()
	m := renderBenchModel(tb)
	out := make([]string, lines)
	for i := range out {
		if wide && i%2 == 0 {
			out[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: icmp_seq=%d ttl=56 time=3.4ms route=eth0 gateway=192.168.12.1 payload=0123456789abcdefghijklmnopqrstuvwxyz0123456789", i, i%254+1, i+1)
			continue
		}
		out[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: 3 ms", i, i%254+1)
	}
	m.cur = jobState{name: "ping", display: "ping example.com", status: JobRunning, lines: out}
	return m
}

// benchmarkRenderJobPane draws a running tool whose buffer holds lines output
// lines. The pane shows only the tail that fits the terminal height, so its
// cost should follow the visible rows, not the buffer length.
func benchmarkRenderJobPane(b *testing.B, lines int) {
	m := benchJobPaneModel(b, lines, false)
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

// reportRenderPercentiles measures p50 and p95 per-call latency outside the
// timed b.Loop() window so ns/op, B/op and allocs/op stay uninstrumented.
func reportRenderPercentiles(b *testing.B, samples int, fn func()) {
	b.Helper()
	b.StopTimer()
	durs := make([]int64, samples)
	for i := range durs {
		start := time.Now()
		fn()
		durs[i] = time.Since(start).Nanoseconds()
	}
	slices.Sort(durs)
	p50 := durs[(samples*50+99)/100-1]
	p95 := durs[(samples*95+99)/100-1]
	b.ReportMetric(float64(p50), "p50-ns/op")
	b.ReportMetric(float64(p95), "p95-ns/op")
}

// benchChecksRowsModel builds a finished expanded Checks model with exactly
// rows displayed check rows and rich Details evidence on the selected row.
func benchChecksRowsModel(tb testing.TB, rows, width, height int) model {
	tb.Helper()
	m := renderBenchModel(tb)
	m.expanded = true
	m.width, m.height = width, height
	// Keep the real DAG rows first, then pad to the requested displayed row count.
	for len(m.checkRows()) < rows {
		idx := len(m.probes)
		id := diagnostic.ProbeID(fmt.Sprintf("synthetic_%03d", idx))
		m.probes = append(m.probes, diagnostic.Probe{
			ID:   id,
			Name: fmt.Sprintf("Service check %03d example.com:443", idx),
		})
		status := diagnostic.StatusPass
		switch idx % 10 {
		case 3:
			status = diagnostic.StatusWarn
		case 7:
			status = diagnostic.StatusFail
		case 9:
			status = diagnostic.StatusSkip
		}
		m.results[id] = diagnostic.ProbeResult{
			ID:     id,
			Status: status,
			Detail: fmt.Sprintf("probe %03d completed in %dms", idx, 10+idx%40),
		}
	}
	if len(m.checkRows()) > rows {
		keep := m.checkRows()[:rows]
		trimmed := make([]diagnostic.Probe, 0, len(keep))
		for _, i := range keep {
			trimmed = append(trimmed, m.probes[i])
		}
		m.probes = trimmed
	}
	// Attach realistic Details evidence to the blamed TCP row and select it.
	if r, ok := m.results[diagnostic.ProbeTargetTCP]; ok {
		r.Detail = "connection refused on all resolved endpoints"
		r.Fix = "Verify the destination service is listening on port 443 and allowed by local firewall rules."
		r.Source, r.Iface = net.ParseIP("192.0.2.7"), "eth0"
		attempts := make([]diagnostic.Attempt, 16)
		for i := range attempts {
			attempts[i] = diagnostic.Attempt{
				IP:  net.IPv4(198, 51, 100, byte(i+1)),
				Dur: time.Duration(8+i) * time.Millisecond,
				Err: errors.New("connection refused"),
			}
		}
		r.Attempts = attempts
		m.results[diagnostic.ProbeTargetTCP] = r
	}
	for i, p := range m.probes {
		if p.ID == diagnostic.ProbeTargetTCP {
			m.selected = i
			break
		}
	}
	m.refreshAnalysis()
	return m
}

func setLANBenchN(m *model, hosts int) {
	m.networkMap = true
	m.cur.name = lanDiscoveryName
	m.cur.status = JobDone
	m.cur.networkCIDR = "10.0.0.0/16"
	m.cur.start = time.Date(2026, 11, 30, 11, 58, 0, 0, time.UTC)
	m.cur.dur = 2 * time.Second
	m.cur.lanNames = make(map[string]lanName, hosts/2)
	m.cur.lanHosts = make([]diagnostic.LANObservation, 0, hosts)
	for i := range hosts {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i%250 + 1)})
		ev := diagnostic.LANTCP
		if i%4 == 1 {
			ev = diagnostic.LANNeighbor
		}
		m.cur.lanHosts = append(m.cur.lanHosts, diagnostic.LANObservation{IP: ip, Evidence: ev})
		switch {
		case i%10 == 0:
			m.cur.lanNames[ip.String()] = lanName{label: fmt.Sprintf("lab-%03d", i), sshAlias: true}
		case i%3 == 0:
			m.cur.lanNames[ip.String()] = lanName{label: fmt.Sprintf("device-%03d.home.arpa", i)}
		}
	}
}

var benchSizes = [][2]int{{80, 24}, {120, 40}, {200, 60}}

func BenchmarkRenderChecksMatrix(b *testing.B) {
	for _, rows := range []int{20, 100, 500} {
		for _, sz := range benchSizes {
			name := fmt.Sprintf("rows=%d/%dx%d", rows, sz[0], sz[1])
			b.Run(name, func(b *testing.B) {
				m := benchChecksRowsModel(b, rows, sz[0], sz[1])
				b.ReportAllocs()
				for b.Loop() {
					_ = m.View()
				}
				reportRenderPercentiles(b, 100, func() { _ = m.View() })
			})
		}
	}
}

func BenchmarkRenderChecksUnchanged100(b *testing.B) {
	for _, rows := range []int{20, 100} {
		b.Run(fmt.Sprintf("rows=%d/120x40", rows), func(b *testing.B) {
			m := benchChecksRowsModel(b, rows, 120, 40)
			b.ReportAllocs()
			for b.Loop() {
				for range 100 {
					_ = m.View()
				}
			}
			b.StopTimer()
			durs := make([]int64, 100)
			for i := range durs {
				start := time.Now()
				_ = m.View()
				durs[i] = time.Since(start).Nanoseconds()
			}
			slices.Sort(durs)
			b.ReportMetric(float64(durs[49]), "p50-ns/render")
			b.ReportMetric(float64(durs[94]), "p95-ns/render")
		})
	}
}

func BenchmarkRenderLANMapMatrix(b *testing.B) {
	for _, hosts := range []int{20, 100, 500} {
		for _, sz := range benchSizes {
			name := fmt.Sprintf("rows=%d/%dx%d", hosts, sz[0], sz[1])
			b.Run(name, func(b *testing.B) {
				m := renderBenchModel(b)
				m.width, m.height = sz[0], sz[1]
				setLANBenchN(&m, hosts)
				b.ReportAllocs()
				for b.Loop() {
					_ = m.View()
				}
				reportRenderPercentiles(b, 100, func() { _ = m.View() })
			})
		}
	}
}

func BenchmarkRenderShortTerminal(b *testing.B) {
	cases := []struct {
		name  string
		build func(b *testing.B) model
	}{
		{"Checks_80x12_20rows", func(b *testing.B) model { return benchChecksRowsModel(b, 20, 80, 12) }},
		{"Checks_60x16_20rows", func(b *testing.B) model { return benchChecksRowsModel(b, 20, 60, 16) }},
		{"Checks_80x10_20rows", func(b *testing.B) model { return benchChecksRowsModel(b, 20, 80, 10) }},
		{"LANMap_80x12_100rows", func(b *testing.B) model {
			m := renderBenchModel(b)
			m.width, m.height = 80, 12
			setLANBenchN(&m, 100)
			m.mapSelected = 40
			return m
		}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			m := tc.build(b)
			b.ReportAllocs()
			for b.Loop() {
				_ = m.View()
			}
			reportRenderPercentiles(b, 100, func() { _ = m.View() })
		})
	}
}

func benchSpinnerTicks(b *testing.B, m model) {
	b.Helper()
	var tm tea.Model = m
	tick := spinner.TickMsg{ID: m.spinner.ID()}
	b.ReportAllocs()
	for b.Loop() {
		tm, _ = tm.Update(tick)
		_ = tm.View()
	}
	reportRenderPercentiles(b, 100, func() {
		tm, _ = tm.Update(tick)
		_ = tm.View()
	})
}

func BenchmarkRenderSpinner(b *testing.B) {
	b.Run("ChecksInFlight_120x40", func(b *testing.B) {
		m := renderBenchModel(b)
		m.results = make(map[diagnostic.ProbeID]diagnostic.ProbeResult)
		for i, p := range m.probes {
			m.started[p.ID] = true
			if i < len(m.probes)/2 {
				m.results[p.ID] = diagnostic.ProbeResult{ID: p.ID, Status: diagnostic.StatusPass}
			}
		}
		m.refreshAnalysis()
		benchSpinnerTicks(b, m)
	})

	b.Run("LANMapPending_120x40_100rows", func(b *testing.B) {
		m := renderBenchModel(b)
		setLANBenchN(&m, 100)
		m.cur.lanPending = make(map[string]bool, 20)
		for i := range 20 {
			ip := m.cur.lanHosts[i].IP.String()
			delete(m.cur.lanNames, ip)
			m.cur.lanPending[ip] = true
		}
		benchSpinnerTicks(b, m)
	})

	b.Run("JobRunning_120x40_500lines", func(b *testing.B) {
		m := renderBenchModel(b)
		lines := make([]string, 500)
		for i := range lines {
			lines[i] = fmt.Sprintf("64 bytes from 198.51.100.%d: icmp_seq=%d ttl=56 time=12.%d ms", i%254+1, i+1, i%10)
		}
		m.cur = jobState{
			active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
			name:    "ping",
			display: "ping example.com",
			status:  JobRunning,
			start:   time.Now().Add(-3 * time.Second),
			lines:   lines,
		}
		benchSpinnerTicks(b, m)
	})
}

func BenchmarkRenderResize(b *testing.B) {
	seq := []tea.WindowSizeMsg{
		{Width: 80, Height: 24},
		{Width: 120, Height: 40},
		{Width: 200, Height: 60},
		{Width: 60, Height: 16},
		{Width: 80, Height: 10},
		{Width: 120, Height: 40},
	}
	runSeq := func(b *testing.B, init tea.Model) {
		tm := init
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			tm, _ = tm.Update(seq[i%len(seq)])
			_ = tm.View()
		}
		idx := 0
		reportRenderPercentiles(b, 100, func() {
			tm, _ = tm.Update(seq[idx%len(seq)])
			idx++
			_ = tm.View()
		})
	}
	b.Run("Checks_100rows", func(b *testing.B) {
		runSeq(b, benchChecksRowsModel(b, 100, 120, 40))
	})
	b.Run("LANMap_100rows", func(b *testing.B) {
		m := renderBenchModel(b)
		setLANBenchN(&m, 100)
		runSeq(b, m)
	})
	b.Run("OutputViewer_500lines", func(b *testing.B) {
		m := renderBenchModel(b)
		lines := make([]string, 500)
		for i := range lines {
			lines[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: 3 ms ttl=64", i, i%254+1)
		}
		m.cur = jobState{name: "ping", display: "ping example.com", status: JobDone, lines: lines}
		m.viewing, m.follow = true, true
		m.vp = newTextViewport(m.width, m.vpHeight())
		m.refreshViewport()
		runSeq(b, m)
	})
}

func benchStreamingOutputModel(tb testing.TB, n int, viewing, wide bool) (model, ToolOutputMsg) {
	tb.Helper()
	m := renderBenchModel(tb)
	lines := make([]string, n, n+1)
	for i := range n {
		if wide && i%2 == 0 {
			lines[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: 3 ms ttl=64 route=eth0 gateway=192.168.12.1 detail=abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz", i, i%254+1)
			continue
		}
		lines[i] = fmt.Sprintf("reply %05d from 192.168.12.%d: 3 ms ttl=64", i, i%254+1)
	}
	m.cur = jobState{
		active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
		name:    "ping",
		display: "ping example.com",
		status:  JobRunning,
		start:   time.Now().Add(-5 * time.Second),
		lines:   lines,
	}
	if viewing {
		m.viewing, m.follow = true, true
		m.vp = newTextViewport(m.width, m.vpHeight())
		m.refreshViewport()
	}
	line := "reply 99999 from 192.168.12.42: 4 ms ttl=64"
	if wide {
		line = "reply 99999 from 192.168.12.42: 4 ms ttl=64 route=eth0 gateway=192.168.12.1 detail=abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz"
	}
	msg := ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: line}
	return m, msg
}

func BenchmarkRenderStreamingOutput(b *testing.B) {
	for _, tc := range []struct {
		name    string
		lines   int
		viewing bool
	}{
		{"JobPane_500lines", 500, false},
		{"JobPane_5000lines", maxJobLines, false},
		{"OutputViewer_500lines", 500, true},
		{"OutputViewer_5000lines", maxJobLines, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			base, msg := benchStreamingOutputModel(b, tc.lines, tc.viewing, false)
			b.ReportAllocs()
			for b.Loop() {
				tm, _ := base.Update(msg)
				_ = tm.View()
			}
			samples := 100
			if tc.viewing && tc.lines >= maxJobLines {
				samples = 30
			}
			reportRenderPercentiles(b, samples, func() {
				tm, _ := base.Update(msg)
				_ = tm.View()
			})
		})
	}
}

func benchWatchChecksModel(tb testing.TB, rows int) model {
	tb.Helper()
	m := benchChecksRowsModel(tb, rows, 120, 40)
	m.watch = true
	start := time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC)
	for n := range 6 {
		recordIncidentCycle(&m, start, n)
	}
	// Restore rich probe results and full 20-run sparkline histories after recording incidents.
	rich := benchChecksRowsModel(tb, rows, 120, 40)
	m.results = rich.results
	m.selected = rich.selected
	for i, p := range m.probes {
		hist := make([]diagnostic.Status, watchRuns)
		for j := range hist {
			switch (i + j) % 7 {
			case 0:
				hist[j] = diagnostic.StatusFail
			case 2:
				hist[j] = diagnostic.StatusWarn
			default:
				hist[j] = diagnostic.StatusPass
			}
		}
		m.runHistory[p.ID] = hist
	}
	m.now = func() time.Time { return start.Add(15 * time.Minute) }
	m.refreshAnalysis()
	return m
}

func BenchmarkRenderLargeHistory(b *testing.B) {
	for _, rows := range []int{20, 100} {
		b.Run(fmt.Sprintf("WatchChecks_rows=%d/120x40", rows), func(b *testing.B) {
			m := benchWatchChecksModel(b, rows)
			b.ReportAllocs()
			for b.Loop() {
				_ = m.View()
			}
			reportRenderPercentiles(b, 100, func() { _ = m.View() })
		})
	}
	b.Run("IncidentViewer_Active/120x40", func(b *testing.B) {
		m := renderBenchModel(b)
		m.watch = true
		start := time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC)
		recordWatchPass(&m, start, false, "wlan0")
		for step := 1; step <= 15; step++ {
			iface := fmt.Sprintf("wg%d", step%4)
			recordWatchPass(&m, start.Add(time.Duration(step*5)*time.Second), true, iface)
		}
		m.now = func() time.Time { return start.Add(2 * time.Minute) }
		m.openIncidentViewer()
		m.incidentRecord = true
		b.ReportAllocs()
		for b.Loop() {
			_ = m.View()
		}
		reportRenderPercentiles(b, 100, func() { _ = m.View() })
	})
}
