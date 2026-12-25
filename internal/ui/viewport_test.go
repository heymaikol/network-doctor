package ui

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestTextViewportParityWithBubblesViewport(t *testing.T) {
	contents := []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"single_ascii", "hello world"},
		{"crlf", "one\r\ntwo\r\nthree"},
		{"tabs_cr_spaces", "col1\tcol2\nkeep   \nbare\rreturn"},
		{"ansi_sgr", "\x1b[38;2;120;200;255mcolored\x1b[0m plain\n\x1b[1mbold\x1b[0m\n\x1b[31munclosed"},
		{"unicode_ui_glyphs", "✓ pass · ✗ fail · ←/→ scroll · ─ line"},
		{"wide_cjk_emoji_combining", "日本語テスト long line with emoji 🔥🚀 and e\u0301 combining\nsecond line"},
		{"overwide_ascii", strings.Repeat("abcdefghij", 10) + "\nshort\n" + strings.Repeat("Z", 80)},
		{"tall_multi", func() string {
			var b strings.Builder
			for i := range 60 {
				if i > 0 {
					b.WriteByte('\n')
				}
				fmt.Fprintf(&b, "line %02d: payload %d", i, i*7)
			}
			return b.String()
		}()},
	}

	sizes := [][2]int{
		{0, 0},
		{0, 5},
		{10, 0},
		{1, 1},
		{12, 3},
		{20, 5},
		{40, 10},
		{80, 25},
	}

	for _, tc := range contents {
		for _, sz := range sizes {
			w, h := sz[0], sz[1]
			ref := viewport.New(w, h)
			ref.KeyMap = viewport.KeyMap{}
			got := newTextViewport(w, h)

			ref.SetContent(tc.text)
			got.SetContent(tc.text)

			check := func(step string) {
				t.Helper()
				if got.YOffset != ref.YOffset {
					t.Fatalf("%s (%dx%d) %s: YOffset=%d want %d", tc.name, w, h, step, got.YOffset, ref.YOffset)
				}
				if got.TotalLineCount() != ref.TotalLineCount() {
					t.Fatalf("%s (%dx%d) %s: TotalLineCount=%d want %d", tc.name, w, h, step, got.TotalLineCount(), ref.TotalLineCount())
				}
				if got.AtTop() != ref.AtTop() || got.AtBottom() != ref.AtBottom() {
					t.Fatalf("%s (%dx%d) %s: AtTop/AtBottom=%v/%v want %v/%v",
						tc.name, w, h, step, got.AtTop(), got.AtBottom(), ref.AtTop(), ref.AtBottom())
				}
				if gv, rv := got.View(), ref.View(); gv != rv {
					t.Fatalf("%s (%dx%d) %s: View mismatch\ngot:  %q\nwant: %q", tc.name, w, h, step, gv, rv)
				}
			}

			check("initial")
			ref.ScrollDown(1)
			got.ScrollDown(1)
			check("ScrollDown(1)")
			ref.ScrollDown(3)
			got.ScrollDown(3)
			check("ScrollDown(3)")
			ref.ScrollUp(2)
			got.ScrollUp(2)
			check("ScrollUp(2)")
			ref.PageDown()
			got.PageDown()
			check("PageDown")
			ref.HalfPageDown()
			got.HalfPageDown()
			check("HalfPageDown")
			ref.GotoBottom()
			got.GotoBottom()
			check("GotoBottom")
			ref.HalfPageUp()
			got.HalfPageUp()
			check("HalfPageUp")
			ref.PageUp()
			got.PageUp()
			check("PageUp")
			ref.GotoTop()
			got.GotoTop()
			check("GotoTop")
			ref.SetYOffset(999)
			got.SetYOffset(999)
			check("SetYOffset(999)")
			ref.SetYOffset(-5)
			got.SetYOffset(-5)
			check("SetYOffset(-5)")

			// Resize and reset content while scrolled down.
			ref.GotoBottom()
			got.GotoBottom()
			ref.Width, ref.Height = max(w/2, 1), max(h/2, 1)
			got.Width, got.Height = max(w/2, 1), max(h/2, 1)
			ref.SetContent(tc.text)
			got.SetContent(tc.text)
			check("resize+SetContent")
		}
	}
}

func TestTextViewportValueCopyIsolation(t *testing.T) {
	for _, initial := range []int{0, 10, viewportMaxTail - 1, viewportMaxTail, 200} {
		vp := newTextViewport(40, 10)
		if initial > 0 {
			lines := make([]string, initial)
			for i := range lines {
				lines[i] = fmt.Sprintf("init-%04d", i)
			}
			vp.SetLines(lines)
		}
		origView := vp.View()
		origCount := vp.TotalLineCount()

		a := vp
		b := vp
		a.AppendLines("branch-A-1", "branch-A-2")
		b.AppendLines("branch-B-1", "branch-B-2")

		if vp.TotalLineCount() != origCount || vp.View() != origView {
			t.Fatalf("initial=%d: original viewport mutated after value copy append", initial)
		}
		a.GotoBottom()
		b.GotoBottom()
		if !strings.Contains(a.View(), "branch-A-2") || strings.Contains(a.View(), "branch-B") {
			t.Fatalf("initial=%d: branch A aliased branch B: %q", initial, a.View())
		}
		if !strings.Contains(b.View(), "branch-B-2") || strings.Contains(b.View(), "branch-A") {
			t.Fatalf("initial=%d: branch B aliased branch A: %q", initial, b.View())
		}
	}
}

func TestOutputViewerIncrementalMatchesFullRefresh(t *testing.T) {
	cases := []struct {
		name   string
		width  int
		filter string
		follow bool
	}{
		{"unfiltered_follow_wide", 80, "", true},
		{"unfiltered_paused_narrow_wrapping", 24, "", false},
		{"filtered_follow", 40, "match", true},
		{"filtered_paused", 40, "match", false},
	}
	for _, tc := range cases {
		check := func(t *testing.T) {
			m := newModel(nil, false)
			m.width, m.height = tc.width, 18
			m.cur = jobState{
				active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
				name:    "ping",
				display: "ping example.com",
				status:  JobRunning,
				start:   time.Now(),
			}
			m.viewing = true
			m.follow = tc.follow
			m.filter = tc.filter
			m.vp = newTextViewport(m.width, m.vpHeight())
			m.refreshViewport()

			totalLines := maxJobLines + 150
			for i := range totalLines {
				var line string
				switch i % 11 {
				case 0:
					line = fmt.Sprintf("match %05d: a very long wrapped output line with extra payload words %d", i, i)
				case 3:
					line = fmt.Sprintf("日本語 match %05d 🔥", i)
				case 7:
					line = fmt.Sprintf("\x1b[32m✓\x1b[0m ok line %05d", i)
				default:
					line = fmt.Sprintf("reply %05d from 192.0.2.%d: 3ms", i, i%250+1)
				}
				u, _ := m.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: line})
				m = asModel(t, u)

				if !tc.follow && i == 120 {
					m.vp.SetYOffset(15)
				}
				if i == 0 || i == 63 || i == 64 || i == 65 || i == 125 || i == maxJobLines-1 || i == maxJobLines || i == totalLines-1 {
					ref := m
					ref.refreshViewport()
					if m.vp.TotalLineCount() != ref.vp.TotalLineCount() {
						t.Fatalf("i=%d: TotalLineCount=%d want %d", i, m.vp.TotalLineCount(), ref.vp.TotalLineCount())
					}
					if m.vp.YOffset != ref.vp.YOffset {
						t.Fatalf("i=%d: YOffset=%d want %d", i, m.vp.YOffset, ref.vp.YOffset)
					}
					if got, want := m.View(), ref.View(); got != want {
						t.Fatalf("i=%d: incremental View diverged from full refresh\ngot:\n%s\nwant:\n%s", i, got, want)
					}
				}
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			// Keep the running header's time.Since stable across both full
			// renders without giving up the exact frame comparison.
			synctest.Test(t, check)
		})
	}
}

func TestOutputViewerProlongedStreamingBoundedMemory(t *testing.T) {
	m := newModel(nil, false)
	m.width, m.height = 100, 30
	m.cur = jobState{
		active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
		name:    "ping",
		display: "ping example.com",
		status:  JobRunning,
		start:   time.Now(),
	}
	m.viewing, m.follow = true, true
	m.vp = newTextViewport(m.width, m.vpHeight())
	m.refreshViewport()

	const streamed = maxJobLines * 10
	for i := range streamed {
		u, _ := m.Update(ToolOutputMsg{
			JobID:      "j1",
			Generation: m.generation,
			Line:       fmt.Sprintf("reply %06d from 192.0.2.%d: time=2.1ms", i, i%250+1),
		})
		m = asModel(t, u)
	}

	if got := m.vp.TotalLineCount(); got != maxJobLines {
		t.Fatalf("TotalLineCount = %d, want %d", got, maxJobLines)
	}
	if got := len(m.vp.lines) + len(m.vp.tail); got != maxJobLines {
		t.Fatalf("stored lines = %d, want %d", got, maxJobLines)
	}
	if cap(m.vp.lines) > maxJobLines+viewportMaxTail {
		t.Fatalf("cap(vp.lines) = %d exceeded bounded cap %d", cap(m.vp.lines), maxJobLines+viewportMaxTail)
	}
	if len(m.cur.lines) != maxJobLines {
		t.Fatalf("len(cur.lines) = %d, want %d", len(m.cur.lines), maxJobLines)
	}
}

func TestWrapTextLineByLineParity(t *testing.T) {
	samples := []string{
		"short line",
		"line one\nline two\nline three",
		"short\n" + strings.Repeat("word ", 20) + "\nshort again",
		"trailing space   \nnormal",
		"tab\tseparated\nbare\rcarriage",
		"raw\x9dosc\nspanning",
		"日本語テスト with wrapping words around column twenty\nplain",
		"\x1b[31mred across\nmultiple lines\x1b[0m",
	}
	for _, s := range samples {
		for _, w := range []int{0, 10, 20, 40, 80} {
			got := wrapText(s, w)
			lines := strings.Split(ansi.Wrap(s, w, ""), "\n")
			for i, line := range lines {
				lines[i] = strings.TrimRight(line, " ")
			}
			want := strings.Join(lines, "\n")
			if got != want {
				t.Fatalf("wrapText(%q, %d) mismatch\ngot:  %q\nwant: %q", s, w, got, want)
			}
		}
	}
}

func TestAllFiveViewportsScrollAndResize(t *testing.T) {
	// 1. Help viewport on a short terminal.
	t.Run("help", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 80, 12
		m.helping = true
		m.helpVP = newTextViewport(m.width, 1)
		m.refreshHelpViewport(true)
		if m.helpVP.TotalLineCount() <= m.helpVP.Height {
			t.Fatalf("expected scrollable help, got %d lines in height %d", m.helpVP.TotalLineCount(), m.helpVP.Height)
		}
		m.helpVP.PageDown()
		if m.helpVP.YOffset == 0 {
			t.Fatalf("help PageDown did not advance YOffset")
		}
		v := m.helpOverlay()
		if !strings.Contains(v, "lines ") {
			t.Fatalf("helpOverlay missing scroll context: %q", v)
		}
	})

	// 2. Details viewport.
	t.Run("details", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 60, 10
		m.bluetooth = &bluetoothView{text: strings.Repeat("adapter hci0 · status up · 日本語\n", 30)}
		m.openDetailsViewer()
		if m.detailsVP.TotalLineCount() < 30 {
			t.Fatalf("details lines = %d, want >= 30", m.detailsVP.TotalLineCount())
		}
		m.detailsVP.HalfPageDown()
		if m.detailsVP.YOffset == 0 {
			t.Fatalf("details HalfPageDown did not advance YOffset")
		}
		u, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 12})
		nm := asModel(t, u)
		if nm.detailsVP.Width != 40 || !strings.Contains(nm.detailsView(), "lines ") {
			t.Fatalf("details resize failed: width=%d", nm.detailsVP.Width)
		}
	})

	// 3. Incident viewport.
	t.Run("incident", func(t *testing.T) {
		target, err := diagnostic.ParseTarget("example.com")
		if err != nil {
			t.Fatal(err)
		}
		m := newModel(target, false)
		m.width, m.height = 80, 14
		m.watch = true
		start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		recordWatchPass(&m, start, false, "eth0")
		for step := 1; step <= 12; step++ {
			recordWatchPass(&m, start.Add(time.Duration(step*5)*time.Second), true, fmt.Sprintf("wg%d", step%3))
		}
		m.now = func() time.Time { return start.Add(2 * time.Minute) }
		m.openIncidentViewer()
		m = sendKey(t, sendKey(t, m, "e"), "home")
		m.incidentVP.ScrollDown(2)
		if m.incidentVP.TotalLineCount() > m.incidentVP.Height && m.incidentVP.YOffset == 0 {
			t.Fatalf("incident ScrollDown did not advance YOffset")
		}
		if v := m.View(); !strings.Contains(v, "Watch incidents") {
			t.Fatalf("incidentView missing title: %q", v)
		}
	})

	// 4. Retest viewport.
	t.Run("retest", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 70, 12
		m.retestVP = newTextViewport(m.width, 6)
		m.retestVP.SetContent(strings.Repeat("diff row · status changed\n", 25))
		m.retestVP.GotoBottom()
		if !m.retestVP.AtBottom() || m.retestVP.YOffset == 0 {
			t.Fatalf("retest GotoBottom failed: offset=%d", m.retestVP.YOffset)
		}
		m.retestVP.GotoTop()
		if !m.retestVP.AtTop() {
			t.Fatalf("retest GotoTop failed: offset=%d", m.retestVP.YOffset)
		}
	})

	// 5. Output viewport with Unicode, ANSI, filter, scroll, and resize.
	t.Run("output", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 60, 14
		m.cur = jobState{
			active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
			name:    "ping",
			display: "ping example.com",
			status:  JobRunning,
			lines:   []string{"\x1b[32m✓\x1b[0m line 1", "日本語 line 2 🔥", "line 3"},
		}
		m.viewing, m.follow = true, true
		m.vp = newTextViewport(m.width, m.vpHeight())
		m.refreshViewport()
		u, _ := m.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: "line 4"})
		nm := asModel(t, u)
		if nm.vp.TotalLineCount() != 4 || !strings.Contains(nm.View(), "line 4") {
			t.Fatalf("output viewport missing streamed line: count=%d", nm.vp.TotalLineCount())
		}
		u, _ = nm.Update(tea.WindowSizeMsg{Width: 40, Height: 10})
		nm = asModel(t, u)
		if nm.vp.Width != 40 || !strings.Contains(nm.View(), "line 4") {
			t.Fatalf("output resize failed: width=%d", nm.vp.Width)
		}
	})
}

func TestOutputViewerZeroWidthMultilineEvictionAndFilterEdgeCases(t *testing.T) {
	t.Run("zero_width_multiline_eviction", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 0, 12
		lines := make([]string, maxJobLines)
		lines[0] = "first-a\nfirst-b\r\nfirst-c"
		for i := 1; i < maxJobLines; i++ {
			lines[i] = fmt.Sprintf("line-%04d", i)
		}
		m.cur = jobState{
			active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
			name:    "ping",
			display: "ping example.com",
			status:  JobRunning,
			lines:   lines,
		}
		m.viewing, m.follow = true, false
		m.vp = newTextViewport(m.width, m.vpHeight())
		m.refreshViewport()
		m.vp.SetYOffset(10)

		u, _ := m.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: "new-a\nnew-b"})
		nm := asModel(t, u)

		ref := nm
		ref.refreshViewport()
		if nm.vp.TotalLineCount() != ref.vp.TotalLineCount() {
			t.Fatalf("TotalLineCount = %d, want %d", nm.vp.TotalLineCount(), ref.vp.TotalLineCount())
		}
		if nm.vp.YOffset != 7 {
			t.Fatalf("YOffset = %d, want 7 after evicting 3 display rows", nm.vp.YOffset)
		}
		if nm.View() != ref.View() {
			t.Fatalf("zero-width multi-line eviction diverged from full refresh")
		}
	})

	t.Run("filter_evict_last_match_and_recover", func(t *testing.T) {
		m := newModel(nil, false)
		m.width, m.height = 40, 12
		lines := make([]string, maxJobLines)
		lines[0] = "needle-only"
		for i := 1; i < maxJobLines; i++ {
			lines[i] = fmt.Sprintf("noise-%04d", i)
		}
		m.cur = jobState{
			active:  &job{id: "j1", ch: make(chan tea.Msg, 1)},
			name:    "ping",
			display: "ping example.com",
			status:  JobRunning,
			lines:   lines,
		}
		m.viewing, m.follow, m.filter = true, true, "needle"
		m.vp = newTextViewport(m.width, m.vpHeight())
		m.refreshViewport()

		// Evict the sole matching line with a non-matching line -> "(no lines match)".
		u, _ := m.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: "more-noise"})
		nm := asModel(t, u)
		if !nm.vpEmpty || !strings.Contains(nm.View(), "(no lines match)") {
			t.Fatalf("expected empty filter placeholder after last match evicted, vpEmpty=%v", nm.vpEmpty)
		}
		// Another non-matching line keeps placeholder and valid YOffset.
		u, _ = nm.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: "still-noise"})
		nm = asModel(t, u)
		if !nm.vpEmpty || !strings.Contains(nm.View(), "(no lines match)") {
			t.Fatalf("expected empty filter placeholder to remain")
		}
		// First new matching line transitions cleanly out of empty placeholder.
		u, _ = nm.Update(ToolOutputMsg{JobID: "j1", Generation: m.generation, Line: "needle-back"})
		nm = asModel(t, u)
		if nm.vpEmpty || nm.vp.TotalLineCount() != 1 || !strings.Contains(nm.View(), "needle-back") {
			t.Fatalf("failed to recover from empty filter placeholder: empty=%v count=%d", nm.vpEmpty, nm.vp.TotalLineCount())
		}
	})
}
