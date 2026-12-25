package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

var (
	persistentLines = []string{
		"path MTU black hole",
		"Next: press t for trace the path (traceroute)",
	}
	shortSizes = [][2]int{
		{120, 40}, {100, 30}, {80, 24}, {70, 20}, {80, 16}, {80, 12}, {80, 10},
	}
)

func hasCursorRow(v, name string) bool {
	for _, line := range strings.Split(v, "\n") {
		if strings.Contains(line, "› ") && strings.Contains(line, name) {
			return true
		}
	}
	return false
}

func hasLine(v, want string) bool {
	for _, line := range strings.Split(v, "\n") {
		if strings.TrimRight(line, " ") == want {
			return true
		}
	}
	return false
}

func checkPersistent(t *testing.T, m model, where, v string) {
	t.Helper()
	for _, want := range persistentLines {
		if !strings.Contains(v, want) {
			t.Errorf("%s: %q must stay on screen:\n%s", where, want, v)
		}
	}
	if strip := m.headerView(); !hasLine(v, strip) {
		t.Errorf("%s: context strip %q missing:\n%s", where, strip, v)
	}
	if rem, ok := m.remediation(); ok && !strings.Contains(v, "Do: "+rem.Action) {
		t.Errorf("%s: %q missing:\n%s", where, "Do: "+rem.Action, v)
	}
}

func unclosedPanels(v string) int {
	return strings.Count(v, "╭") - strings.Count(v, "╰")
}

func assertFitsWidth(t *testing.T, view string, width int) {
	t.Helper()
	for _, line := range strings.Split(view, "\n") {
		if got := lipgloss.Width(line); got > width {
			t.Errorf("line is %d columns wide, want <= %d: %q", got, width, ansi.Strip(line))
		}
	}
}

func assertViewFits(t *testing.T, m model) {
	t.Helper()
	view := m.View()
	if got := lipgloss.Height(view); m.height > 0 && got > m.height {
		t.Errorf("view is %d rows high on a %d-row terminal:\n%s", got, m.height, ansi.Strip(view))
	}
	if m.width > 0 {
		assertFitsWidth(t, view, m.width)
	}
}

func openCheckDetails(t *testing.T, m model) model {
	t.Helper()
	m = asModel(t, must(m.Update(keyMsg("D"))))
	if !m.detailsViewing {
		t.Fatal("D did not open Check details viewer")
	}
	return m
}

func TestLayoutPersistentConclusionScrollAndResize(t *testing.T) {
	// Persistent conclusion survives constrained heights without overflow or unclosed borders.
	base := blackHoleModel(t)
	for _, h := range []int{40, 20, 14, 10} {
		nm, _ := sized(t, base, 100, h)
		v := nm.View()
		assertViewFits(t, nm)
		checkPersistent(t, nm, fmt.Sprintf("100x%d", h), v)
		if unclosedPanels(v) != 0 {
			t.Errorf("100x%d left unclosed panels", h)
		}
	}

	// Scrolling an expanded list leaves lines above Checks byte-identical while keeping cursor visible.
	exp := blackHoleModel(t)
	exp.expanded = true
	top, _ := sized(t, exp, 100, 20)
	topView := top.View()
	last := top.probes[len(top.probes)-1].Name
	if !hasCursorRow(topView, top.probes[0].Name) || strings.Contains(topView, last) {
		t.Fatalf("setup: expanded 100x20 did not need scroll")
	}
	bottom := top
	for range len(bottom.probes) {
		bottom = asModel(t, must(bottom.Update(keyMsg("j"))))
	}
	bottomView := bottom.View()
	head := func(v string) string { before, _, _ := strings.Cut(v, "Checks"); return before }
	if !hasCursorRow(bottomView, last) || head(topView) != head(bottomView) || unclosedPanels(bottomView) != 0 {
		t.Error("scrolling moved conclusion or lost bottom cursor row")
	}

	// Constrained heights with and without active/recent job strip keep headline and fit cleanly.
	for _, withJobs := range []bool{false, true} {
		for _, sz := range [][2]int{{30, 1}, {30, 6}, {60, 10}, {100, 16}, {100, 26}} {
			m := blackHoleModel(t)
			if withJobs {
				m.cur = jobState{name: "ping the host", status: JobRunning, active: &job{}, start: time.Now(), lines: []string{"64 bytes"}}
				m.otherJobs = []jobState{{name: "DNS lookup", status: JobDone}, {name: "trace the path", status: JobFailed}}
			}
			nm, _ := sized(t, m, sz[0], sz[1])
			v := nm.View()
			assertViewFits(t, nm)
			if unclosedPanels(v) != 0 || !strings.Contains(v, "Larger transfers") {
				t.Errorf("%dx%d jobs=%v failed clean degradation", sz[0], sz[1], withJobs)
			}
		}
	}

	// Extreme resize sweep (including 1x1 and 0x0) with cursor movement never panics, overflows height, or leaves unclosed borders.
	nm := blackHoleModel(t)
	for _, sz := range [][2]int{{200, 60}, {1, 1}, {80, 24}, {2, 40}, {120, 3}, {0, 0}, {30, 8}, {100, 24}} {
		nm = asModel(t, must(nm.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})))
		for _, key := range []string{"j", "k"} {
			nm = asModel(t, must(nm.Update(keyMsg(key))))
			v := nm.View()
			if nm.height > 0 && lipgloss.Height(v) > nm.height {
				t.Fatalf("%dx%d after %q: height %d > %d", sz[0], sz[1], key, lipgloss.Height(v), nm.height)
			}
			if unclosedPanels(v) != 0 {
				t.Fatalf("%dx%d after %q left unclosed panel", sz[0], sz[1], key)
			}
		}
	}

	// Watch mode sparklines keep conclusion and cursor visible while stepping down.
	wm := blackHoleModel(t)
	wm.watch = true
	for _, p := range wm.probes {
		wm.runHistory[p.ID] = []diagnostic.Status{diagnostic.StatusPass, diagnostic.StatusFail, diagnostic.StatusPass}
	}
	wm, _ = sized(t, wm, 100, 20)
	for range 4 {
		wm = asModel(t, must(wm.Update(keyMsg("j"))))
		v := wm.View()
		assertViewFits(t, wm)
		checkPersistent(t, wm, "watch", v)
		if !hasCursorRow(v, wm.probes[wm.selected].Name) {
			t.Error("watch mode lost cursor row")
		}
	}
}

func TestLayoutRowBudgetAndWindowRows(t *testing.T) {
	// Direct windowRows invariant: title stays first, clamped cursor stays in window, height bounded.
	for _, width := range []int{7, 20, 40} {
		for _, n := range []int{0, 1, 8} {
			rows := []string{"Checks"}
			for i := range n {
				rows = append(rows, fmt.Sprintf("%d %s", i, strings.Repeat("ab ", i%5+1)))
			}
			for _, sel := range []int{-1, 0, n / 2, n + 1} {
				for _, budget := range []int{-1, 1, 3, 8} {
					got := windowRows(defaultStyles, rows, sel, budget, width)
					if got[0] != rows[0] {
						t.Fatalf("width=%d n=%d sel=%d budget=%d: title moved", width, n, sel, budget)
					}
					if n == 0 {
						continue
					}
					want := rows[1+min(max(sel, 0), n-1)]
					if !slices.Contains(got[1:], want) {
						t.Fatalf("width=%d n=%d sel=%d budget=%d: cursor row dropped", width, n, sel, budget)
					}
					if floor := rowCost(rows[0], width) + rowCost(want, width); budget > 0 && displayRows(got, width) > max(budget, floor) {
						t.Fatalf("width=%d n=%d sel=%d budget=%d: overran budget", width, n, sel, budget)
					}
				}
			}
		}
	}

	// bodyView honors row budgets, reaches low floor, keeps cursor visible, and handles long wrapped details.
	long := strings.Repeat("wxyz abcdefghij klmnopqrs ", 20)
	for _, w := range []int{30, 60, 80, 100} {
		m := blackHoleModel(t)
		m.width, m.height, m.selected = w, 24, 6
		floor := 0
		for _, rows := range []int{2, 4, 6, 8, 14, 20} {
			block := m.bodyView(false, rows)
			if lipgloss.Height(block) > rows || unclosedPanels(block) != 0 {
				t.Errorf("w=%d budget=%d overran or unclosed", w, rows)
			}
			if block != "" {
				if floor == 0 {
					floor = rows
				}
				if !strings.Contains(block, "› ") || (w >= 80 && !hasCursorRow(block, m.probes[6].Name)) {
					t.Errorf("w=%d budget=%d lost cursor", w, rows)
				}
			}
		}
		if floor == 0 || floor > 8 {
			t.Errorf("w=%d floor=%d, want <= 8", w, floor)
		}

		// Long wrapped detail/fix must not drop the block or exceed budget.
		for _, p := range m.probes {
			r := m.results[p.ID]
			r.Detail, r.Fix = long, long
			m.results[p.ID] = r
		}
		for _, rows := range []int{8, 16, 24} {
			block := m.bodyView(false, rows)
			if block == "" || lipgloss.Height(block) > rows {
				t.Errorf("long detail w=%d budget=%d: empty=%v height=%d", w, rows, block == "", lipgloss.Height(block))
			}
		}
	}
}

func TestLayoutFocusedPanelsAndOverlaysFitNarrowWidths(t *testing.T) {
	base := func(t *testing.T) model {
		m := blackHoleModel(t)
		m.height = 80
		return m
	}
	assertBorder := func(t *testing.T, view string) {
		t.Helper()
		plain := ansi.Strip(view)
		if strings.Count(plain, "╭") != 1 || strings.Count(plain, "╮") != 1 || strings.Count(plain, "╰") != 1 || strings.Count(plain, "╯") != 1 {
			t.Errorf("incomplete panel border:\n%s", plain)
		}
	}

	panels := []struct {
		name   string
		build  func(*testing.T) model
		render func(model) string
	}{
		{"network map", func(t *testing.T) model { return mapModel(t) }, func(m model) string { return m.networkMapView() }},
		{"service chooser", func(t *testing.T) model {
			m := mapModel(t)
			m.svc = serviceChoice{host: "192.168.12.50", name: "printer.lan", done: true, scan: diagnostic.ServiceScan{Open: []diagnostic.LocalService{{Port: 443, Name: "HTTPS", Scheme: "https"}}}}
			return m
		}, func(m model) string { return m.serviceChooserView() }},
		{"confirmation", func(t *testing.T) model { m := base(t); m.confirmTool = &m.tools[0]; return m }, func(m model) string { return m.confirmView() }},
		{"theme picker", func(t *testing.T) model { m := base(t); m.theming = true; return m }, func(m model) string { return m.themeView() }},
		{"restart prompt", func(t *testing.T) model { m := base(t); m.entering = true; return m }, func(m model) string { return m.promptView(true) }},
		{"Actions menu", func(t *testing.T) model { m := base(t); m.actionsOpen = true; return m }, func(m model) string { return m.actionsView(80) }},
	}
	for _, tc := range panels {
		t.Run(tc.name, func(t *testing.T) {
			for _, w := range []int{40, 24, 16, 10} {
				m := tc.build(t)
				m.width = w
				view := tc.render(m)
				assertFitsWidth(t, view, w)
				assertBorder(t, view)
			}
			// Tiny resize and back restores exact 100-column rendering.
			m := tc.build(t)
			m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: 100, Height: 80})))
			before := m.View()
			m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: 10, Height: 80})))
			assertFitsWidth(t, m.View(), 10)
			m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: 100, Height: 80})))
			if m.View() != before {
				t.Errorf("%s view drifted after 100->10->100 resize", tc.name)
			}
		})
	}

	// Incident viewer, help overlay, and output viewer fit narrow widths.
	overlays := []struct {
		name  string
		build func(*testing.T) model
	}{
		{"incident viewer", func(t *testing.T) model {
			at := time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
			m := newModel(mustTarget(t, "example.com:443"), false)
			m.watch, m.width, m.height = true, 100, 80
			recordWatchPass(&m, at, false, "wlan0")
			recordWatchPass(&m, at.Add(time.Second), true, "wg0")
			m.openIncidentViewer()
			return m
		}},
		{"help overlay", func(t *testing.T) model {
			m := newModel(nil, false)
			m.width, m.height = 100, 80
			return asModel(t, must(m.Update(keyMsg("?"))))
		}},
		{"output viewer", func(t *testing.T) model {
			m := newModel(nil, false)
			m.width, m.height = 100, 80
			m.cur = jobState{name: "route table", display: "ip route show", status: JobDone, lines: []string{"default via 192.168.1.1"}}
			return asModel(t, must(m.Update(tea.KeyMsg{Type: tea.KeyEnter})))
		}},
	}
	for _, ov := range overlays {
		for _, w := range []int{40, 20, 10} {
			m := ov.build(t)
			m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: w, Height: 80})))
			assertFitsWidth(t, m.View(), w)
		}
	}
}

func TestDetailsBrowseChecksInPlace(t *testing.T) {
	for _, preset := range KeyPresets() {
		t.Run(preset, func(t *testing.T) {
			m := evidenceModel(t)
			m.keys, _ = PresetKeymap(preset)
			m.setTheme(resolveTheme("monochrome"))
			m.width, m.height = 40, 8
			m = openCheckDetails(t, m)
			step := func(key tea.KeyType) {
				t.Helper()
				next, cmd := m.Update(tea.KeyMsg{Type: key})
				if cmd != nil {
					t.Fatal("browsing evidence scheduled work")
				}
				m = asModel(t, next)
			}
			rows := m.checkRows()
			at := slices.Index(rows, m.selected)
			step(tea.KeyEnd)
			if m.detailsVP.YOffset == 0 {
				t.Fatal("fixture must scroll")
			}
			step(tea.KeyRight)
			if m.selected != rows[at+1] || !m.detailsVP.AtTop() || !m.selMoved {
				t.Fatal("Right did not open the next check at the top")
			}
			for i := at; i >= 0; i-- {
				step(tea.KeyLeft)
				assertViewFits(t, m)
				view := ansi.Strip(m.View())
				if !m.detailsViewing || m.selected != rows[i] || !strings.Contains(view, "←/→ change check") ||
					!strings.Contains(reflowed(view), m.probes[rows[i]].Name) || !strings.Contains(view, "back") {
					t.Fatal(view)
				}
			}
			step(tea.KeyEnd)
			before := m.View()
			step(tea.KeyLeft)
			if m.View() != before {
				t.Fatal("Left at the first check disturbed the view")
			}
			step(tea.KeyEsc)
			if m.detailsViewing || m.selected != rows[0] {
				t.Fatal("Back lost the current check")
			}
		})
	}
}

func TestDetailsArrowsRespectViewerBindingsAndBluetooth(t *testing.T) {
	m := evidenceModel(t)
	m.width, m.height = 80, 10
	for _, binding := range []string{"right", "right g"} {
		keys := clonePreset(defaultPreset)
		keys[ctxViewer][actBottom] = []string{binding}
		m.keys = newKeymap(keys)
		v := openCheckDetails(t, m)
		next, _ := v.Update(tea.KeyMsg{Type: tea.KeyRight})
		if binding != "right" {
			next, _ = next.Update(keyPress("g"))
		}
		got := asModel(t, next)
		if got.selected != m.selected || !got.detailsVP.AtBottom() || strings.Contains(v.View(), "change check") {
			t.Fatal("Details overrode a viewer binding", binding)
		}
	}
	m.keys, _ = PresetKeymap("default")
	m.bluetooth = &bluetoothView{text: "local snapshot"}
	m.openDetailsViewer()
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRight})
	if asModel(t, next).selected != m.selected || strings.Contains(m.View(), "change check") {
		t.Fatal("Bluetooth must not navigate the underlying checks")
	}
}

func TestLayoutShortTerminalDetailsMapAndJobEscape(t *testing.T) {
	t.Run("Check details contract, reachability, presets in monochrome, resize, and Watch stability", func(t *testing.T) {
		doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "reference.md"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(doc), "| `D` | open the selected check's complete evidence") {
			t.Fatal("docs/reference.md missing Check details binding")
		}

		// Every preset binds D == Actions Check details and displays monochrome footer bindings.
		for _, preset := range KeyPresets() {
			km, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			if act, pending := resolvedAction(km, ctxList, "D"); act != actCheckDetails || pending != nil {
				t.Fatalf("%s: D resolved to (%d, %v)", preset, act, pending)
			}
			m := evidenceModel(t)
			m.width, m.height, m.keys = 80, 12, km
			m.setTheme(themes[len(themes)-1])
			kb := openCheckDetails(t, m)
			menu := sendKey(t, selectMenu(t, m, "Check details"), "enter")
			if !menu.detailsViewing || menu.detailsHeader() != kb.detailsHeader() {
				t.Errorf("%s: keyboard vs Actions mismatch", preset)
			}
			assertViewFits(t, kb)
			view := ansi.Strip(kb.View())
			if !strings.Contains(view, detailsTitle) || !strings.Contains(view, "lines 1-") {
				t.Errorf("%s monochrome details missing title/window", preset)
			}
			for _, act := range []keyAction{actUp, actDown, actPageDown, actTop, actBottom, actBack} {
				label := km.label(ctxViewer, act)
				if label == "" || !strings.Contains(view, strings.Split(label, "/")[0]) {
					t.Errorf("%s footer missing binding %q", preset, label)
				}
			}
		}

		// Representative short sizes keep answer, show D details hint when constrained, scroll to last evidence, and return cleanly.
		base := evidenceModel(t)
		for _, sz := range [][2]int{{120, 40}, {80, 16}, {80, 10}} {
			m, _ := sized(t, base, sz[0], sz[1])
			main := ansi.Strip(m.View())
			if sz[1] <= 16 && !strings.Contains(main, "D details") {
				t.Errorf("%dx%d missing D details hint", sz[0], sz[1])
			}
			details := openCheckDetails(t, m)
			assertViewFits(t, details)
			bottom := asModel(t, must(details.Update(keyPress("end"))))
			if !strings.Contains(ansi.Strip(bottom.View()), "198.51.100.10 34ms connection refused") {
				t.Errorf("%dx%d last evidence line unreachable", sz[0], sz[1])
			}
			back := asModel(t, must(bottom.Update(keyPress("esc"))))
			if back.detailsViewing || back.selected != m.selected {
				t.Errorf("%dx%d esc disturbed selection", sz[0], sz[1])
			}
		}

		// Watch history stays reachable in Check details and stays pinned to its check across resize and Watch updates.
		wm := watchHistoryModel(t, watchRuns)
		wm.width, wm.height, wm.selMoved = 80, 12, false
		viewer := openCheckDetails(t, wm)
		sel, name := viewer.selected, viewer.probes[viewer.selected].Name
		endView := ansi.Strip(asModel(t, must(viewer.Update(keyPress("end")))).View())
		if !strings.Contains(endView, "failed 7 of 20 runs") {
			t.Error("watch history unreachable in Check details")
		}
		resized := asModel(t, must(viewer.Update(tea.WindowSizeMsg{Width: 70, Height: 10})))
		assertViewFits(t, resized)
		updated := watchRun(t, resized, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		assertViewFits(t, updated)
		if !updated.detailsViewing || updated.selected != sel || !strings.Contains(ansi.Strip(updated.detailsHeader()), "Check details: "+name) {
			t.Fatal("resize or watch update switched viewed check")
		}
		for _, key := range []string{"q", "esc"} {
			closed := asModel(t, must(updated.Update(keyPress(key))))
			if closed.detailsViewing || closed.selected != sel {
				t.Errorf("%s failed to close Check details cleanly", key)
			}
		}
	})

	t.Run("short Network Map host/service windowing, D exclusion, and constrained job escape hatch", func(t *testing.T) {
		m := blackHoleModel(t)
		m.networkMap, m.cur.networkCIDR = true, "192.0.2.0/24"
		m.cur.name, m.cur.status = lanDiscoveryName, JobDone
		m.cur.start = time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
		m.cur.dur = 2 * time.Second
		m.now = func() time.Time { return time.Date(2026, 9, 13, 12, 3, 0, 0, time.UTC) }
		var rows []string
		for i := 1; i <= 24; i++ {
			rows = append(rows, fmt.Sprintf("192.0.2.%d device-%02d.lab", i, i))
		}
		setLANHosts(&m, rows...)

		// D / Check details stays out of Network Map.
		if slices.Contains(menuNames(m), "Check details") {
			t.Fatal("Network Map Actions offered Check details")
		}
		if next := asModel(t, must(m.Update(keyMsg("D")))); next.detailsViewing || !next.networkMap {
			t.Fatal("D opened Check details from Network Map")
		}

		// Host windowing across short heights & first/middle/last selections + monochrome preset navigation.
		for _, h := range []int{10, 16, 24} {
			for _, sel := range []int{0, 12, 23} {
				mm := m
				mm.width, mm.height, mm.mapSelected = 80, h, sel
				view := ansi.Strip(mm.View())
				assertViewFits(t, mm)
				if !strings.Contains(view, mapTitle) || !strings.Contains(view, fmt.Sprintf("192.0.2.%d", sel+1)) {
					t.Errorf("map 80x%d sel=%d lost selected host", h, sel)
				}
				if h == 10 && sel == 12 && !strings.Contains(view, "13 of 24") && !strings.Contains(view, "13/24") {
					t.Error("short map lost the selected host's position")
				}
			}
		}
		for _, preset := range KeyPresets() {
			km, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			mm := m
			mm.width, mm.height, mm.keys = 80, 12, km
			mm.setTheme(themes[len(themes)-1])
			next := asModel(t, must(mm.Update(keyPress("down"))))
			if next.mapSelected != 1 || !strings.Contains(ansi.Strip(next.View()), "192.0.2.2") {
				t.Errorf("%s map down lost selection", preset)
			}
			assertViewFits(t, next)
		}

		// Service chooser windows 15 services and Esc returns to the selected device.
		svc := m
		svc.width, svc.height, svc.mapSelected = 80, 12, 23
		svc.svc = serviceChoice{host: "192.0.2.24", name: "192.0.2.24 (device-24.lab)", done: true}
		for i := 1; i <= 15; i++ {
			svc.svc.scan.Open = append(svc.svc.scan.Open, diagnostic.LocalService{Port: 8000 + i, Name: fmt.Sprintf("service-%02d", i)})
		}
		for _, sel := range []int{0, 7, 14} {
			svc.svc.sel = sel
			view := ansi.Strip(svc.View())
			assertViewFits(t, svc)
			if !strings.Contains(view, fmt.Sprintf("service-%02d", sel+1)) {
				t.Errorf("service chooser sel=%d lost service", sel)
			}
			if sel == 7 && !strings.Contains(view, "8 of 15") && !strings.Contains(view, "8/15") {
				t.Error("short service chooser lost the selected service's position")
			}
		}
		back := asModel(t, must(svc.Update(keyPress("esc"))))
		if back.svc.host != "" || back.mapSelected != 23 || !strings.Contains(ansi.Strip(back.View()), "192.0.2.24") {
			t.Fatal("esc from service chooser lost selected device")
		}

		// Constrained job pane points to full output and Enter opens output viewer.
		for _, h := range []int{10, 16} {
			jm := jobModel(t, 80, h)
			main := ansi.Strip(jm.View())
			assertViewFits(t, jm)
			if strings.Contains(main, jobPaneTitle) || !strings.Contains(main, "enter full output") {
				t.Errorf("job 80x%d missing constrained escape hatch", h)
			}
			viewer := asModel(t, must(jm.Update(keyPress("enter"))))
			if !viewer.viewing || !strings.Contains(ansi.Strip(viewer.View()), viewerTitle) {
				t.Errorf("job 80x%d enter did not open full output viewer", h)
			}
			assertViewFits(t, viewer)
		}
	})
}
