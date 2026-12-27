package ui

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestTextWidthMatchesLipgloss(t *testing.T) {
	cases := []string{
		"",
		"hello world",
		"line1\nlonger line 2\n3",
		"\n\n",
		"  ·  │  ›  ✓  ✗  –  …  ←  ↑  →  ↓  ◆  ○  ●  ▸  ─  ├  └  ╭  ╮  ╰  ╯",
		"15:04:05\u00a0UTC",
		"\x1b[32m✓\x1b[0m \x1b[1;36mDNS\x1b[0m",
		"\x1b[38;2;95;215;164mharbor\x1b[0m\n\x1b[2mfaint\x1b[0m",
		"\x1b[0 qcursor",    // CSI with valid intermediate byte after parameter
		"\x1b[ 1mbad-order", // malformed CSI: intermediate before parameter
		"\x1b[",             // truncated CSI
		"\x1b[1",            // truncated CSI with param
		"a\tb",              // tab
		"a\r\nb",            // CRLF
		"caf\u0065\u0301",   // combining acute accent
		"✓\ufe0f check",     // variation selector after narrow UI rune
		"中文 wide",           // CJK double-width
		"🔥 emoji",           // emoji double-width
		"👨\u200d👩\u200d👧",   // ZWJ sequence
		"\x1b]8;;https://example.com\x07link\x1b]8;;\x07", // OSC-8 hyperlink
		string([]byte{0xff, 0xfe, 'a'}),                   // invalid UTF-8
	}
	for r := rune(0x2800); r <= 0x28ff; r++ {
		cases = append(cases, string(r), "a"+string(r)+"b")
	}
	for _, s := range cases {
		if got, want := textWidth(s), lipgloss.Width(s); got != want {
			t.Errorf("textWidth(%q) = %d, want lipgloss.Width %d", s, got, want)
		}
	}
}

func TestWrapTextAndRowCostMatchReference(t *testing.T) {
	refWrap := func(s string, width int) string {
		lines := strings.Split(ansi.Wrap(s, width, ""), "\n")
		for i, line := range lines {
			lines[i] = strings.TrimRight(line, " ")
		}
		return strings.Join(lines, "\n")
	}
	st := newStyles(defaultTheme)
	inputs := []string{
		"",
		"short",
		"exact10chr",
		"trailing ",
		"foo-bar-baz",
		"word1 word2 word3 word4 word5",
		"line1\nline2 fits\nline3",
		"line1\nline2 trailing \nline3",
		"line1\nvery long second line that must wrap across multiple display rows\nline3",
		st.renderFaint("  Technical: All checks passed. example.com:443 looks healthy."),
		st.renderSel("› ") + st.renderPass("✓") + " Path MTU example.com:443  " + st.renderFaint("changed  consequence"),
		"with\ttab\tcharacters",
		"windows\r\nnewlines\r\nhere",
		"wide 中文 text wrapping test",
	}
	for _, s := range inputs {
		for _, w := range []int{0, 1, 5, 10, 20, 40, 80} {
			if got, want := wrapText(s, w), refWrap(s, w); got != want {
				t.Errorf("wrapText(%q, %d) =\n%q\nwant:\n%q", s, w, got, want)
			}
			if w > 0 {
				wantCost := lipgloss.Height(lipgloss.NewStyle().Width(w).Render(s))
				if got := rowCost(s, w); got != wantCost {
					t.Errorf("rowCost(%q, %d) = %d, want %d", s, w, got, wantCost)
				}
			}
		}
	}
}

func TestTextStyleAndPanelMatchLipgloss(t *testing.T) {
	samples := []string{"", "hello", "✓ ok", "line1\nline2", "a\tb", "a\r\nb"}
	allStyles := make([]struct {
		name string
		st   styles
	}, 0, len(themes)+1)
	for _, th := range themes {
		allStyles = append(allStyles, struct {
			name string
			st   styles
		}{th.Name, newStyles(th)})
	}
	allStyles = append(allStyles, struct {
		name string
		st   styles
	}{"zero", styles{}})

	for _, tc := range allStyles {
		st := tc.st
		for _, s := range samples {
			checks := []struct {
				label     string
				got, want string
			}{
				{"pass", st.renderPass(s), st.pass.Render(s)},
				{"fail", st.renderFail(s), st.fail.Render(s)},
				{"skip", st.renderSkip(s), st.skip.Render(s)},
				{"warn", st.renderWarn(s), st.warn.Render(s)},
				{"faint", st.renderFaint(s), st.faint.Render(s)},
				{"title", st.renderTitle(s), st.title.Render(s)},
				{"sel", st.renderSel(s), st.sel.Render(s)},
				{"key", st.renderKey(s), st.key.Render(s)},
				{"panelTitle", st.renderPanelTitle(s), st.panelTitle.Render(s)},
			}
			for _, c := range checks {
				if c.got != c.want {
					t.Errorf("%s %s(%q) = %q, want %q", tc.name, c.label, s, c.got, c.want)
				}
			}
			for status := diagnostic.StatusPass; status <= diagnostic.StatusNA; status++ {
				if got, want := st.renderStatus(status, s), st.status[status].Render(s); got != want {
					t.Errorf("%s renderStatus(%v, %q) = %q, want %q", tc.name, status, s, got, want)
				}
				if got, want := st.renderStatusBold(status, s), st.status[status].Bold(true).Render(s); got != want {
					t.Errorf("%s renderStatusBold(%v, %q) = %q, want %q", tc.name, status, s, got, want)
				}
			}
			for _, jst := range []JobStatus{JobQueued, JobRunning, JobDone, JobFailed, JobCanceled, JobTimedOut} {
				if got, want := st.renderJobStatus(jst, s), st.status[jst].Render(s); got != want {
					t.Errorf("%s renderJobStatus(%v, %q) = %q, want %q", tc.name, jst, s, got, want)
				}
			}
		}
		for status := diagnostic.StatusPass; status <= diagnostic.StatusNA; status++ {
			if got, want := st.renderStatusGlyph(status), st.status[status].Render(probeGlyph(status)); got != want {
				t.Errorf("%s renderStatusGlyph(%v) = %q, want %q", tc.name, status, got, want)
			}
		}

		panelInputs := [][]string{
			{"short"},
			{st.renderPanelTitle("Network map: LAN · 192.168.1.0/24"), st.renderFaint("Cached snapshot"), "  ├─ " + st.renderPass("●") + " reachable 192.168.1.1"},
			{"first\nsecond", "", "third"},
			{"very long line that exceeds narrow panels and must fall back cleanly to wrapping inside lipgloss"},
			{"line with\ttab"},
		}
		for _, content := range panelInputs {
			for _, w := range []int{0, 2, 3, 20, 40, 80, 120, 200} {
				got := st.renderPanel(w, content)
				want := st.panel.Width(w).Render(strings.Join(content, "\n"))
				if got != want {
					t.Errorf("%s renderPanel(%d, %q) mismatch:\ngot:\n%q\nwant:\n%q", tc.name, w, content, got, want)
				}
			}
		}
	}

	// Mutated panel styles must fall back to Lip Gloss.
	base := newStyles(defaultTheme)
	mutated := []lipgloss.Style{
		base.panel.Inline(true),
		base.panel.MaxHeight(3),
		base.panel.MaxWidth(20),
		base.panel.Height(6),
		base.panel.Border(lipgloss.NormalBorder()),
		base.panel.Margin(1),
		base.panel.Padding(1, 2),
		base.panel.Align(lipgloss.Right),
		base.panel.BorderForeground(lipgloss.Color("1")),
		base.panel.BorderBackground(lipgloss.Color("5")),
		base.panel.Foreground(lipgloss.Color("2")),
		base.panel.Background(lipgloss.Color("4")),
		base.panel.Bold(true),
		base.panel.SetString("prefix"),
	}
	content := []string{"alpha", "beta", "gamma", "delta"}
	for i, p := range mutated {
		st := base
		st.panel = p
		got := st.renderPanel(30, content)
		want := st.panel.Width(30).Render(strings.Join(content, "\n"))
		if got != want {
			t.Errorf("mutated panel #%d mismatch:\ngot:\n%q\nwant:\n%q", i, got, want)
		}
	}
}

func refColumnLines(width int, rows []string) string {
	if width <= 0 {
		return strings.Join(rows, "\n")
	}
	style := lipgloss.NewStyle().Width(width)
	lines := make([]string, 0, len(rows))
	for _, r := range rows {
		for l := range strings.SplitSeq(style.Render(r), "\n") {
			l = strings.TrimRight(l, " ")
			if ansi.StringWidth(l) > width {
				l = ansi.Cut(l, 0, width)
			}
			if pad := width - ansi.StringWidth(l); pad > 0 {
				l += strings.Repeat(" ", pad)
			}
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

func TestColumnLinesAndJoinColumnsParity(t *testing.T) {
	refColumn := refColumnLines

	st := newStyles(defaultTheme)
	leftCases := [][]string{
		{sectionHeadRow(&st, st.renderPanelTitle("Checks"), 36), st.renderSel("› ") + st.renderPass("✓") + " " + st.renderSel("Interface"), "  " + st.renderFail("✗") + " DNS"},
		{sectionHeadRow(&st, st.renderPanelTitle("Checks"), 20), "  ✓ Very long probe name that wraps in narrow column", "  ✗ Run: ifconfig -a"},
		{"line1\nline2", "with\ttab", ""},
	}
	rightCases := [][]string{
		nil,
		{sectionHeadRow(&st, st.renderPanelTitle("Details: Interface"), 42), st.renderPass("PASS") + ": en0 up", st.renderFaint("  src 192.0.2.7 en0")},
		{sectionHeadRow(&st, st.renderPanelTitle("Details: DNS"), 36), st.renderFail("FAIL") + ": lookup example.com on 192.0.2.53:53: i/o timeout", st.renderSkip("Fix: ") + "Check resolver settings and firewall rules."},
	}
	for _, leftRows := range leftCases {
		for _, rightRows := range rightCases {
			for _, pair := range [][2]int{{36, 42}, {20, 36}, {40, 60}} {
				lw, rw := pair[0], pair[1]
				gotLeft := columnLines(lw, leftRows)
				wantLeft := refColumn(lw, leftRows)
				if strings.Join(gotLeft, "\n") != wantLeft {
					t.Errorf("columnLines(%d) mismatch:\ngot:\n%q\nwant:\n%q", lw, strings.Join(gotLeft, "\n"), wantLeft)
				}
				if len(rightRows) == 0 {
					continue
				}
				gotRight := columnLines(rw, rightRows)
				wantRight := refColumn(rw, rightRows)
				gotJoin := joinColumns(gotLeft, lw, padSpaces(bodyGutter), gotRight, rw)
				wantJoin := lipgloss.JoinHorizontal(lipgloss.Top, wantLeft, strings.Repeat(" ", bodyGutter), wantRight)
				if gotJoin != wantJoin {
					t.Errorf("joinColumns(%d,%d) mismatch:\ngot:\n%q\nwant:\n%q", lw, rw, gotJoin, wantJoin)
				}
			}
		}
	}
}

func TestWindowItemsMatchesEagerWindowRows(t *testing.T) {
	// Reference eager windowRows: materializes all rows upfront, checks
	// displayRows(rows, width) <= n, then grows outward from sel.
	eagerWindow := func(st *styles, rows []string, sel, n, width int) []string {
		if len(rows) < 2 || displayRows(rows, width) <= n {
			return rows
		}
		head, body := rows[0], rows[1:]
		sel = min(max(sel, 0), len(body)-1)
		budget := n - rowCost(head, width) - rowCost(body[sel], width)
		lo, hi := sel, sel+1
		cost := rowCost(st.renderFaint(fmt.Sprintf("… %d more", len(body))), width)
		marker := budget >= cost
		if marker {
			budget -= cost
		}
		for grow := true; grow; {
			grow = false
			if hi < len(body) {
				if c := rowCost(body[hi], width); c <= budget {
					budget -= c
					hi++
					grow = true
				}
			}
			if lo == 0 {
				continue
			}
			if c := rowCost(body[lo-1], width); c <= budget {
				budget -= c
				lo--
				grow = true
			}
		}
		shown := append([]string{head}, body[lo:hi]...)
		if hidden := len(body) - (hi - lo); marker && hidden > 0 {
			shown = append(shown, st.renderFaint(fmt.Sprintf("… %d more", hidden)))
		}
		return shown
	}

	st := newStyles(defaultTheme)
	for _, total := range []int{0, 1, 5, 25, 100} {
		items := make([]string, total)
		for i := range total {
			if i%7 == 0 {
				items[i] = fmt.Sprintf("  ✓ probe-%03d with an intentionally long description that wraps", i)
			} else {
				items[i] = fmt.Sprintf("  ✓ probe-%03d", i)
			}
		}
		for _, width := range []int{12, 24, 40, 80} {
			head := sectionHeadRow(&st, st.renderPanelTitle("Checks"), width)
			full := append([]string{head}, items...)
			for _, budget := range []int{1, 3, 4, 8, 20, 50} {
				for _, sel := range []int{-1, 0, 1, total / 2, max(total-1, 0), total + 5} {
					got := windowItems(&st, head, total, sel, budget, width, func(i int) string { return items[i] })
					want := eagerWindow(&st, full, sel, budget, width)
					if !slices.Equal(got, want) {
						t.Fatalf("total=%d width=%d budget=%d sel=%d:\ngot:  %q\nwant: %q", total, width, budget, sel, got, want)
					}
				}
			}
		}
	}
}

func TestServicePathMatchesReference(t *testing.T) {
	refServicePath := func(probes []diagnostic.Probe) []diagnostic.ProbeID {
		tips := []diagnostic.ProbeID{
			diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTP,
			diagnostic.ProbeHTTPS, diagnostic.ProbeSSH, diagnostic.ProbeSMTP,
		}
		byID := make(map[diagnostic.ProbeID]diagnostic.Probe, len(probes))
		for _, p := range probes {
			byID[p.ID] = p
		}
		var depChain func(id diagnostic.ProbeID) []diagnostic.ProbeID
		depChain = func(id diagnostic.ProbeID) []diagnostic.ProbeID {
			p, ok := byID[id]
			if !ok {
				return nil
			}
			var best []diagnostic.ProbeID
			for _, dep := range p.Deps {
				if chain := depChain(dep); len(chain) > len(best) {
					best = chain
				}
			}
			return append(best, id)
		}
		var best []diagnostic.ProbeID
		for _, p := range probes {
			if !slices.Contains(tips, p.ID) {
				continue
			}
			if chain := depChain(p.ID); len(chain) > len(best) {
				best = chain
			}
		}
		return best
	}

	buildPlan := func(spec string) []diagnostic.Probe {
		var tgt *diagnostic.Target
		if spec != "" {
			var err error
			tgt, err = diagnostic.ParseTarget(spec)
			if err != nil {
				t.Fatal(err)
			}
		}
		return (diagnostic.ProbeSelection{}).BuildProbesFromSources(tgt, nil, "", false)
	}
	bigModel := parityChecksModel(t, 500)
	plans := [][]diagnostic.Probe{
		nil,
		buildPlan(""),
		buildPlan("example.com"),
		buildPlan("http://example.com"),
		buildPlan("ssh://example.com"),
		buildPlan("192.0.2.1:443"),
		bigModel.probes,
		// Duplicate probe ID: last entry wins just like map insertion.
		{
			{ID: diagnostic.ProbeIface},
			{ID: diagnostic.ProbeDNS, Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}},
			{ID: diagnostic.ProbeTargetTCP, Deps: []diagnostic.ProbeID{diagnostic.ProbeDNS}},
			{ID: diagnostic.ProbeTargetTCP, Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}},
		},
	}
	for i, probes := range plans {
		if got, want := servicePath(probes), refServicePath(probes); !slices.Equal(got, want) {
			t.Errorf("plan #%d: servicePath = %v, want %v", i, got, want)
		}
	}
}

// referenceEagerLayout mirrors the pre-optimization eager layout sequence
// (unconstrained shrink(0) first, then every degradation step without skipping)
// using clipLines at the end so parity checks verify identical layout decisions.
func referenceEagerLayout(m *model, elaborate bool) (string, bool) {
	deferred := m.toolbox && !m.chainRan()
	shrink := func(rows int) string { return m.bodyView(deferred, rows) }
	bodyFloor := bodyMinRows
	if m.networkMap {
		shrink = m.networkMapViewRows
		bodyFloor = mapMinRows
	}
	body := shrink(0)
	answer := m.answerBlockFor(elaborate) + "\n"
	gap := ""
	if strings.Contains(strings.TrimSuffix(answer, "\n"), "\n") {
		gap = "\n"
	}
	header := ""
	if h := m.headerView(); h != "" {
		header = h + "\n"
	}
	path, strip := "", ""
	if p := m.pathView(); p != "" && (m.target != nil || m.height <= 0) {
		path = p + "\n"
		strip = path
	}
	help := m.renderHelpView(deferred)
	if m.entering {
		help = m.promptView(true)
	}
	if m.confirmTool != nil {
		help = m.confirmView()
	}
	if m.theming {
		help = m.themeView()
	}
	if m.verifying {
		help = m.verifyView()
	}
	inline := ""
	if m.summaryOnScreen() {
		room := retestInlineMaxRows
		if m.height > 0 {
			floor := strings.Count("\n"+shrink(bodyFloor)+"\n\n", "\n")
			footer := strings.Count(help+"\n", "\n")
			room = min(room, m.height-strings.Count(answer+gap+header+path, "\n")-floor-footer-1)
		}
		if room >= 1 {
			inline = strings.Join(m.retestInlineLines(m.width, room), "\n") + "\n"
		}
	}
	if m.actionsOpen {
		help = m.actionsView(m.height - strings.Count(answer+gap+header+path+inline, "\n"))
	}
	ordinaryHelp := !m.entering && m.confirmTool == nil && !m.theming && !m.verifying && !m.actionsOpen
	if ordinaryHelp && inline == "" && m.height > 0 && !m.networkMap && !m.watch && !m.hasJob() {
		if boxes := m.pathBoxes(); boxes != "" {
			path = boxes + "\n"
			if header != "" || gap == "" {
				path = "\n" + path
			}
		}
	}
	bodyBlock := func() string {
		if body == "" {
			return ""
		}
		if m.networkMap {
			return body + "\n"
		}
		return "\n" + body + "\n\n"
	}
	tail := help + "\n"
	avail := func() int { return m.height - strings.Count(answer+gap+header+path+inline+bodyBlock()+tail, "\n") - 1 }
	minAvail := 0
	if m.entering && m.hasJob() {
		minAvail = 5
	}
	if path != strip && avail() < minAvail {
		shown, hidden := m.compactRows()
		var plan bodyLayout
		plan.init(m, deferred, shown, hidden)
		if !plan.readable(m, avail()+lipgloss.Height(body)-minAvail) {
			path = strip
		}
	}
	// Without a site the path takes only rows that everything else leaves free.
	if p := m.pathView(); p != "" && path == "" && m.target == nil && m.height > 0 && avail()-lipgloss.Height(p) >= minAvail {
		path = p + "\n"
	}
	if m.height > 0 && m.entering && m.confirmTool == nil && avail() < minAvail {
		tail = m.promptView(false) + "\n"
	}
	shortHelp := false
	if m.height > 0 && ordinaryHelp && path == strip && avail() < minAvail {
		if short := m.compactHelpView(deferred) + "\n"; lipgloss.Height(short) < lipgloss.Height(tail) {
			tail, shortHelp = short, true
		}
	}
	if m.height > 0 && avail() < minAvail && body != "" {
		if s := shrink(max(avail()+lipgloss.Height(body)-minAvail, bodyFloor)); s != "" {
			body = s
		}
	}
	if m.height > 0 && avail() < minAvail && inline != "" {
		inline = ""
	}
	if m.height > 0 && avail() < minAvail && path != "" {
		path = ""
	}
	if m.height > 0 && avail() < minAvail && body != "" {
		if s := shrink(max(avail()+lipgloss.Height(body)-minAvail, bodyFloor)); s != "" {
			body = s
		}
	}
	if m.height > 0 && avail() < minAvail && gap != "" {
		gap = ""
	}
	if m.height > 0 && avail() < minAvail && body != "" {
		if s := shrink(max(avail()+lipgloss.Height(body)-minAvail, bodyFloor)); s != "" {
			body = s
		}
	}
	bodyKept := true
	if m.height > 0 && avail() < minAvail && body != "" {
		body, bodyKept = "", false
		if ordinaryHelp {
			// Count the eager layout's actual retained prefix independently
			// of the production layout's incremental topLines accounting.
			rows := m.height - strings.Count(answer+gap+header+path+inline, "\n")
			tail = m.collapsedRegionHelp(deferred, rows) + "\n"
		}
	}
	if full := help + "\n"; shortHelp && bodyKept && !m.hasJob() && avail() >= strings.Count(full, "\n")-strings.Count(tail, "\n") {
		tail = full
	}
	job := m.jobView(avail())
	if m.networkMap && m.cur.name == lanDiscoveryName {
		job = ""
	}
	out := answer + gap + header + path + inline + bodyBlock() + job + tail
	return m.clipLayout(out, tail), bodyKept
}

func parityChecksModel(t *testing.T, rows int) model {
	t.Helper()
	tgt, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	m := newModel(tgt, false)
	doneResults(&m, diagnostic.ProbeTargetTCP)
	m.expanded = true
	m.width, m.height = 120, 40
	m.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	for len(m.checkRows()) < rows {
		idx := len(m.probes)
		id := diagnostic.ProbeID(fmt.Sprintf("synthetic_%03d", idx))
		m.probes = append(m.probes, diagnostic.Probe{
			ID:   id,
			Name: fmt.Sprintf("Service check %03d example.com:443", idx),
		})
		m.results[id] = diagnostic.ProbeResult{ID: id, Status: diagnostic.StatusPass, Detail: "ok"}
	}
	m.refreshAnalysis()
	return m
}

func TestLayoutDegradationParity(t *testing.T) {
	checksCompact := parityChecksModel(t, 20)
	checksCompact.expanded = false
	checksExpanded := parityChecksModel(t, 100)
	checksEmpty := parityChecksModel(t, 20)
	checksEmpty.probes = nil
	checksEmpty.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{}
	checksEmpty.refreshAnalysis()

	watchModel := parityChecksModel(t, 20)
	watchModel.watch = true
	for _, p := range watchModel.probes {
		watchModel.runHistory[p.ID] = []diagnostic.Status{diagnostic.StatusPass, diagnostic.StatusFail, diagnostic.StatusPass}
	}

	lanEmpty := parityChecksModel(t, 12)
	setLANBenchN(&lanEmpty, 0)
	lanSmall := parityChecksModel(t, 12)
	setLANBenchN(&lanSmall, 4)
	lanLarge := parityChecksModel(t, 12)
	setLANBenchN(&lanLarge, 100)

	svcOpen := parityChecksModel(t, 12)
	setLANBenchN(&svcOpen, 10)
	svcOpen.svc = serviceChoice{
		host: "192.168.1.10",
		name: "192.168.1.10 (router.lan)",
		done: true,
		scan: diagnostic.ServiceScan{
			Open: []diagnostic.LocalService{
				{Port: 22, Name: "ssh"},
				{Port: 80, Name: "http"},
				{Port: 443, Name: "https"},
			},
		},
	}

	retestModel := parityChecksModel(t, 20)
	retestModel.retestResult = &retestPair{
		gen: retestModel.generation,
		rows: []retestRow{
			{ID: diagnostic.ProbeDNS, Name: "DNS", Before: "FAIL", After: "PASS", Kind: retestStatusChanged},
			{ID: diagnostic.ProbeTLS, Name: "TLS", Before: "FAIL", After: "FAIL", Kind: retestUnchanged},
		},
	}

	promptJob := parityChecksModel(t, 20)
	promptJob.cur = jobState{name: "ping", display: "ping example.com", status: JobRunning, lines: []string{"reply 1", "reply 2", "reply 3"}}
	promptJob.entering = true

	actionsModel := parityChecksModel(t, 20)
	actionsModel.actionsOpen = true

	// Without a site a failure has a path too, and it is the first to give way.
	offline := newModel(nil, false)
	finishedRun(&offline, map[diagnostic.ProbeID]diagnostic.Status{
		diagnostic.ProbeInternet: diagnostic.StatusFail, diagnostic.ProbeProxy: diagnostic.StatusFail, diagnostic.ProbeDNS: diagnostic.StatusFail,
	})
	offline.refreshAnalysis()
	offlineRetest := offline
	offlineRetest.retestResult = &retestPair{gen: offline.generation, rows: retestModel.retestResult.rows}
	offlineActions := offline
	offlineActions.actionsOpen = true
	offlinePrompt := offline
	offlinePrompt.entering = true

	models := []struct {
		name string
		m    model
	}{
		{"offline_no_site", offline},
		{"offline_no_site_retest", offlineRetest},
		{"offline_no_site_actions", offlineActions},
		{"offline_no_site_prompt", offlinePrompt},
		{"checks_compact", checksCompact},
		{"checks_expanded_100", checksExpanded},
		{"checks_empty", checksEmpty},
		{"watch_20", watchModel},
		{"lan_0", lanEmpty},
		{"lan_4", lanSmall},
		{"lan_100", lanLarge},
		{"svc_open", svcOpen},
		{"retest_inline", retestModel},
		{"prompt_job", promptJob},
		{"actions_open", actionsModel},
	}

	widths := []int{20, 40, 60, 79, 80, 100, 120, 200}
	heights := []int{0, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 18, 20, 22, 24, 28, 32, 40}

	for _, tc := range models {
		for _, w := range widths {
			for _, h := range heights {
				for _, elaborate := range []bool{true, false} {
					m := tc.m
					m.width, m.height = w, h
					gotOut, gotKept := (&m).layout(elaborate)
					wantOut, wantKept := referenceEagerLayout(&m, elaborate)
					if gotKept != wantKept || gotOut != wantOut {
						t.Fatalf("%s %dx%d elaborate=%v mismatch:\ngotKept=%v wantKept=%v\ngot:\n%q\nwant:\n%q",
							tc.name, w, h, elaborate, gotKept, wantKept, gotOut, wantOut)
					}
					if h > 0 && lipgloss.Height(gotOut) > h {
						t.Fatalf("%s %dx%d elaborate=%v height=%d > %d",
							tc.name, w, h, elaborate, lipgloss.Height(gotOut), h)
					}
				}
			}
		}
	}

	// Regression: when the restart prompt is open over an active job, Checks
	// must shrink by the 5-row job reservation instead of overflowing and
	// disappearing when both regions can fit together.
	pj := promptJob
	pj.width, pj.height = 120, 28
	out, kept := (&pj).layout(true)
	if !kept || !strings.Contains(out, "Checks") || !strings.Contains(out, "ping example.com") {
		t.Fatalf("prompt_job 120x28 dropped Checks or job pane: kept=%v\n%s", kept, out)
	}

	// Regression: an advertised label with an empty domain suffix ("Kitchen.")
	// must suppress commonDomain regardless of host order.
	for _, hosts := range [][]string{
		{"Kitchen.", "printer.home.arpa"},
		{"printer.home.arpa", "Kitchen."},
	} {
		lm := parityChecksModel(t, 12)
		setLANBenchN(&lm, 2)
		lm.cur.lanNames = map[string]lanName{
			lm.cur.lanHosts[0].IP.String(): {label: hosts[0]},
			lm.cur.lanHosts[1].IP.String(): {label: hosts[1]},
		}
		got := ansi.Strip((&lm).networkMapViewRows(0))
		if strings.Contains(got, "Domain: home.arpa") {
			t.Fatalf("order %v unexpectedly set common domain:\n%s", hosts, got)
		}
	}
	lmSame := parityChecksModel(t, 12)
	setLANBenchN(&lmSame, 2)
	lmSame.cur.lanNames = map[string]lanName{
		lmSame.cur.lanHosts[0].IP.String(): {label: "printer.home.arpa"},
		lmSame.cur.lanHosts[1].IP.String(): {label: "nas.home.arpa"},
	}
	if got := ansi.Strip((&lmSame).networkMapViewRows(0)); !strings.Contains(got, "Domain: home.arpa") {
		t.Fatalf("shared nonempty suffix lost common domain:\n%s", got)
	}
}

func TestJoinChipsParity(t *testing.T) {
	refJoinChips := func(width int, sep string, chips []string) string {
		var lines []string
		cur := ""
		for _, c := range chips {
			if width > 0 {
				c = wrapText(c, width)
			}
			switch {
			case cur == "":
				cur = c
			case strings.Contains(cur, "\n") || strings.Contains(c, "\n"):
				lines = append(lines, cur)
				cur = c
			case lipgloss.Width(cur)+lipgloss.Width(sep)+lipgloss.Width(c) <= width:
				cur += sep + c
			default:
				lines = append(lines, cur)
				cur = c
			}
		}
		if cur != "" {
			lines = append(lines, cur)
		}
		return strings.Join(lines, "\n")
	}

	st := newStyles(defaultTheme)
	sep := st.renderFaint("  ·  ")
	cases := [][]string{
		nil,
		{""},
		{"", "alpha", "beta"},
		{"alpha", "", "beta"},
		{"alpha", "beta", ""},
		{"line1\nline2", "", "tail"},
		{"alpha", "long chip that wraps past narrow terminals", "omega"},
		{st.renderKey("↑/↓") + " " + st.renderFaint("select"), st.renderKey("q") + " " + st.renderFaint("quit")},
	}
	for _, chips := range cases {
		for _, w := range []int{0, 10, 20, 40, 80} {
			if got, want := joinChips(w, sep, chips), refJoinChips(w, sep, chips); got != want {
				t.Errorf("joinChips(%d, %q) = %q, want %q", w, chips, got, want)
			}
		}
	}
}

func TestViewDoesNotMutateOrServeStaleState(t *testing.T) {
	m := parityChecksModel(t, 20)
	m.analysisReady = false
	first := m.View()
	if m.analysisReady {
		t.Fatal("View() mutated caller's analysisReady")
	}

	// Mutate a probe result directly without calling refreshAnalysis: the next
	// View() must immediately reflect the updated result and diagnosis.
	for _, p := range m.probes {
		m.results[p.ID] = diagnostic.ProbeResult{ID: p.ID, Status: diagnostic.StatusPass, Detail: "fresh ok"}
	}
	second := m.View()
	if first == second || !strings.Contains(ansi.Strip(second), "No obvious problem found") {
		t.Fatalf("View() served stale output after direct result mutation:\n%s", ansi.Strip(second))
	}

	// Verify LAN map reflects clock ticks and newly added hosts independently.
	lm := parityChecksModel(t, 12)
	setLANBenchN(&lm, 2)
	t0 := lm.cur.start.Add(lm.cur.dur + 10*time.Second)
	lm.now = func() time.Time { return t0 }
	v0 := ansi.Strip(lm.View())
	lm.now = func() time.Time { return t0.Add(45 * time.Second) }
	vClock := ansi.Strip(lm.View())
	if vClock == v0 || !strings.Contains(vClock, "55s ago") {
		t.Fatalf("LAN map View() did not update snapshot age on clock-only tick:\n%s", vClock)
	}
	lm.cur.lanHosts = append(lm.cur.lanHosts, diagnostic.LANObservation{
		IP:       netip.MustParseAddr("192.168.1.99"),
		Evidence: diagnostic.LANTCP,
	})
	vHost := ansi.Strip(lm.View())
	if !strings.Contains(vHost, "192.168.1.99") || vHost == vClock {
		t.Fatalf("LAN map View() did not reflect newly added host:\n%s", vHost)
	}
}

func TestAdversarialANSIAndUnicodeParity(t *testing.T) {
	adversarial := []string{
		// SGR variations: standard, 256-color, TrueColor, colon subparams, short reset, unclosed, cross-line
		"\x1b[32m✓\x1b[0m plain",
		"\x1b[38;5;208morange\x1b[m",
		"\x1b[38;2;95;215;164mrgb\x1b[0m",
		"\x1b[38:2::255:0:0mcolon-sgr\x1b[0m",
		"\x1b[1;4;7;44mstyled space here\x1b[0m",
		"\x1b[31munclosed red text",
		"\x1b[31;0mcompound reset",
		"\x1b[31mline1\nline2\x1b[0m",
		"\x1b[0m\x1b[m",
		// OSC-8 hyperlinks (BEL and ST terminators), DCS, APC, 8-bit C1 CSI
		"\x1b]8;;https://example.com\x07click\x1b]8;;\x07",
		"\x1b]8;;https://example.com\x1b\\click\x1b]8;;\x1b\\",
		"\x1bPq#0;2;0;0;0\x1b\\after-dcs",
		"\x1b_G=1\x1b\\after-apc",
		"\xc2\x9b31mutf8-c1-csi",
		string([]byte{0x9b, '3', '1', 'm', 'r', 'a', 'w'}),
		// Malformed / truncated escapes
		"\x1b",
		"\x1b[",
		"\x1b[1",
		"\x1b[ 1m",
		"\x1b[1;2",
		"\x1b]8;;unterminated",
		// Combining characters, NFD, Zalgo, variation selectors on narrow UI runes
		"caf\u0065\u0301",
		"a\u0300\u0301\u0302\u0303\u0304",
		"✓\u0301",
		"✓\ufe0f",
		"✓\ufe0e",
		"→\ufe0f arrow",
		// Emoji: basic, skin tone, ZWJ family, regional flags, keycaps
		"🔥 fire",
		"👍\U0001f3fd thumbs",
		"👨\u200d👩\u200d👧\u200d👦 family",
		"🇺🇸🇵🇱 flags",
		"1\ufe0f\u20e3 #\ufe0f\u20e3 keycaps",
		// CJK, Hangul, fullwidth ASCII, halfwidth katakana
		"日本語テスト",
		"한글 테스트",
		"ＡＢＣ１２３",
		"ｱｲｳｴｵ",
		"mix ✓ 日本語 🔥 end",
		// Zero-width and exotic spaces
		"zero\u200bwidth\u200cjoin\u200d\ufeffbom",
		"nbsp\u00a0here",
		"enquad\u2000space",
		"ideographic\u3000space",
		// Control characters, vertical tab, form feed, tabs, CR, CRLF, DEL, invalid UTF-8
		"123456789\vx",
		"123456789\fx",
		"a\tb\tc",
		"a\rb",
		"line1\r\nline2\r\n",
		"null\x00bell\x07bs\x08del\x7f",
		string([]byte{0xff, 0xfe, 'a', 0xe2, 0x80, 'b'}),
		// Exact-width hyphen and trailing-space boundary cases
		"123456789-",
		"123456789 ",
		"123456789 \x1b[0m",
		"line1 \nline2",
		"line1\nline2 ",
		" ",
	}

	refWrap := func(s string, width int) string {
		lines := strings.Split(ansi.Wrap(s, width, ""), "\n")
		for i, line := range lines {
			lines[i] = strings.TrimRight(line, " ")
		}
		return strings.Join(lines, "\n")
	}
	refColumn := refColumnLines
	refLabelRight := func(row, label string, width int) string {
		if gap := width - lipgloss.Width(row) - lipgloss.Width(label); gap > 0 {
			return row + strings.Repeat(" ", gap) + label
		}
		return row + "\n" + lipgloss.NewStyle().Width(width).Align(lipgloss.Right).Render(label)
	}

	st := newStyles(defaultTheme)
	for _, s := range adversarial {
		if got, want := textWidth(s), lipgloss.Width(s); got != want {
			t.Errorf("textWidth(%q) = %d, want %d", s, got, want)
		}
		for _, w := range []int{1, 4, 10, 20, 40} {
			gotTrunc, wantTrunc := truncateText(s, w, "…"), ansi.Truncate(s, w, "…")
			if textWidth(s) <= w && gotTrunc != s {
				t.Errorf("truncateText(%q, %d) altered fitting string: %q", s, w, gotTrunc)
			} else if textWidth(s) > w && gotTrunc != wantTrunc {
				t.Errorf("truncateText(%q, %d) = %q, want %q", s, w, gotTrunc, wantTrunc)
			}
			if got, want := wrapText(s, w), refWrap(s, w); got != want {
				t.Errorf("wrapText(%q, %d) = %q, want %q", s, w, got, want)
			}
			wantCost := lipgloss.Height(lipgloss.NewStyle().Width(w).Render(s))
			if got := rowCost(s, w); got != wantCost {
				t.Errorf("rowCost(%q, %d) = %d, want %d", s, w, got, wantCost)
			}
			if got, want := strings.Join(columnLines(w, []string{s}), "\n"), refColumn(w, []string{s}); got != want {
				t.Errorf("columnLines(%d, %q) =\n%q\nwant:\n%q", w, s, got, want)
			}
			if got, want := labelRight("row", s, w), refLabelRight("row", s, w); got != want {
				t.Errorf("labelRight(%q, %d) =\n%q\nwant:\n%q", s, w, got, want)
			}
			if got, want := st.renderPanel(w, []string{s}), st.panel.Width(w).Render(s); got != want {
				t.Errorf("renderPanel(%d, %q) =\n%q\nwant:\n%q", w, s, got, want)
			}
		}
	}
}

func TestColorProfilesAndRendererLifecycle(t *testing.T) {
	orig := lipgloss.DefaultRenderer()
	t.Cleanup(func() { lipgloss.SetDefaultRenderer(orig) })

	// Isolate profile and background mutations on a fresh renderer so tests
	// cannot pollute the process default renderer.
	r := lipgloss.NewRenderer(io.Discard)
	lipgloss.SetDefaultRenderer(r)

	// Non-adaptive themes must never mark spanAdaptive (avoids OSC 11 queries).
	if newStyles(resolveTheme("terminal")).spanAdaptive {
		t.Fatal("terminal theme unexpectedly marked spanAdaptive")
	}
	if newStyles(resolveTheme("monochrome")).spanAdaptive {
		t.Fatal("monochrome theme unexpectedly marked spanAdaptive")
	}
	for _, name := range []string{"harbor", "ember", "contrast"} {
		if !newStyles(resolveTheme(name)).spanAdaptive {
			t.Fatalf("%s theme missing spanAdaptive", name)
		}
	}

	// Verify all 4 termenv color profiles (TrueColor=0, ANSI256=1, ANSI=2, Ascii=3)
	// across light and dark backgrounds and all 5 themes.
	profiles := []struct {
		code int
		name string
	}{
		{0, "TrueColor"},
		{1, "ANSI256"},
		{2, "ANSI"},
		{3, "Ascii"},
	}

	assertStylesMatch := func(t *testing.T, label string, st *styles) {
		t.Helper()
		for _, sample := range []string{"", "ok", "✓ DNS", "line1\nline2", "a\tb"} {
			if got, want := st.renderPass(sample), st.pass.Render(sample); got != want {
				t.Fatalf("%s pass(%q) = %q, want %q", label, sample, got, want)
			}
			if got, want := st.renderFail(sample), st.fail.Render(sample); got != want {
				t.Fatalf("%s fail(%q) = %q, want %q", label, sample, got, want)
			}
			if got, want := st.renderFaint(sample), st.faint.Render(sample); got != want {
				t.Fatalf("%s faint(%q) = %q, want %q", label, sample, got, want)
			}
			if got, want := st.renderSel(sample), st.sel.Render(sample); got != want {
				t.Fatalf("%s sel(%q) = %q, want %q", label, sample, got, want)
			}
			if got, want := st.renderTitle(sample), st.title.Render(sample); got != want {
				t.Fatalf("%s title(%q) = %q, want %q", label, sample, got, want)
			}
			for status := diagnostic.StatusPass; status <= diagnostic.StatusNA; status++ {
				if got, want := st.renderStatus(status, sample), st.status[status].Render(sample); got != want {
					t.Fatalf("%s status(%v,%q) = %q, want %q", label, status, sample, got, want)
				}
				if got, want := st.renderStatusBold(status, sample), st.status[status].Bold(true).Render(sample); got != want {
					t.Fatalf("%s statusBold(%v,%q) = %q, want %q", label, status, sample, got, want)
				}
			}
		}
		for status := diagnostic.StatusPass; status <= diagnostic.StatusNA; status++ {
			if got, want := st.renderStatusGlyph(status), st.status[status].Render(probeGlyph(status)); got != want {
				t.Fatalf("%s statusGlyph(%v) = %q, want %q", label, status, got, want)
			}
		}
		panelContent := []string{st.renderPanelTitle("Network map"), st.renderFaint("Cached snapshot"), "  └─ host"}
		if got, want := st.renderPanel(40, panelContent), st.panel.Width(40).Render(strings.Join(panelContent, "\n")); got != want {
			t.Fatalf("%s renderPanel mismatch:\ngot:\n%q\nwant:\n%q", label, got, want)
		}
	}

	// Build stale styles under Ascii first to test post-construction switches.
	r.SetColorProfile(3)
	r.SetHasDarkBackground(true)
	if got := r.ColorProfile().Name(); got != "Ascii" {
		t.Fatalf("profile 3 = %q, want Ascii", got)
	}
	staleByTheme := make(map[string]styles, len(themes))
	for _, th := range themes {
		staleByTheme[th.Name] = newStyles(th)
	}
	staleModel := parityChecksModel(t, 20)
	staleModel.setTheme(resolveTheme("harbor"))
	setLANBenchN(&staleModel, 10)

	for _, prof := range profiles {
		switch prof.code {
		case 0:
			r.SetColorProfile(0)
		case 1:
			r.SetColorProfile(1)
		case 2:
			r.SetColorProfile(2)
		case 3:
			r.SetColorProfile(3)
		}
		if got := r.ColorProfile().Name(); got != prof.name {
			t.Fatalf("profile %d = %q, want %q", prof.code, got, prof.name)
		}
		for _, dark := range []bool{true, false} {
			r.SetHasDarkBackground(dark)
			for _, th := range themes {
				tag := fmt.Sprintf("%s/dark=%v/%s", prof.name, dark, th.Name)
				fresh := newStyles(th)
				assertStylesMatch(t, "fresh/"+tag, &fresh)

				// Stale styles built under Ascii must stay exact via read-only fallback.
				stale := staleByTheme[th.Name]
				assertStylesMatch(t, "stale/"+tag, &stale)

				// syncRenderer on a copy must rebuild spans to match fresh styles.
				stale.syncRenderer()
				assertStylesMatch(t, "synced/"+tag, &stale)
			}

			// Model created under Ascii must match a freshly constructed model on View().
			freshModel := staleModel
			freshModel.setTheme(resolveTheme("harbor"))
			if got, want := staleModel.View(), freshModel.View(); got != want {
				t.Fatalf("stale model View() drifted under %s dark=%v:\ngot:\n%q\nwant:\n%q", prof.name, dark, got, want)
			}
		}
	}

	// Swapping the global default renderer itself must also invalidate stale spans.
	r2 := lipgloss.NewRenderer(io.Discard)
	r2.SetColorProfile(0)
	r2.SetHasDarkBackground(false)
	lipgloss.SetDefaultRenderer(r2)
	staleHarbor := staleByTheme["harbor"]
	assertStylesMatch(t, "swapped-renderer", &staleHarbor)
}

func TestResizeAndClipLinesClearingParity(t *testing.T) {
	// Verify clipLines matches lipgloss.MaxHeight line-for-line once Lip Gloss's
	// trailing horizontal padding spaces are trimmed, and that dynamic resizing
	// preserves width, height, two-column alignment, and panel border symmetry.
	trimLines := func(s string) string {
		lines := strings.Split(s, "\n")
		for i, l := range lines {
			lines[i] = strings.TrimRight(l, " ")
		}
		return strings.Join(lines, "\n")
	}

	sizes := [][2]int{
		{200, 60}, {120, 40}, {80, 24}, {60, 16}, {80, 12}, {80, 10}, {40, 8}, {120, 40}, {200, 60},
	}

	checks := parityChecksModel(t, 100)
	lan := parityChecksModel(t, 20)
	setLANBenchN(&lan, 100)
	job := parityChecksModel(t, 20)
	jobLines := make([]string, 300)
	for i := range jobLines {
		jobLines[i] = fmt.Sprintf("reply %03d from 192.0.2.%d: time=3.2ms", i, i%250+1)
	}
	job.cur = jobState{name: "ping", display: "ping example.com", status: JobRunning, lines: jobLines}

	viewer := job
	viewer.viewing = true
	viewer.follow = true
	viewer.refreshViewport()

	modes := []struct {
		name string
		m    model
	}{
		{"checks_100", checks},
		{"lan_100", lan},
		{"job_pane", job},
		{"output_viewer", viewer},
	}

	for _, mode := range modes {
		var cur tea.Model = mode.m
		for _, sz := range sizes {
			w, h := sz[0], sz[1]
			cur, _ = cur.Update(tea.WindowSizeMsg{Width: w, Height: h})
			out := cur.View()
			// layout()-backed screens strictly respect m.height; outputView floors
			// its viewport to 3 lines when height < header+footer+4.
			if mode.name != "output_viewer" || h >= 12 {
				if gotH := lipgloss.Height(out); gotH > h {
					t.Fatalf("%s at %dx%d: height=%d > %d", mode.name, w, h, gotH, h)
				}
			}
			for li, line := range strings.Split(out, "\n") {
				if lw := lipgloss.Width(line); lw > w {
					t.Fatalf("%s at %dx%d line %d width=%d > %d: %q", mode.name, w, h, li, lw, w, ansi.Strip(line))
				}
			}
			// Compare clipLines against Lip Gloss MaxHeight on both the frame
			// and genuinely over-height input so dropping an extra visible line
			// is caught at every height.
			if mode.name != "output_viewer" {
				maxHOut := lipgloss.NewStyle().MaxHeight(h).Render(out)
				if trimLines(out) != trimLines(maxHOut) {
					t.Fatalf("%s at %dx%d: clipLines diverged from MaxHeight after trimming trailing spaces", mode.name, w, h)
				}
				overHeight := out
				for lipgloss.Height(overHeight) <= h+2 {
					overHeight += "\nextra overflow line"
				}
				gotClip := clipLines(overHeight, h)
				wantClip := lipgloss.NewStyle().MaxHeight(h).Render(overHeight)
				if lipgloss.Height(gotClip) != h || trimLines(gotClip) != trimLines(wantClip) {
					t.Fatalf("%s at %dx%d: clipLines diverged from MaxHeight on over-height input (gotH=%d)", mode.name, w, h, lipgloss.Height(gotClip))
				}
			}
			// LAN map panel borders must remain aligned at uniform panelWidth.
			if mode.name == "lan_100" && h >= 12 {
				var borderWidths []int
				for _, line := range strings.Split(ansi.Strip(out), "\n") {
					if strings.HasPrefix(line, "╭") || strings.HasPrefix(line, "│") || strings.HasPrefix(line, "╰") {
						borderWidths = append(borderWidths, lipgloss.Width(line))
					}
				}
				for i := 1; i < len(borderWidths); i++ {
					if borderWidths[i] != borderWidths[0] {
						t.Fatalf("lan_100 at %dx%d: misaligned panel border widths %v", w, h, borderWidths)
					}
				}
			}
			// Two-column Checks + Details body lines must stay aligned at width w.
			if mode.name == "checks_100" && w >= 80 && h >= 24 {
				inBody := false
				for _, line := range strings.Split(ansi.Strip(out), "\n") {
					if strings.HasPrefix(line, "Checks") {
						inBody = true
					}
					if inBody {
						if line == "" {
							break
						}
						if lw := lipgloss.Width(line); lw != w {
							t.Fatalf("checks_100 at %dx%d: two-column body line width=%d, want %d: %q", w, h, lw, w, line)
						}
					}
				}
			}
		}
	}
}

// A small window drops the path, and the rows it leaves are free. Help and quit
// must come back into them instead of leaving them empty.
func TestHelpAndQuitTakeTheRowsThatTheDroppedPathLeaves(t *testing.T) {
	m := parityChecksModel(t, 11)
	m.expanded = false
	lost, seen := 0, 0
	for m.width = 40; m.width <= 62; m.width++ {
		for m.height = 12; m.height <= 24; m.height++ {
			view := ansi.Strip(m.View())
			if !strings.Contains(view, "select") || strings.Contains(view, "Check 1/") {
				continue
			}
			seen++
			full := lipgloss.Height(m.helpView(false))
			free := m.height - lipgloss.Height(strings.TrimRight(view, "\n"))
			if !strings.Contains(view, "quit") && free >= full {
				lost++
				t.Logf("%dx%d: %d free rows and no way out:\n%s", m.width, m.height, free, view)
			}
		}
	}
	if seen == 0 || lost > 0 {
		t.Fatalf("%d of %d windows hide quit beside free rows", lost, seen)
	}
}
