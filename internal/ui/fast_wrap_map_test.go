package ui

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

type testPRNG uint64

func (r *testPRNG) next() uint64 {
	*r += 0x9e3779b97f4a7c15
	z := uint64(*r)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *testPRNG) intN(n int) int {
	return int(r.next() % uint64(n)) // #nosec G115 -- n is a small positive test table size
}

func wrapTextRef(s string, width int) string {
	lines := strings.Split(ansi.Wrap(s, width, ""), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

func answerWrapRef(block string, width int) string {
	if width <= 0 || lipgloss.Width(block) <= width {
		return block
	}
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		if lipgloss.Width(line) <= width {
			continue
		}
		body := strings.TrimLeft(line, " ")
		indent := len(line) - len(body)
		if indent == 0 || width <= indent*2 {
			lines[i] = wrapTextRef(line, width)
			continue
		}
		pad := padSpaces(indent)
		lines[i] = pad + strings.ReplaceAll(wrapTextRef(body, width-indent), "\n", "\n"+pad)
	}
	return strings.Join(lines, "\n")
}

func renderHelpKeysRef(st *styles, width int, kv ...string) string {
	parts := make([]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, st.renderKey(kv[i])+" "+st.renderFaint(kv[i+1]))
	}
	return joinChips(width, st.renderFaint("  ·  "), parts)
}

func depChainRef(probes []diagnostic.Probe, id diagnostic.ProbeID) []diagnostic.ProbeID {
	idx := -1
	for i := len(probes) - 1; i >= 0; i-- {
		if probes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	var best []diagnostic.ProbeID
	for _, dep := range probes[idx].Deps {
		if chain := depChainRef(probes, dep); len(chain) > len(best) {
			best = chain
		}
	}
	return append(best, id)
}

func servicePathRef(probes []diagnostic.Probe) []diagnostic.ProbeID {
	var best []diagnostic.ProbeID
	for i := range probes {
		if !isPathTip(probes[i].ID) {
			continue
		}
		if chain := depChainRef(probes, probes[i].ID); len(chain) > len(best) {
			best = chain
		}
	}
	return best
}

func pathViewRef(m *model) string {
	if !m.allDone() {
		return ""
	}
	path := servicePathRef(m.probes)
	if len(path) < 2 || !pathImpaired(m.results, path) {
		return ""
	}
	root := pathRoot(m.diagnosis(), m.results, path)
	chips := make([]string, len(path))
	arrow := m.st.renderFaint("→ ")
	for i, id := range path {
		label, ok := pathLabels[id]
		if !ok {
			label = string(id)
		}
		if m.results[id].Status == diagnostic.StatusSkip {
			label = m.st.renderFaint(label)
		}
		chips[i] = m.glyph(id) + " " + label
		if id == root {
			chips[i] += " " + m.st.renderFail(pathRootLabel)
		}
		if i > 0 {
			chips[i] = arrow + chips[i]
		}
	}
	chips[0] = m.st.renderTitle("Target path") + "  " + chips[0]
	strip := joinChips(m.width, " ", chips)
	if lipgloss.Height(strip) > pathMaxRows {
		return ""
	}
	return strip
}

func TestWrapTextFastMatchesReferenceRandomized(t *testing.T) {
	narrowRunes := []string{
		"\u00a0", "·", "–", "…", "›",
		"←", "↑", "→", "↓", "⊘",
		"─", "│", "├", "└", "╭", "╮", "╰", "╯",
		"▸", "▹", "◆", "○", "●", "✓", "✗",
		"\u2800", "\u280b", "\u28ff",
	}
	csiSeqs := []string{
		"\x1b[0m", "\x1b[m", "\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[38;2;12;34;56m",
		"\x1b[0;38;5;208m", "\x1b[K", "\x1b[2J", "\x1b[0 q", "\x1b[?25l",
	}
	asciiWords := []string{
		"a", "bc", "defg", "hello-world", "foo--bar", "-", "--",
		"example.com:443", "192.168.12.1", " ", "  ", "   ", "\n",
	}
	const printableASCII = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
	widths := []int{0, 1, 2, 3, 4, 5, 8, 12, 20, 40, 80}

	// Targeted edge cases covering hyphens, trailing spaces, and CSI boundaries.
	edges := []string{
		"",
		" ",
		"   ",
		"\n",
		"   \n   ",
		"-",
		"--",
		"---",
		"a -",
		"a -x",
		"a -\n",
		"abc-",
		"abc-d",
		"abc -x",
		"abc   \x1b[0m\n",
		"abc   \x1b[0m",
		"\x1b[31m   \x1b[0m",
		"\x1b[31mhello-world\x1b[0m   ",
		"a\x1b[31m-\x1b[0mb",
		"a\x1b[?25l-\x1b[0 qb",
		"✓\u00a0→·─│",
		"word1  -  word2  \x1b[2mtrailing\x1b[0m  ",
		"foo\x1b[1m bar-baz \x1b[0m\nnext-line-",
	}
	for _, s := range edges {
		for _, w := range widths {
			got := wrapText(s, w)
			want := wrapTextRef(s, w)
			if got != want {
				t.Fatalf("edge mismatch w=%d s=%q:\n got=%q\nwant=%q", w, s, got, want)
			}
		}
	}

	rng := testPRNG(202612217801)
	var sb strings.Builder
	for trial := range 20000 {
		sb.Reset()
		tokens := 1 + rng.intN(16)
		for range tokens {
			switch rng.intN(10) {
			case 0, 1, 2, 3:
				sb.WriteString(asciiWords[rng.intN(len(asciiWords))])
			case 4, 5:
				n := 1 + rng.intN(6)
				for range n {
					sb.WriteByte(printableASCII[rng.intN(len(printableASCII))])
				}
			case 6, 7:
				sb.WriteString(csiSeqs[rng.intN(len(csiSeqs))])
			case 8:
				sb.WriteString(narrowRunes[rng.intN(len(narrowRunes))])
			case 9:
				sb.WriteString(narrowRunes[rng.intN(len(narrowRunes))])
				sb.WriteString(narrowRunes[rng.intN(len(narrowRunes))])
			}
		}
		s := sb.String()
		w := widths[rng.intN(len(widths))]
		got := wrapText(s, w)
		want := wrapTextRef(s, w)
		if got != want {
			t.Fatalf("trial %d mismatch w=%d s=%q:\n got=%q\nwant=%q", trial, w, s, got, want)
		}
	}
}

func TestAnswerWrapMatchesReference(t *testing.T) {
	blocks := []string{
		"✗ Service unreachable\n  The connection to example.com:443 was refused by the remote host.\n  Try first: verify the service is listening on port 443 and check firewall rules.\n  Technical: dial tcp 198.51.100.1:443: connect: connection refused",
		"\x1b[1;31m✗ Target failed\x1b[0m\n  \x1b[36mTry first: \x1b[0mCheck the local-gateway and firewall-rules-list\n  \x1b[2mTechnical: proxy-auth-failed   \x1b[0m",
		"  indented-with-emoji 🔥 and 日本語 text that exceeds width cleanly\n  plain ASCII follow-up line with hyphenated-words-for-wrapping",
		"    deeply indented line with narrow terminal edge case",
		"short line with trailing spaces   \n   \n  indented line that wraps past twenty columns   ",
		"short line",
	}
	widths := []int{0, 4, 7, 8, 9, 12, 20, 24, 40, 80, 120}
	for _, block := range blocks {
		for _, w := range widths {
			m := model{width: w}
			got := m.answerWrap(block)
			want := answerWrapRef(block, w)
			if got != want {
				t.Fatalf("answerWrap mismatch w=%d block=%q:\n got=%q\nwant=%q", w, block, got, want)
			}
		}
	}
}

func TestRenderHelpKeysFastParity(t *testing.T) {
	profiles := []termenv.Profile{termenv.Ascii, termenv.ANSI, termenv.ANSI256, termenv.TrueColor}
	manyKV := make([]string, 0, 40)
	for i := range 20 {
		manyKV = append(manyKV, fmt.Sprintf("k%d", i), fmt.Sprintf("act%d", i))
	}
	kvSets := [][]string{
		{},
		{"solo"},
		{"r", "restart", "?", "help", "q", "quit"},
		{"r", "restart", "?", "help", "dangling"},
		{"↑/↓", "move", "enter", "details", "v", "network map", "s", "save report", "r", "restart", "q", "quit"},
		{"a", "bb", "c", "dd"},
		{"k", "trailing space ", "x", "next"},
		{"", "empty key", "a", ""},
		{"🌐", "wide emoji", "日本", "CJK label"},
		{"a", "line1\nline2", "b", "ok"},
		manyKV,
	}
	// Include exact boundary widths for "a bb" (4) + "  ·  " (5) + "c dd" (4) = 13.
	widths := []int{0, 1, 4, 5, 10, 12, 13, 14, 20, 40, 80, 120}
	for _, prof := range profiles {
		for _, dark := range []bool{true, false} {
			withTestRenderer(t, prof, dark)
			for _, theme := range themes {
				st := newStyles(theme)
				for _, kv := range kvSets {
					for _, w := range widths {
						got := renderHelpKeys(&st, w, kv...)
						want := renderHelpKeysRef(&st, w, kv...)
						if got != want {
							t.Fatalf("renderHelpKeys mismatch prof=%s dark=%v theme=%s w=%d kv=%v:\n got=%q\nwant=%q",
								prof.Name(), dark, theme.Name, w, kv, got, want)
						}
					}
				}
				// Renderer mismatch must cleanly fall back to Lip Gloss.
				stale := st
				stale.spanProfile = -1
				for _, w := range []int{20, 80} {
					got := renderHelpKeys(&stale, w, "r", "restart", "q", "quit")
					want := renderHelpKeysRef(&stale, w, "r", "restart", "q", "quit")
					if got != want {
						t.Fatalf("stale-renderer renderHelpKeys mismatch w=%d:\n got=%q\nwant=%q", w, got, want)
					}
				}
			}
		}
	}
}

func TestPathViewFastParity(t *testing.T) {
	profiles := []termenv.Profile{termenv.Ascii, termenv.ANSI, termenv.ANSI256, termenv.TrueColor}
	widths := []int{0, 10, 20, 22, 23, 30, 45, 52, 53, 60, 80, 120}
	for _, prof := range profiles {
		for _, dark := range []bool{true, false} {
			withTestRenderer(t, prof, dark)
			for _, theme := range themes {
				m := renderBenchModel(t)
				m.st = newStyles(theme)
				for _, w := range widths {
					m.width = w
					got := m.pathView()
					want := pathViewRef(&m)
					if got != want {
						t.Fatalf("pathView mismatch prof=%s dark=%v theme=%s w=%d:\n got=%q\nwant=%q",
							prof.Name(), dark, theme.Name, w, got, want)
					}
				}
			}
		}
	}

	// Regression: empty custom probe ID, stale renderer, and >8-rung path.
	withTestRenderer(t, termenv.TrueColor, true)
	t.Run("EmptyCustomProbeID", func(t *testing.T) {
		m := renderBenchModel(t)
		m.probes = []diagnostic.Probe{
			{ID: "", Name: "Custom"},
			{ID: diagnostic.ProbeTargetTCP, Name: "TCP", Deps: []diagnostic.ProbeID{""}},
		}
		m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
			"":                        {ID: "", Status: diagnostic.StatusPass},
			diagnostic.ProbeTargetTCP: {ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusFail},
		}
		m.refreshAnalysis()
		for _, w := range []int{0, 15, 22, 23, 80} {
			m.width = w
			got := m.pathView()
			want := pathViewRef(&m)
			if got != want {
				t.Fatalf("empty ProbeID pathView mismatch w=%d:\n got=%q\nwant=%q", w, got, want)
			}
		}
	})

	t.Run("DeepPathOverStackBufferAndStaleRenderer", func(t *testing.T) {
		m := renderBenchModel(t)
		probes := make([]diagnostic.Probe, 0, 10)
		results := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, 10)
		for i := range 9 {
			id := diagnostic.ProbeID(fmt.Sprintf("step_%d", i))
			var deps []diagnostic.ProbeID
			if i > 0 {
				deps = []diagnostic.ProbeID{diagnostic.ProbeID(fmt.Sprintf("step_%d", i-1))}
			}
			probes = append(probes, diagnostic.Probe{ID: id, Deps: deps})
			results[id] = diagnostic.ProbeResult{ID: id, Status: diagnostic.StatusPass}
		}
		probes = append(probes, diagnostic.Probe{ID: diagnostic.ProbeTargetTCP, Deps: []diagnostic.ProbeID{"step_8"}})
		results[diagnostic.ProbeTargetTCP] = diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusFail}
		m.probes = probes
		m.results = results
		m.refreshAnalysis()
		for _, w := range []int{40, 80, 140} {
			m.width = w
			if got, want := m.pathView(), pathViewRef(&m); got != want {
				t.Fatalf("deep pathView mismatch w=%d:\n got=%q\nwant=%q", w, got, want)
			}
		}
		m.st.spanProfile = -1
		m.width = 140
		if got, want := m.pathView(), pathViewRef(&m); got != want {
			t.Fatalf("stale-renderer pathView mismatch:\n got=%q\nwant=%q", got, want)
		}
	})

	t.Run("ServicePathIntoParityAndZeroAlloc", func(t *testing.T) {
		graphs := [][]diagnostic.Probe{
			renderBenchModel(t).probes,
			// Tie-breaking between two tips of equal depth and two deps of equal depth.
			{
				{ID: "a"},
				{ID: "b"},
				{ID: diagnostic.ProbeTargetTCP, Deps: []diagnostic.ProbeID{"a", "b"}},
				{ID: diagnostic.ProbeHTTP, Deps: []diagnostic.ProbeID{"b"}},
			},
			// Duplicate probe ID (last wins) and missing dependency.
			{
				{ID: "x"},
				{ID: "x", Deps: []diagnostic.ProbeID{"missing", "y"}},
				{ID: "y"},
				{ID: diagnostic.ProbeTLS, Deps: []diagnostic.ProbeID{"x"}},
			},
		}
		for i, g := range graphs {
			var buf [8]diagnostic.ProbeID
			got := servicePathInto(g, buf[:0])
			want := servicePathRef(g)
			if !slices.Equal(got, want) {
				t.Fatalf("graph %d: servicePathInto = %v, want %v", i, got, want)
			}
		}
		m := renderBenchModel(t)
		sinkLen := 0
		allocs := testing.AllocsPerRun(50, func() {
			var buf [8]diagnostic.ProbeID
			sinkLen = len(servicePathInto(m.probes, buf[:0]))
		})
		if sinkLen == 0 || allocs != 0 {
			t.Fatalf("servicePathInto allocs = %.0f (len=%d), want 0", allocs, sinkLen)
		}
	})
}

func TestNetworkMapCommonDomainOrderIndependence(t *testing.T) {
	makeModel := func(hosts []string, names map[string]lanName) *model {
		m := newModel(nil, false)
		m.width, m.height = 120, 40
		m.networkMap = true
		m.cur.name = lanDiscoveryName
		m.cur.status = JobDone
		m.cur.networkCIDR = "10.0.0.0/24"
		m.cur.start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		m.cur.dur = time.Second
		// Compare complete frames at the same snapshot age.
		m.now = func() time.Time { return time.Date(2026, 12, 1, 12, 3, 0, 0, time.UTC) }
		m.cur.lanNames = names
		for _, h := range hosts {
			m.cur.lanHosts = append(m.cur.lanHosts, diagnostic.LANObservation{
				IP:       netip.MustParseAddr(h),
				Evidence: diagnostic.LANTCP,
			})
		}
		return &m
	}

	// Empty lanHosts must never emit a Domain header even if lanNames is non-empty.
	empty := makeModel(nil, map[string]lanName{"10.0.0.1": {label: "gw.home.arpa"}})
	if view := empty.networkMapViewRows(0); strings.Contains(view, "Domain:") {
		t.Fatalf("empty lanHosts emitted Domain header:\n%s", view)
	}

	// Same domain with mixed casing across many runs must always produce lowercase common domain.
	ips := make([]string, 30)
	names := make(map[string]lanName, 30)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.0.0.%d", i+1)
		switch i % 4 {
		case 0:
			names[ips[i]] = lanName{label: fmt.Sprintf("box-%d.Home.Arpa", i)}
		case 1:
			names[ips[i]] = lanName{label: fmt.Sprintf("box-%d.HOME.ARPA", i)}
		case 2:
			names[ips[i]] = lanName{label: fmt.Sprintf("ssh-%d.other.corp", i), sshAlias: true}
		default:
			names[ips[i]] = lanName{label: fmt.Sprintf("plain-%d", i)}
		}
	}
	m := makeModel(ips, names)
	for range 25 {
		view := m.networkMapViewRows(0)
		if !strings.Contains(view, "Domain: home.arpa") {
			t.Fatalf("missing common Domain header:\n%s", view)
		}
		if !strings.Contains(view, "10.0.0.1 (box-0)") || !strings.Contains(view, "10.0.0.3 (SSH alias: ssh-2.other.corp)") {
			t.Fatalf("unexpected label formatting:\n%s", view)
		}
	}

	// Unicode EqualFold-equivalent / ToLower-distinct domains (U+00B5 vs U+03BC,
	// ASCII 's' vs U+017F) must stay 100% deterministic across randomized map order.
	for _, pair := range [][2]string{{"\u00b5", "\u03bc"}, {"s", "\u017f"}} {
		foldModel := makeModel(
			[]string{"10.0.0.1", "10.0.0.2"},
			map[string]lanName{
				"10.0.0.1": {label: "box1." + pair[0]},
				"10.0.0.2": {label: "box2." + pair[1]},
			},
		)
		want := foldModel.networkMapViewRows(0)
		for range 50 {
			if got := foldModel.networkMapViewRows(0); got != want {
				t.Fatalf("Unicode EqualFold domain flickered between redraws:\nfirst=%s\nlater=%s", want, got)
			}
		}
	}

	// Non-EqualFold pair whose ToLower collides (U+0130 'İ' -> "i" vs "i", where
	// strings.EqualFold("i", "İ") is false) must suppress Domain deterministically
	// regardless of map iteration order.
	dottedI := makeModel(
		[]string{"10.0.0.1", "10.0.0.2"},
		map[string]lanName{
			"10.0.0.1": {label: "box1.\u0130"},
			"10.0.0.2": {label: "box2.i"},
		},
	)
	for range 50 {
		view := dottedI.networkMapViewRows(0)
		if strings.Contains(view, "Domain:") {
			t.Fatalf("non-EqualFold Turkish İ / i pair emitted Domain header:\n%s", view)
		}
		if !strings.Contains(view, "10.0.0.1 (box1.\u0130)") || !strings.Contains(view, "10.0.0.2 (box2.i)") {
			t.Fatalf("expected full labels for İ / i pair:\n%s", view)
		}
	}
}

func TestPanelMetricsParity(t *testing.T) {
	withTestRenderer(t, termenv.TrueColor, true)
	base := newStyles(defaultTheme)

	cases := []struct {
		name   string
		mutate func(st *styles)
	}{
		{"default", func(*styles) {}},
		{"borderTopFalse", func(st *styles) { st.panel = st.panel.BorderTop(false) }},
		{"unsetBorderTop", func(st *styles) { st.panel = st.panel.UnsetBorderTop() }},
		{"implicitBorderStyleOnly", func(st *styles) {
			st.panel = lipgloss.NewStyle().BorderStyle(lipgloss.RoundedBorder()).Padding(0, 1)
		}},
		{"horizontalMargin", func(st *styles) { st.panel = st.panel.MarginLeft(1) }},
		{"verticalMargin", func(st *styles) { st.panel = st.panel.MarginTop(1) }},
		{"verticalPadding", func(st *styles) { st.panel = st.panel.PaddingTop(1) }},
	}
	for _, tc := range cases {
		st := base
		tc.mutate(&st)
		for _, w := range []int{0, 1, 2, 10, 80, 120} {
			if got, want := st.panelFitWidth(w), fitPanelWidth(st.panel, w); got != want {
				t.Fatalf("%s panelFitWidth(%d) = %d, want %d", tc.name, w, got, want)
			}
		}
		if got, want := st.panelVerticalFrame(), st.panel.GetVerticalFrameSize(); got != want {
			t.Fatalf("%s panelVerticalFrame() = %d, want %d", tc.name, got, want)
		}
	}
}
