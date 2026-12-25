package ui

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

var (
	viewerBeforeAt = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	viewerAfterAt  = time.Date(2026, 11, 1, 9, 16, 40, 0, time.UTC)
)

func inlineRow(id diagnostic.ProbeID, name, before, after string, kind retestKind) retestRow {
	return retestRow{ID: id, Name: name, Before: before, After: after, Kind: kind}
}

func viewerFlipPair(t *testing.T) *retestPair {
	t.Helper()
	probes := retestTestProbes()
	before, after := retestCompleteRun(probes), retestCompleteRun(probes)
	before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	b.at, a.at = viewerBeforeAt, viewerAfterAt
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("viewer flip runs did not compare")
	}
	return &retestPair{before: b, after: a, rows: rows}
}

func openRetestAt(t *testing.T, base model, w, h int) model {
	t.Helper()
	m, _ := sized(t, base, w, h)
	opened := sendKey(t, selectMenu(t, m, "Compare with last retest"), "enter")
	if opened.retestView == nil {
		t.Fatalf("%dx%d: Actions did not open comparison", w, h)
	}
	return opened
}

func viewerWindow(t *testing.T, view string) (first, last, total int) {
	t.Helper()
	i := strings.LastIndex(view, "lines ")
	if i < 0 {
		t.Fatalf("viewer shows no position:\n%s", view)
	}
	if _, err := fmt.Sscanf(view[i:], "lines %d-%d of %d", &first, &last, &total); err != nil {
		t.Fatalf("unreadable position: %v", err)
	}
	return first, last, total
}

func TestRetestInlineSummaryContentRankingAndNarrowFit(t *testing.T) {
	t.Run("empty, generation-scoped, wording, and no causal overclaim", func(t *testing.T) {
		var empty model
		if empty.retestInlineLines(80, 10) != nil || empty.retestInlineShown() {
			t.Fatal("empty model produced inline summary")
		}
		m := model{retestResult: &retestPair{gen: 3}, generation: 3}
		if !m.retestInlineShown() {
			t.Fatal("matching generation hid summary")
		}
		m.generation++
		if m.retestInlineShown() || m.retestResult == nil {
			t.Fatal("generation move must hide inline summary while keeping pair")
		}

		// Typical moved + unchanged output.
		typical := model{retestResult: &retestPair{rows: []retestRow{
			inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
			inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "FAIL", retestRegressed),
			inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestUnchanged),
		}}}
		want := []string{
			"Retest complete",
			"  DNS  FAIL -> PASS  improved",
			"  TLS  PASS -> FAIL  regressed",
			"  1 check unchanged",
		}
		if got := typical.retestInlineLines(80, 10); !slices.Equal(got, want) {
			t.Errorf("summary = %q, want %q", got, want)
		}

		// All 8 kinds word accurately with no causal claims.
		for _, tc := range []struct {
			kind          retestKind
			before, after string
			suffix        string
		}{
			{retestImproved, "FAIL", "PASS", "FAIL -> PASS  improved"},
			{retestRegressed, "PASS", "FAIL", "PASS -> FAIL  regressed"},
			{retestNewlyObservable, "SKIP", "PASS", "SKIP -> PASS  newly observable"},
			{retestNoLongerObservable, "PASS", "SKIP", "PASS -> SKIP  no longer observable"},
			{retestStatusChanged, "N/A", "SKIP", "N/A -> SKIP  changed"},
			{retestCauseChanged, "FAIL", "FAIL", "FAIL -> FAIL  cause changed"},
			{retestDetailChanged, "FAIL", "FAIL", "FAIL -> FAIL  detail changed"},
			{retestEvidenceChanged, "PASS", "PASS", "PASS -> PASS  evidence changed"},
		} {
			got := (model{retestResult: &retestPair{rows: []retestRow{inlineRow(diagnostic.ProbeDNS, "DNS", tc.before, tc.after, tc.kind)}}}).retestInlineLines(80, 10)
			if len(got) < 2 || got[1] != "  DNS  "+tc.suffix {
				t.Errorf("%v row = %q", tc.kind, got)
			}
			joined := strings.Join(got, "\n")
			for _, banned := range []string{"fixed", "repaired", "resolved", "caused", "because"} {
				if strings.Contains(joined, banned) {
					t.Errorf("%v summary contains banned causal word %q", tc.kind, banned)
				}
			}
		}

		// All-unchanged multi-line and narrow one-line degradation.
		var nine []retestRow
		for i := range 9 {
			nine = append(nine, inlineRow(diagnostic.ProbeHTTP, fmt.Sprintf("Check %d", i), "PASS", "PASS", retestUnchanged))
		}
		unch := model{retestResult: &retestPair{rows: nine}}
		if got := unch.retestInlineLines(80, 10); !slices.Equal(got, []string{"Retest complete", "  9 checks unchanged"}) {
			t.Errorf("unchanged multi-line = %q", got)
		}
		for width, wantLine := range map[int]string{
			80: "Retest complete: 9 checks unchanged, see Actions",
			40: "Retest complete: 9 checks unchanged",
			30: "9 checks unchanged",
			12: "9 unchanged",
		} {
			if got := unch.retestInlineLines(width, 1); !slices.Equal(got, []string{wantLine}) {
				t.Errorf("unchanged width %d = %q, want %q", width, got, wantLine)
			}
		}
	})

	t.Run("priority ranking, check-order stability, and budget collapsing", func(t *testing.T) {
		agreed := []retestKind{
			retestRegressed, retestImproved, retestNewlyObservable, retestNoLongerObservable,
			retestCauseChanged, retestDetailChanged, retestStatusChanged, retestEvidenceChanged,
		}
		for i := 1; i < len(agreed); i++ {
			if retestInlineRank(agreed[i-1]) >= retestInlineRank(agreed[i]) {
				t.Errorf("%s should outrank %s", agreed[i-1], agreed[i])
			}
		}

		// Regression at end of list survives budgets 1..4 ahead of earlier improvements/evidence; kept rows stay in check order.
		m := model{retestResult: &retestPair{rows: []retestRow{
			inlineRow(diagnostic.ProbeIface, "Interface", "PASS", "PASS", retestEvidenceChanged),
			inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
			inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "PASS", retestEvidenceChanged),
			inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "PASS", "FAIL", retestRegressed),
			inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestUnchanged),
		}}}
		for _, budget := range []int{1, 2, 3, 4} {
			lines := m.retestInlineLines(120, budget)
			if len(lines) > budget {
				t.Errorf("budget %d returned %d lines", budget, len(lines))
			}
			joined := strings.Join(lines, "\n")
			if !strings.Contains(joined, "Target TCP") || !strings.Contains(joined, "PASS -> FAIL") || !strings.Contains(joined, "regressed") {
				t.Errorf("budget %d lost regression:\n%s", budget, joined)
			}
		}
		// Budget 5 keeps DNS + Target TCP in check order (DNS before Target TCP).
		lines := m.retestInlineLines(120, 5)
		joined := strings.Join(lines, "\n")
		if iDNS, iTCP := strings.Index(joined, "DNS"), strings.Index(joined, "Target TCP"); iDNS < 0 || iTCP < 0 || iDNS >= iTCP {
			t.Errorf("budget 5 broke check order:\n%s", joined)
		}
	})

	t.Run("narrow widths preserve transition, kind, and whole counts without dangling punctuation", func(t *testing.T) {
		single := model{retestResult: &retestPair{rows: []retestRow{
			inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed),
		}}}
		if got := single.retestInlineLines(25, 10)[1]; got != "  PASS -> FAIL  regressed" {
			t.Errorf("narrow multi-line row = %q, want name dropped", got)
		}
		if got := single.retestInlineLines(39, 1)[0]; !strings.HasPrefix(got, "Retest complete: ") {
			t.Errorf("39 cols = %q, want full title", got)
		}
		if got := single.retestInlineLines(38, 1)[0]; !strings.HasPrefix(got, "Retest: ") {
			t.Errorf("38 cols = %q, want short title", got)
		}

		// With 2 hidden moves, verify compact arrow vs spaced arrow and whole count boundaries.
		three := model{retestResult: &retestPair{rows: []retestRow{
			inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed),
			inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged),
			inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestEvidenceChanged),
		}}}
		for width, want := range map[int]string{
			20: "PASS->FAIL regressed",
			22: "PASS -> FAIL regressed",
			25: "PASS->FAIL regressed, +2",
			30: "PASS -> FAIL regressed, +2",
		} {
			if got := three.retestInlineLines(width, 1)[0]; got != want {
				t.Errorf("width %d = %q, want %q", width, got, want)
			}
		}
		for _, width := range []int{40, 70} {
			line := three.retestInlineLines(width, 1)[0]
			if lipgloss.Width(line) > width || !strings.Contains(line, "PASS -> FAIL") || !strings.Contains(line, "regressed") || !strings.Contains(line, "more") {
				t.Errorf("width %d lost meaning or count: %q", width, line)
			}
		}

		// Budget 2 with 12 hidden moves keeps whole count and balanced parens at 40/50/60 cols.
		twelve := []retestRow{inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed)}
		for i := range 12 {
			twelve = append(twelve, inlineRow(diagnostic.ProbeDNS, fmt.Sprintf("Check %d", i), "FAIL", "PASS", retestImproved))
		}
		m12 := model{retestResult: &retestPair{rows: twelve}}
		for _, width := range []int{40, 50, 60} {
			lines := m12.retestInlineLines(width, 2)
			if len(lines) != 2 {
				t.Fatalf("width %d gave %d lines", width, len(lines))
			}
			for _, line := range lines {
				if lipgloss.Width(line) > width {
					t.Errorf("width %d overflow: %q", width, line)
				}
				if strings.Count(line, "(") != strings.Count(line, ")") {
					t.Errorf("width %d unbalanced parens: %q", width, line)
				}
			}
			if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "12 more changed") && !strings.Contains(joined, "+12 more") {
				t.Errorf("width %d cut hidden count: %q", width, lines[1])
			}
		}

		// No width/budget combination in representative bounds overflows or leaves dangling punctuation.
		plusRE := regexp.MustCompile(`\+[0-9]+`)
		for _, width := range []int{10, 16, 20, 24, 30, 40, 60, 80} {
			for _, maxRows := range []int{1, 2, 3, 5} {
				lines := m12.retestInlineLines(width, maxRows)
				if len(lines) > maxRows || (maxRows == 1 && len(lines) != 1) {
					t.Errorf("%dx%d returned %d lines", width, maxRows, len(lines))
				}
				for _, line := range lines {
					if lipgloss.Width(line) > width {
						t.Errorf("%dx%d overflow: %q", width, maxRows, line)
					}
					if maxRows == 1 && width >= 20 {
						if strings.HasSuffix(line, "+") || strings.HasSuffix(line, ",") || (strings.Contains(line, "+") && !plusRE.MatchString(line)) {
							t.Errorf("width %d dangling/partial count: %q", width, line)
						}
					}
				}
			}
		}
	})
}

func TestRetestInlineScreenLayoutIntegration(t *testing.T) {
	answerLost := func(m model, screen, optional string) []string {
		var lost []string
		for _, line := range strings.Split(ansi.Strip(m.answerBlockFor(false)), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && (optional == "" || !strings.Contains(trimmed, optional)) && !strings.Contains(screen, trimmed) {
				lost = append(lost, trimmed)
			}
		}
		return lost
	}

	t.Run("unsized, representative sizes, floor budgets, and monotonic height growth", func(t *testing.T) {
		// Unsized screen draws summary.
		unsized := retestOf(t, completePlainRun(t, &tuiLink{}))
		unsized.width, unsized.height = 0, 0
		if !strings.Contains(ansi.Strip(unsized.View()), retestInlineTitle) {
			t.Error("unsized screen hid summary")
		}

		// Real failing retest fits representative sizes, preserves answer, and stays in Actions.
		link := &tuiLink{}
		baseFail := completePlainRun(t, link)
		link.down.Store(true)
		baseFail = retestOf(t, baseFail)

		for _, sz := range [][2]int{{40, 10}, {60, 12}, {80, 16}, {100, 20}, {120, 40}} {
			m, _ := sized(t, baseFail, sz[0], sz[1])
			assertViewFits(t, m)
			screen := ansi.Strip(m.View())
			opt := ""
			if sz[0] == 40 && sz[1] == 10 {
				opt = "Then press R to retest"
			}
			if lost := answerLost(m, screen, opt); len(lost) > 0 {
				t.Errorf("%dx%d lost answer lines %q", sz[0], sz[1], lost)
			}
			if !slices.Contains(menuNames(m), "Compare with last retest") {
				t.Errorf("%dx%d missing Actions entry", sz[0], sz[1])
			}
		}

		// Floor budget: 1 free row beside Checks floor draws summary (80x13 with notice, 40x14 without notice).
		healthy := retestOf(t, completePlainRun(t, &tuiLink{}))
		for _, tc := range []struct {
			w, h       int
			withNotice bool
		}{{80, 13, true}, {40, 14, false}} {
			m := healthy
			if !tc.withNotice {
				m.notice, m.noticeDeadline = "", time.Time{}
			}
			u, _ := m.Update(tea.WindowSizeMsg{Width: tc.w, Height: tc.h})
			m = asModel(t, u)
			assertViewFits(t, m)
			screen := ansi.Strip(m.View())
			if !strings.Contains(screen, "Checks") || !hasRow(screen, m.probes[0].Name) ||
				(!strings.Contains(screen, retestInlineTitle) && !strings.Contains(screen, "unchanged")) {
				t.Errorf("%dx%d floor summary missing:\n%s", tc.w, tc.h, screen)
			}
		}

		// Monotonicity: once drawn, summary never disappears as terminal grows taller.
		for _, w := range []int{40, 80, 120} {
			prev := false
			for h := 10; h <= 20; h++ {
				m, _ := sized(t, healthy, w, h)
				shown := strings.Contains(ansi.Strip(m.View()), retestInlineTitle)
				if prev && !shown {
					t.Fatalf("summary disappeared growing %dx%d -> %dx%d", w, h-1, w, h)
				}
				prev = shown
			}
		}
	})

	t.Run("many-changed counts, 5-row floor fit, and check-order rendering", func(t *testing.T) {
		base := completePlainRun(t, &tuiLink{})
		probes := diagnostic.ProbePlan(mustTarget(t, "example.com:443"), diagnostic.DefaultPublicDNS, true)
		before := retestCompleteRun(probes)
		after := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(before))
		for id := range before {
			after[id] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
		}
		b, a := acceptedOf(probes, before), acceptedOf(probes, after)
		rows, ok := classifyRetest(b, a)
		if !ok {
			t.Fatal("many-changed runs did not compare")
		}
		base.retestResult = &retestPair{before: b, after: a, rows: rows, gen: base.generation}

		hiddenRE := regexp.MustCompile(`\+?(\d+) more\b`)
		for _, sz := range [][2]int{{80, 16}, {100, 20}} {
			m, _ := sized(t, base, sz[0], sz[1])
			assertViewFits(t, m)
			screen := ansi.Strip(m.View())
			if !strings.Contains(screen, retestInlineTitle) {
				t.Fatalf("%dx%d omitted summary:\n%s", sz[0], sz[1], screen)
			}
			named, hidden := 0, 0
			order := map[string]int{}
			for i, r := range rows {
				order[r.Name] = i
			}
			prevIdx := -1
			for _, line := range strings.Split(screen, "\n") {
				if strings.Contains(line, " -> ") {
					named++
					name, _, _ := strings.Cut(strings.TrimSpace(line), "  ")
					if idx, known := order[name]; !known || idx <= prevIdx {
						t.Errorf("%dx%d row %q out of check order", sz[0], sz[1], name)
					} else {
						prevIdx = idx
					}
				}
				if match := hiddenRE.FindStringSubmatch(line); match != nil {
					hidden, _ = strconv.Atoi(match[1])
				}
			}
			if named+hidden != len(rows) {
				t.Errorf("%dx%d named(%d)+hidden(%d) != %d", sz[0], sz[1], named, hidden, len(rows))
			}
		}
	})

	t.Run("Network Map hides summary while preserving plain-language elaboration", func(t *testing.T) {
		link := &tuiLink{}
		m := completePlainRun(t, link)
		link.down.Store(true)
		m = retestOf(t, m)
		normal, _ := sized(t, m, 100, 40)
		if !strings.Contains(ansi.Strip(normal.View()), retestInlineTitle) {
			t.Fatal("precondition: normal screen hid summary")
		}

		m.networkMap = true
		m.cur.name, m.cur.status, m.cur.networkCIDR = lanDiscoveryName, JobDone, "192.168.12.0/24"
		setLANHosts(&m, "192.168.12.1 router.lan", "192.168.12.50 printer.lan")
		onMap, _ := sized(t, m, 100, 40)
		assertViewFits(t, onMap)
		screen := ansi.Strip(onMap.View())
		if strings.Contains(screen, retestInlineTitle) {
			t.Errorf("Network Map showed retest summary:\n%s", screen)
		}
		if !strings.Contains(screen, "Your internet connection works") || !strings.Contains(screen, "Try first:") {
			t.Errorf("Network Map dropped elaboration after failed retest:\n%s", screen)
		}
		if !slices.Contains(menuNames(onMap), "Compare with last retest") {
			t.Error("Network Map dropped Actions entry")
		}
	})

	t.Run("cursor, probe order, and automatic Watch pass hiding summary", func(t *testing.T) {
		link := &tuiLink{}
		w := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
		link.down.Store(true)
		w = retestOf(t, w)
		m, _ := sized(t, w, 100, 40)
		for range 2 {
			m = sendKey(t, m, "down")
		}
		selected, pair := m.selected, m.retestResult

		// Cursor survives resize.
		small, _ := sized(t, m, 60, 12)
		if small.selected != selected || (strings.Contains(ansi.Strip(small.View()), "Checks") && !hasCursorRow(small.View(), small.probes[selected].Name)) {
			t.Error("cursor lost across resize after retest")
		}

		// Expanded Checks table preserves probe order through a status-changing Watch pass, and hides inline summary while keeping pair.
		m = sendKey(t, m, "a")
		drawnChecks := func(m model) []string {
			lines := viewLines(m.View())
			start := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Checks") })
			if start < 0 {
				t.Fatal("expanded Checks heading missing")
			}
			var names []string
			last := start
			for _, p := range m.probes {
				if offset := slices.IndexFunc(lines[start+1:], func(l string) bool {
					return strings.Contains(ansi.Truncate(l, 40, ""), p.Name)
				}); offset >= 0 {
					row := start + 1 + offset
					if row <= last {
						t.Errorf("expanded Check %q out of order at row %d", p.Name, row)
					}
					names = append(names, p.Name)
					last = row
				}
			}
			return names
		}
		beforeChecks := drawnChecks(m)
		link.down.Store(false)
		after := startWatchPass(t, m)
		assertViewFits(t, after)
		screen := ansi.Strip(after.View())
		if strings.Contains(screen, retestInlineTitle) || after.retestResult != pair || after.selected != selected {
			t.Fatalf("automatic pass after retest wrong: summary=%v pairKept=%v sel=%d", strings.Contains(screen, retestInlineTitle), after.retestResult == pair, after.selected)
		}
		if !slices.Contains(menuNames(after), "Compare with last retest") {
			t.Error("Actions lost comparison after automatic pass")
		}
		if afterChecks := drawnChecks(after); len(beforeChecks) < 10 || !slices.Equal(beforeChecks, afterChecks) {
			t.Errorf("expanded Checks changed through recovery: before=%v after=%v", beforeChecks, afterChecks)
		}
	})
}

func TestRetestViewerLead(t *testing.T) {
	dns := inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "FAIL", retestCauseChanged)
	tcp := inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "PASS", "SKIP", retestNoLongerObservable)
	tls := inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "PASS", retestUnchanged)
	http := inlineRow(diagnostic.ProbeHTTP, "HTTP", "FAIL", "PASS", retestImproved)
	quic := inlineRow(diagnostic.ProbeQUIC, "QUIC", "N/A", "SKIP", retestStatusChanged)

	for _, tc := range []struct {
		name string
		rows []retestRow
		want []string
	}{
		{"unchanged", []retestRow{tls}, []string{"No comparable check changes recorded."}},
		{"recorded explanation only", []retestRow{dns}, []string{"Still FAIL; recorded explanation changed: DNS"}},
		{"unmeasured transition", []retestRow{quic}, []string{"N/A (not applicable) -> SKIP (no result): QUIC"}},
		{"status before detail", []retestRow{dns, tcp, tls}, []string{
			"PASS -> SKIP (no result): Target TCP", "Other changed checks: 1",
		}},
		{"measured status before unmeasured transition", []retestRow{tcp, http, tls}, []string{
			"FAIL -> PASS: HTTP", "Other changed checks: 1",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := retestViewerLead(tc.rows, 80); !slices.Equal(got, tc.want) {
				t.Errorf("lead = %q, want %q", got, tc.want)
			}
		})
	}
	want := []string{"N/A (not applicable) -> SKIP (no result)", "Check: QUIC"}
	if got, _ := retestViewerLead([]retestRow{quic}, 40); !slices.Equal(got, want) {
		t.Errorf("40-column lead = %q, want %q", got, want)
	}
}

func TestRetestViewerLongTargetKeepsTransitionOnOpeningLine(t *testing.T) {
	host := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	target := mustTarget(t, net.JoinHostPort(host, "443"))
	probes := diagnostic.ProbePlan(target, diagnostic.DefaultPublicDNS, true)
	before, after := retestCompleteRun(probes), retestCompleteRun(probes)
	before[diagnostic.ProbeQUIC] = diagnostic.ProbeResult{Status: diagnostic.StatusSkip}
	after[diagnostic.ProbeTargetTCP] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	b.at, a.at = viewerBeforeAt, viewerAfterAt
	b.snap = diagnostic.BuildSnapshotWithDiagnosis(target, probes, before, diagnostic.Diagnosis{})
	a.snap = diagnostic.BuildSnapshotWithDiagnosis(target, probes, after, diagnostic.Diagnosis{})
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("long target runs did not compare")
	}
	if row := retestRowFor(t, rows, diagnostic.ProbeTargetTCP); !strings.Contains(row.Name, host) {
		t.Fatalf("fixture did not preserve the long target in the real probe name: %q", row.Name)
	}
	base := completePlainRun(t, &tuiLink{})
	base.retestResult = &retestPair{before: b, after: a, rows: rows}
	open := openRetestAt(t, base, 40, 20)
	assertViewFits(t, open)
	screen := ansi.Strip(open.View())
	lines := strings.Split(screen, "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[2], "PASS -> FAIL: TCP ") ||
		strings.TrimSpace(lines[3]) != "Other changed checks: 1" {
		t.Fatalf("long target buried the measured change or remaining-check count:\n%s", screen)
	}
	if got := retestViewerOf(base.retestResult, 0); !strings.Contains(got, "TCP "+net.JoinHostPort(host, "443")) {
		t.Fatal("long probe name missing from unabridged details")
	}
}

func TestRetestViewerContentFrameAndWatchStability(t *testing.T) {
	t.Run("viewer content: timestamps, structured evidence, reuse-once, no overclaim, immutability, width fit", func(t *testing.T) {
		var empty model
		if empty.retestViewerContent(80) != "" {
			t.Fatal("empty model produced viewer content")
		}

		probes := retestTestProbes()
		before, after := retestCompleteRun(probes), retestCompleteRun(probes)
		before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "dns_timeout", Detail: "no answer", Dur: time.Millisecond}
		after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, SelectedIP: net.ParseIP("203.0.113.7"), Dur: time.Millisecond}
		b, a := acceptedOf(probes, before), acceptedOf(probes, after)
		b.at, a.at = viewerBeforeAt, viewerAfterAt
		measured := time.Date(2026, 11, 1, 8, 55, 0, 0, time.UTC)
		b.facts[diagnostic.ProbeTLS] = runFact{reusedFrom: measured, detailKey: "200"}
		for i := range b.snap.Checks {
			if b.snap.Checks[i].ID == string(diagnostic.ProbeTLS) {
				b.snap.Checks[i].Ran = false
			}
		}
		rows, ok := classifyRetest(b, a)
		if !ok {
			t.Fatal("runs did not compare")
		}
		pair := &retestPair{before: b, after: a, rows: rows}
		m := model{retestResult: pair}
		unwrapped := m.retestViewerContent(0)

		for _, want := range []string{
			"before run: 2026-11-01 09:00:00 UTC",
			"after run: 2026-11-01 09:16:40 UTC",
			"Not proof of a cause or a fix.",
			"DNS  FAIL -> PASS  improved",
			"TLS  PASS -> PASS  detail changed",
			"HTTPS  PASS -> PASS  unchanged",
			"cause: dns_timeout",
			"detail: no answer",
			`"selected_ip": "203.0.113.7"`,
			"reused, measured 2026-11-01 08:55:00 UTC",
			"detail key: 200",
		} {
			if !strings.Contains(unwrapped, want) {
				t.Errorf("viewer missing %q:\n%s", want, unwrapped)
			}
		}
		if strings.Count(unwrapped, "reused, measured 2026-11-01 08:55:00 UTC") != 1 || strings.Contains(unwrapped, "did not run") {
			t.Errorf("reused row described wrongly:\n%s", unwrapped)
		}
		for _, banned := range []string{"fixed", "repaired", "resolved", "caused", "because"} {
			if strings.Contains(unwrapped, banned) {
				t.Errorf("viewer contains banned word %q", banned)
			}
		}

		// Ignores live writes and fits narrow widths.
		wide := m.retestViewerContent(120)
		live := m
		live.generation += 3
		live.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeDNS: {Status: diagnostic.StatusFail, Detail: "other"}}
		if live.retestViewerContent(120) != wide {
			t.Error("live state mutation altered viewer content")
		}
		for _, width := range []int{120, 40, 24} {
			for _, line := range strings.Split(m.retestViewerContent(width), "\n") {
				if lipgloss.Width(line) > width {
					t.Errorf("width %d line overflow: %q", width, line)
				}
			}
		}
	})

	t.Run("frame availability, sizing, presets, scroll-across-resize, Ctrl+C notice, and monochrome", func(t *testing.T) {
		plain := completePlainRun(t, &tuiLink{})
		if plain.actionAvailable(actCompareRetest) {
			t.Fatal("comparison offered before retest")
		}
		retested := retestOf(t, plain)
		if !retested.actionAvailable(actCompareRetest) {
			t.Fatal("comparison not offered after retest")
		}

		// Exact height at normal sizes, fits tiny sizes, title shown once.
		km, err := PresetKeymap("")
		if err != nil {
			t.Fatal(err)
		}
		for _, sz := range [][2]int{{40, 20}, {80, 20}, {120, 40}} {
			m := model{retestResult: viewerFlipPair(t), width: sz[0], height: sz[1], keys: km}
			open := asModel(t, must(m.openRetestCompare()))
			view := open.View()
			screen := ansi.Strip(view)
			change := strings.Index(screen, "FAIL -> PASS: DNS")
			details := strings.Index(screen, "DNS  FAIL -> PASS  improved")
			if change < 0 || details <= change {
				t.Errorf("%dx%d should lead with DNS change before its structured readings:\n%s", sz[0], sz[1], screen)
			}
			if lipgloss.Height(view) != sz[1] || strings.Count(ansi.Strip(view), retestViewerTitle) != 1 {
				t.Errorf("%dx%d height=%d titleCount=%d", sz[0], sz[1], lipgloss.Height(view), strings.Count(ansi.Strip(view), retestViewerTitle))
			}
		}
		for _, sz := range [][2]int{{30, 12}, {24, 10}, {20, 8}} {
			m := model{retestResult: viewerFlipPair(t), width: sz[0], height: sz[1], keys: km}
			open := asModel(t, must(m.openRetestCompare()))
			assertViewFits(t, open)
		}

		// Honors viewer bindings under every preset (bottom, top, down, back).
		for _, preset := range KeyPresets() {
			pkm, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			m := model{retestResult: viewerFlipPair(t), width: 80, height: 14, keys: pkm}
			m = asModel(t, must(m.openRetestCompare()))
			pressAct := func(act keyAction) model {
				for _, part := range splitSeq(pkm.keysFor(ctxViewer, act)[0]) {
					m = sendKey(t, m, part)
				}
				return m
			}
			bottom := m.retestVP.TotalLineCount() - m.retestVP.Height
			if pressAct(actBottom).retestVP.YOffset != bottom || pressAct(actTop).retestVP.YOffset != 0 || pressAct(actDown).retestVP.YOffset != 1 {
				t.Errorf("preset %s viewer scroll bindings failed", preset)
			}
			if pressAct(actBack).retestView != nil {
				t.Errorf("preset %s back binding did not close viewer", preset)
			}
		}

		// Preserves scroll position across shrink-and-grow resize and reaches final line via pgdown.
		open := openRetestAt(t, retested, 120, 40)
		open = sendKey(t, open, "pgdown")
		offset := open.retestVP.YOffset
		open, _ = sized(t, open, 40, 12)
		assertViewFits(t, open)
		open, _ = sized(t, open, 120, 40)
		assertViewFits(t, open)
		if open.retestVP.YOffset != offset {
			t.Errorf("resize moved viewer offset from %d to %d", offset, open.retestVP.YOffset)
		}
		for range 50 {
			open = sendKey(t, open, "pgdown")
		}
		if _, last, total := viewerWindow(t, ansi.Strip(open.View())); last != total {
			t.Errorf("pgdown stopped at %d/%d", last, total)
		}

		// Ctrl+C shows quit notice, stays open, and fits across resize + notice expiry.
		c := openRetestAt(t, retested, 40, 12)
		c = asModel(t, must(c.Update(tea.KeyMsg{Type: tea.KeyCtrlC})))
		if c.retestView == nil || !strings.Contains(ansi.Strip(c.View()), ctrlCNotice) {
			t.Fatal("Ctrl+C did not arm quit notice in comparison viewer")
		}
		assertViewFits(t, c)
		c = asModel(t, must(c.Update(tea.WindowSizeMsg{Width: 40, Height: 11})))
		assertViewFits(t, c)
		c = asModel(t, must(c.Update(noticeDoneMsg{deadline: c.noticeDeadline})))
		if c.notice != "" {
			t.Fatal("notice did not expire")
		}
		assertViewFits(t, c)

		// Monochrome theme preserves summary words and viewer orientation.
		mono := completePlainRun(t, &tuiLink{})
		mono.retestResult = viewerFlipPair(t)
		mono.retestResult.gen = mono.generation
		mono.setTheme(themes[len(themes)-1])
		monoSized, _ := sized(t, mono, 80, 20)
		assertViewFits(t, monoSized)
		if s := ansi.Strip(monoSized.View()); !strings.Contains(s, "DNS") || !strings.Contains(s, "FAIL -> PASS") || !strings.Contains(s, "improved") {
			t.Errorf("monochrome summary lost meaning:\n%s", s)
		}
		monoView := openRetestAt(t, mono, 60, 16)
		assertViewFits(t, monoView)
		if s := ansi.Strip(monoView.View()); !strings.Contains(s, retestViewerTitle) || !strings.Contains(s, "scroll") || !strings.Contains(s, "back") {
			t.Errorf("monochrome viewer lost orientation:\n%s", s)
		}
	})

	t.Run("open comparison stays frozen and holds cursor across Watch recovery while closed viewer auto-moves cursor", func(t *testing.T) {
		// Control: with no viewer open and cursor untouched, Watch failure moves cursor to TCP row.
		link := &tuiLink{}
		base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
		base, _ = sized(t, base, 100, 40)
		startSel := base.selected
		link.down.Store(true)
		moved := startWatchPass(t, base)
		if moved.selected == startSel || !strings.Contains(moved.probes[moved.selected].Name, "TCP") {
			t.Fatalf("control failed: cursor stayed at %d (%s)", moved.selected, moved.probes[moved.selected].Name)
		}

		// With viewer open, live Watch failure/recovery leaves rendered frame, frozen pair, and cursor unchanged; Esc restores.
		link.down.Store(false)
		open := openRetestAt(t, base, 100, 40)
		open = sendKey(t, open, "pgdown")
		frameBefore := open.View()
		pairBefore := open.retestView
		link.down.Store(true)
		after := startWatchPass(t, open)
		if after.retestView != pairBefore || after.View() != frameBefore || after.selected != startSel {
			t.Fatal("open comparison viewer changed frame, pair, or cursor during Watch status change")
		}
		if got := after.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusFail {
			t.Fatalf("Watch target = %v, want real failure before recovery", got)
		}
		failedAnswer := after.answerBlockFor(false)
		link.down.Store(false)
		after = startWatchPass(t, after)
		if got := after.results[diagnostic.ProbeTargetTCP].Status; got != diagnostic.StatusPass || after.answerBlockFor(false) == failedAnswer {
			t.Fatalf("Watch recovery did not update the live answer (target %v)", got)
		}
		if after.retestView != pairBefore || after.View() != frameBefore || after.selected != startSel {
			t.Fatal("Watch recovery changed the frozen comparison or its cursor")
		}
		// Replacing live retestResult also leaves open viewer untouched.
		after.retestResult = viewerFlipPair(t)
		after.refreshRetestCompare()
		if after.retestView != pairBefore {
			t.Error("refreshRetestCompare replaced open viewer's frozen pair")
		}
		if got := after.View(); got != frameBefore {
			t.Errorf("refreshRetestCompare changed the frozen comparison frame:\n%s", got)
		}
		closed := sendKey(t, after, "esc")
		if closed.retestView != nil || closed.selected != startSel {
			t.Fatalf("esc left viewer=%v sel=%d (want %d)", closed.retestView != nil, closed.selected, startSel)
		}
	})
}

func TestRetestViewerShowsLeadReuse(t *testing.T) {
	const cue = "Before check: reused from "
	for _, size := range [][2]int{{40, 20}, {80, 24}} {
		for _, reused := range []diagnostic.ProbeID{"", diagnostic.ProbeTLS, diagnostic.ProbeHTTPS} {
			t.Run(fmt.Sprintf("%dx%d/reused=%s", size[0], size[1], reused), func(t *testing.T) {
				probes := retestTestProbes()
				before, after := retestCompleteRun(probes), retestCompleteRun(probes)
				after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
				b, a := acceptedOf(probes, before), acceptedOf(probes, after)
				b.at, a.at = viewerBeforeAt, viewerAfterAt
				if reused != "" {
					b.facts[reused] = runFact{reusedFrom: viewerBeforeAt.Add(-5 * time.Minute)}
					for i := range b.snap.Checks {
						if b.snap.Checks[i].ID == string(reused) {
							b.snap.Checks[i].Ran = false
						}
					}
				}
				rows, ok := classifyRetest(b, a)
				if !ok {
					t.Fatal("fixture runs did not compare")
				}
				if status := retestRowFor(t, rows, diagnostic.ProbeTLS); status.Kind != retestRegressed {
					t.Fatalf("TLS lead fixture changed: %+v", status)
				}
				m := completePlainRun(t, &tuiLink{})
				m.retestResult = &retestPair{before: b, after: a, rows: rows}
				opened := openRetestAt(t, m, size[0], size[1])
				assertViewFits(t, opened)
				screen := ansi.Strip(opened.View())
				t.Logf("Actual comparison frame:\n%s", screen)
				lines := strings.Split(screen, "\n")
				if len(lines) < 4 || strings.TrimSpace(lines[2]) != "PASS -> FAIL: TLS" {
					t.Fatalf("lead transition not preserved: %q", screen)
				}
				if got := strings.Contains(screen, cue); got != (reused == diagnostic.ProbeTLS) {
					t.Fatalf("freshness wrong on headline, reused=%s: %q", reused, screen)
				}
				if reused != "" && !strings.Contains(m.retestViewerContent(0), "reused, measured 2026-11-01 08:55:00 UTC") {
					t.Fatal("original measurement timestamp missing")
				}
			})
		}
	}
}

func TestRetestEvidenceOrderDoesNotDiscardRunDetails(t *testing.T) {
	probes := retestTestProbes()
	after := retestCompleteRun(probes)
	after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusSkip}
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
	b, a := acceptedOf(probes, retestCompleteRun(probes)), acceptedOf(probes, after)
	a.at = viewerAfterAt
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("fixture runs did not compare")
	}
	pair := &retestPair{before: b, after: a, rows: rows}
	output := retestViewerOf(pair, 0)
	expected := []string{"PASS -> FAIL: TLS", "Not proof of a cause or a fix.", "Changed checks", "TLS  PASS -> FAIL", "DNS  PASS -> SKIP", "Run details", "before run:", "after run:", "Unchanged checks", "HTTPS  PASS -> PASS"}
	pos := -1
	for _, s := range expected {
		i := strings.Index(output, s)
		if i <= pos {
			t.Fatalf("missing or out-of-order section %q in\n%s", s, output)
		}
		pos = i
	}
	bothPass := acceptedOf(probes, retestCompleteRun(probes))
	same, ok := classifyRetest(b, bothPass)
	if !ok {
		t.Fatal("same fixture runs did not compare")
	}
	output = retestViewerOf(&retestPair{before: b, after: bothPass, rows: same}, 0)
	if strings.Contains(output, "Changed checks") || !strings.Contains(output, "No comparable check changes recorded.") || !strings.Contains(output, "Unchanged checks") {
		t.Fatalf("no-change comparison invented or lost evidence: %q", output)
	}
}

func TestRetestEvidenceFirstLongReadingsAt40x20(t *testing.T) {
	probes := retestTestProbes()
	before, after := retestCompleteRun(probes), retestCompleteRun(probes)
	big := strings.Repeat("Several words of exact evidence must remain readable. ", 25)
	before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, Detail: big}
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "AFTER EXACT WITNESS"}
	after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "SEPARATE HTTPS"}
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	b.at, a.at = viewerBeforeAt, viewerAfterAt
	b.facts[diagnostic.ProbeTLS] = runFact{reusedFrom: b.at.Add(-5 * time.Minute)}
	for i := range b.snap.Checks {
		if b.snap.Checks[i].ID == string(diagnostic.ProbeTLS) {
			b.snap.Checks[i].Ran = false
		}
	}
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("long fixture runs did not compare")
	}
	base := completePlainRun(t, &tuiLink{})
	base.retestResult = &retestPair{before: b, after: a, rows: rows}
	v := openRetestAt(t, base, 40, 20)
	assertViewFits(t, v)
	view := ansi.Strip(v.View())
	t.Logf("40x20 after-aware viewport:\n%s", view)
	for _, want := range []string{
		"Other changed checks: 1", "Before run: 2026-11-01 09:00:00 UTC", "After run:  2026-11-01 09:16:40 UTC",
		"Before check: reused from", "2026-11-01 08:55:00 UTC", "After check: ran in 1 ms", "Scroll to compare check evidence.",
	} {
		if !strings.Contains(strings.Join(strings.Fields(view), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("missing above fold %q", want)
		}
	}
	body := base.retestViewerContent(0)
	for _, want := range []string{big, "AFTER EXACT WITNESS", "SEPARATE HTTPS", "Unchanged checks"} {
		if !strings.Contains(body, want) {
			t.Errorf("lost detailed evidence: %.80q", want)
		}
	}
}

func TestRetestEvidenceFirstSkippedLeadAt40x20(t *testing.T) {
	for _, elapsed := range []time.Duration{0, time.Nanosecond, time.Millisecond} {
		t.Run(fmt.Sprint(elapsed), func(t *testing.T) {
			probes := retestTestProbes()
			after := retestCompleteRun(probes)
			after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusSkip, Dur: elapsed}
			b, a := acceptedOf(probes, retestCompleteRun(probes)), acceptedOf(probes, after)
			a.at = viewerAfterAt
			rows, ok := classifyRetest(b, a)
			if !ok {
				t.Fatal("fixture runs did not compare")
			}
			base := completePlainRun(t, &tuiLink{})
			base.retestResult = &retestPair{before: b, after: a, rows: rows}
			v := openRetestAt(t, base, 40, 20)
			assertViewFits(t, v)
			frame := ansi.Strip(v.View())
			t.Logf("40x20 skipped lead viewport:\n%s", frame)
			skipDescription := "After check: did not run"
			if elapsed > 0 {
				skipDescription = "After check: skipped; no result"
			}
			if rows[1].ID != diagnostic.ProbeTLS || a.snap.Checks[1].Ran != (elapsed > 0) {
				t.Fatal("skip provenance fixture incorrect")
			}
			for _, want := range []string{"PASS -> SKIP (no result): TLS", "Before check: ran in 1 ms", skipDescription, "Scroll to compare check evidence."} {
				if !strings.Contains(strings.Join(strings.Fields(frame), " "), want) {
					t.Errorf("missing above fold %q", want)
				}
			}
			if strings.Contains(frame, "After check: ran") {
				t.Fatal("SKIP was described as a measurement")
			}
			if elapsed > 0 {
				detail := strings.Join(retestViewerSide("after", a, diagnostic.ProbeTLS), "\n")
				if !strings.Contains(detail, fmt.Sprintf("skipped; no result (recorded elapsed: %d ms)", a.snap.Checks[1].DurationMs)) || strings.Contains(detail, "ran in") {
					t.Fatalf("timed SKIP details misrepresented: %q", detail)
				}
			}
		})
	}
}
