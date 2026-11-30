package ui

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// inlineRow is one row of a retest pair, as classifyRetest would record it.
func inlineRow(id diagnostic.ProbeID, name, before, after string, kind retestKind) retestRow {
	return retestRow{ID: id, Name: name, Before: before, After: after, Kind: kind}
}

// inlineModel is a model whose current retest pair has these rows.
func inlineModel(rows ...retestRow) model {
	return model{retestResult: &retestPair{rows: rows}}
}

// TestInlineSummaryNamesOnlyTheRowsThatMoved pins the layout of a typical retest:
// the title, one line per moved row in check order, and the unchanged count.
func TestInlineSummaryNamesOnlyTheRowsThatMoved(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestUnchanged),
	)
	want := []string{
		"Retest complete",
		"  DNS  FAIL -> PASS  improved",
		"  TLS  PASS -> FAIL  regressed",
		"  1 check unchanged",
	}
	if got := m.retestInlineLines(80, 10); !slices.Equal(got, want) {
		t.Errorf("summary =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestInlineSummaryWordsEveryKind checks the wording of each kind the rows can
// hold. The words come from retestKind, and none of them claims a repair.
func TestInlineSummaryWordsEveryKind(t *testing.T) {
	cases := []struct {
		kind          retestKind
		before, after string
		wantRowSuffix string
	}{
		{retestImproved, "FAIL", "PASS", "FAIL -> PASS  improved"},
		{retestRegressed, "PASS", "FAIL", "PASS -> FAIL  regressed"},
		{retestNewlyObservable, "SKIP", "PASS", "SKIP -> PASS  newly observable"},
		{retestNoLongerObservable, "PASS", "SKIP", "PASS -> SKIP  no longer observable"},
		{retestStatusChanged, "N/A", "SKIP", "N/A -> SKIP  changed"},
		{retestCauseChanged, "FAIL", "FAIL", "FAIL -> FAIL  cause changed"},
		{retestDetailChanged, "FAIL", "FAIL", "FAIL -> FAIL  detail changed"},
		{retestEvidenceChanged, "PASS", "PASS", "PASS -> PASS  evidence changed"},
	}
	for _, tc := range cases {
		t.Run(tc.kind.String(), func(t *testing.T) {
			m := inlineModel(inlineRow(diagnostic.ProbeDNS, "DNS", tc.before, tc.after, tc.kind))
			lines := m.retestInlineLines(80, 10)
			if want := "  DNS  " + tc.wantRowSuffix; len(lines) < 2 || lines[1] != want {
				t.Fatalf("row = %q, want %q", lines, want)
			}
			for _, banned := range []string{"fixed", "repaired", "resolved", "caused", "because"} {
				if strings.Contains(strings.Join(lines, "\n"), banned) {
					t.Errorf("summary says %q, which claims more than the observation shows:\n%s", banned, strings.Join(lines, "\n"))
				}
			}
		})
	}
}

// TestInlineSummaryFromClassifiedRuns uses the real comparison rather than
// hand-built rows, so the status pair and the kind come from the frozen runs.
func TestInlineSummaryFromClassifiedRuns(t *testing.T) {
	probes := retestTestProbes()
	pass := retestCompleteRun(probes)
	fail := retestCompleteRun(probes)
	fail[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: pass[diagnostic.ProbeDNS].Dur}

	for _, tc := range []struct {
		name          string
		before, after map[diagnostic.ProbeID]diagnostic.ProbeResult
		wantDNSRow    string
	}{
		{"FAIL to PASS", fail, pass, "  DNS  FAIL -> PASS  improved"},
		{"PASS to FAIL", pass, fail, "  DNS  PASS -> FAIL  regressed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, ok := classifyRetest(acceptedOf(probes, tc.before), acceptedOf(probes, tc.after))
			if !ok {
				t.Fatal("the two runs did not compare")
			}
			m := model{retestResult: &retestPair{rows: rows}}
			got := m.retestInlineLines(80, 10)
			if len(got) < 2 || got[1] != tc.wantDNSRow {
				t.Errorf("summary = %q, want row %q", got, tc.wantDNSRow)
			}
			if !slices.Contains(got, "  2 checks unchanged") {
				t.Errorf("summary does not count the two unchanged checks: %q", got)
			}
		})
	}
}

// TestInlineSummaryAllUnchanged covers a retest that moved nothing: there is no
// row to name, so the title and the count are the whole summary.
func TestInlineSummaryAllUnchanged(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestUnchanged),
		inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "PASS", retestUnchanged),
	)
	want := []string{"Retest complete", "  2 checks unchanged"}
	if got := m.retestInlineLines(80, 10); !slices.Equal(got, want) {
		t.Errorf("summary = %q, want %q", got, want)
	}
	want1 := []string{"Retest complete: 2 checks unchanged, see Actions"}
	if got := m.retestInlineLines(80, 1); !slices.Equal(got, want1) {
		t.Errorf("one-line summary = %q, want %q", got, want1)
	}
}

// TestInlineSummaryNarrowWidths shows that the name goes first on a narrow row,
// and that the status pair and the kind survive until the row cannot hold them.
func TestInlineSummaryNarrowWidths(t *testing.T) {
	m := inlineModel(inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "FAIL", "PASS", retestImproved))

	if got := m.retestInlineLines(80, 10)[1]; got != "  Target TCP  FAIL -> PASS  improved" {
		t.Errorf("wide row = %q", got)
	}
	// 24 columns is exactly the pair and the kind with their indent.
	if got := m.retestInlineLines(24, 10)[1]; got != "  FAIL -> PASS  improved" {
		t.Errorf("24-column row = %q, want the name dropped and the pair and kind kept", got)
	}
	for _, width := range []int{12, 16} {
		got := m.retestInlineLines(width, 10)
		if w := lipgloss.Width(got[1]); w > width {
			t.Errorf("%d-column row is %d columns wide: %q", width, w, got[1])
		}
		if !strings.Contains(got[1], "FAIL") {
			t.Errorf("%d-column row lost the status: %q", width, got[1])
		}
	}
}

// TestInlineSummaryFitsEveryShortTerminal sweeps widths and row budgets. No line
// may be wider than the width, no summary may exceed its row budget, and a
// budget of one must give exactly one line.
func TestInlineSummaryFitsEveryShortTerminal(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "SKIP", "PASS", retestNewlyObservable),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "FAIL", "FAIL", retestCauseChanged),
		inlineRow(diagnostic.ProbeSSID, "Wi-Fi", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeHTTP, "HTTP", "PASS", "PASS", retestUnchanged),
	)
	for _, width := range []int{120, 80, 40, 24, 16, 10} {
		for maxRows := 1; maxRows <= 9; maxRows++ {
			got := m.retestInlineLines(width, maxRows)
			if len(got) > maxRows {
				t.Errorf("%dx%d: %d lines, budget %d:\n%s", width, maxRows, len(got), maxRows, strings.Join(got, "\n"))
			}
			if maxRows == 1 && len(got) != 1 {
				t.Errorf("%dx%d: one-row budget gave %d lines", width, maxRows, len(got))
			}
			for _, line := range got {
				if w := lipgloss.Width(line); w > width {
					t.Errorf("%dx%d: line is %d columns: %q", width, maxRows, w, line)
				}
			}
			if maxRows >= 2 && width >= 15 && got[0] != "Retest complete" {
				t.Errorf("%dx%d: title lost: %q", width, maxRows, got)
			}
		}
	}
}

// TestInlineSummaryCollapsesToItsBudget checks the overflow lines: the first
// changed rows that fit, a count of what is hidden, and the unchanged count kept
// when the budget allows it.
func TestInlineSummaryCollapsesToItsBudget(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "SKIP", "PASS", retestNewlyObservable),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "FAIL", "FAIL", retestCauseChanged),
		inlineRow(diagnostic.ProbeSSID, "Wi-Fi", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeHTTP, "HTTP", "PASS", "PASS", retestUnchanged),
		inlineRow(diagnostic.ProbePMTU, "Path MTU", "PASS", "PASS", retestUnchanged),
	)
	// col is a row's name column, padded to the widest moved name.
	col := func(name string) string {
		return "  " + name + strings.Repeat(" ", len("Target TCP")-len(name)) + "  "
	}
	cases := []struct {
		maxRows int
		want    []string
	}{
		// The name column is as wide as "Target TCP", the widest moved name.
		{5, []string{
			"Retest complete",
			col("DNS") + "FAIL -> PASS  improved",
			col("TLS") + "PASS -> FAIL  regressed",
			"  3 more changed, see Actions",
			"  2 checks unchanged",
		}},
		// A regression outranks an improvement, so the one row kept is TLS.
		{4, []string{
			"Retest complete",
			col("TLS") + "PASS -> FAIL  regressed",
			"  4 more changed, see Actions",
			"  2 checks unchanged",
		}},
		// The regression stays at every budget, so the count of what it hides
		// moves to the line that carries it (see TestInlineSummaryKeepsTheRegressionAtEveryBudget).
		{3, []string{
			"Retest complete",
			col("TLS") + "PASS -> FAIL  regressed",
			"  4 more changed, see Actions",
		}},
		{2, []string{
			"Retest complete",
			col("TLS") + "PASS -> FAIL  regressed  (4 more changed, see Actions)",
		}},
		{1, []string{"Retest complete: TLS PASS -> FAIL regressed, 4 more changed, see Actions"}},
	}
	for _, tc := range cases {
		if got := m.retestInlineLines(80, tc.maxRows); !slices.Equal(got, tc.want) {
			t.Errorf("budget %d:\n%s\nwant\n%s", tc.maxRows, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}

// TestInlineSummaryKeepsTheMoveThatMatters: when the budget cannot show every
// move, an improvement stays on screen ahead of evidence-only changes, even when
// it comes last in check order. The kept rows still read in check order.
func TestInlineSummaryKeepsTheMoveThatMatters(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeIface, "Interface", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeSSID, "Wi-Fi", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeDNSPublic, "DNS (public)", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeDNSEncrypted, "DNS (encrypted)", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbePMTU, "Path MTU", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestUnchanged),
	)
	// The name column is as wide as "DNS (encrypted)", the widest moved name.
	col := func(name string) string {
		return "  " + name + strings.Repeat(" ", len("DNS (encrypted)")-len(name)) + "  "
	}
	// Seven rows moved and one is unchanged. Budget 6 keeps the improvement with
	// two evidence rows; budget 4 keeps the improvement alone.
	for _, tc := range []struct {
		maxRows int
		want    []string
	}{
		{6, []string{
			"Retest complete",
			col("Interface") + "PASS -> PASS  evidence changed",
			col("Wi-Fi") + "PASS -> PASS  evidence changed",
			col("Target TCP") + "FAIL -> PASS  improved",
			"  4 more changed, see Actions",
			"  1 check unchanged",
		}},
		{4, []string{
			"Retest complete",
			col("Target TCP") + "FAIL -> PASS  improved",
			"  6 more changed, see Actions",
			"  1 check unchanged",
		}},
	} {
		if got := m.retestInlineLines(120, tc.maxRows); !slices.Equal(got, tc.want) {
			t.Errorf("budget %d:\n%s\nwant\n%s", tc.maxRows, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}

// TestInlineSummaryRanksMovesAsAgreed pins the order the budget keeps moves in:
// regressed, improved, newly observable, no longer observable, cause changed,
// detail changed, changed, evidence changed.
func TestInlineSummaryRanksMovesAsAgreed(t *testing.T) {
	agreed := []retestKind{
		retestRegressed,
		retestImproved,
		retestNewlyObservable,
		retestNoLongerObservable,
		retestCauseChanged,
		retestDetailChanged,
		retestStatusChanged,
		retestEvidenceChanged,
	}
	for i := 1; i < len(agreed); i++ {
		if retestInlineRank(agreed[i-1]) >= retestInlineRank(agreed[i]) {
			t.Errorf("%s must rank ahead of %s", agreed[i-1], agreed[i])
		}
	}
}

// TestInlineSummaryNeedsAPair: with no completed retest there is nothing to show.
func TestInlineSummaryNeedsAPair(t *testing.T) {
	var m model
	if got := m.retestInlineLines(80, 10); got != nil {
		t.Errorf("no pair gave %q", got)
	}
	if m.retestInlineShown() {
		t.Error("no pair reports the inline summary as shown")
	}
}

// TestInlineSummaryHidesWhenTheGenerationMoves: the pair stays for the Actions
// menu, but the inline summary steps aside as soon as the screen is a different
// generation, such as an automatic Watch pass.
func TestInlineSummaryHidesWhenTheGenerationMoves(t *testing.T) {
	m := model{retestResult: &retestPair{gen: 3}, generation: 3}
	if !m.retestInlineShown() {
		t.Fatal("the retest's own generation does not show its summary")
	}
	m.generation++
	if m.retestInlineShown() {
		t.Error("a newer generation still shows the stale summary")
	}
	if m.retestResult == nil {
		t.Error("moving the generation dropped the pair the Actions menu needs")
	}
}

// TestInlineSummaryKeepsTheRegressionAtEveryBudget: the most significant move, a
// regression, survives every row budget down to one line, even when it comes last
// in check order and the improvements before it fill the screen.
func TestInlineSummaryKeepsTheRegressionAtEveryBudget(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeIface, "Interface", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeDNSPublic, "DNS (public)", "FAIL", "PASS", retestImproved),
		inlineRow(diagnostic.ProbeTargetTCP, "Target TCP", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestUnchanged),
	)
	for _, maxRows := range []int{1, 2, 3} {
		got := strings.Join(m.retestInlineLines(120, maxRows), "\n")
		for _, want := range []string{"Target TCP", "PASS -> FAIL", "regressed"} {
			if !strings.Contains(got, want) {
				t.Errorf("budget %d lost the regression (%q):\n%s", maxRows, want, got)
			}
		}
	}
}

// TestInlineSummaryRowsStayInCheckOrder: however many rows the budget keeps, the
// rows on screen read in check order, so the summary never reshuffles as the
// screen gets shorter.
func TestInlineSummaryRowsStayInCheckOrder(t *testing.T) {
	names := []string{"Interface", "Wi-Fi", "DNS", "Target TCP", "TLS", "HTTPS"}
	ids := []diagnostic.ProbeID{diagnostic.ProbeIface, diagnostic.ProbeSSID, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTPS}
	kinds := []retestKind{retestEvidenceChanged, retestImproved, retestEvidenceChanged, retestRegressed, retestDetailChanged, retestNewlyObservable}
	var rows []retestRow
	for i := range names {
		rows = append(rows, inlineRow(ids[i], names[i], "PASS", "PASS", kinds[i]))
	}
	m := inlineModel(rows...)
	for maxRows := 2; maxRows <= 8; maxRows++ {
		lines := m.retestInlineLines(120, maxRows)
		last := -1
		for _, line := range lines[1:] {
			idx := -1
			for i, name := range names {
				if strings.Contains(line, name) {
					idx = i
					break
				}
			}
			if idx < 0 {
				continue
			}
			if idx <= last {
				t.Errorf("budget %d lists %q out of check order:\n%s", maxRows, line, strings.Join(lines, "\n"))
			}
			last = idx
		}
	}
}

// TestInlineSummaryOneLineKeepsTransitionAndKind: the one-line form places the
// status transition and the kind first. A long check name is shortened, or left
// out, before either is cut, and the optional counts come only after them.
func TestInlineSummaryOneLineKeepsTransitionAndKind(t *testing.T) {
	m := inlineModel(inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "FAIL", "PASS", retestImproved))
	for _, width := range []int{40, 60, 120} {
		line := m.retestInlineLines(width, 1)[0]
		if !strings.Contains(line, "FAIL -> PASS") || !strings.Contains(line, "improved") {
			t.Errorf("%d columns: the one-line form lost the transition or the kind: %q", width, line)
		}
		if w := lipgloss.Width(line); w > width {
			t.Errorf("%d columns: the one-line form is %d columns: %q", width, w, line)
		}
	}
}

// TestInlineSummaryOneLineKeepsTheCountAt70Columns: the 70x12 case. Three moves
// on a one-line budget, a regression first in check order, and the two hidden
// moves must still be counted. The title is what yields to make room.
func TestInlineSummaryOneLineKeepsTheCountAt70Columns(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeIface, "Interface", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestEvidenceChanged),
	)
	line := m.retestInlineLines(70, 1)[0]
	if !strings.Contains(line, "2 more changed") {
		t.Errorf("70 columns dropped the hidden count: %q", line)
	}
	if !strings.Contains(line, "Interface PASS -> FAIL regressed") {
		t.Errorf("70 columns lost the top move: %q", line)
	}
	if w := lipgloss.Width(line); w > 70 {
		t.Errorf("70 columns: the one-line form is %d columns: %q", w, line)
	}
}

// TestInlineSummaryOneLineShortCountBelowTheTitle: at 40 columns the title gives
// way before the count does. The count takes its short form, and the transition
// and kind stay whole.
func TestInlineSummaryOneLineShortCountBelowTheTitle(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeIface, "Interface", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestEvidenceChanged),
	)
	line := m.retestInlineLines(40, 1)[0]
	for _, want := range []string{"+2 more", "PASS -> FAIL", "regressed"} {
		if !strings.Contains(line, want) {
			t.Errorf("40 columns lost %q: %q", want, line)
		}
	}
	if w := lipgloss.Width(line); w > 40 {
		t.Errorf("40 columns: the one-line form is %d columns: %q", w, line)
	}
}

// TestInlineSummaryOneLineKeepsTransitionAndKindAtEveryWidth: from the width of
// the transition and kind up to a full terminal, the one-line form keeps both,
// with and without a hidden count.
func TestInlineSummaryOneLineKeepsTransitionAndKindAtEveryWidth(t *testing.T) {
	kinds := []struct {
		before, after string
		kind          retestKind
	}{
		{"FAIL", "PASS", retestImproved},
		{"PASS", "FAIL", retestRegressed},
		{"SKIP", "PASS", retestNewlyObservable},
		{"PASS", "SKIP", retestNoLongerObservable},
		{"N/A", "SKIP", retestStatusChanged},
		{"FAIL", "FAIL", retestCauseChanged},
		{"FAIL", "FAIL", retestDetailChanged},
		{"PASS", "PASS", retestEvidenceChanged},
	}
	for _, k := range kinds {
		move := k.before + " -> " + k.after + " " + k.kind.String()
		compact := k.before + "->" + k.after + " " + k.kind.String()
		for _, hidden := range []int{0, 2} {
			rows := []retestRow{inlineRow(diagnostic.ProbeDNS, "DNS", k.before, k.after, k.kind)}
			for i := 0; i < hidden; i++ {
				rows = append(rows, inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "PASS", retestEvidenceChanged))
			}
			m := inlineModel(rows...)
			for width := len(move); width <= 120; width++ {
				line := m.retestInlineLines(width, 1)[0]
				// With two hidden moves, the count can keep the compact arrow where the
				// spaced move would push it off the line. Only the spacing may differ
				// there: the transition and the kind are still required.
				countKeepsCompact := hidden == 2 && strings.Contains(line, compact) && strings.Contains(line, ", +2")
				if !strings.Contains(line, move) && !countKeepsCompact {
					t.Errorf("%d columns, hidden %d: the one-line form lost %q: %q", width, hidden, move, line)
					break
				}
				if w := lipgloss.Width(line); w > width {
					t.Errorf("%d columns: the one-line form is %d columns: %q", width, w, line)
					break
				}
			}
		}
	}
}

// TestInlineSummaryUsesTheShortTitleBelowThirtyEightColumns: the full title stays
// while it fits with the transition and kind. Below that the short title is used.
func TestInlineSummaryUsesTheShortTitleBelowThirtyEightColumns(t *testing.T) {
	m := inlineModel(inlineRow(diagnostic.ProbeDNS, "DNS", "FAIL", "PASS", retestImproved))
	if got := m.retestInlineLines(38, 1)[0]; !strings.HasPrefix(got, "Retest complete: ") || !strings.Contains(got, "FAIL -> PASS improved") {
		t.Errorf("38 columns: %q, want the full title with the transition and kind", got)
	}
	if got := m.retestInlineLines(37, 1)[0]; !strings.HasPrefix(got, "Retest: ") || !strings.Contains(got, "FAIL -> PASS improved") {
		t.Errorf("37 columns: %q, want the short title with the transition and kind", got)
	}
}

// TestInlineSummaryAllUnchangedKeepsItsCountAtNarrowWidths: a retest that moved
// nothing still says how many checks it kept, at every width. The title drops
// first and then the pointer to the Actions menu, so the count is the last thing
// to go, and it is never cut in the middle of a word.
func TestInlineSummaryAllUnchangedKeepsItsCountAtNarrowWidths(t *testing.T) {
	var rows []retestRow
	for _, id := range []diagnostic.ProbeID{
		diagnostic.ProbeIface, diagnostic.ProbeSSID, diagnostic.ProbeDNS,
		diagnostic.ProbeDNSPublic, diagnostic.ProbeDNSEncrypted, diagnostic.ProbeTargetTCP,
		diagnostic.ProbeTLS, diagnostic.ProbeHTTPS, diagnostic.ProbePMTU,
	} {
		rows = append(rows, inlineRow(id, string(id), "PASS", "PASS", retestUnchanged))
	}
	m := inlineModel(rows...)
	for width, want := range map[int]string{
		80: "Retest complete: 9 checks unchanged, see Actions",
		40: "Retest complete: 9 checks unchanged",
		30: "9 checks unchanged",
		12: "9 unchanged",
	} {
		if got := m.retestInlineLines(width, 1); !slices.Equal(got, []string{want}) {
			t.Errorf("%d columns: %q, want %q", width, got, want)
		}
	}
}

// TestInlineSummaryOneLineCompactArrowWhereTheSpacedMoveDoesNotFit: the spaced
// transition needs 22 columns with its kind. Below that the one-line form drops
// the spaces around the arrow, so the whole kind word still fits. At and above 22
// columns the spaced arrow stays.
func TestInlineSummaryOneLineCompactArrowWhereTheSpacedMoveDoesNotFit(t *testing.T) {
	m := inlineModel(inlineRow(diagnostic.ProbeTLS, "TLS", "PASS", "FAIL", retestRegressed))
	for _, c := range []struct {
		width int
		want  string
	}{
		{22, "PASS -> FAIL regressed"},
		{21, "PASS->FAIL regressed"},
		{20, "PASS->FAIL regressed"},
	} {
		line := m.retestInlineLines(c.width, 1)[0]
		if !strings.Contains(line, c.want) {
			t.Errorf("%d columns: %q, want %q", c.width, line, c.want)
		}
		if w := lipgloss.Width(line); w > c.width {
			t.Errorf("%d columns: the one-line form is %d columns: %q", c.width, w, line)
		}
	}
}

// TestInlineSummaryOneLineCountAndArrowAtNarrowWidths: with two moves hidden, the
// count stays whole down to the width of the move. The arrow goes compact before
// the count is given up, so "PASS->FAIL regressed, +2" beats the spaced move with
// no count at 25 columns, and the spaced arrow keeps its spaces where it fits.
func TestInlineSummaryOneLineCountAndArrowAtNarrowWidths(t *testing.T) {
	m := inlineModel(
		inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed),
		inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged),
		inlineRow(diagnostic.ProbeHTTPS, "HTTPS", "PASS", "PASS", retestEvidenceChanged),
	)
	for width, want := range map[int]string{
		20: "PASS->FAIL regressed",
		22: "PASS -> FAIL regressed",
		25: "PASS->FAIL regressed, +2",
		30: "PASS -> FAIL regressed, +2",
	} {
		if got := m.retestInlineLines(width, 1)[0]; got != want {
			t.Errorf("%d columns: %q, want %q", width, got, want)
		}
	}
}

// TestInlineSummaryOneLineNeverShowsAPartialCount: at every width, a count is
// whole or absent. A line never ends in a dangling "+", a comma or "mo" from "more".
func TestInlineSummaryOneLineNeverShowsAPartialCount(t *testing.T) {
	plus := regexp.MustCompile(`\+[0-9]+`)
	more := regexp.MustCompile(`[0-9]+ more`)
	for hidden := 0; hidden <= 4; hidden++ {
		rows := []retestRow{inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed)}
		for i := 0; i < hidden; i++ {
			rows = append(rows, inlineRow(diagnostic.ProbeDNS, "DNS", "PASS", "PASS", retestEvidenceChanged))
		}
		m := inlineModel(rows...)
		for width := 8; width <= 120; width++ {
			line := m.retestInlineLines(width, 1)[0]
			if strings.Contains(line, "+") && !plus.MatchString(line) {
				t.Errorf("hidden %d, %d columns: a partial count: %q", hidden, width, line)
			}
			if strings.Contains(line, "more") && !more.MatchString(line) {
				t.Errorf("hidden %d, %d columns: a partial count: %q", hidden, width, line)
			}
			// Below the compact move's own width the move itself is cut, and that is
			// not a count, so the dangling-end check starts at 20 columns.
			if width >= 20 && (strings.HasSuffix(line, ",") || strings.HasSuffix(line, "+") || strings.HasSuffix(line, " ")) {
				t.Errorf("hidden %d, %d columns: a dangling end: %q", hidden, width, line)
			}
		}
	}
}

// TestInlineSummaryTwoRowsKeepTheKindWholeWhenNothingIsHidden: at a two-row budget
// with no hidden move, the line under the title never cuts the kind word. The row
// is drawn whole, or as the compact form that still fits.
func TestInlineSummaryTwoRowsKeepTheKindWholeWhenNothingIsHidden(t *testing.T) {
	m := inlineModel(inlineRow(diagnostic.ProbeTargetTCP, "TCP example.com:443", "PASS", "FAIL", retestRegressed))
	for width := 22; width <= 60; width++ {
		lines := m.retestInlineLines(width, 2)
		if len(lines) != 2 {
			t.Fatalf("%d columns: a two-row budget gave %d lines: %q", width, len(lines), lines)
		}
		if !strings.Contains(lines[1], "regressed") {
			t.Errorf("%d columns: the kind word was cut: %q", width, lines[1])
		}
		if w := lipgloss.Width(lines[1]); w > width {
			t.Errorf("%d columns: the row is %d columns: %q", width, w, lines[1])
		}
	}
}
