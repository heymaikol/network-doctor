package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestlayoutNineRows is a retest of nine checks. With move set, the first check
// regressed and the other eight are unchanged. Otherwise all nine are unchanged.
func retestlayoutNineRows(move bool) []retestRow {
	rows := make([]retestRow, 0, 9)
	for i := range 9 {
		row := retestRow{ID: diagnostic.ProbeHTTP, Name: fmt.Sprintf("Check %d", i), Before: "PASS", After: "PASS", Kind: retestUnchanged}
		if i == 0 && move {
			row = retestRow{ID: diagnostic.ProbeTargetTCP, Name: "TCP example.com:443", Before: "PASS", After: "FAIL", Kind: retestRegressed}
		}
		rows = append(rows, row)
	}
	return rows
}

// TestOneLineSummaryKeepsItsCountOrMeaningAtNarrowWidths: at 20, 24, 30, 37 and 40
// columns the one-line summary keeps its meaning. An all-unchanged retest keeps
// its count, "9 checks unchanged" or "9 unchanged". A retest with a move keeps the
// transition and the whole kind word. Red at 006e6596: the count is cut to "9 c",
// "9 check" and "9 checks unch" at 20, 24 and 30 columns, and the kind is cut to
// "regress" at 20 columns.
func TestOneLineSummaryKeepsItsCountOrMeaningAtNarrowWidths(t *testing.T) {
	unchanged := model{retestResult: &retestPair{rows: retestlayoutNineRows(false)}}
	moved := model{retestResult: &retestPair{rows: retestlayoutNineRows(true)}}
	for _, width := range []int{20, 24, 30, 37, 40} {
		t.Run(fmt.Sprintf("unchanged/%d", width), func(t *testing.T) {
			lines := unchanged.retestInlineLines(width, 1)
			if len(lines) != 1 {
				t.Fatalf("a one-row budget gave %d lines: %q", len(lines), lines)
			}
			line := lines[0]
			if w := lipgloss.Width(line); w > width {
				t.Errorf("the one-line summary is %d columns on a %d-column terminal: %q", w, width, line)
			}
			if !strings.Contains(line, "9 checks unchanged") && !strings.Contains(line, "9 unchanged") {
				t.Errorf("the unchanged count did not survive at %d columns: %q", width, line)
			}
		})
		t.Run(fmt.Sprintf("moved/%d", width), func(t *testing.T) {
			lines := moved.retestInlineLines(width, 1)
			if len(lines) != 1 {
				t.Fatalf("a one-row budget gave %d lines: %q", len(lines), lines)
			}
			line := lines[0]
			if w := lipgloss.Width(line); w > width {
				t.Errorf("the one-line summary is %d columns on a %d-column terminal: %q", w, width, line)
			}
			// Below 22 columns the arrow may drop its spaces, "PASS->FAIL", so that the
			// kind still fits. At and above 22 the spaced arrow is required.
			arrows := []string{"PASS -> FAIL"}
			if width < 22 {
				arrows = append(arrows, "PASS->FAIL")
			}
			if !slices.ContainsFunc(arrows, func(a string) bool { return strings.Contains(line, a) }) {
				t.Errorf("the transition did not survive at %d columns: %q", width, line)
			}
			if !strings.Contains(line, "regressed") {
				t.Errorf("the kind did not survive at %d columns: %q", width, line)
			}
		})
	}
}
