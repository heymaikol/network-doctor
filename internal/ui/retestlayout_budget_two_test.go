package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestlayoutTwelveHidden is a retest with one regressed check and twelve improved
// checks, so the summary at a two-row budget has twelve moves to hide.
func retestlayoutTwelveHidden() model {
	rows := []retestRow{{ID: diagnostic.ProbeTargetTCP, Name: "TCP example.com:443", Before: "PASS", After: "FAIL", Kind: retestRegressed}}
	for i := range 12 {
		rows = append(rows, retestRow{ID: diagnostic.ProbeDNS, Name: fmt.Sprintf("Check %d", i), Before: "FAIL", After: "PASS", Kind: retestImproved})
	}
	return model{retestResult: &retestPair{rows: rows}}
}

// TestBudgetTwoSummaryKeepsItsCountWhole: at a two-row budget, with twelve hidden
// moves, the summary's count is complete and correct at 40, 50 and 60 columns. It
// is "12 more changed" or "+12 more", never cut into a partial number or word, and
// no line ends in dangling punctuation or an open parenthesis. Red at db5d2256:
// at 40 columns the line ends "(12 more chan", at 50 it ends "(1", and at 60 it
// ends "(12 more cha".
func TestBudgetTwoSummaryKeepsItsCountWhole(t *testing.T) {
	m := retestlayoutTwelveHidden()
	for _, width := range []int{40, 50, 60} {
		t.Run(fmt.Sprintf("%d", width), func(t *testing.T) {
			lines := m.retestInlineLines(width, 2)
			if len(lines) != 2 {
				t.Fatalf("a two-row budget gave %d lines: %q", len(lines), lines)
			}
			for _, line := range lines {
				if w := lipgloss.Width(line); w > width {
					t.Errorf("a summary line is %d columns on a %d-column terminal: %q", w, width, line)
				}
			}
			joined := strings.Join(lines, "\n")
			if !strings.Contains(joined, "12 more changed") && !strings.Contains(joined, "+12 more") {
				t.Errorf("the hidden count is not whole at %d columns: %q", width, lines[1])
			}
			for _, line := range lines {
				trimmed := strings.TrimRight(line, " ")
				if strings.HasSuffix(trimmed, "(") || strings.HasSuffix(trimmed, ",") || strings.HasSuffix(trimmed, "+") || strings.HasSuffix(trimmed, "-") {
					t.Errorf("the line ends in dangling punctuation at %d columns: %q", width, line)
				}
				if open, close := strings.Count(line, "("), strings.Count(line, ")"); open != close {
					t.Errorf("the parentheses are unbalanced at %d columns: %q", width, line)
				}
			}
		})
	}
}
