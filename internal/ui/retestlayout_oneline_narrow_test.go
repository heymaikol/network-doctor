package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestRetestOneLineSummaryKeepsItsTransitionAndKindAtNarrowWidths: the one-line
// summary at budget 1 names the top move with its status transition and its kind,
// at every narrow width. A long check name may be dropped to make room; the
// transition and the kind may not. Red at c0fa56f8: at 40 and 50 columns the line
// is cut to "Retest complete: TCP example.com:443 PASS" and loses both.
func TestRetestOneLineSummaryKeepsItsTransitionAndKindAtNarrowWidths(t *testing.T) {
	cases := []struct {
		name          string
		before, after string
		kind          retestKind
		transition    string
		kindWord      string
	}{
		{"regressed", "PASS", "FAIL", retestRegressed, "PASS -> FAIL", "regressed"},
		{"improved", "FAIL", "PASS", retestImproved, "FAIL -> PASS", "improved"},
	}
	for _, c := range cases {
		m := model{retestResult: &retestPair{rows: []retestRow{
			{ID: diagnostic.ProbeTargetTCP, Name: "TCP example.com:443", Before: c.before, After: c.after, Kind: c.kind},
			{ID: diagnostic.ProbeDNS, Name: "DNS", Before: "PASS", After: "PASS", Kind: retestUnchanged},
		}}}
		for _, width := range []int{40, 50, 60, 80} {
			t.Run(fmt.Sprintf("%s/%d", c.name, width), func(t *testing.T) {
				lines := m.retestInlineLines(width, 1)
				if len(lines) != 1 {
					t.Fatalf("a one-row budget gave %d lines: %q", len(lines), lines)
				}
				line := lines[0]
				if w := lipgloss.Width(line); w > width {
					t.Errorf("the one-line summary is %d columns on a %d-column terminal: %q", w, width, line)
				}
				if !strings.Contains(line, c.transition) {
					t.Errorf("the one-line summary lost the status transition %q: %q", c.transition, line)
				}
				if !strings.Contains(line, c.kindWord) {
					t.Errorf("the one-line summary lost the kind %q: %q", c.kindWord, line)
				}
			})
		}
	}
}
