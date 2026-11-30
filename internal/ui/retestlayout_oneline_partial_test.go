package ui

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestlayoutPartialPair is one regressed check and two other changed checks, so
// the summary has two hidden moves to count.
func retestlayoutPartialPair() model {
	return model{retestResult: &retestPair{rows: []retestRow{
		{ID: diagnostic.ProbeTargetTCP, Name: "TCP example.com:443", Before: "PASS", After: "FAIL", Kind: retestRegressed},
		{ID: diagnostic.ProbeDNS, Name: "DNS", Before: "FAIL", After: "PASS", Kind: retestImproved},
		{ID: diagnostic.ProbeTLS, Name: "TLS example.com", Before: "FAIL", After: "PASS", Kind: retestImproved},
	}}}
}

// retestlayoutPartialWant is the one-line summary at budget 1, per width. The arrow
// drops its spaces where the spaced form does not fit: "PASS->FAIL regressed, +2"
// is 24 columns, so it is the form at 25, and "PASS -> FAIL regressed, +2" is 26
// columns, which fits 30. The count is "+2" when it fits, and a line never ends in
// a fragment of it.
var retestlayoutPartialWant = map[int]string{
	20: "PASS->FAIL regressed",
	22: "PASS -> FAIL regressed",
	25: "PASS->FAIL regressed, +2",
	30: "PASS -> FAIL regressed, +2",
}

var (
	retestlayoutWholeRegressed = regexp.MustCompile(`\bregressed\b`)
	retestlayoutPartialMore    = regexp.MustCompile(`\s(m|mo|mor)$`)
)

// TestOneLineFallbackNeverEndsInAPartialCount: at 20, 22, 25 and 30 columns the
// one-line fallback for a regression with two hidden moves ends in a whole count
// or in no count. It never ends in a dangling "+" or comma, or in a fragment of
// "more". The whole word "regressed" survives at every width. Red at 93635fda: at
// 25 columns the line is "PASS -> FAIL regressed, +" (a dangling "+"), and at 30
// columns it is "PASS -> FAIL regressed, +2 mor" (a partial "mor").
func TestOneLineFallbackNeverEndsInAPartialCount(t *testing.T) {
	m := retestlayoutPartialPair()
	for _, width := range []int{20, 22, 25, 30} {
		t.Run(fmt.Sprintf("%d", width), func(t *testing.T) {
			lines := m.retestInlineLines(width, 1)
			if len(lines) != 1 {
				t.Fatalf("a one-row budget gave %d lines: %q", len(lines), lines)
			}
			line := lines[0]
			if w := lipgloss.Width(line); w > width {
				t.Errorf("the one-line summary is %d columns on a %d-column terminal: %q", w, width, line)
			}
			if !retestlayoutWholeRegressed.MatchString(line) {
				t.Errorf("the whole word \"regressed\" did not survive at %d columns: %q", width, line)
			}
			switch {
			case strings.HasSuffix(line, "+"):
				t.Errorf("the count is cut to a dangling \"+\" at %d columns: %q", width, line)
			case strings.HasSuffix(line, ","):
				t.Errorf("the line ends in a dangling comma at %d columns: %q", width, line)
			case retestlayoutPartialMore.MatchString(line):
				t.Errorf("the line ends in a partial \"mo\" from \"more\" at %d columns: %q", width, line)
			}
			want := retestlayoutPartialWant[width]
			if got := strings.TrimSpace(line); got != want {
				t.Errorf("at %d columns the one-line summary is %q, want %q", width, got, want)
			}
		})
	}
}
