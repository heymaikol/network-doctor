package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestEmptyPlanDoesNotLookLikeAHealthyResult(t *testing.T) {
	selection := diagnostic.ProbeSelection{Check: map[diagnostic.ProbeID]struct{}{diagnostic.ProbeTLS: {}}}
	m := NewWithSelection(nil, nil, false, false, "", "test", diagnostic.DefaultPublicDNS, true, selection).(model)
	if len(m.probes) != 0 || !m.allDone() || ExitCode(m) != 0 {
		t.Fatalf("not an empty completed plan: probes=%d, done=%v, exit=%d", len(m.probes), m.allDone(), ExitCode(m))
	}
	for _, elaborate := range []bool{false, true} {
		got := ansi.Strip(m.bannerFor(elaborate))
		if !strings.HasPrefix(got, "Connection not checked\n") ||
			!strings.Contains(got, "Technical: No checks selected.") ||
			strings.ContainsAny(got, "✓✗") || strings.Contains(got, "Try first:") {
			t.Errorf("empty plan (elaborate=%v) got misleading banner %q", elaborate, got)
		}
	}
	for _, size := range [][2]int{{40, 8}, {40, 20}, {80, 24}} {
		_, lines := sized(t, m, size[0], size[1])
		got := ansi.Strip(strings.Join(lines, "\n"))
		if !strings.Contains(got, "Connection not checked") || strings.Contains(got, "✓ No checks were run") {
			t.Errorf("empty plan at %dx%d got misleading screen %q", size[0], size[1], got)
		}
	}
}
