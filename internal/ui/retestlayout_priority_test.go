package ui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestRetestlayoutRegressionOutranksImprovementsOnShortScreens: when the summary
// has room for only some moves, a regression stays on screen ahead of the
// improvements that come before it in check order, and the rows it keeps still
// read in check order.
func TestRetestlayoutRegressionOutranksImprovementsOnShortScreens(t *testing.T) {
	base := completePlainRun(t, &tuiLink{})
	probes := diagnostic.ProbePlan(mustTarget(t, "example.com:443"), diagnostic.DefaultPublicDNS, true)
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	// The first eight checks improve from FAIL to PASS, and the last one regresses.
	for _, p := range probes[:8] {
		before[p.ID] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
	}
	last := probes[len(probes)-1].ID
	after[last] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("the mixed runs did not compare")
	}
	base.retestResult = &retestPair{before: b, after: a, rows: rows, gen: base.generation}

	m, _ := sized(t, base, 100, 20)
	screen := ansi.Strip(m.View())
	if !strings.Contains(screen, retestInlineTitle) {
		t.Fatal("no summary is drawn on a 20-row screen")
	}
	// Six rows of room leave three moves: the regression outranks the improvements,
	// and the two improvements kept are the first two in check order. The kept rows
	// print in check order, so the regression prints last.
	regressed := rows[len(rows)-1].Name
	var kept []string
	for _, line := range strings.Split(screen, "\n") {
		if strings.Contains(line, " -> ") {
			name, _, _ := strings.Cut(strings.TrimSpace(line), "  ")
			kept = append(kept, name)
		}
	}
	want := []string{rows[0].Name, rows[1].Name, regressed}
	if !slices.Equal(kept, want) {
		t.Errorf("the summary keeps %v, want %v:\n%s", kept, want, screen)
	}
	if !strings.Contains(screen, "more changed, see Actions") {
		t.Errorf("the summary does not count the moves it hides:\n%s", screen)
	}
}
