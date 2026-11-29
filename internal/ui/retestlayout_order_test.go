package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutRowLines finds each check the expanded Checks table draws, in probe
// order, and the screen line it is drawn on. Only the left column is read, so
// the detail beside a row is ignored. A check the table does not draw is left
// out. The line numbers are the evidence: a table in probe order has them
// increasing.
func retestlayoutRowLines(m model) (names []string, lines []int) {
	screen := strings.Split(ansi.Strip(m.View()), "\n")
	start := slices.IndexFunc(screen, func(l string) bool { return strings.HasPrefix(l, "Checks") })
	if start < 0 {
		return nil, nil
	}
	for _, name := range probeNames(m) {
		for i := start + 1; i < len(screen); i++ {
			if strings.Contains(ansi.Truncate(screen[i], 40, ""), name) {
				names = append(names, name)
				lines = append(lines, i)
				break
			}
		}
	}
	return names, lines
}

// TestRetestlayoutChecksKeepTheirOrderThroughAWatchPass: an expanded Checks table
// draws its rows in probe order, before and after a Watch pass that changes
// statuses. A pass that reorders the rows, or drops one, fails here.
func TestRetestlayoutChecksKeepTheirOrderThroughAWatchPass(t *testing.T) {
	link := &tuiLink{}
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), link))
	link.down.Store(true)
	base = retestOf(t, base)
	m, _ := sized(t, base, 100, 40)
	m = sendKey(t, m, "a")

	beforeNames, beforeLines := retestlayoutRowLines(m)
	if len(beforeNames) < 10 {
		t.Fatalf("only %d checks are drawn, too few to show an order: %v", len(beforeNames), beforeNames)
	}
	if !slices.IsSorted(beforeLines) {
		t.Errorf("before the pass the table is not in probe order: %v at lines %v", beforeNames, beforeLines)
	}

	link.down.Store(false)
	after := startWatchPass(t, m)
	if after.View() == m.View() {
		t.Fatal("the pass changed nothing on screen, so the order proves nothing")
	}
	afterNames, afterLines := retestlayoutRowLines(after)
	if !slices.IsSorted(afterLines) {
		t.Errorf("after a status-changing pass the table is not in probe order: %v at lines %v", afterNames, afterLines)
	}
	if !slices.Equal(beforeNames, afterNames) {
		t.Errorf("the pass changed which checks the table draws:\nbefore: %v\nafter:  %v", beforeNames, afterNames)
	}
}

// probeNames lists the checks of a model in probe order.
func probeNames(m model) []string {
	names := make([]string, len(m.probes))
	for i, p := range m.probes {
		names[i] = p.Name
	}
	return names
}
