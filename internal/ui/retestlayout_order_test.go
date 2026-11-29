package ui

import (
	"strings"
	"testing"
)

// Watch measures the checks again, so the Checks table must keep its order: the
// same rows, in the same sequence, before and after a pass.
func TestRetestlayoutChecksKeepTheirOrderThroughAWatchPass(t *testing.T) {
	base := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{}))
	m, _ := sized(t, base, 100, 40)
	before := probeNames(m)
	after := startWatchPass(t, m)
	if got := probeNames(after); strings.Join(got, "|") != strings.Join(before, "|") {
		t.Errorf("a Watch pass reordered the checks:\nbefore: %v\nafter:  %v", before, got)
	}
}

// probeNames lists the checks of a model in the order the screen shows them.
func probeNames(m model) []string {
	names := make([]string, len(m.probes))
	for i, p := range m.probes {
		names[i] = p.Name
	}
	return names
}
