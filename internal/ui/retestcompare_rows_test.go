package ui

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// rowOf returns the classified row for one probe, and whether it was present.
func rowOf(rows []retestRow, id diagnostic.ProbeID) (retestRow, bool) {
	for _, r := range rows {
		if r.ID == id {
			return r, true
		}
	}
	return retestRow{}, false
}

// A healthy repeat of a run classifies every row as unchanged, and the pair keeps
// one row per probe.
func TestAcceptedRetestKeepsItsRowsWhenNothingChanged(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	got := retestOf(t, m)
	if got.retestResult == nil {
		t.Fatal("an accepted retest kept no comparison")
	}
	if n := len(got.retestResult.rows); n != len(got.probes) {
		t.Fatalf("pair holds %d rows, want one per probe (%d)", n, len(got.probes))
	}
	for _, r := range got.retestResult.rows {
		if r.Kind != retestUnchanged {
			t.Errorf("row %s classified %v for a healthy repeat", r.ID, r.Kind)
		}
	}
}

// A link that goes down between the run and its retest shows the target as
// regressed.
func TestAcceptedRetestClassifiesAFailureAsRegressed(t *testing.T) {
	link := &tuiLink{}
	m := completePlainRun(t, link)
	link.down.Store(true)
	got := retestOf(t, m)
	if got.retestResult == nil {
		t.Fatal("an accepted retest kept no comparison")
	}
	row, ok := rowOf(got.retestResult.rows, diagnostic.ProbeTargetTCP)
	if !ok {
		t.Fatal("the target connect has no row in the comparison")
	}
	if row.Kind != retestRegressed {
		t.Errorf("target connect classified %v, want regressed", row.Kind)
	}
}

// A baseline whose check graph differs from the retest's cannot be compared, so
// the retest keeps no pair at all. The cut is on the copy's snapshot, the only
// source the comparison reads, so the original run is left as it was.
func TestARetestWithAnIncomparableBaselineKeepsNoPair(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	cut := *m.accepted
	cut.snap.Checks = cut.snap.Checks[:1]
	m.accepted = &cut
	got := retestOf(t, m)
	if got.retestResult != nil {
		t.Error("a retest against a different probe graph produced a comparison")
	}
}
