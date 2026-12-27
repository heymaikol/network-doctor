// Deterministic allocation budgets for snapshot comparison.
//
// Snapshots compares normalized finding, causal-evidence, and counterfactual
// structures directly rather than marshaling each field to JSON. Ceilings and
// the per-finding scaling check leave portable headroom while catching any
// regression back to per-field JSON marshaling.

package compare

import "testing"

var compareBudgetSink Comparison

func measureCompareAllocs(t *testing.T, name string, findings int, mutate bool, maxAllocs float64) float64 {
	t.Helper()
	before, after := compareBenchFixtures(t, findings, mutate)
	got := testing.AllocsPerRun(50, func() {
		compareBudgetSink = Snapshots(before, after)
	})
	t.Logf("%s: %.0f allocs/op (budget <= %.0f)", name, got, maxAllocs)
	if got > maxAllocs {
		t.Errorf("%s allocated %.0f times/op, over budget %.0f", name, got, maxAllocs)
	}
	return got
}

func TestCompareAllocBudgets(t *testing.T) {
	t.Run("IdenticalScaling", func(t *testing.T) {
		a4 := measureCompareAllocs(t, "IdenticalSmall_4findings", 4, false, 105)
		a32 := measureCompareAllocs(t, "IdenticalMedium_32findings", 32, false, 195)

		// Direct structural equality should add only a handful of allocations per
		// extra finding, unlike per-field JSON marshaling (~30+ allocs/finding).
		const maxAllocsPerAddedFinding = 5.0
		perFinding := (a32 - a4) / 28.0
		t.Logf("Snapshots marginal cost: %.2f allocs/finding (budget <= %.1f)", perFinding, maxAllocsPerAddedFinding)
		if perFinding > maxAllocsPerAddedFinding {
			t.Errorf("Snapshots marginal cost = %.2f allocs/finding (4->32 findings: %.0f->%.0f), over budget %.1f",
				perFinding, a4, a32, maxAllocsPerAddedFinding)
		}
	})

	t.Run("ChangedMedium_32findings", func(t *testing.T) {
		measureCompareAllocs(t, "ChangedMedium_32findings", 32, true, 200)
	})
}
