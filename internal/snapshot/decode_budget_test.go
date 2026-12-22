// Deterministic allocation budgets for snapshot and profile decoding.
//
// Ceilings and the per-check scaling bound include portable headroom above
// measured single-pass struct decoding while catching per-check allocation
// inflation such as intermediate map[string]any decoding or full-struct double
// unmarshaling.

package snapshot

import "testing"

var (
	decodeSnapshotSink Snapshot
	decodeProfileSink  ProfileSnapshot
)

func measureDecodeSnapshotAllocs(t *testing.T, name string, checks, runs int, maxAllocs float64) float64 {
	t.Helper()
	data, err := Encode(validBenchSnapshot(checks))
	if err != nil {
		t.Fatal(err)
	}
	got := testing.AllocsPerRun(runs, func() {
		s, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		decodeSnapshotSink = s
	})
	t.Logf("%s: %.0f allocs/op (budget <= %.0f)", name, got, maxAllocs)
	if got > maxAllocs {
		t.Errorf("Decode(%d checks) allocated %.0f times/op, over budget %.0f", checks, got, maxAllocs)
	}
	return got
}

func TestDecodeAllocBudgets(t *testing.T) {
	t.Run("SnapshotDecode", func(t *testing.T) {
		a12 := measureDecodeSnapshotAllocs(t, "DecodeSmall_12checks", 12, 50, 210)
		a200 := measureDecodeSnapshotAllocs(t, "DecodeLarge_200checks", 200, 20, 3100)

		const maxAllocsPerCheck = 15.0
		perCheck := (a200 - a12) / float64(200-12)
		t.Logf("Decode marginal cost: %.2f allocs/check (budget <= %.1f)", perCheck, maxAllocsPerCheck)
		if perCheck > maxAllocsPerCheck {
			t.Errorf("Decode marginal cost = %.2f allocs/check (12->200 checks: %.0f->%.0f), over budget %.1f",
				perCheck, a12, a200, maxAllocsPerCheck)
		}
	})

	t.Run("DecodeProfile", func(t *testing.T) {
		p := profileFixture()
		extra := validBenchSnapshot(100)
		p.Components[1].Snapshot.Checks = append(p.Components[1].Snapshot.Checks, extra.Checks...)
		data, err := EncodeProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		got := testing.AllocsPerRun(20, func() {
			out, err := DecodeProfile(data)
			if err != nil {
				t.Fatal(err)
			}
			decodeProfileSink = out
		})
		const budget = 1600
		t.Logf("DecodeProfile: %.0f allocs/op (budget <= %d)", got, budget)
		if got > budget {
			t.Errorf("DecodeProfile allocated %.0f times/op, over budget %d", got, budget)
		}
	})
}
