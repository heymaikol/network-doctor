package compare

import (
	"fmt"
	"os"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func buildCompareSnapshot(tb testing.TB, data []byte, findings int) snapshot.Snapshot {
	tb.Helper()
	snap, err := snapshot.Decode(data)
	if err != nil {
		tb.Fatalf("decode fixture: %v", err)
	}
	for i := range findings {
		id := fmt.Sprintf("finding_%d", i)
		snap.Diagnosis.Findings = append(snap.Diagnosis.Findings, snapshot.Finding{
			ID:         id,
			Verdict:    "network",
			Summary:    "target unreachable",
			Focus:      "target_tcp",
			Confidence: "high",
			Evidence:   []string{"iface", "route", "dns_target", "target_tcp"},
			CausalEvidence: []snapshot.CausalEvidence{
				{Kind: "observation", Check: "route", Observation: snapshot.ObservationRouteUnreachable, Value: fmt.Sprintf("2001:db8::%x", i+1)},
				{Kind: "observation", Check: "dns_target", Observation: snapshot.ObservationDNSAnswers, Value: fmt.Sprintf("198.51.100.%d", i%250+1)},
				{Kind: "observation", Check: "target_tcp", Observation: snapshot.ObservationCause, Value: "timeout"},
			},
			Counterfactual: &snapshot.Counterfactual{
				Variable: "resolved_address",
				Alternatives: []snapshot.CounterfactualAlternative{
					{
						Value:   fmt.Sprintf("2001:db8:1::%x", i+1),
						Outcome: "fail",
						Evidence: []snapshot.CausalEvidence{
							{Kind: "observation", Check: "target_tcp", Observation: snapshot.ObservationAddressFailed, Value: fmt.Sprintf("2001:db8:1::%x", i+1)},
						},
					},
					{
						Value:   fmt.Sprintf("198.51.100.%d", i%250+1),
						Outcome: "pass",
						Evidence: []snapshot.CausalEvidence{
							{Kind: "observation", Check: "target_tcp", Observation: snapshot.ObservationAddressSucceeded, Value: fmt.Sprintf("198.51.100.%d", i%250+1)},
						},
					},
				},
			},
		})
	}
	return snap
}

func compareBenchFixtures(tb testing.TB, findings int, mutate bool) (snapshot.Snapshot, snapshot.Snapshot) {
	tb.Helper()
	// #nosec G304 -- goldenSnapshot is a fixed repository-owned fixture path.
	data, err := os.ReadFile(goldenSnapshot)
	if err != nil {
		tb.Fatalf("read fixture: %v", err)
	}
	// Build before and after independently so nested pointers (e.g.
	// *snapshot.Counterfactual) are never shared between the two snapshots.
	before := buildCompareSnapshot(tb, data, findings)
	after := buildCompareSnapshot(tb, data, findings)
	if mutate {
		last := len(after.Diagnosis.Findings) - 1
		after.Diagnosis.Findings[last].Verdict = "dns"
	}
	return before, after
}

func benchmarkCompareFixture(b *testing.B, findings int, mutate bool) {
	b.Helper()
	before, after := compareBenchFixtures(b, findings, mutate)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = Snapshots(before, after)
	}
}

func TestDirectEqualityHelpersPreserveNormalizedSemantics(t *testing.T) {
	evA := []snapshot.CausalEvidence{
		{Kind: "observation", Check: "route", Observation: snapshot.ObservationRouteUnreachable, Value: "2001:0db8::0001"},
		{Kind: "observation", Check: "target_tcp", Observation: snapshot.ObservationCause, Value: "timeout"},
	}
	evB := []snapshot.CausalEvidence{
		{Kind: "observation", Check: "route", Observation: snapshot.ObservationRouteUnreachable, Value: "2001:db8::1"},
		{Kind: "observation", Check: "target_tcp", Observation: snapshot.ObservationCause, Value: "timeout"},
	}
	if !causalEvidenceEqual(evA, evB) {
		t.Fatal("equivalent IPv6 spellings in causal evidence compared unequal")
	}
	if !causalEvidenceEqual(nil, []snapshot.CausalEvidence{}) {
		t.Fatal("nil and empty causal evidence slices compared unequal")
	}
	evDiff := append([]snapshot.CausalEvidence(nil), evB...)
	evDiff[0].Value = "2001:db8::2"
	if causalEvidenceEqual(evA, evDiff) {
		t.Fatal("distinct causal evidence values compared equal")
	}

	cfA := snapshot.Counterfactual{
		Variable: "resolved_address",
		Alternatives: []snapshot.CounterfactualAlternative{
			{Value: "2001:0db8::0001", Outcome: "fail", Evidence: nil},
		},
	}
	cfB := snapshot.Counterfactual{
		Variable: "resolved_address",
		Alternatives: []snapshot.CounterfactualAlternative{
			{Value: "2001:db8::1", Outcome: "fail", Evidence: []snapshot.CausalEvidence{}},
		},
	}
	if !alternativesEqual(cfA, cfB) {
		t.Fatal("equivalent IPv6 spellings and nil/empty evidence in counterfactual compared unequal")
	}
	cfNonAddrA, cfNonAddrB := cfA, cfB
	cfNonAddrA.Variable, cfNonAddrB.Variable = "address_family", "address_family"
	if alternativesEqual(cfNonAddrA, cfNonAddrB) {
		t.Fatal("non-address variable unexpectedly normalized distinct IPv6 spellings")
	}
}

func BenchmarkCompareSnapshotsIdenticalSmall(b *testing.B)  { benchmarkCompareFixture(b, 4, false) }
func BenchmarkCompareSnapshotsIdenticalMedium(b *testing.B) { benchmarkCompareFixture(b, 32, false) }
func BenchmarkCompareSnapshotsChangedMedium(b *testing.B)   { benchmarkCompareFixture(b, 32, true) }
