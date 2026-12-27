package simulation

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// A hunt result written before whole-millisecond timing carries nanoseconds in
// its timing fields. Read back as milliseconds, they are a million times too
// large, and nothing in the document shows it. The timing_unit marker is the
// only test, so these tests pin what the marker decides and what it does not.

// withoutTimingUnit is what a result written before this change looks like:
// the same document with the marker member removed.
func withoutTimingUnit(t *testing.T, result *HuntResult) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := result.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &members); err != nil {
		t.Fatal(err)
	}
	if _, ok := members["timing_unit"]; !ok {
		t.Fatal("the writer did not emit timing_unit")
	}
	delete(members, "timing_unit")
	blob, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestHuntResultsCarryTheirTimingUnit(t *testing.T) {
	shards := dryHuntShards(t, 4, 2)
	decoded := make([]*HuntResult, 0, len(shards))
	for i, shard := range shards {
		var buf bytes.Buffer
		if err := shard.WriteJSON(&buf); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"timing_unit": "ms"`) {
			t.Fatalf("shard %d does not write its timing unit:\n%s", i, buf.String())
		}
		result, err := DecodeHuntResult(&buf)
		if err != nil {
			t.Fatalf("shard %d is refused: %v", i, err)
		}
		decoded = append(decoded, result)
	}
	merged, err := MergeHuntResults(decoded...)
	if err != nil {
		t.Fatalf("current shards do not merge: %v", err)
	}
	if merged.TimingUnit != huntTimingUnit {
		t.Fatalf("merged timing_unit = %q, want %q", merged.TimingUnit, huntTimingUnit)
	}
	if err := ValidateMergedHuntResult(merged); err != nil {
		t.Fatalf("merged result does not validate: %v", err)
	}
}

func TestPreFixHuntResultsAreRefusedWithoutAnyTimingInvolved(t *testing.T) {
	shard := dryHuntShards(t, 4, 1)[0]
	// A dry run writes no reports, so no timing is involved in this document:
	// the refusal rests on the missing marker alone.
	for _, c := range shard.Cases {
		if c.Report != nil {
			t.Fatal("a dry-run case carries a report, so this test would not isolate the marker")
		}
	}
	_, err := DecodeHuntResult(bytes.NewReader(withoutTimingUnit(t, shard)))
	if err == nil || !strings.Contains(err.Error(), "has no timing_unit") ||
		!strings.Contains(err.Error(), "regenerate it with this netdoc-sim") {
		t.Fatalf("a pre-fix document decoded as %v, want the regeneration refusal", err)
	}

	unmarked := *shard
	unmarked.TimingUnit = ""
	if _, err := MergeHuntResults(&unmarked); err == nil ||
		!strings.Contains(err.Error(), "input 0: hunt result has no timing_unit") {
		t.Fatalf("merge accepted a result with no timing_unit: %v", err)
	}
	unmarked.TimingUnit = "ns"
	if _, err := MergeHuntResults(&unmarked); err == nil ||
		!strings.Contains(err.Error(), `timing_unit "ns" is not supported`) {
		t.Fatalf("merge accepted timing_unit ns: %v", err)
	}
}

func TestMergedHuntResultsCannotLoseTheirTimingUnit(t *testing.T) {
	merged, err := MergeHuntResults(dryHuntShards(t, 4, 2)...)
	if err != nil {
		t.Fatal(err)
	}
	merged.TimingUnit = ""
	// Triage validates merged results read back from disk, so the merged
	// output has to carry the marker or a merge's own output would be refused.
	if err := ValidateMergedHuntResult(merged); err == nil ||
		!strings.Contains(err.Error(), "has no timing_unit") {
		t.Fatalf("a merged result with no timing_unit validated: %v", err)
	}
}

func TestMixedHuntShardsCannotMergeAcrossTimingUnits(t *testing.T) {
	// Same seed, case count and shard count, so the marker is the only
	// difference between the two shards.
	shards := dryHuntShards(t, 4, 2)
	unmarked := *shards[1]
	unmarked.TimingUnit = ""
	if _, err := MergeHuntResults(shards[0], &unmarked); err == nil ||
		!strings.Contains(err.Error(), "input 1: hunt result has no timing_unit") {
		t.Fatalf("a mixed merge was accepted: %v", err)
	}
	if _, err := MergeHuntResults(shards[0], shards[1]); err != nil {
		t.Fatalf("the control pair without a mix does not merge: %v", err)
	}
}

// The committed case-116 is a recorded run. Its canonical form is what a merge
// recomputes, so a corrected artifact has to carry that form through the
// encoding unchanged.
func TestCorrectedTimingRoundTripsToTheSameCanonicalCase(t *testing.T) {
	blob, err := os.ReadFile("testdata/hunt/case-116-transient-dns-outage.json")
	if err != nil {
		t.Fatal(err)
	}
	var stored HuntCaseResult
	if err := json.Unmarshal(blob, &stored); err != nil {
		t.Fatal(err)
	}
	canon := canonicalHuntCaseResult(stored.Manifest, stored.Report)
	doc := &HuntResult{GeneratorVersion: stored.Manifest.GeneratorVersion, TimingUnit: huntTimingUnit,
		Cases: []HuntCaseResult{canon}}
	var buf bytes.Buffer
	if err := doc.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHuntResult(&buf)
	if err != nil {
		t.Fatalf("a corrected artifact is refused: %v", err)
	}
	if len(got.Cases) != 1 {
		t.Fatalf("decoded %d cases, want 1", len(got.Cases))
	}
	back := got.Cases[0]
	if back.Report.Duration != canon.Report.Duration {
		t.Fatalf("duration %v came back as %v", canon.Report.Duration, back.Report.Duration)
	}
	again := canonicalHuntCaseResult(back.Manifest, back.Report)
	if !reflect.DeepEqual(again.Truth, canon.Truth) || again.TruthFingerprint != canon.TruthFingerprint ||
		!reflect.DeepEqual(again.DiagnosisFingerprint, canon.DiagnosisFingerprint) ||
		!reflect.DeepEqual(again.Findings, canon.Findings) || again.Status != canon.Status {
		t.Fatalf("the decoded case recomputes to a different canonical result:\nwant %+v\ngot  %+v", canon, again)
	}
}
