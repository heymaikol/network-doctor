package compare

import (
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestPrivacyReducedCaptureMakesGapUnavailableNotChanged(t *testing.T) {
	a := snapshot.Snapshot{Schema: snapshot.Schema, CreatedAt: "2026-08-25T12:00:00Z", OK: true}
	a.Options.PublicDNS = "192.0.2.10"
	b := a
	b.Schema, b.CreatedAt = snapshot.SupportSnapshotSchemaV2, ""
	a.Tool.Arch = "amd64"
	b.Redaction = &snapshot.Redaction{Sanitized: true, Policy: snapshot.SupportRedactionPolicyV2}
	b.Options.PublicDNS = "192.0.2.20"
	c := Snapshots(a, b)
	if !c.Same() || c.After.CreatedAt != "" || !strings.Contains(c.Text(), "wall-clock gap is unavailable") {
		t.Fatalf("withheld provenance changed or was not explained: %s", c.Text())
	}
}

func TestPrivacyReducedComparisonReadsAttemptOutcomesNotAliases(t *testing.T) {
	makeRun := func(ip, outcome string, n int) snapshot.Snapshot {
		rows := make([]snapshot.Attempt, n)
		for i := range rows {
			rows[i] = snapshot.Attempt{IP: ip, Outcome: outcome}
		}
		return snapshot.Snapshot{Schema: snapshot.SupportSnapshotSchemaV2, OK: true,
			Redaction: &snapshot.Redaction{Sanitized: true, Policy: snapshot.SupportRedactionPolicyV2},
			Checks: []snapshot.Check{{ID: "target_tcp", Status: snapshot.StatusPass, Ran: true,
				Observed: &snapshot.Observed{Attempts: rows}}}}
	}
	for _, n := range []int{1, 2} {
		a := makeRun("192.0.2.20", snapshot.AttemptConnected, n)
		b := makeRun("192.0.2.21", snapshot.AttemptConnected, n)
		if got := Snapshots(a, b); !got.Same() {
			t.Fatalf("different alias alone was a diagnostic change: %+v", got.Changes)
		}
		b.Checks[0].Observed.Attempts[0].Outcome = snapshot.AttemptUnknown
		if got := Snapshots(a, b); got.Same() || !strings.Contains(got.Text(), "IPv4: unknown") {
			t.Fatalf("lost typed outcome: %+v", got.Changes)
		}
	}
}
