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

func TestPrivacyReducedComparisonKeepsResolverSwitchWithoutIdentity(t *testing.T) {
	a := snapshot.Snapshot{Schema: snapshot.Schema}
	a.Options.PublicDNS = "9.9.9.9"
	b := snapshot.Snapshot{Schema: snapshot.SupportSnapshotSchemaV2}
	for _, pair := range [][2]snapshot.Snapshot{{a, b}, {b, a}} {
		got := Snapshots(pair[0], pair[1])
		if len(got.Changes) != 1 {
			t.Errorf("want one resolver setting change, got %+v", got.Changes)
		} else if ch := got.Changes[0]; ch.Path != "options.public_dns" ||
			ch.Before != yesNo(pair[0].Options.PublicDNS != "") ||
			ch.After != yesNo(pair[1].Options.PublicDNS != "") {
			t.Errorf("want enabled state, not resolver address: %+v", ch)
		}
		notes := strings.Join(caveats(pair[0], pair[1], nil), " ")
		if !strings.Contains(notes, "enabled in only one run") || strings.Contains(notes, a.Options.PublicDNS) {
			t.Errorf("want two-sided resolver-state caveat without identity, got %q", notes)
		}
	}
}
