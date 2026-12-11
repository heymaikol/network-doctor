package compare

import (
	"slices"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func relativeResolverCapture(checks ...snapshot.Check) snapshot.Snapshot {
	return snapshot.Snapshot{Schema: snapshot.SupportSnapshotSchemaV2, OK: true,
		Tool:      snapshot.Tool{Version: "2.4.5", OS: "linux", Arch: "amd64"},
		Redaction: &snapshot.Redaction{Sanitized: true, Policy: snapshot.SupportRedactionPolicyV2},
		Checks:    checks}
}

func TestSupportV2ResolverAliasIsNotNetworkChange(t *testing.T) {
	makeRun := func(address string) snapshot.Snapshot {
		return relativeResolverCapture(snapshot.Check{ID: "dns_public", Status: snapshot.StatusPass, Ran: true,
			Observed: &snapshot.Observed{ResolverTargets: []string{address + ":53"}, Resolver: address}})
	}
	before := makeRun("192.0.2.10")
	after := makeRun("192.0.2.20")
	legacyBefore, legacyAfter := before, after
	legacyBefore.Schema, legacyAfter.Schema = snapshot.Schema, snapshot.Schema
	legacyBefore.Redaction, legacyAfter.Redaction = nil, nil
	legacyBefore.CreatedAt, legacyAfter.CreatedAt = "2026-08-25T12:00:00Z", "2026-08-25T12:00:00Z"
	for _, capture := range []snapshot.Snapshot{before, after, legacyBefore, legacyAfter} {
		if err := snapshot.Validate(capture); err != nil {
			t.Fatalf("invalid comparator fixture: %v", err)
		}
	}
	for _, pair := range [][2]snapshot.Snapshot{{before, after}, {legacyBefore, after}, {before, legacyAfter}} {
		if got := Snapshots(pair[0], pair[1]); !got.Same() || !strings.Contains(got.Text(), "Resolver identities are not compared") {
			t.Errorf("resolver aliases alone are not evidence of network change: %s", got.Text())
		}
	}
	if got := Snapshots(legacyBefore, legacyAfter); got.Same() {
		t.Error("lost original socket comparison for legacy snapshots")
	}
	after.Checks[0].Status = snapshot.StatusFail
	after.OK, after.Diagnosis.FailedStage = false, "dns_public"
	if err := snapshot.Validate(after); err != nil {
		t.Fatalf("invalid fail fixture: %v", err)
	}
	if got := Snapshots(before, after); !slices.ContainsFunc(got.Changes, func(c Change) bool {
		return c.Path == "checks.dns_public.status" && c.After == snapshot.StatusFail
	}) {
		t.Errorf("genuine status change lost: %+v", got.Changes)
	}
}

func TestSupportV2ResolverAttemptEvidenceSurvivesAliasSuppression(t *testing.T) {
	a := relativeResolverCapture(snapshot.Check{ID: "dns_public", Status: snapshot.StatusNA, Ran: true})
	b := relativeResolverCapture(snapshot.Check{ID: "dns_public", Status: snapshot.StatusNA, Ran: true,
		Observed: &snapshot.Observed{ResolverTargets: []string{"192.0.2.53:53"}}})
	for _, capture := range []snapshot.Snapshot{a, b} {
		if err := snapshot.Validate(capture); err != nil {
			t.Fatalf("invalid attempt fixture: %v", err)
		}
	}
	changes := Snapshots(a, b).Changes
	if len(changes) != 1 || changes[0].Path != "checks.dns_public.observed.resolver_targets_recorded" ||
		changes[0].Before != "not recorded" || changes[0].After != "recorded" {
		t.Fatalf("lost resolver-attempt observation: %+v", changes)
	}
}

func TestSupportV2ResolverRouteComparesPathAgreementNotAlias(t *testing.T) {
	makeRun := func(resolver, iface string) snapshot.Snapshot {
		return relativeResolverCapture(
			snapshot.Check{ID: "dns", Status: snapshot.StatusPass, Ran: true, Observed: &snapshot.Observed{
				Routes: []snapshot.Route{{Destination: resolver, Interface: iface, Family: "ipv4"}},
			}},
			snapshot.Check{ID: "target_tcp", Status: snapshot.StatusPass, Ran: true, Observed: &snapshot.Observed{
				Routes: []snapshot.Route{{Destination: "192.0.2.1", Interface: "if-1"}},
			}},
		)
	}
	a := makeRun("192.0.2.10", "if-2")
	b := makeRun("192.0.2.20", "if-3")
	if got := Snapshots(a, b); !got.Same() {
		t.Errorf("resolver route alias alone looks like a change: %+v", got.Changes)
	}
	b.Checks[0].Observed.Routes[0].Tunnel = snapshot.TunnelStateTunnel
	if got := Snapshots(a, b); len(got.Changes) != 1 || got.Changes[0].Path != "checks.dns.observed.resolver_route_tunnel_states" {
		t.Errorf("lost resolver tunnel evidence: %+v", got.Changes)
	}
	b.Checks[0].Observed.Routes[0].Tunnel = ""
	b.Checks[0].Observed.Routes[0].Interface = "if-1"
	if got := Snapshots(a, b); len(got.Changes) != 1 || got.Changes[0].Path != "paths.resolver.agreement" {
		t.Errorf("lost DNS/application path agreement change: %+v", got.Changes)
	}
}

func TestSupportV2ErasedResolverDestinationKeepsRouteState(t *testing.T) {
	makeRun := func(tunnel string) snapshot.Snapshot {
		return relativeResolverCapture(snapshot.Check{ID: "dns", Status: snapshot.StatusPass, Ran: true,
			Observed: &snapshot.Observed{Routes: []snapshot.Route{{
				Destination: "<address-redacted>", Family: "ipv4", Interface: "if-1", Tunnel: tunnel,
			}}}})
	}
	a, b := makeRun(snapshot.TunnelStateDirect), makeRun(snapshot.TunnelStateTunnel)
	for _, capture := range []snapshot.Snapshot{a, b} {
		if err := snapshot.Validate(capture); err != nil {
			t.Fatalf("invalid erased-destination fixture: %v", err)
		}
	}
	if got := Snapshots(a, b); len(got.Changes) != 1 || got.Changes[0].Path != "checks.dns.observed.resolver_route_tunnel_states" {
		t.Fatalf("lost route state even though the family was retained: %+v", got.Changes)
	}
}

func TestSupportV2ResolverRouteReasonIsSafeEvidence(t *testing.T) {
	makeRun := func(reason string) snapshot.Snapshot {
		s := relativeResolverCapture(snapshot.Check{ID: "dns", Status: snapshot.StatusPass, Ran: true,
			Observed: &snapshot.Observed{Routes: []snapshot.Route{{
				Destination: "192.0.2.10", Interface: "if-1", Family: "ipv4", Reason: reason,
			}}}})
		if err := snapshot.Validate(s); err != nil {
			t.Fatalf("invalid route reason fixture: %v", err)
		}
		return s
	}
	a, b := makeRun("same_path_as_default"), makeRun("differs_from_default_path")
	if got := Snapshots(a, b); len(got.Changes) != 1 || got.Changes[0].Path != "checks.dns.observed.resolver_route_reason_states" {
		t.Errorf("lost recorded routing information: %+v", got.Changes)
	}
	if got := Snapshots(makeRun(""), makeRun("private-imported-text")); !got.Same() {
		t.Errorf("unknown reason became evidence: %+v", got.Changes)
	}
}
