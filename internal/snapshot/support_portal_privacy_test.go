package snapshot

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSupportPortalKeepsInterceptionWithoutSignInURL(t *testing.T) {
	const privateURL = "https://portal.example.invalid/synthetic?token=synthetic-private-value"
	check := restored()
	check.Observed = &Observed{}
	base := Snapshot{
		Schema: SupportSnapshotSchemaV2, Tool: Tool{Version: "v2.5.0", OS: "linux"},
		Redaction: &Redaction{Sanitized: true, Policy: SupportRedactionPolicyV2},
		Checks:    []Check{check}, OK: true,
	}
	decode := func(s Snapshot) (Snapshot, error) {
		t.Helper()
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return Decode(b)
	}
	for _, want := range []*Portal{nil, {}} {
		check.Observed.Portal = want
		got, err := decode(base)
		if err != nil || len(got.Checks) != 1 || got.Checks[0].Observed == nil ||
			(got.Checks[0].Observed.Portal == nil) != (want == nil) {
			t.Fatalf("lost absence or intercepted-without-address: %v", err)
		}
	}
	check.Observed.Portal = &Portal{RedirectURL: privateURL}
	if _, err := decode(base); err == nil || !strings.Contains(err.Error(), "portal.redirect_url must be empty in support-v2") ||
		strings.Contains(err.Error(), "synthetic-private-value") {
		t.Fatal("support-v2 string must be rejected with a generic error")
	}
	for _, policy := range []*Redaction{nil, {Sanitized: true, Policy: "support-v1"}} {
		legacy := base
		legacy.Schema, legacy.Redaction, legacy.CreatedAt = Schema, policy, "2026-12-10T23:51:00Z"
		legacy.Tool.Arch = "amd64"
		got, err := decode(legacy)
		if err != nil || len(got.Checks) != 1 || got.Checks[0].Observed == nil ||
			got.Checks[0].Observed.Portal == nil || got.Checks[0].Observed.Portal.RedirectURL != privateURL {
			t.Fatalf("legacy portal evidence changed: %v", err)
		}
	}
}

func TestSupportPortalRejectsEmbeddedRedirectInProfile(t *testing.T) {
	const marker = "private-network-token-593"
	profile := profileFixture()
	profile.Schema, profile.CreatedAt = SupportProfileSchemaV2, ""
	meta := &Redaction{Sanitized: true, Policy: SupportRedactionPolicyV2}
	profile.Redaction = meta
	for i := range profile.Components {
		snap := &profile.Components[i].Snapshot
		snap.Schema, snap.CreatedAt, snap.Redaction = SupportSnapshotSchemaV2, "", meta
	}
	if len(profile.Components) < 2 || len(profile.Components[1].Snapshot.Checks) == 0 {
		t.Fatal("profile fixture needs a check in the second component")
	}
	profile.Components[1].Snapshot.Checks[0].Observed = &Observed{Portal: &Portal{}}
	check := func() (ProfileSnapshot, error) {
		t.Helper()
		p, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		return DecodeProfile(p)
	}
	got, err := check()
	if err != nil || len(got.Components) < 2 || len(got.Components[1].Snapshot.Checks) == 0 ||
		got.Components[1].Snapshot.Checks[0].Observed == nil || got.Components[1].Snapshot.Checks[0].Observed.Portal == nil {
		t.Fatalf("lost the recorded interception: %v", err)
	}
	profile.Components[1].Snapshot.Checks[0].Observed.Portal.RedirectURL = "https://signin.example.invalid/?token=" + marker
	if _, err := check(); err == nil || !strings.Contains(err.Error(), "portal.redirect_url must be empty in support-v2") || strings.Contains(err.Error(), marker) {
		t.Fatalf("nested raw redirect was not safely refused: %v", err)
	}
}
