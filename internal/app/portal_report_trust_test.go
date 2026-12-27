package app

import (
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestPortalReportAndSnapshotAgreeOnTheObservation(t *testing.T) {
	const observed = "A reference check received a sign-in-style response."
	const redirect = "https://recorded-portal.example/receipt"
	for _, target := range []*diagnostic.Target{nil, {Host: "fixture.example", Raw: "fixture.example:443", Port: 443, Proto: diagnostic.ProtoTLSHTTP}} {
		probes := []diagnostic.Probe{{ID: diagnostic.ProbeIface}, {ID: diagnostic.ProbeInternet}}
		results := map[diagnostic.ProbeID]diagnostic.ProbeResult{
			diagnostic.ProbeIface:    {ID: diagnostic.ProbeIface, Status: diagnostic.StatusPass, Dur: time.Millisecond},
			diagnostic.ProbeInternet: {ID: diagnostic.ProbeInternet, Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "synthetic reference response", Portal: &diagnostic.Portal{RedirectURL: redirect}},
		}
		if target != nil {
			for _, id := range []diagnostic.ProbeID{diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS} {
				probes = append(probes, diagnostic.Probe{ID: id})
				results[id] = diagnostic.ProbeResult{ID: id, Status: diagnostic.StatusPass, Dur: time.Millisecond}
			}
		}
		d := diagnostic.Interpret(target, diagnostic.ProbeOrder(probes), results)
		report := buildReportWithDiagnosis(target, probes, results, d)
		snap := buildSnapshotArtifactWithDiagnosis(headless{target: target, timeout: diagnostic.DefaultProbeTimeout}, probes, results, d)
		if d.Summary != observed || report.Summary != observed || snap.Diagnosis.Summary != observed {
			t.Errorf("terminal/report/snapshot summary is not observation only: %q / %q / %q", d.Summary, report.Summary, snap.Diagnosis.Summary)
		}
		text := reportText(report)
		if !strings.Contains(text, observed) || !strings.Contains(text, "known, trusted network") ||
			strings.Contains(text, "sign in to the network before") || strings.Contains(text, "until you sign in") {
			t.Errorf("new report receipt or trust condition is wrong: %s", text)
		}
		if report.Checks[1].Portal == nil || report.Checks[1].Portal.RedirectURL != redirect ||
			results[diagnostic.ProbeInternet].Portal.RedirectURL != redirect ||
			snap.Checks[1].Observed == nil || snap.Checks[1].Observed.Portal == nil ||
			snap.Checks[1].Observed.Portal.RedirectURL != redirect ||
			report.Checks[1].Status != "FAIL" || snap.Checks[1].Status != snapshot.StatusFail {
			t.Fatal("recorded reference evidence changed")
		}
		replayed, err := diagnostic.ReplaySnapshot(snap)
		if err != nil || replayed.Summary != observed ||
			len(replayed.Findings) == 0 || replayed.Findings[0].ID != diagnostic.DiagnosisCaptivePortal {
			t.Fatalf("new retained evidence replay differs: %+v, %v", replayed, err)
		}
		// Replay can compute a new interpretation; reading an older file still
		// returns its stored wording and does not mutate its observation.
		const historical = "Behind a captive portal: traffic is intercepted until you sign in to the network."
		old := snap
		old.CreatedAt = "2026-12-21T16:00:00Z"
		old.Diagnosis.Summary = historical
		bytes, err := snapshot.Encode(old)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := snapshot.Decode(bytes)
		if err != nil || decoded.Diagnosis.Summary != historical ||
			decoded.Checks[1].Observed == nil || decoded.Checks[1].Observed.Portal == nil ||
			decoded.Checks[1].Observed.Portal.RedirectURL != redirect {
			t.Fatalf("legacy-shaped snapshot could not be read unchanged: %v", err)
		}
	}
}
