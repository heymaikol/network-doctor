package ui

import (
	"reflect"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// zoneModel is a model whose one finished row passed, on the target named raw.
func zoneModel(t *testing.T, raw string) model {
	t.Helper()
	m := newModel(mustTarget(t, raw), false)
	m.probes = []diagnostic.Probe{{ID: diagnostic.ProbeTargetTCP, Name: "Target TCP"}}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeTargetTCP: {ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusPass},
	}
	m.acceptRun()
	return m
}

// The snapshot records the diagnosis the screen showed, not an empty one.
func TestAcceptedRunKeepsTheDiagnosisTheScreenShowed(t *testing.T) {
	link := &tuiLink{}
	link.down.Store(true)
	m := completePlainRun(t, link)
	got := m.accepted.snap.Diagnosis
	want := m.diagnosis()
	if want.Verdict == "" {
		t.Fatal("the failing run shows no verdict, so the test proves nothing")
	}
	if got.Verdict != want.Verdict || got.Summary != want.Summary {
		t.Errorf("snapshot diagnosis %q / %q, screen shows %q / %q", got.Verdict, got.Summary, want.Verdict, want.Summary)
	}
	if got.Blamed != string(want.Blamed) {
		t.Errorf("snapshot blames %q, screen blames %q", got.Blamed, want.Blamed)
	}
	if len(got.Findings) != len(want.Findings) {
		t.Errorf("snapshot holds %d findings, screen shows %d", len(got.Findings), len(want.Findings))
	}
}

// The run records the settings it was made with, as the artifact does.
func TestAcceptedRunRecordsTheOptionsItRanWith(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	got := m.accepted.snap.Options
	if got.ProbeTimeoutMs != diagnostic.ProbeTimeoutMs(m.probeTimeout) {
		t.Errorf("probe timeout %d ms, want %d", got.ProbeTimeoutMs, diagnostic.ProbeTimeoutMs(m.probeTimeout))
	}
	if got.PublicDNS != m.publicDNS || got.PublicDNSAuto != m.publicDNSAuto {
		t.Errorf("second opinion %q (auto %v), want %q (auto %v)", got.PublicDNS, got.PublicDNSAuto, m.publicDNS, m.publicDNSAuto)
	}
	if got.PublicDNS == "" {
		t.Error("the run recorded no second-opinion resolver")
	}
}

// The IPv6 zone is kept beside the snapshot, which leaves it out.
func TestAcceptedRunKeepsTheIPv6Zone(t *testing.T) {
	m := zoneModel(t, "[fe80::1%eth0]:22")
	if got := m.accepted.zone; got != "eth0" {
		t.Errorf("accepted run kept zone %q, want eth0", got)
	}
}

// Two runs on the same address through different zones are different endpoints,
// so a retest across that change is not compared.
func TestARetestAcrossAnIPv6ZoneChangeIsNotCompared(t *testing.T) {
	m := zoneModel(t, "[fe80::1%eth0]:22")
	base := *m.accepted
	base.zone = "eth1"
	m.retesting = &retestIntent{gen: m.generation, base: &base}
	m.acceptRun()
	if m.retestResult != nil {
		t.Error("a retest against the same address in another zone produced a comparison")
	}
}

// A Watch pass that answers rows from an earlier one keeps each row's reuse
// provenance in the accepted run.
func TestAcceptedRunKeepsReuseProvenance(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	clock.advance(5 * time.Second)
	m = startWatchPass(t, m)
	reused := 0
	for id, r := range m.results {
		at, ok := r.ReusedFrom()
		if !ok {
			continue
		}
		reused++
		if got := m.accepted.facts[id].reusedFrom; !got.Equal(at) {
			t.Errorf("row %s kept reuse time %v, want %v", id, got, at)
		}
	}
	if reused == 0 {
		t.Fatal("the second pass reused no row, so the test proves nothing")
	}
}

// The HTTP status a responding row answered with is kept, since the comparison
// reads it and the snapshot does not carry it.
func TestAcceptedRunKeepsTheDetailKey(t *testing.T) {
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.probes = []diagnostic.Probe{{ID: diagnostic.ProbeHTTPS, Name: "HTTPS"}}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeHTTPS: {ID: diagnostic.ProbeHTTPS, Status: diagnostic.StatusPass, DetailKey: "200"},
	}
	m.acceptRun()
	if got := m.accepted.facts[diagnostic.ProbeHTTPS].detailKey; got != "200" {
		t.Errorf("accepted run kept detail key %q, want 200", got)
	}
}

// Writes to the live run after acceptance reach neither the snapshot nor the
// facts: the snapshot is what it was when the run was accepted.
func TestAcceptedSnapshotIsUnchangedByLiveWrites(t *testing.T) {
	m := acceptedEvidenceModel(t)
	probes := []diagnostic.Probe{{ID: diagnostic.ProbeTargetTCP, Name: "Target TCP", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}}}
	results := map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: acceptedEvidenceResult()}
	want := diagnostic.BuildSnapshotWithDiagnosis(m.target, probes, results, m.diagnosis())
	want.Options = m.snapshotOptions()
	wantFacts := m.accepted.facts

	live := m.results[diagnostic.ProbeTargetTCP]
	live.Addrs[0][0] = 9
	live.Attempts[0].IP[0] = 9
	live.Routes[0].Gateway[0] = 9
	live.Families.IPv4 = "unreachable"
	live.Portal.RedirectURL = "http://elsewhere.example"

	if got := m.accepted.snap; !reflect.DeepEqual(got, want) {
		t.Errorf("snapshot changed after the live run was written:\n got %+v\nwant %+v", got, want)
	}
	if got := m.accepted.facts; !reflect.DeepEqual(got, wantFacts) {
		t.Errorf("facts changed after the live run was written: %+v", got)
	}
}
