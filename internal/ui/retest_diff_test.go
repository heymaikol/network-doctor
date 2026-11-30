package ui

import (
	_ "embed"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// retestTestProbes is a small graph: enough rows to show that unchanged rows
// stay unchanged next to a moved one, and no more.
func retestTestProbes() []diagnostic.Probe {
	return []diagnostic.Probe{
		{ID: diagnostic.ProbeDNS, Name: "DNS"},
		{ID: diagnostic.ProbeTLS, Name: "TLS"},
		{ID: diagnostic.ProbeHTTPS, Name: "HTTPS"},
	}
}

// retestCompleteRun is a complete run in which every row passed and measured itself.
func retestCompleteRun(probes []diagnostic.Probe) map[diagnostic.ProbeID]diagnostic.ProbeResult {
	run := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(probes))
	for _, p := range probes {
		run[p.ID] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond}
	}
	return run
}

// acceptedOf is an accepted run over these probes and results, with no target.
func acceptedOf(probes []diagnostic.Probe, results map[diagnostic.ProbeID]diagnostic.ProbeResult) *acceptedRun {
	return &acceptedRun{
		at:    time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC),
		snap:  diagnostic.BuildSnapshotWithDiagnosis(nil, probes, results, diagnostic.Diagnosis{}),
		facts: runFacts(results),
	}
}

// retestRowFor returns the row for id, failing the test when the diff has none.
func retestRowFor(t *testing.T, rows []retestRow, id diagnostic.ProbeID) retestRow {
	t.Helper()
	for _, r := range rows {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no row for %s in %+v", id, rows)
	return retestRow{}
}

// TestClassifyRetestStatusTransitions covers every status the rows can hold,
// one move at a time, with the other rows unchanged.
func TestClassifyRetestStatusTransitions(t *testing.T) {
	cases := []struct {
		name          string
		before, after diagnostic.Status
		want          retestKind
	}{
		{"fail to pass", diagnostic.StatusFail, diagnostic.StatusPass, retestImproved},
		{"pass to fail", diagnostic.StatusPass, diagnostic.StatusFail, retestRegressed},
		{"warn to pass", diagnostic.StatusWarn, diagnostic.StatusPass, retestImproved},
		{"pass to warn", diagnostic.StatusPass, diagnostic.StatusWarn, retestRegressed},
		{"fail to warn", diagnostic.StatusFail, diagnostic.StatusWarn, retestImproved},
		{"warn to fail", diagnostic.StatusWarn, diagnostic.StatusFail, retestRegressed},
		{"skip to pass", diagnostic.StatusSkip, diagnostic.StatusPass, retestNewlyObservable},
		{"n/a to fail", diagnostic.StatusNA, diagnostic.StatusFail, retestNewlyObservable},
		{"pass to skip", diagnostic.StatusPass, diagnostic.StatusSkip, retestNoLongerObservable},
		{"warn to n/a", diagnostic.StatusWarn, diagnostic.StatusNA, retestNoLongerObservable},
		{"skip to n/a", diagnostic.StatusSkip, diagnostic.StatusNA, retestStatusChanged},
		{"n/a to skip", diagnostic.StatusNA, diagnostic.StatusSkip, retestStatusChanged},
	}
	probes := retestTestProbes()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := retestCompleteRun(probes)
			after := retestCompleteRun(probes)
			before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: tc.before, Dur: time.Millisecond}
			after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: tc.after, Dur: time.Millisecond}
			rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
			if !ok {
				t.Fatal("two complete runs were refused")
			}
			dns := retestRowFor(t, rows, diagnostic.ProbeDNS)
			if dns.Kind != tc.want {
				t.Errorf("kind = %v, want %v", dns.Kind, tc.want)
			}
			if dns.Before != tc.before.String() || dns.After != tc.after.String() {
				t.Errorf("statuses = %s -> %s, want %s -> %s", dns.Before, dns.After, tc.before, tc.after)
			}
			if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got != retestUnchanged {
				t.Errorf("unrelated row kind = %v, want unchanged", got)
			}
		})
	}
}

// TestClassifyRetestSameStatusCauseChange: a row that keeps its status but
// moves to another cause, or another address family for the same cause, is a
// change of its own, not an unchanged row.
func TestClassifyRetestSameStatusCauseChange(t *testing.T) {
	probes := retestTestProbes()

	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
	after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "refused", Dur: time.Millisecond}
	rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeDNS).Kind; got != retestCauseChanged {
		t.Errorf("cause moved: kind = %v, want cause changed", got)
	}

	fam4 := diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
	fam4.SetFailureCause("timeout", "ipv4")
	fam6 := diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
	fam6.SetFailureCause("timeout", "ipv6")
	before, after = retestCompleteRun(probes), retestCompleteRun(probes)
	before[diagnostic.ProbeDNS], after[diagnostic.ProbeDNS] = fam4, fam6
	rows, ok = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeDNS).Kind; got != retestCauseChanged {
		t.Errorf("cause family moved: kind = %v, want cause changed", got)
	}
}

// TestClassifyRetestUnchangedIgnoresVolatileTiming: the Detail sentence and the
// duration are measurements that differ on every run of a healthy network, so
// they must not make a row read as changed.
func TestClassifyRetestUnchangedIgnoresVolatileTiming(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 41 * time.Millisecond, Detail: "handshake in 41ms"}
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 52 * time.Millisecond, Detail: "handshake in 52ms"}

	rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	for _, r := range rows {
		if r.Kind != retestUnchanged {
			t.Errorf("%s kind = %v, want unchanged", r.ID, r.Kind)
		}
	}
}

// TestClassifyRetestRefusesUnfinishedRuns: a missing row is not a pass, so a
// run that is absent or does not cover every probe has no comparison.
func TestClassifyRetestRefusesUnfinishedRuns(t *testing.T) {
	probes := retestTestProbes()
	full := retestCompleteRun(probes)
	short := maps.Clone(full)
	delete(short, diagnostic.ProbeTLS)
	other := retestTestProbes()[:2]

	cases := []struct {
		name          string
		before, after *acceptedRun
	}{
		{"no baseline", nil, acceptedOf(probes, full)},
		{"no retest", acceptedOf(probes, full), nil},
		{"baseline missing a row", acceptedOf(probes, short), acceptedOf(probes, full)},
		{"retest missing a row", acceptedOf(probes, full), acceptedOf(probes, short)},
		{"different probe graphs", acceptedOf(probes, full), acceptedOf(other, retestCompleteRun(other))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, ok := classifyRetest(tc.before, tc.after)
			if ok || rows != nil {
				t.Errorf("got ok=%v rows=%v, want a refused comparison", ok, rows)
			}
		})
	}
}

// TestClassifyRetestRefusesAnotherIPv6Zone: a retest on another zone of the
// same address is another target, so its pair is refused before any row is read.
func TestClassifyRetestRefusesAnotherIPv6Zone(t *testing.T) {
	probes := retestTestProbes()
	before := acceptedOf(probes, retestCompleteRun(probes))
	after := acceptedOf(probes, retestCompleteRun(probes))
	before.zone, after.zone = "eth0", "eth1"
	if rows, ok := classifyRetest(before, after); ok || rows != nil {
		t.Errorf("zones eth0 and eth1: got ok=%v rows=%v, want a refused comparison", ok, rows)
	}
	after.zone = "eth0"
	if _, ok := classifyRetest(before, after); !ok {
		t.Error("the same zone was refused")
	}
}

// TestClassifyRetestLeavesInputsUnchanged: the classification reads both runs
// and writes neither. The snapshots it compares are built inside it, so the
// check is that the artifacts a caller would save are the same before and after.
func TestClassifyRetestLeavesInputsUnchanged(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
	a, b := acceptedOf(probes, before), acceptedOf(probes, after)

	beforeJSON := snapshotJSON(t, probes, before)
	afterJSON := snapshotJSON(t, probes, after)

	if _, ok := classifyRetest(a, b); !ok {
		t.Fatal("two complete runs were refused")
	}

	if got := snapshotJSON(t, probes, before); got != beforeJSON {
		t.Errorf("baseline snapshot changed:\nbefore %s\nafter  %s", beforeJSON, got)
	}
	if got := snapshotJSON(t, probes, after); got != afterJSON {
		t.Errorf("retest snapshot changed:\nbefore %s\nafter  %s", afterJSON, got)
	}
	if a.snap.Checks[0].Name != "DNS" || b.snap.Checks[0].Name != "DNS" {
		t.Error("the accepted runs were modified")
	}
}

// snapshotJSON is the artifact a run would save, as text, for comparing runs.
func snapshotJSON(t *testing.T, probes []diagnostic.Probe, results map[diagnostic.ProbeID]diagnostic.ProbeResult) string {
	t.Helper()
	b, err := json.Marshal(diagnostic.BuildSnapshot(nil, probes, results))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestClassifyRetestIgnoresReusedBaselineRanOnly is the reuse contract, run
// through the real Watch path: a row the baseline pass reused has no duration,
// so the retest that measures it again shows ran no -> yes. That is not a
// change in the network, and it must not reach the classification. Without the
// filter the same comparison reports it, which is checked here too, so the
// test cannot pass by never producing the difference.
func TestClassifyRetestIgnoresReusedBaselineRanOnly(t *testing.T) {
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)

	clock.advance(5 * time.Second)
	m = startWatchPass(t, m)
	if !anyReused(m) {
		t.Fatal("stable pass reused no row, so there is no baseline to test")
	}
	baseline := maps.Clone(m.results)

	m.watchSession.Force()
	m = startWatchPass(t, m)
	retest := maps.Clone(m.results)

	var reused diagnostic.ProbeID
	for id, r := range baseline {
		if _, ok := r.ReusedFrom(); ok {
			reused = id
			break
		}
	}
	if reused == "" {
		t.Fatal("baseline has no reused row")
	}

	raw := compare.Snapshots(
		diagnostic.BuildSnapshot(nil, m.probes, baseline),
		diagnostic.BuildSnapshot(nil, m.probes, retest))
	sawSynthetic := false
	for _, c := range raw.Changes {
		if c.Path == "checks."+string(reused)+".ran" {
			sawSynthetic = true
		}
	}
	if !sawSynthetic {
		t.Fatalf("raw comparison shows no ran change for reused %s; the filter is not exercised", reused)
	}

	rows, ok := classifyRetest(acceptedOf(m.probes, baseline), acceptedOf(m.probes, retest))
	if !ok {
		t.Fatal("a complete Watch baseline and a retest were refused")
	}
	for _, r := range rows {
		if r.Kind != retestUnchanged {
			t.Errorf("%s kind = %v, want unchanged: a reused baseline row is not a difference", r.ID, r.Kind)
		}
	}
}

// TestClassifyRetestKeepsRanChangeOnMeasuredBaseline: the filter drops only the
// ran change that a reused baseline row causes. A baseline that measured its
// row and a retest that did not run it is a difference the classification
// keeps, so the filter cannot hide real evidence.
func TestClassifyRetestKeepsRanChangeOnMeasuredBaseline(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass}

	rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got == retestUnchanged {
		t.Error("a measured row that stopped running reads as unchanged")
	}
}

// TestClassifyRetestDetailKeyIsAMeaningfulChange: a responding HTTPS row keeps
// PASS for any status code, so only its key says the answer moved from 503 to
// 200. That is a change a reader needs, and it is found without parsing Detail.
func TestClassifyRetestDetailKeyIsAMeaningfulChange(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	before[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, Detail: "HTTPS 503 (responded)", DetailKey: "503"}
	after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, Detail: "HTTPS 200 (responded)", DetailKey: "200"}

	rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestDetailChanged {
		t.Errorf("HTTPS 503 to 200 kind = %v, want detail changed", got)
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got != retestUnchanged {
		t.Errorf("unrelated row kind = %v, want unchanged", got)
	}
}

// TestClassifyRetestIncidentalDetailIsNotAChange: a sentence that differs with
// no key behind it, and a duration that differs, are not facts a comparison
// reads. A status move still outranks a key change on the same row.
func TestClassifyRetestIncidentalDetailIsNotAChange(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	before[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 30 * time.Millisecond, Detail: "HTTPS 200 (responded)", DetailKey: "200"}
	after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 44 * time.Millisecond, Detail: "HTTPS 200 (responded), second request in 44ms", DetailKey: "200"}
	before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Detail: "no TLS response from 192.0.2.1: i/o timeout"}
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Detail: "no TLS response from 192.0.2.1: timed out after 5s"}

	rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	for _, id := range []diagnostic.ProbeID{diagnostic.ProbeHTTPS, diagnostic.ProbeTLS} {
		if got := retestRowFor(t, rows, id).Kind; got != retestUnchanged {
			t.Errorf("%s kind = %v, want unchanged: only the key and the status are compared", id, got)
		}
	}

	after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond, Detail: "HTTPS 503 (responded)", DetailKey: "503"}
	rows, ok = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestRegressed {
		t.Errorf("status moved and key moved: kind = %v, want regressed", got)
	}
}

// frozenSide is a finished run as an accepted run holds it: its snapshot, with
// no reused checks and no detail keys until a test says otherwise.
func frozenSide(probes []diagnostic.Probe, results map[diagnostic.ProbeID]diagnostic.ProbeResult) retestSide {
	return retestSide{
		snap:   diagnostic.BuildSnapshotWithDiagnosis(nil, probes, results, diagnostic.Diagnosis{}),
		reused: map[string]bool{},
		keys:   map[string]string{},
	}
}

// sameConfigSides is a baseline and a retest of the same target and options.
func sameConfigSides(probes []diagnostic.Probe) (before, after retestSide) {
	results := retestCompleteRun(probes)
	before, after = frozenSide(probes, results), frozenSide(probes, results)
	for _, s := range []*retestSide{&before, &after} {
		s.snap.Target = &ndoc.Target{Raw: "example.com:443", Host: "example.com", Port: 443, Protocol: "https"}
		s.snap.Options.ProbeTimeoutMs = 5000
	}
	return before, after
}

// TestCompareRetestRefusesUnreadableRuns: an empty, foreign, incomplete or
// mismatched run gets no comparison at all, and the same pair without the fault
// is accepted, so the refusals are the fault and not the fixture.
func TestCompareRetestRefusesUnreadableRuns(t *testing.T) {
	probes := retestTestProbes()
	if _, ok := compareRetest(sameConfigSides(probes)); !ok {
		t.Fatal("a valid pair of runs was refused")
	}
	cases := []struct {
		name   string
		mutate func(before, after *retestSide)
	}{
		{"empty snapshot", func(b, _ *retestSide) { b.snap = ndoc.Snapshot{} }},
		{"foreign schema", func(b, _ *retestSide) { b.snap.Schema = "netdoc.other.v9" }},
		{"no rows", func(_, a *retestSide) { a.snap.Checks = nil }},
		{"row never finished", func(b, _ *retestSide) { b.snap.Checks[1].Status = ndoc.StatusIncomplete }},
		{"checks in another order", func(_, a *retestSide) { a.snap.Checks[0], a.snap.Checks[1] = a.snap.Checks[1], a.snap.Checks[0] }},
		{"another target", func(_, a *retestSide) { a.snap.Target.Host = "other.example" }},
		{"target on one side only", func(_, a *retestSide) { a.snap.Target = nil }},
		{"another probe timeout", func(_, a *retestSide) { a.snap.Options.ProbeTimeoutMs = 9000 }},
		{"another check selection", func(_, a *retestSide) { a.snap.Options.Check = []string{"dns"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, after := sameConfigSides(probes)
			tc.mutate(&before, &after)
			rows, ok := compareRetest(before, after)
			if ok || rows != nil {
				t.Errorf("got ok=%v rows=%v, want a refused comparison", ok, rows)
			}
		})
	}
}

// TestCompareRetestZoneIdentityIsAChange: the same IPv6 address on another zone,
// or a zone that appears or disappears, is a different observation. A bare
// link-local address that moved to another interface is one too.
func TestCompareRetestZoneIdentityIsAChange(t *testing.T) {
	probes := retestTestProbes()
	cases := []struct {
		name          string
		before, after ndoc.Observed
		want          retestKind
	}{
		{"same zone", ndoc.Observed{SelectedIP: "fe80::1%eth0"}, ndoc.Observed{SelectedIP: "fe80::1%eth0"}, retestUnchanged},
		{"zone moved", ndoc.Observed{SelectedIP: "fe80::1%eth0"}, ndoc.Observed{SelectedIP: "fe80::1%eth1"}, retestEvidenceChanged},
		{"zone added", ndoc.Observed{SelectedIP: "fe80::1"}, ndoc.Observed{SelectedIP: "fe80::1%eth0"}, retestEvidenceChanged},
		{"bare address on another interface", ndoc.Observed{SelectedIP: "fe80::1", Interface: "eth0"}, ndoc.Observed{SelectedIP: "fe80::1", Interface: "eth1"}, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, after := sameConfigSides(probes)
			b, a := tc.before, tc.after
			before.snap.Checks[1].Observed = &b
			after.snap.Checks[1].Observed = &a
			rows, ok := compareRetest(before, after)
			if !ok {
				t.Fatal("a valid pair of runs was refused")
			}
			if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestCompareRetestDropsOnlyExplicitlyReusedRan: a baseline row with no duration
// is not, by that alone, a reused row. The ran change stays unless the accepted
// run recorded that the row came from an earlier pass.
func TestCompareRetestDropsOnlyExplicitlyReusedRan(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	after := retestCompleteRun(probes)
	before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass}

	b, a := frozenSide(probes, before), frozenSide(probes, after)
	rows, ok := compareRetest(b, a)
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got == retestUnchanged {
		t.Error("an unrecorded baseline that did not run reads as unchanged")
	}

	b.reused["tls"] = true
	rows, _ = compareRetest(b, a)
	if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got != retestUnchanged {
		t.Errorf("an explicitly reused baseline row reads as %v, want unchanged", got)
	}
}

// TestCompareRetestDetailKeysAreCompared: the key is compared and the sentence
// is not, so 503 to 200 is a change and a differing sentence under one key is
// not.
func TestCompareRetestDetailKeysAreCompared(t *testing.T) {
	probes := retestTestProbes()
	results := retestCompleteRun(probes)
	b, a := frozenSide(probes, results), frozenSide(probes, results)

	b.keys["https"], a.keys["https"] = "503", "200"
	rows, ok := compareRetest(b, a)
	if !ok {
		t.Fatal("two complete runs were refused")
	}
	if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestDetailChanged {
		t.Errorf("503 to 200 kind = %v, want detail changed", got)
	}

	b.keys["https"], a.keys["https"] = "200", "200"
	sentenceBefore := retestCompleteRun(probes)
	sentenceBefore[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Detail: "HTTPS 200 (responded)", DetailKey: "200"}
	sentenceAfter := retestCompleteRun(probes)
	sentenceAfter[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Detail: "HTTPS 200 (responded), second request in 44ms", DetailKey: "200"}
	b, a = frozenSide(probes, sentenceBefore), frozenSide(probes, sentenceAfter)
	b.keys["https"], a.keys["https"] = "200", "200"
	rows, _ = compareRetest(b, a)
	if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestUnchanged {
		t.Errorf("same key, different sentence: kind = %v, want unchanged", got)
	}
}

// TestCompareRetestLeavesSnapshotsUnchanged: both frozen snapshots read the same
// after a comparison as before it, including on a row that changed.
func TestCompareRetestLeavesSnapshotsUnchanged(t *testing.T) {
	probes := retestTestProbes()
	before, after := sameConfigSides(probes)
	after.snap.Checks[0].Status = ndoc.StatusFail
	after.snap.Checks[0].Cause = "timeout"
	b, a := snapJSON(t, before.snap), snapJSON(t, after.snap)

	if _, ok := compareRetest(before, after); !ok {
		t.Fatal("two complete runs were refused")
	}

	if got := snapJSON(t, before.snap); got != b {
		t.Errorf("baseline snapshot changed:\nbefore %s\nafter  %s", b, got)
	}
	if got := snapJSON(t, after.snap); got != a {
		t.Errorf("retest snapshot changed:\nbefore %s\nafter  %s", a, got)
	}
}

// snapJSON is one snapshot as text, for comparing it before and after.
func snapJSON(t *testing.T, s ndoc.Snapshot) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// observedPair is a baseline and a retest of the retest test probes, where the
// DNS row resolved to answers and the TLS row carries the observations under
// test in each run, at the status given.
func observedPair(answers []string, before, after ndoc.Observed, status string) (ndoc.Snapshot, ndoc.Snapshot) {
	probes := retestTestProbes()
	b := frozenSide(probes, retestCompleteRun(probes)).snap
	a := frozenSide(probes, retestCompleteRun(probes)).snap
	b.Checks[0].Observed = &ndoc.Observed{Addresses: answers}
	a.Checks[0].Observed = &ndoc.Observed{Addresses: answers}
	b.Checks[1].Observed, a.Checks[1].Observed = &before, &after
	b.Checks[1].Status, a.Checks[1].Status = status, status
	return b, a
}

// tlsKind is the kind the TLS row reads as for an observed pair.
func tlsKind(t *testing.T, b, a ndoc.Snapshot) retestKind {
	t.Helper()
	rows, ok := compareRetest(retestSide{snap: b, reused: map[string]bool{}, keys: map[string]string{}},
		retestSide{snap: a, reused: map[string]bool{}, keys: map[string]string{}})
	if !ok {
		t.Fatal("a valid pair of runs was refused")
	}
	return retestRowFor(t, rows, diagnostic.ProbeTLS).Kind
}

// TestVolatileAddressSelection: a row that passed in both runs may dial another
// address the resolver answered with, but a selection outside the answers, or any
// selection on a row that failed, is evidence.
func TestVolatileAddressSelection(t *testing.T) {
	answers := []string{"192.0.2.1", "192.0.2.2"}
	cases := []struct {
		name          string
		before, after ndoc.Observed
		status        string
		want          retestKind
	}{
		{"moves within the answers", ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "192.0.2.2"}, ndoc.StatusPass, retestUnchanged},
		{"moves outside the answers", ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "198.51.100.7"}, ndoc.StatusPass, retestEvidenceChanged},
		{"moves within the answers on a failing row", ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "192.0.2.2"}, ndoc.StatusFail, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, a := observedPair(answers, tc.before, tc.after, tc.status)
			if got := tlsKind(t, b, a); got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestVolatileAttemptMembership: a tried address that comes and goes among the
// answers is noise on a passing row. An attempt whose outcome changed, or one
// outside the answers, is not.
func TestVolatileAttemptMembership(t *testing.T) {
	answers := []string{"192.0.2.1", "192.0.2.2"}
	one := []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3}}
	two := []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3}, {IP: "192.0.2.2", DurationMs: 4}}
	outside := []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3}, {IP: "198.51.100.7", DurationMs: 4}}
	failed := []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3, Error: "i/o timeout", Cause: "timeout"}}
	cases := []struct {
		name          string
		before, after []ndoc.Attempt
		want          retestKind
	}{
		{"an answered address tried on one run only", one, two, retestUnchanged},
		{"an unanswered address tried on one run only", one, outside, retestEvidenceChanged},
		{"the same address failed on one run", one, failed, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, a := observedPair(answers, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: tc.before}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: tc.after}, ndoc.StatusPass)
			if got := tlsKind(t, b, a); got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// observe sets one row's status and observation on a snapshot, in place.
func observe(t *testing.T, s *ndoc.Snapshot, id, status string, o ndoc.Observed) {
	t.Helper()
	for i := range s.Checks {
		if s.Checks[i].ID == id {
			s.Checks[i].Status = status
			s.Checks[i].Observed = &o
			return
		}
	}
	t.Fatalf("no row %s in the snapshot", id)
}

// rowKindOf classifies one row of a baseline and a retest.
func rowKindOf(t *testing.T, before, after retestSide, id diagnostic.ProbeID) retestKind {
	t.Helper()
	rows, ok := compareRetest(before, after)
	if !ok {
		t.Fatal("a valid pair of runs was refused")
	}
	return retestRowFor(t, rows, id).Kind
}

// TestRegressionDisjointDNSCutoverIsEvidence: the answers moved to other addresses
// between the runs. A row that now dials one of the new addresses has changed, even
// though the old answers were also addresses of the target. Only addresses both
// runs answered with are a choice the target made.
func TestRegressionDisjointDNSCutoverIsEvidence(t *testing.T) {
	probes := retestTestProbes()
	before, after := sameConfigSides(probes)
	observe(t, &before.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: []string{"192.0.2.1", "192.0.2.2"}})
	observe(t, &after.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: []string{"198.51.100.1", "198.51.100.2"}})
	observe(t, &before.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
	observe(t, &after.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "198.51.100.1"})
	if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != retestEvidenceChanged {
		t.Errorf("cutover to other addresses: kind = %v, want evidence changed", got)
	}
}

// TestRegressionUnrelatedCheckAddressIsEvidence: a row that does not dial the
// target keeps its address change even when both runs answered with that address.
// The same change on a target row is the noise the filter is for.
func TestRegressionUnrelatedCheckAddressIsEvidence(t *testing.T) {
	probes := []diagnostic.Probe{
		{ID: diagnostic.ProbeDNS, Name: "DNS"},
		{ID: diagnostic.ProbeInternet, Name: "internet"},
		{ID: diagnostic.ProbeTLS, Name: "TLS"},
	}
	before, after := sameConfigSides(probes)
	shared := []string{"192.0.2.1", "192.0.2.2"}
	observe(t, &before.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: shared})
	observe(t, &after.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: shared})
	for _, id := range []string{"internet_tcp", "tls"} {
		observe(t, &before.snap, id, ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
		observe(t, &after.snap, id, ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.2"})
	}
	if got := rowKindOf(t, before, after, diagnostic.ProbeInternet); got != retestEvidenceChanged {
		t.Errorf("address change on an unrelated check: kind = %v, want evidence changed", got)
	}
	if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != retestUnchanged {
		t.Errorf("the same change on a target row: kind = %v, want unchanged", got)
	}
}

// TestVolatileNeedsPassingDNS: the shared answers are only a basis for noise when
// DNS passed in both runs.
func TestVolatileNeedsPassingDNS(t *testing.T) {
	cases := []struct {
		name          string
		before, after string
		want          retestKind
	}{
		{"DNS passed in both runs", ndoc.StatusPass, ndoc.StatusPass, retestUnchanged},
		{"DNS failed in the retest", ndoc.StatusPass, ndoc.StatusFail, retestEvidenceChanged},
		{"DNS failed in the baseline", ndoc.StatusFail, ndoc.StatusPass, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := retestTestProbes()
			before, after := sameConfigSides(probes)
			shared := []string{"192.0.2.1", "192.0.2.2"}
			observe(t, &before.snap, "dns", tc.before, ndoc.Observed{Addresses: shared})
			observe(t, &after.snap, "dns", tc.after, ndoc.Observed{Addresses: shared})
			observe(t, &before.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
			observe(t, &after.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.2"})
			if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRegressionAddressFamilySwitchIsEvidence: a row that moves between IPv4 and
// IPv6 has changed how it reaches the target, in either direction, and the
// attempts that moved with it are part of that change. None of it is noise.
func TestRegressionAddressFamilySwitchIsEvidence(t *testing.T) {
	probes := retestTestProbes()
	shared := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}
	v4 := []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3}}
	v6 := []ndoc.Attempt{{IP: "2001:db8::1", DurationMs: 3}}
	cases := []struct {
		name          string
		before, after ndoc.Observed
	}{
		{"IPv4 to IPv6", ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: v4}, ndoc.Observed{SelectedIP: "2001:db8::1", Attempts: v6}},
		{"IPv6 to IPv4", ndoc.Observed{SelectedIP: "2001:db8::1", Attempts: v6}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: v4}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, after := sameConfigSides(probes)
			observe(t, &before.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: shared})
			observe(t, &after.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: shared})
			observe(t, &before.snap, "tls", ndoc.StatusPass, tc.before)
			observe(t, &after.snap, "tls", ndoc.StatusPass, tc.after)
			if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != retestEvidenceChanged {
				t.Errorf("kind = %v, want evidence changed", got)
			}
			kept := 0
			for _, c := range semanticChanges(compare.Snapshots(before.snap, after.snap).Changes, before.snap, after.snap, map[string]bool{}) {
				if strings.HasPrefix(c.Path, "checks.tls.observed.attempts.") {
					kept++
				}
			}
			if kept < 2 {
				t.Errorf("the attempts that moved with the switch were suppressed: %d kept, want both sides", kept)
			}
		})
	}
}

// TestRegressionAttemptFailuresAreEvidence: an attempt that appears or goes on a
// passing row is noise only when it was clean. A failing attempt that shows up is a
// new failure, and one that goes away is a recovery. An attempt whose outcome
// changed, error, cause or aborted state, on the same address is kept too.
func TestRegressionAttemptFailuresAreEvidence(t *testing.T) {
	clean := ndoc.Attempt{IP: "192.0.2.1", DurationMs: 3}
	clean2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4}
	failed2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4, Error: "i/o timeout", Cause: "timeout"}
	aborted2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4, Aborted: true}
	cases := []struct {
		name          string
		before, after []ndoc.Attempt
		want          retestKind
	}{
		{"a clean attempt appears", []ndoc.Attempt{clean}, []ndoc.Attempt{clean, clean2}, retestUnchanged},
		{"a failing attempt appears", []ndoc.Attempt{clean}, []ndoc.Attempt{clean, failed2}, retestEvidenceChanged},
		{"an aborted attempt appears", []ndoc.Attempt{clean}, []ndoc.Attempt{clean, aborted2}, retestEvidenceChanged},
		{"a failing attempt recovers", []ndoc.Attempt{clean, failed2}, []ndoc.Attempt{clean}, retestEvidenceChanged},
		{"an address starts aborting", []ndoc.Attempt{clean, clean2}, []ndoc.Attempt{clean, aborted2}, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answers := []string{"192.0.2.1", "192.0.2.2"}
			b, a := observedPair(answers, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: tc.before},
				ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: tc.after}, ndoc.StatusPass)
			if got := tlsKind(t, b, a); got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestVolatileClockOffset: the offset comes from a Date header with one-second
// resolution, so two offsets less than a second apart are the same reading. A
// second or more apart is a change.
func TestVolatileClockOffset(t *testing.T) {
	ms := func(v int64) *int64 { return &v }
	cases := []struct {
		name          string
		before, after int64
		want          retestKind
	}{
		{"half a second apart", 400, 600, retestUnchanged},
		{"two seconds apart", 0, 2000, retestEvidenceChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, a := observedPair(nil, ndoc.Observed{ClockOffsetMs: ms(tc.before)}, ndoc.Observed{ClockOffsetMs: ms(tc.after)}, ndoc.StatusPass)
			if got := tlsKind(t, b, a); got != tc.want {
				t.Errorf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

// The two snapshots of a healthy repeat, recorded from real Watch passes and
// sanitized. They are embedded so the test reads nothing from the disk.
//
//go:embed testdata/retest/healthy-before.json
var healthyBeforeJSON []byte

//go:embed testdata/retest/healthy-after.json
var healthyAfterJSON []byte

// decodeFixture reads one embedded snapshot.
func decodeFixture(t *testing.T, data []byte) ndoc.Snapshot {
	t.Helper()
	var s ndoc.Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestHealthyRepeatOfRealSnapshotsIsUnchanged is the regression from the field:
// two passes of example.com:443 on a healthy network, a load-balanced target
// dialed a different one of its own answers between them. The raw comparison
// still reports that, so the fixture is exercising the filter, and no row may
// read as changed.
func TestHealthyRepeatOfRealSnapshotsIsUnchanged(t *testing.T) {
	before := decodeFixture(t, healthyBeforeJSON)
	after := decodeFixture(t, healthyAfterJSON)

	raw := compare.Snapshots(before, after)
	sawNoise := false
	for _, c := range raw.Changes {
		if c.Path == "checks.target_tcp.observed.selected_ip" {
			sawNoise = true
		}
	}
	if !sawNoise {
		t.Fatal("the fixture no longer shows the address selection it exists to filter")
	}

	rows, ok := compareRetest(
		retestSide{snap: before, reused: map[string]bool{}, keys: map[string]string{}},
		retestSide{snap: after, reused: map[string]bool{}, keys: map[string]string{}})
	if !ok {
		t.Fatal("two passes of the same target were refused")
	}
	for _, r := range rows {
		if r.Kind != retestUnchanged {
			t.Errorf("%s %s -> %s kind = %v, want unchanged on a healthy repeat", r.ID, r.Before, r.After, r.Kind)
		}
	}
}

// TestRetestKindLabelsAreUnique keeps the words on screen distinct, so two
// kinds can never read the same.
func TestRetestKindLabelsAreUnique(t *testing.T) {
	seen := map[string]retestKind{}
	for k := retestUnchanged; k <= retestEvidenceChanged; k++ {
		label := k.String()
		if label == "" || strings.TrimSpace(label) != label {
			t.Errorf("kind %d has label %q", k, label)
		}
		if prev, dup := seen[label]; dup {
			t.Errorf("kinds %d and %d share the label %q", prev, k, label)
		}
		seen[label] = k
	}
}
