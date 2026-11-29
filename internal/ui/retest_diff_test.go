package ui

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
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
	return &acceptedRun{at: time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC), probes: probes, results: results}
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
	if a.probes[0].Name != "DNS" || b.results[diagnostic.ProbeDNS].Status != diagnostic.StatusFail {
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
