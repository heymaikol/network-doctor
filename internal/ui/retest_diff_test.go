package ui

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

//go:embed testdata/retest/healthy-before.json
var healthyBeforeJSON []byte

//go:embed testdata/retest/healthy-after.json
var healthyAfterJSON []byte

func retestTestProbes() []diagnostic.Probe {
	return []diagnostic.Probe{
		{ID: diagnostic.ProbeDNS, Name: "DNS"},
		{ID: diagnostic.ProbeTLS, Name: "TLS"},
		{ID: diagnostic.ProbeHTTPS, Name: "HTTPS"},
	}
}

func retestCompleteRun(probes []diagnostic.Probe) map[diagnostic.ProbeID]diagnostic.ProbeResult {
	run := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(probes))
	for _, p := range probes {
		run[p.ID] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond}
	}
	return run
}

func acceptedOf(probes []diagnostic.Probe, results map[diagnostic.ProbeID]diagnostic.ProbeResult) *acceptedRun {
	return &acceptedRun{
		at:    time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC),
		snap:  diagnostic.BuildSnapshotWithDiagnosis(nil, probes, results, diagnostic.Diagnosis{}),
		facts: runFacts(results),
	}
}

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

func frozenSide(probes []diagnostic.Probe, results map[diagnostic.ProbeID]diagnostic.ProbeResult) retestSide {
	return retestSide{
		snap:   diagnostic.BuildSnapshotWithDiagnosis(nil, probes, results, diagnostic.Diagnosis{}),
		reused: map[string]bool{},
		keys:   map[string]string{},
	}
}

func sameConfigSides(probes []diagnostic.Probe) (before, after retestSide) {
	results := retestCompleteRun(probes)
	before, after = frozenSide(probes, results), frozenSide(probes, results)
	for _, s := range []*retestSide{&before, &after} {
		s.snap.Target = &ndoc.Target{Raw: "example.com:443", Host: "example.com", Port: 443, Protocol: "https"}
		s.snap.Options.ProbeTimeoutMs = 5000
	}
	return before, after
}

func observeCheck(t *testing.T, s *ndoc.Snapshot, id, status string, o ndoc.Observed) {
	t.Helper()
	for i := range s.Checks {
		if s.Checks[i].ID == id {
			s.Checks[i].Status = status
			s.Checks[i].Observed = &o
			return
		}
	}
	t.Fatalf("no row %s in snapshot", id)
}

func rowKindOf(t *testing.T, before, after retestSide, id diagnostic.ProbeID) retestKind {
	t.Helper()
	rows, ok := compareRetest(before, after)
	if !ok {
		t.Fatal("valid pair of runs was refused")
	}
	return retestRowFor(t, rows, id).Kind
}

func TestClassifyRetestTransitionsCauseAndDetailKey(t *testing.T) {
	probes := retestTestProbes()

	t.Run("status transitions", func(t *testing.T) {
		for _, tc := range []struct {
			before, after diagnostic.Status
			want          retestKind
		}{
			{diagnostic.StatusFail, diagnostic.StatusPass, retestImproved},
			{diagnostic.StatusPass, diagnostic.StatusFail, retestRegressed},
			{diagnostic.StatusWarn, diagnostic.StatusPass, retestImproved},
			{diagnostic.StatusPass, diagnostic.StatusWarn, retestRegressed},
			{diagnostic.StatusFail, diagnostic.StatusWarn, retestImproved},
			{diagnostic.StatusWarn, diagnostic.StatusFail, retestRegressed},
			{diagnostic.StatusSkip, diagnostic.StatusPass, retestNewlyObservable},
			{diagnostic.StatusNA, diagnostic.StatusFail, retestNewlyObservable},
			{diagnostic.StatusPass, diagnostic.StatusSkip, retestNoLongerObservable},
			{diagnostic.StatusWarn, diagnostic.StatusNA, retestNoLongerObservable},
			{diagnostic.StatusSkip, diagnostic.StatusNA, retestStatusChanged},
			{diagnostic.StatusNA, diagnostic.StatusSkip, retestStatusChanged},
		} {
			before, after := retestCompleteRun(probes), retestCompleteRun(probes)
			before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: tc.before, Dur: time.Millisecond}
			after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: tc.after, Dur: time.Millisecond}
			rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
			if !ok {
				t.Fatalf("%v->%v refused", tc.before, tc.after)
			}
			dns := retestRowFor(t, rows, diagnostic.ProbeDNS)
			if dns.Kind != tc.want || dns.Before != tc.before.String() || dns.After != tc.after.String() {
				t.Errorf("%v->%v = %+v, want %v", tc.before, tc.after, dns, tc.want)
			}
			if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got != retestUnchanged {
				t.Errorf("%v->%v altered unrelated row to %v", tc.before, tc.after, got)
			}
		}
	})

	t.Run("same-status cause, cause-family, detail key, and volatile detail", func(t *testing.T) {
		before, after := retestCompleteRun(probes), retestCompleteRun(probes)
		before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
		after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "refused", Dur: time.Millisecond}
		rows, ok := classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
		if !ok || retestRowFor(t, rows, diagnostic.ProbeDNS).Kind != retestCauseChanged {
			t.Errorf("cause change = %+v", rows)
		}

		fam4 := diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
		fam4.SetFailureCause("timeout", "ipv4")
		fam6 := diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: time.Millisecond}
		fam6.SetFailureCause("timeout", "ipv6")
		before, after = retestCompleteRun(probes), retestCompleteRun(probes)
		before[diagnostic.ProbeDNS], after[diagnostic.ProbeDNS] = fam4, fam6
		rows, ok = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
		if !ok || retestRowFor(t, rows, diagnostic.ProbeDNS).Kind != retestCauseChanged {
			t.Errorf("cause family change = %+v", rows)
		}

		// DetailKey change reports detail changed; same DetailKey with different wording/duration stays unchanged; status move outranks key.
		before, after = retestCompleteRun(probes), retestCompleteRun(probes)
		before[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 30 * time.Millisecond, Detail: "HTTPS 503", DetailKey: "503"}
		after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 44 * time.Millisecond, Detail: "HTTPS 200", DetailKey: "200"}
		before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: 41 * time.Millisecond, Detail: "i/o timeout"}
		after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: 52 * time.Millisecond, Detail: "timed out after 5s"}
		rows, ok = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
		if !ok || retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind != retestDetailChanged || retestRowFor(t, rows, diagnostic.ProbeTLS).Kind != retestUnchanged {
			t.Errorf("detail key / volatile text = %+v", rows)
		}

		after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: 44 * time.Millisecond, Detail: "HTTPS 503 retry", DetailKey: "503"}
		rows, _ = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
		if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestUnchanged {
			t.Errorf("same DetailKey with different text = %v, want unchanged", got)
		}

		after[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond, DetailKey: "200"}
		rows, _ = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
		if got := retestRowFor(t, rows, diagnostic.ProbeHTTPS).Kind; got != retestRegressed {
			t.Errorf("status+key move = %v, want regressed", got)
		}
	})

	t.Run("kind labels are distinct and trimmed", func(t *testing.T) {
		seen := map[string]retestKind{}
		for k := retestUnchanged; k <= retestEvidenceChanged; k++ {
			label := k.String()
			if label == "" || strings.TrimSpace(label) != label {
				t.Errorf("kind %d label = %q", k, label)
			}
			if prev, dup := seen[label]; dup {
				t.Errorf("kinds %d and %d share label %q", prev, k, label)
			}
			seen[label] = k
		}
	})
}

func TestCompareRetestRefusalsAndIPv6Zone(t *testing.T) {
	probes := retestTestProbes()
	full := retestCompleteRun(probes)
	short := maps.Clone(full)
	delete(short, diagnostic.ProbeTLS)
	other := retestTestProbes()[:2]

	// classifyRetest refusals (nil, missing row, different graph, different IPv6 zone).
	zoneA, zoneB := acceptedOf(probes, full), acceptedOf(probes, full)
	zoneA.zone, zoneB.zone = "eth0", "eth1"
	for _, tc := range []struct {
		name          string
		before, after *acceptedRun
	}{
		{"nil baseline", nil, acceptedOf(probes, full)},
		{"nil retest", acceptedOf(probes, full), nil},
		{"baseline missing row", acceptedOf(probes, short), acceptedOf(probes, full)},
		{"retest missing row", acceptedOf(probes, full), acceptedOf(probes, short)},
		{"different graphs", acceptedOf(probes, full), acceptedOf(other, retestCompleteRun(other))},
		{"different IPv6 zones", zoneA, zoneB},
	} {
		if rows, ok := classifyRetest(tc.before, tc.after); ok || rows != nil {
			t.Errorf("%s: got ok=%v rows=%v, want refused", tc.name, ok, rows)
		}
	}
	zoneB.zone = "eth0"
	if _, ok := classifyRetest(zoneA, zoneB); !ok {
		t.Error("same IPv6 zone was refused")
	}

	// compareRetest structural/config refusals with positive control.
	if _, ok := compareRetest(sameConfigSides(probes)); !ok {
		t.Fatal("valid pair refused")
	}
	for _, tc := range []struct {
		name   string
		mutate func(before, after *retestSide)
	}{
		{"empty snapshot", func(b, _ *retestSide) { b.snap = ndoc.Snapshot{} }},
		{"foreign schema", func(b, _ *retestSide) { b.snap.Schema = "netdoc.other.v9" }},
		{"no rows", func(_, a *retestSide) { a.snap.Checks = nil }},
		{"incomplete check", func(b, _ *retestSide) { b.snap.Checks[1].Status = ndoc.StatusIncomplete }},
		{"reordered checks", func(_, a *retestSide) { a.snap.Checks[0], a.snap.Checks[1] = a.snap.Checks[1], a.snap.Checks[0] }},
		{"different target", func(_, a *retestSide) { a.snap.Target.Host = "other.example" }},
		{"one-sided target", func(_, a *retestSide) { a.snap.Target = nil }},
		{"different timeout", func(_, a *retestSide) { a.snap.Options.ProbeTimeoutMs = 9000 }},
		{"different check filter", func(_, a *retestSide) { a.snap.Options.Check = []string{"dns"} }},
	} {
		before, after := sameConfigSides(probes)
		tc.mutate(&before, &after)
		if rows, ok := compareRetest(before, after); ok || rows != nil {
			t.Errorf("%s: got ok=%v rows=%v, want refused", tc.name, ok, rows)
		}
	}

	// Observed IPv6 zone / interface changes are evidence changes.
	for _, tc := range []struct {
		name          string
		before, after ndoc.Observed
		want          retestKind
	}{
		{"same zone", ndoc.Observed{SelectedIP: "fe80::1%eth0"}, ndoc.Observed{SelectedIP: "fe80::1%eth0"}, retestUnchanged},
		{"zone moved", ndoc.Observed{SelectedIP: "fe80::1%eth0"}, ndoc.Observed{SelectedIP: "fe80::1%eth1"}, retestEvidenceChanged},
		{"zone added", ndoc.Observed{SelectedIP: "fe80::1"}, ndoc.Observed{SelectedIP: "fe80::1%eth0"}, retestEvidenceChanged},
		{"interface moved", ndoc.Observed{SelectedIP: "fe80::1", Interface: "eth0"}, ndoc.Observed{SelectedIP: "fe80::1", Interface: "eth1"}, retestEvidenceChanged},
	} {
		before, after := sameConfigSides(probes)
		observeCheck(t, &before.snap, "tls", ndoc.StatusPass, tc.before)
		observeCheck(t, &after.snap, "tls", ndoc.StatusPass, tc.after)
		if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != tc.want {
			t.Errorf("%s: kind = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCompareRetestReuseProvenance(t *testing.T) {
	// Real Watch reused baseline creates raw .ran diff that classifyRetest suppresses.
	clock := newFakeWatchClock()
	link := &tuiLink{}
	m := tuiWatchSetup(t, clock, link)
	clock.advance(5 * time.Second)
	m = startWatchPass(t, m)
	if !anyReused(m) {
		t.Fatal("stable pass reused no row")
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
	raw := compare.Snapshots(diagnostic.BuildSnapshot(nil, m.probes, baseline), diagnostic.BuildSnapshot(nil, m.probes, retest))
	sawRan := false
	for _, c := range raw.Changes {
		if c.Path == "checks."+string(reused)+".ran" {
			sawRan = true
		}
	}
	if !sawRan {
		t.Fatalf("raw comparison lacked .ran diff for reused %s", reused)
	}
	rows, ok := classifyRetest(acceptedOf(m.probes, baseline), acceptedOf(m.probes, retest))
	if !ok {
		t.Fatal("reused baseline + fresh retest refused")
	}
	for _, r := range rows {
		if r.Kind != retestUnchanged {
			t.Errorf("%s kind = %v, want unchanged", r.ID, r.Kind)
		}
	}

	// Unrecorded baseline/retest ran=false stays a real change unless explicitly marked reused.
	probes := retestTestProbes()
	before, after := retestCompleteRun(probes), retestCompleteRun(probes)
	before[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass}
	b, a := frozenSide(probes, before), frozenSide(probes, after)
	if got := rowKindOf(t, b, a, diagnostic.ProbeTLS); got == retestUnchanged {
		t.Error("unrecorded baseline ran=false treated as unchanged")
	}
	b.reused["tls"] = true
	if got := rowKindOf(t, b, a, diagnostic.ProbeTLS); got != retestUnchanged {
		t.Errorf("explicitly reused baseline row = %v, want unchanged", got)
	}

	before, after = retestCompleteRun(probes), retestCompleteRun(probes)
	after[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass}
	rows, _ = classifyRetest(acceptedOf(probes, before), acceptedOf(probes, after))
	if got := retestRowFor(t, rows, diagnostic.ProbeTLS).Kind; got == retestUnchanged {
		t.Error("measured row that stopped running treated as unchanged")
	}
}

func TestCompareRetestVolatileEvidenceFiltering(t *testing.T) {
	probes := retestTestProbes()
	answers := []string{"192.0.2.1", "192.0.2.2"}
	ms := func(v int64) *int64 { return &v }
	clean1 := ndoc.Attempt{IP: "192.0.2.1", DurationMs: 3}
	clean2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4}
	outside := ndoc.Attempt{IP: "198.51.100.7", DurationMs: 4}
	failed2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4, Error: "i/o timeout", Cause: "timeout"}
	aborted2 := ndoc.Attempt{IP: "192.0.2.2", DurationMs: 4, Aborted: true}

	t.Run("selected IP, attempts, and clock offset rules", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			status        string
			before, after ndoc.Observed
			want          retestKind
		}{
			{"selected IP within answers on PASS", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "192.0.2.2"}, retestUnchanged},
			{"selected IP outside answers on PASS", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "198.51.100.7"}, retestEvidenceChanged},
			{"selected IP within answers on FAIL", ndoc.StatusFail, ndoc.Observed{SelectedIP: "192.0.2.1"}, ndoc.Observed{SelectedIP: "192.0.2.2"}, retestEvidenceChanged},
			{"clean answered attempt appears", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, clean2}}, retestUnchanged},
			{"unanswered attempt appears", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, outside}}, retestEvidenceChanged},
			{"failing attempt appears", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, failed2}}, retestEvidenceChanged},
			{"aborted attempt appears", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, aborted2}}, retestEvidenceChanged},
			{"failing attempt recovers", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, failed2}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1}}, retestEvidenceChanged},
			{"attempt starts aborting", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, clean2}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, aborted2}}, retestEvidenceChanged},
			{"same-address attempt starts timing out", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, clean2}}, ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{clean1, failed2}}, retestEvidenceChanged},
			{"clock offset under 1s", ndoc.StatusPass, ndoc.Observed{ClockOffsetMs: ms(400)}, ndoc.Observed{ClockOffsetMs: ms(600)}, retestUnchanged},
			{"clock offset 2s apart", ndoc.StatusPass, ndoc.Observed{ClockOffsetMs: ms(0)}, ndoc.Observed{ClockOffsetMs: ms(2000)}, retestEvidenceChanged},
		} {
			before, after := sameConfigSides(probes)
			observeCheck(t, &before.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: answers})
			observeCheck(t, &after.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: answers})
			observeCheck(t, &before.snap, "tls", tc.status, tc.before)
			observeCheck(t, &after.snap, "tls", tc.status, tc.after)
			if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != tc.want {
				t.Errorf("%s: kind = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("disjoint DNS cutover, failing DNS, unrelated check, and IPv4/IPv6 switch stay evidence", func(t *testing.T) {
		// Disjoint DNS cutover.
		before, after := sameConfigSides(probes)
		observeCheck(t, &before.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: []string{"192.0.2.1", "192.0.2.2"}})
		observeCheck(t, &after.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: []string{"198.51.100.1", "198.51.100.2"}})
		observeCheck(t, &before.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
		observeCheck(t, &after.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "198.51.100.1"})
		if got := rowKindOf(t, before, after, diagnostic.ProbeTLS); got != retestEvidenceChanged {
			t.Errorf("disjoint cutover = %v, want evidence changed", got)
		}

		// Failing DNS in either run prevents suppression.
		for _, pair := range [][2]string{{ndoc.StatusPass, ndoc.StatusFail}, {ndoc.StatusFail, ndoc.StatusPass}} {
			b, a := sameConfigSides(probes)
			observeCheck(t, &b.snap, "dns", pair[0], ndoc.Observed{Addresses: answers})
			observeCheck(t, &a.snap, "dns", pair[1], ndoc.Observed{Addresses: answers})
			observeCheck(t, &b.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
			observeCheck(t, &a.snap, "tls", ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.2"})
			if got := rowKindOf(t, b, a, diagnostic.ProbeTLS); got != retestEvidenceChanged {
				t.Errorf("DNS %v->%v: kind = %v, want evidence changed", pair[0], pair[1], got)
			}
		}

		// Unrelated check (internet_tcp) is never suppressed while target row (tls) is.
		withInet := []diagnostic.Probe{
			{ID: diagnostic.ProbeDNS, Name: "DNS"},
			{ID: diagnostic.ProbeInternet, Name: "internet"},
			{ID: diagnostic.ProbeTLS, Name: "TLS"},
		}
		b, a := sameConfigSides(withInet)
		observeCheck(t, &b.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: answers})
		observeCheck(t, &a.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: answers})
		for _, id := range []string{"internet_tcp", "tls"} {
			observeCheck(t, &b.snap, id, ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.1"})
			observeCheck(t, &a.snap, id, ndoc.StatusPass, ndoc.Observed{SelectedIP: "192.0.2.2"})
		}
		if rowKindOf(t, b, a, diagnostic.ProbeInternet) != retestEvidenceChanged || rowKindOf(t, b, a, diagnostic.ProbeTLS) != retestUnchanged {
			t.Error("unrelated check suppression mismatch")
		}

		// IPv4 <-> IPv6 switch keeps both row change and attempt diffs.
		dual := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}
		v4 := ndoc.Observed{SelectedIP: "192.0.2.1", Attempts: []ndoc.Attempt{{IP: "192.0.2.1", DurationMs: 3}}}
		v6 := ndoc.Observed{SelectedIP: "2001:db8::1", Attempts: []ndoc.Attempt{{IP: "2001:db8::1", DurationMs: 3}}}
		for _, pair := range [][2]ndoc.Observed{{v4, v6}, {v6, v4}} {
			b, a := sameConfigSides(probes)
			observeCheck(t, &b.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: dual})
			observeCheck(t, &a.snap, "dns", ndoc.StatusPass, ndoc.Observed{Addresses: dual})
			observeCheck(t, &b.snap, "tls", ndoc.StatusPass, pair[0])
			observeCheck(t, &a.snap, "tls", ndoc.StatusPass, pair[1])
			if got := rowKindOf(t, b, a, diagnostic.ProbeTLS); got != retestEvidenceChanged {
				t.Errorf("family switch = %v, want evidence changed", got)
			}
			kept := 0
			for _, c := range semanticChanges(compare.Snapshots(b.snap, a.snap).Changes, b.snap, a.snap, map[string]bool{}) {
				if strings.HasPrefix(c.Path, "checks.tls.observed.attempts.") {
					kept++
				}
			}
			if kept < 2 {
				t.Errorf("family switch suppressed attempt diffs: kept %d, want >= 2", kept)
			}
		}
	})

	t.Run("which fixed address won the internet check", func(t *testing.T) {
		inet := []diagnostic.Probe{{ID: diagnostic.ProbeInternet, Name: "Internet (TCP egress)"}}
		at := func(ip string) ndoc.Attempt { return ndoc.Attempt{IP: ip, DurationMs: 17} }
		cut := func(ip string) ndoc.Attempt {
			return ndoc.Attempt{IP: ip, DurationMs: 259, Aborted: true, Cause: "canceled", Error: "dial tcp " + ip + ": operation was canceled"}
		}
		bad := func(ip, cause string) ndoc.Attempt {
			return ndoc.Attempt{IP: ip, DurationMs: 1, Cause: cause, Error: "connect: " + cause}
		}
		// A Windows laptop without IPv6 recorded this shape: IPv6 fails in both runs.
		row := func(selected string, attempts ...ndoc.Attempt) ndoc.Observed {
			return ndoc.Observed{SelectedIP: selected, Attempts: append(attempts, bad("2606:4700:4700::1111", "unreachable"), bad("2001:4860:4860::8888", "unreachable"))}
		}
		first, second := row("1.1.1.1", at("1.1.1.1")), row("8.8.8.8", cut("1.1.1.1"), at("8.8.8.8"))
		v6 := ndoc.Observed{SelectedIP: "2001:4860:4860::8888", Attempts: []ndoc.Attempt{at("2001:4860:4860::8888")}}
		for _, tc := range []struct {
			name          string
			status        string
			before, after ndoc.Observed
			want          retestKind
		}{
			{"the other address won", ndoc.StatusPass, first, second, retestUnchanged},
			{"the late address was cut off, not the first", ndoc.StatusPass, first, row("1.1.1.1", at("1.1.1.1"), cut("8.8.8.8")), retestUnchanged},
			{"the first address was refused", ndoc.StatusPass, first, row("8.8.8.8", bad("1.1.1.1", "connection_refused"), at("8.8.8.8")), retestEvidenceChanged},
			{"the first address timed out", ndoc.StatusPass, first, row("8.8.8.8", bad("1.1.1.1", "timeout"), at("8.8.8.8")), retestEvidenceChanged},
			{"an unnamed abort", ndoc.StatusPass, first, row("8.8.8.8", ndoc.Attempt{IP: "1.1.1.1", Aborted: true}, at("8.8.8.8")), retestEvidenceChanged},
			{"an IPv6 failure changed", ndoc.StatusPass, first, ndoc.Observed{SelectedIP: "1.1.1.1", Attempts: []ndoc.Attempt{at("1.1.1.1"), bad("2606:4700:4700::1111", "timeout"), bad("2001:4860:4860::8888", "unreachable")}}, retestEvidenceChanged},
			{"IPv4 became IPv6", ndoc.StatusPass, ndoc.Observed{SelectedIP: "1.1.1.1", Attempts: []ndoc.Attempt{at("1.1.1.1")}}, v6, retestEvidenceChanged},
			{"an address that is not one of ours", ndoc.StatusPass, ndoc.Observed{SelectedIP: "1.1.1.1"}, ndoc.Observed{SelectedIP: "192.0.2.1"}, retestEvidenceChanged},
			{"a failing row", ndoc.StatusFail, first, second, retestEvidenceChanged},
		} {
			before, after := sameConfigSides(inet)
			observeCheck(t, &before.snap, "internet_tcp", tc.status, tc.before)
			observeCheck(t, &after.snap, "internet_tcp", tc.status, tc.after)
			if got, back := rowKindOf(t, before, after, diagnostic.ProbeInternet), rowKindOf(t, after, before, diagnostic.ProbeInternet); got != tc.want || back != tc.want {
				t.Errorf("%s: kind = %v, and %v the other way round, want %v", tc.name, got, back, tc.want)
			}
		}
	})

	t.Run("embedded real healthy repeat filters load-balanced IP selection", func(t *testing.T) {
		var before, after ndoc.Snapshot
		if err := json.Unmarshal(healthyBeforeJSON, &before); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(healthyAfterJSON, &after); err != nil {
			t.Fatal(err)
		}
		sawNoise := false
		for _, c := range compare.Snapshots(before, after).Changes {
			if c.Path == "checks.target_tcp.observed.selected_ip" {
				sawNoise = true
			}
		}
		if !sawNoise {
			t.Fatal("fixture no longer exhibits selected_ip change")
		}
		rows, ok := compareRetest(
			retestSide{snap: before, reused: map[string]bool{}, keys: map[string]string{}},
			retestSide{snap: after, reused: map[string]bool{}, keys: map[string]string{}},
		)
		if !ok {
			t.Fatal("healthy real snapshot pair refused")
		}
		for _, r := range rows {
			if r.Kind != retestUnchanged {
				t.Errorf("%s = %v, want unchanged", r.ID, r.Kind)
			}
		}
	})
}

func TestAcceptedRunFreezesMetadataAndIsImmutable(t *testing.T) {
	marshal := func(t *testing.T, s ndoc.Snapshot) []byte {
		t.Helper()
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Accepted run captures diagnosis, options, detailKey, and resists live mutations and replay.
	m := newModel(mustTarget(t, "[fe80::1%eth0]:22"), false)
	m.probes = []diagnostic.Probe{
		{ID: diagnostic.ProbeTargetTCP, Name: "Target TCP", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}},
		{ID: diagnostic.ProbeHTTPS, Name: "HTTPS"},
	}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeTargetTCP: {
			ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusFail, Cause: "timeout",
			Families:        &diagnostic.FamilyConnectivity{IPv4: "reachable", IPv6: "unreachable"},
			Portal:          &diagnostic.Portal{RedirectURL: "http://portal.example/login"},
			Addrs:           []net.IP{net.ParseIP("192.0.2.10")},
			SelectedIP:      net.ParseIP("192.0.2.10"),
			Source:          net.ParseIP("198.51.100.5"),
			ResolverTargets: []string{"192.0.2.53:53"},
			Routes:          []diagnostic.RouteDecision{{Destination: net.ParseIP("192.0.2.10"), Gateway: net.ParseIP("10.20.0.1")}},
			Attempts:        []diagnostic.Attempt{{IP: net.ParseIP("192.0.2.10"), Dur: 12 * time.Millisecond, Cause: "refused"}},
			Detail:          "connection refused",
		},
		diagnostic.ProbeHTTPS: {ID: diagnostic.ProbeHTTPS, Status: diagnostic.StatusPass, DetailKey: "200"},
	}
	m.acceptRun()

	rec := m.accepted
	if rec == nil || rec.zone != "eth0" || rec.facts[diagnostic.ProbeHTTPS].detailKey != "200" {
		t.Fatalf("accepted metadata wrong: %+v", rec)
	}
	if rec.snap.Options.ProbeTimeoutMs != diagnostic.ProbeTimeoutMs(m.probeTimeout) || rec.snap.Options.PublicDNS != m.publicDNS || rec.snap.Options.PublicDNS == "" || !rec.snap.Options.PublicDNSAuto {
		t.Errorf("accepted options = %+v", rec.snap.Options)
	}
	i := slices.IndexFunc(rec.snap.Checks, func(c ndoc.Check) bool { return c.ID == string(diagnostic.ProbeTargetTCP) })
	if i < 0 || rec.snap.Checks[i].Status != ndoc.StatusFail ||
		!slices.Equal(rec.snap.Checks[i].Deps, []string{string(diagnostic.ProbeIface)}) {
		t.Fatalf("accepted snapshot lost failed TCP or its dependency: %+v", rec.snap.Checks)
	}
	wantDiag := m.diagnosis()
	if wantDiag.Summary == "" || len(wantDiag.Findings) == 0 {
		t.Fatal("the fixture must produce a meaningful live diagnosis")
	}
	if rec.snap.Diagnosis.Verdict != wantDiag.Verdict || rec.snap.Diagnosis.Blamed != string(wantDiag.Blamed) ||
		rec.snap.Diagnosis.Summary != wantDiag.Summary || len(rec.snap.Diagnosis.Findings) != len(wantDiag.Findings) {
		t.Errorf("accepted diagnosis %+v != live %+v", rec.snap.Diagnosis, wantDiag)
	}

	beforeBytes := marshal(t, rec.snap)
	beforeFacts := maps.Clone(rec.facts)

	// Change live evidence and accept a distinct replacement before comparing both runs.
	live := m.results[diagnostic.ProbeTargetTCP]
	live.Addrs[0][0] = 9
	live.Attempts[0].IP[0] = 9
	live.Routes[0].Gateway[0] = 9
	live.Families.IPv4 = "unreachable"
	live.Portal.RedirectURL = "http://elsewhere.example"
	m.results[diagnostic.ProbeTargetTCP] = diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusPass}

	if _, err := diagnostic.ReplaySnapshot(rec.snap); err != nil {
		t.Fatalf("ReplaySnapshot failed: %v", err)
	}
	m.acceptRun()
	replacement := m.accepted
	if replacement == nil || replacement == rec || checkStatus(replacement, diagnostic.ProbeTargetTCP) != ndoc.StatusPass {
		t.Fatal("no distinct passing replacement accepted")
	}
	afterBytes, afterFacts := marshal(t, replacement.snap), maps.Clone(replacement.facts)
	rows, ok := classifyRetest(rec, replacement)
	if !ok || !slices.ContainsFunc(rows, func(r retestRow) bool {
		return r.ID == diagnostic.ProbeTargetTCP && r.Before == ndoc.StatusFail && r.After == ndoc.StatusPass && r.Kind == retestImproved
	}) {
		t.Fatalf("comparison lost TCP recovery: %v", rows)
	}
	if !bytes.Equal(marshal(t, rec.snap), beforeBytes) || !reflect.DeepEqual(rec.facts, beforeFacts) ||
		!bytes.Equal(marshal(t, replacement.snap), afterBytes) || !reflect.DeepEqual(replacement.facts, afterFacts) {
		t.Error("live mutations, replacement, or reads changed a frozen run")
	}

	// Cross-zone retest is rejected by acceptRun.
	otherZone := *rec
	otherZone.zone = "eth1"
	m.retesting = &retestIntent{gen: m.generation, base: &otherZone}
	m.acceptRun()
	if m.retestResult != nil {
		t.Error("retest across IPv6 zone change produced a comparison")
	}

	// Watch pass preserves reuse provenance in acceptedRun.facts.
	clock := newFakeWatchClock()
	w := tuiWatchSetup(t, clock, &tuiLink{})
	clock.advance(5 * time.Second)
	w = startWatchPass(t, w)
	reused := 0
	for id, r := range w.results {
		if at, ok := r.ReusedFrom(); ok {
			reused++
			if !w.accepted.facts[id].reusedFrom.Equal(at) {
				t.Errorf("%s reuse time = %v, want %v", id, w.accepted.facts[id].reusedFrom, at)
			}
		}
	}
	if reused == 0 {
		t.Fatal("second Watch pass reused no rows")
	}
}
