package ui

import (
	"context"
	"net"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// acceptedEvidenceResult is a finished row with each reference field set, so a test can
// write through every one of them after the run is accepted.
func acceptedEvidenceResult() diagnostic.ProbeResult {
	return diagnostic.ProbeResult{
		ID:              diagnostic.ProbeTargetTCP,
		Status:          diagnostic.StatusFail,
		Cause:           "timeout",
		Families:        &diagnostic.FamilyConnectivity{IPv4: "reachable", IPv6: "unreachable"},
		Portal:          &diagnostic.Portal{RedirectURL: "http://portal.example/login"},
		Addrs:           []net.IP{net.ParseIP("192.0.2.10")},
		SelectedIP:      net.ParseIP("192.0.2.10"),
		Source:          net.ParseIP("198.51.100.5"),
		ResolverTargets: []string{"192.0.2.53:53"},
		Routes: []diagnostic.RouteDecision{{
			Destination: net.ParseIP("192.0.2.10"), Gateway: net.ParseIP("10.20.0.1"),
		}},
		Attempts: []diagnostic.Attempt{{
			IP: net.ParseIP("192.0.2.10"), Dur: 12 * time.Millisecond, Cause: "refused",
		}},
		Detail: "connection refused",
	}
}

// acceptedEvidenceModel is a model holding one finished run built from acceptedEvidenceResult,
// with probes that carry a body and dependencies, as a live graph does.
func acceptedEvidenceModel(t *testing.T) model {
	t.Helper()
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.probes = []diagnostic.Probe{{
		ID:   diagnostic.ProbeTargetTCP,
		Name: "Target TCP",
		Deps: []diagnostic.ProbeID{diagnostic.ProbeIface},
		Run: func(_ context.Context, _ map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
			return diagnostic.ProbeResult{}
		},
	}}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: acceptedEvidenceResult()}
	m.acceptRun()
	return m
}

// Writes made to the live run after acceptance reach nothing the accepted run
// holds, whichever slice, map or pointer of a result or probe they go through.
func TestAcceptedRunIsUnchangedByWritesToTheLiveResults(t *testing.T) {
	m := acceptedEvidenceModel(t)
	wantResults := map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: acceptedEvidenceResult()}
	wantProbes := []diagnostic.Probe{{ID: diagnostic.ProbeTargetTCP, Name: "Target TCP", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}}}

	live := m.results[diagnostic.ProbeTargetTCP]
	live.Addrs[0][0] = 9
	live.SelectedIP[0] = 9
	live.Source[0] = 9
	live.ResolverTargets[0] = "203.0.113.53:53"
	live.Routes[0].Gateway[0] = 9
	live.Attempts[0].IP[0] = 9
	live.Families.IPv4 = "unreachable"
	live.Portal.RedirectURL = "http://elsewhere.example"
	m.probes[0].Deps[0] = diagnostic.ProbeDNS
	m.probes[0].Name = "renamed"

	if got := m.accepted.results; !reflect.DeepEqual(got, wantResults) {
		t.Errorf("accepted results changed after the live run was written:\n got %+v\nwant %+v", got, wantResults)
	}
	if got := m.accepted.probes; !reflect.DeepEqual(got, wantProbes) {
		t.Errorf("accepted probes changed after the live graph was written: %+v", got)
	}
}

// An accepted run keeps no probe body or live link, since those belong to the
// graph that ReleaseProbes tears down when the next run starts.
func TestAcceptedRunKeepsNoProbeBody(t *testing.T) {
	m := acceptedEvidenceModel(t)
	for _, p := range m.accepted.probes {
		if p.Run != nil {
			t.Errorf("accepted probe %s still holds its body", p.ID)
		}
	}
}

// Reading an accepted run, as the diagnosis and the report do, does not change
// it.
func TestReadingTheAcceptedRunLeavesItUnchanged(t *testing.T) {
	m := acceptedEvidenceModel(t)
	rec := m.accepted
	want := diagnostic.CloneResults(rec.results)
	order := diagnostic.ProbeOrder(rec.probes)
	d := diagnostic.Interpret(rec.target, order, rec.results)
	_ = diagnostic.Explain(rec.target, order, rec.results)
	_, _ = diagnostic.Remediate(d, rec.results, runtime.GOOS)
	_ = diagnostic.BuildSnapshot(rec.target, rec.probes, rec.results)

	shadow := m
	shadow.results, shadow.probes, shadow.target = rec.results, rec.probes, rec.target
	shadow.analysisReady = false
	shadow.now = func() time.Time { return rec.at }
	_ = shadow.report()

	if !reflect.DeepEqual(rec.results, want) {
		t.Errorf("reading the accepted run changed it:\n got %+v\nwant %+v", rec.results, want)
	}
}

// A new run that releases the graph the accepted run came from leaves the
// accepted run exactly as it was.
func TestAcceptedRunSurvivesANewRunAndTheReleaseOfItsProbes(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	rec := m.accepted
	want := diagnostic.CloneResults(rec.results)

	after := retestOf(t, m)
	if after.accepted == rec {
		t.Fatal("the new run was not accepted, so the test proves nothing")
	}
	if !reflect.DeepEqual(rec.results, want) {
		t.Error("a new run changed the run accepted before it")
	}
	for _, p := range rec.probes {
		if p.Run != nil {
			t.Errorf("accepted probe %s still holds its body after its graph was released", p.ID)
		}
	}
}
