package ui

import (
	"bytes"
	"encoding/json"
	"maps"
	"net"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// acceptedEvidenceResult is a finished row with each reference field set, so a
// test can write through every one of them after the run is accepted.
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

// acceptedEvidenceModel is a model holding one finished run built from
// acceptedEvidenceResult, with a probe that depends on another row.
func acceptedEvidenceModel(t *testing.T) model {
	t.Helper()
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.probes = []diagnostic.Probe{{
		ID:   diagnostic.ProbeTargetTCP,
		Name: "Target TCP",
		Deps: []diagnostic.ProbeID{diagnostic.ProbeIface},
	}}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: acceptedEvidenceResult()}
	m.acceptRun()
	return m
}

// Reading an accepted run, as a replay of its snapshot does, leaves its bytes
// exactly as they were.
func TestReadingTheAcceptedRunLeavesItUnchanged(t *testing.T) {
	m := acceptedEvidenceModel(t)
	before := encodedSnapshot(t, m.accepted.snap)
	if _, err := diagnostic.ReplaySnapshot(m.accepted.snap); err != nil {
		t.Fatalf("replaying the accepted run: %v", err)
	}
	if after := encodedSnapshot(t, m.accepted.snap); !bytes.Equal(before, after) {
		t.Error("reading the accepted run changed its snapshot")
	}
}

// A new run that replaces the live graph leaves the accepted run exactly as it
// was, its snapshot and its facts alike.
func TestAcceptedRunSurvivesANewRun(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	rec := m.accepted
	before := encodedSnapshot(t, rec.snap)
	facts := maps.Clone(rec.facts)

	after := retestOf(t, m)
	if after.accepted == rec {
		t.Fatal("the new run was not accepted, so the test proves nothing")
	}
	if got := encodedSnapshot(t, rec.snap); !bytes.Equal(before, got) {
		t.Error("a new run changed the snapshot of the run accepted before it")
	}
	if !maps.EqualFunc(rec.facts, facts, func(a, b runFact) bool {
		return a.reusedFrom.Equal(b.reusedFrom) && a.detailKey == b.detailKey
	}) {
		t.Error("a new run changed the facts of the run accepted before it")
	}
}

// encodedSnapshot renders a snapshot as JSON, so two renderings can be compared
// byte for byte. It is not the artifact encoder, which refuses a snapshot that
// has not been written yet, and an accepted run has not.
func encodedSnapshot(t *testing.T, s ndoc.Snapshot) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("encoding the accepted snapshot: %v", err)
	}
	return b
}
