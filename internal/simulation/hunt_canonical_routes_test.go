package simulation

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The canonical report keeps the route tables of the test nodes only. The raw
// evidence also reads a scheduled link's node for the restore check, and those
// tables must stay out of the canonical form so that its inputs, and the cap on
// them, are the ones the hunt readers have always had.

func routeTableFor(node, family string) RouteTableEvidence {
	return RouteTableEvidence{Node: node, Family: family, Routes: []KernelRoute{
		{Destination: "default", Via: "10.20.0.1", Segment: "lan", Metric: 5},
		{Destination: "10.20.0.0/24", Segment: "lan"},
	}}
}

func testOutcomesFor(nodes ...string) []TestOutcome {
	out := make([]TestOutcome, 0, len(nodes))
	for _, node := range nodes {
		out = append(out, TestOutcome{Name: node + "-probe", Node: node})
	}
	return out
}

func TestCanonicalKeepsOnlyTheTestNodesRouteTables(t *testing.T) {
	raw := &Report{
		Tests: testOutcomesFor("client"),
		Evidence: Evidence{RouteTables: []RouteTableEvidence{
			routeTableFor("client", "ipv4"),
			routeTableFor("gateway", "ipv4"),
		}},
	}
	canonical := canonicalHuntReport(raw)
	if len(canonical.Evidence.RouteTables) != 1 || canonical.Evidence.RouteTables[0].Node != "client" {
		t.Fatalf("canonical route tables = %+v, want only the client's", canonical.Evidence.RouteTables)
	}
	if len(raw.Evidence.RouteTables) != 2 {
		t.Errorf("canonicalization changed the raw evidence: %d tables, want 2 kept for the restore check", len(raw.Evidence.RouteTables))
	}
}

// A scheduled link's table must leave the canonical form exactly as it was without
// it, so a case the hunt readers judged the same way still canonicalizes to the
// same report.
func TestCanonicalRouteTablesIgnoreScheduledLinkNodes(t *testing.T) {
	tests := testOutcomesFor("client")
	withoutLink := &Report{Tests: tests, Evidence: Evidence{RouteTables: []RouteTableEvidence{
		routeTableFor("client", "ipv4"), routeTableFor("client", "ipv6"),
	}}}
	withLink := &Report{Tests: tests, Evidence: Evidence{RouteTables: []RouteTableEvidence{
		routeTableFor("client", "ipv4"), routeTableFor("gateway", "ipv4"), routeTableFor("client", "ipv6"),
	}}}
	if !reflect.DeepEqual(canonicalHuntReport(withLink), canonicalHuntReport(withoutLink)) {
		t.Error("a scheduled link's table changed the canonical report")
	}
}

// An artifact written before the restore check has the same route_tables shape
// the canonical form reads. It must decode and project to the same tables.
func TestMainShapedRouteTableEvidenceDecodesAndProjects(t *testing.T) {
	const raw = `{"route_tables":[
		{"node":"client","family":"ipv4","routes":[{"destination":"default","via":"10.20.0.1","segment":"lan","metric":5}]},
		{"node":"client","family":"ipv6","routes":[]}]}`
	var evidence Evidence
	if err := json.Unmarshal([]byte(raw), &evidence); err != nil {
		t.Fatalf("decode main-shaped evidence: %v", err)
	}
	got := canonicalHuntEvidence(evidence, testOutcomesFor("client")).RouteTables
	want := []RouteTableEvidence{
		{Node: "client", Family: "ipv4", Routes: []KernelRoute{{Destination: "default", Via: "10.20.0.1", Segment: "lan", Metric: 5}}},
		{Node: "client", Family: "ipv6", Routes: []KernelRoute{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("projected route tables = %+v, want %+v", got, want)
	}
}

// A canonical case holds at most huntMaxCanonicalTests test nodes, two families
// each, so its route tables stay under huntMaxRouteTables without any help. The
// scheduled-link tables the raw evidence also carries would push it over the cap if
// the canonical form kept them, which is why it does not.
func TestRouteTableCapCountsTheCanonicalTestNodeTablesOnly(t *testing.T) {
	var testNodes []string
	var raw []RouteTableEvidence
	for i := 0; i < huntMaxCanonicalTests; i++ {
		node := fmt.Sprintf("node-%d", i)
		testNodes = append(testNodes, node)
		raw = append(raw, routeTableFor(node, "ipv4"), routeTableFor(node, "ipv6"))
	}
	for i := 0; len(raw) <= huntMaxRouteTables; i++ {
		node := fmt.Sprintf("linked-%d", i)
		raw = append(raw, routeTableFor(node, "ipv4"), routeTableFor(node, "ipv6"))
	}
	report := &Report{Tests: testOutcomesFor(testNodes...), Evidence: Evidence{RouteTables: raw}}

	canonical := canonicalHuntReport(report)
	if n := len(canonical.Evidence.RouteTables); n != 2*huntMaxCanonicalTests {
		t.Fatalf("canonical route tables = %d, want the %d test-node tables", n, 2*huntMaxCanonicalTests)
	}
	if err := checkHuntCaseCardinality(&HuntCaseResult{Report: canonical}); err != nil {
		t.Errorf("the canonical case is over the route-table cap: %v", err)
	}
	if err := checkHuntCaseCardinality(&HuntCaseResult{Report: &Report{Evidence: Evidence{RouteTables: raw}}}); err == nil ||
		!strings.Contains(err.Error(), "route tables") {
		t.Errorf("raw evidence with %d tables was accepted; the cap is not what it was", len(raw))
	}
}
