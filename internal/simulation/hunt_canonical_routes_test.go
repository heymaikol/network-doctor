package simulation

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The canonical report keeps the route tables of the test nodes only. The raw
// evidence also reads a scheduled link's node for the restore check, and those
// tables must stay out of the canonical form so that its inputs are the ones the
// hunt readers have always had.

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
// each, so its route tables are at most 2*huntMaxCanonicalTests, under
// huntMaxRouteTables. The cap is not the reason the filter exists: scheduled-link
// tables would fit under it for any topology the cap admits. The filter keeps the
// canonical inputs the hunt readers had before scheduled-link nodes were read, and
// this test pins the count of that scope.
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
	// Raw evidence over the cap is not an input any admitted topology produces. This
	// checks the cap's arithmetic only, so that a raw count past it is refused.
	if err := checkHuntCaseCardinality(&HuntCaseResult{Report: &Report{Evidence: Evidence{RouteTables: raw}}}); err == nil ||
		!strings.Contains(err.Error(), "route tables") {
		t.Errorf("raw evidence with %d tables was accepted; the cap is not what it was", len(raw))
	}
}

// Challenge scoring reads a run's raw report, while Hunt shards and the merge check
// work on its canonical projection, and the canonical form drops scheduled-link route
// tables. A route observer must give the same verdict on a run's raw report as on
// that run's canonical report, or the same run would score differently in challenge
// and in hunt. Each case is a fixture built to fire one observer. Its raw verdict is
// checked against the value the fixture was built for, so a case that cannot fire is
// a failure, not an agreement. The equivalence claim covers these inputs only.
func TestRouteObserversReachTheSameVerdictRawAndCanonical(t *testing.T) {
	yes, no := true, false
	clientTable := func(r *Report) *RouteTableEvidence { return &r.Evidence.RouteTables[0] }
	base := func() *Report {
		return &Report{Tests: testOutcomesFor("client"), Evidence: Evidence{RouteTables: []RouteTableEvidence{
			{Node: "client", Family: "ipv4", Routes: []KernelRoute{{Destination: "10.20.0.0/24", Segment: "lan"}}},
			{Node: "gateway", Family: "ipv4", Routes: []KernelRoute{{Destination: "default", Via: "10.77.2.20", Segment: "upstream"}}},
		}}}
	}
	withDefault := func(r *Report) {
		clientTable(r).Routes = append(clientTable(r).Routes, KernelRoute{Destination: "default", Via: "10.20.0.1", Segment: "lan", Metric: 5})
	}
	familyState := func(r *Report, state string) {
		r.Evidence.FamilyReachability = []FamilyReachabilityEvidence{{Node: "client", Family: "ipv4", State: state}}
	}
	noDefault := GeneratedMutation{ID: "routing.no_default_route", Node: "client", Family: "ipv4"}
	wrongDefault := GeneratedMutation{ID: "routing.wrong_default_route", Node: "client", Family: "ipv4",
		RouteVia: "10.20.0.1", PreferredVia: "10.30.0.1", PreferredSegment: "lan", ControlTarget: "10.77.2.20:80"}
	missingSubnet := GeneratedMutation{ID: "routing.missing_subnet_route", Node: "client", Family: "ipv4",
		RouteDestination: "10.77.1.0/24", TargetEndpoint: "10.77.1.10:80", ControlTarget: "10.77.2.20:80"}
	transient := GeneratedMutation{ID: "link.transient_down", Node: "gateway", Segment: "upstream"}
	downEvent := func(offset time.Duration) TimedEvent {
		return TimedEvent{Type: FaultScheduledLink, Node: "gateway", Segment: "upstream", State: LinkStateDown, Offset: Millis(offset)}
	}
	wrongFixture := func(gatewayReachable bool) *Report {
		r := base()
		withDefault(r)
		familyState(r, FamilyStateUnreachable)
		r.Evidence.Routes = []RouteEvidence{{Node: "client", Destination: "default", Family: "ipv4", Via: "10.20.0.1",
			Selected: true, GatewayReachable: &gatewayReachable}}
		r.Evidence.ControlledTargets = []ControlledTargetEvidence{{From: "client", To: "10.77.2.20:80",
			Outcome: FamilyStateReachable, Via: []string{"10.30.0.1"}}}
		return r
	}
	missingFixture := func(target, control string, specificRoute bool) *Report {
		r := base()
		withDefault(r)
		if specificRoute {
			clientTable(r).Routes = append(clientTable(r).Routes, KernelRoute{Destination: "10.77.1.0/24", Via: "10.20.0.1", Segment: "lan"})
		}
		familyState(r, FamilyStateReachable)
		r.Evidence.ControlledTargets = []ControlledTargetEvidence{
			{From: "client", To: "10.77.1.10:80", Outcome: target},
			{From: "client", To: "10.77.2.20:80", Outcome: control},
		}
		return r
	}
	cases := []struct {
		name  string
		m     GeneratedMutation
		build func() *Report
		want  bool
	}{
		{"no default, family unreachable", noDefault, func() *Report {
			r := base()
			familyState(r, FamilyStateUnreachable)
			return r
		}, true},
		{"no default, a default is present", noDefault, func() *Report {
			r := base()
			withDefault(r)
			familyState(r, FamilyStateUnreachable)
			return r
		}, false},
		{"wrong default, control reached via the preferred gateway", wrongDefault,
			func() *Report { return wrongFixture(yes) }, true},
		{"wrong default, the gateway it names is unreachable", wrongDefault,
			func() *Report { return wrongFixture(no) }, false},
		{"missing subnet route, target refused, control reachable", missingSubnet,
			func() *Report { return missingFixture("refused", FamilyStateReachable, false) }, true},
		{"missing subnet route, a specific route covers the target", missingSubnet,
			func() *Report { return missingFixture("refused", FamilyStateReachable, true) }, false},
		{"missing subnet route, control also unreachable", missingSubnet,
			func() *Report { return missingFixture("refused", "refused", false) }, false},
		{"transient down, applied at offset zero", transient, func() *Report {
			r := base()
			r.Timeline = []FaultEventEvidence{{Event: downEvent(0), Result: EventApplied}}
			return r
		}, true},
		{"transient down, skipped", transient, func() *Report {
			r := base()
			r.Timeline = []FaultEventEvidence{{Event: downEvent(0), Result: EventSkipped}}
			return r
		}, false},
		{"transient down, applied at a later offset", transient, func() *Report {
			r := base()
			r.Timeline = []FaultEventEvidence{{Event: downEvent(time.Second), Result: EventApplied}}
			return r
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := c.build()
			canonical := canonicalHuntReport(raw)
			if len(canonical.Evidence.RouteTables) != 1 {
				t.Fatalf("canonical kept %d route tables, want the client's alone", len(canonical.Evidence.RouteTables))
			}
			got := mutationObserved(c.m, raw, ObservedTruth{})
			if got != c.want {
				t.Fatalf("raw verdict %v, want %v: the fixture does not exercise the observer as claimed", got, c.want)
			}
			if canon := mutationObserved(c.m, canonical, ObservedTruth{}); canon != got {
				t.Errorf("canonical verdict %v, raw verdict %v", canon, got)
			}
		})
	}
}

// The three routing observers that read a kernel table name a node by mutation.Node,
// and the canonical projection keeps only test-node tables. An observer whose node
// were not a test node would read a table the canonical form drops, so its raw and
// canonical verdicts would part. This generates every mutation those operators make
// on each hunt base where they apply, and checks that a table for its node survives
// the projection. Failing to generate any of them would check nothing, so that fails
// too.
func TestGeneratedRouteTableReadersTargetTestNodes(t *testing.T) {
	readers := map[string]bool{
		"routing.no_default_route":     true,
		"routing.wrong_default_route":  true,
		"routing.missing_subnet_route": true,
	}
	generated := 0
	for _, base := range HuntBaseNames() {
		s := loadHuntBase(t, base)
		var outcomes []TestOutcome
		for _, test := range s.Tests {
			outcomes = append(outcomes, TestOutcome{Name: test.Name, Node: test.Node})
		}
		for _, op := range huntMutationRegistry {
			if !readers[op.id] || (op.applicable != nil && !op.applicable(s)) {
				continue
			}
			m, err := op.generate(nil, s)
			if err != nil {
				t.Fatalf("%s on %s: applicable but not generated: %v", op.id, base, err)
			}
			generated++
			report := &Report{Tests: outcomes, Evidence: Evidence{RouteTables: []RouteTableEvidence{
				{Node: m.Node, Family: m.Family, Routes: []KernelRoute{{Destination: "default"}}},
			}}}
			if kept := canonicalHuntReport(report).Evidence.RouteTables; len(kept) != 1 {
				t.Errorf("%s on %s names %s, whose route table the canonical projection drops", op.id, base, m.Node)
			}
		}
	}
	t.Logf("checked %d route-table reader mutations over %d hunt bases", generated, len(HuntBaseNames()))
	if generated == 0 {
		t.Fatal("no route-table reader was generated on any hunt base: the invariant checked nothing")
	}
}
