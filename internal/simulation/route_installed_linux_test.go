//go:build linux

package simulation

import (
	"slices"
	"testing"
)

func TestMarkInstalledRoutesReportsTheKernelsOwnTable(t *testing.T) {
	declared := []RouteEvidence{
		{Node: "client", Destination: "default", Via: "10.77.1.1", Segment: "client-lan", Family: "ipv4"},
		{Node: "gateway", Destination: "1.1.1.1/32", Via: "10.77.2.20", Segment: "upstream", Family: "ipv4"},
		{Node: "gateway", Destination: "8.8.8.8/32", Via: "10.77.2.20", Segment: "upstream", Family: "ipv4"},
		{Node: "gateway", Destination: "2001:db8::/64", Via: "2001:db8::2", Segment: "upstream", Family: "ipv6"},
		{Node: "client", Destination: "default", Selected: true, Via: "10.77.1.1", Segment: "client-lan", Family: "ipv4"},
	}
	tables := []RouteTableEvidence{
		{Node: "client", Family: "ipv4", Routes: []KernelRoute{
			{Destination: "default", Via: "10.77.1.1", Segment: "client-lan"},
		}},
		// The gateway lost the 1.1.1.1 reference and kept 8.8.8.8.
		{Node: "gateway", Family: "ipv4", Routes: []KernelRoute{
			{Destination: "8.8.8.8/32", Via: "10.77.2.20", Segment: "upstream"},
		}},
		// No IPv6 table was read for the gateway, so its IPv6 row stays unknown.
	}
	markInstalledRoutes(declared, tables)

	want := []*bool{ptrBool(true), ptrBool(false), ptrBool(true), nil, nil}
	for i, route := range declared {
		switch {
		case want[i] == nil && route.Installed != nil:
			t.Errorf("row %d (%s %s) = installed %t, want unknown", i, route.Node, route.Destination, *route.Installed)
		case want[i] != nil && (route.Installed == nil || *route.Installed != *want[i]):
			t.Errorf("row %d (%s %s) installed = %v, want %t", i, route.Node, route.Destination, route.Installed, *want[i])
		}
	}
}

func TestMarkInstalledRoutesRequiresTheSameGatewaySegmentAndMetric(t *testing.T) {
	declared := []RouteEvidence{{Node: "client", Destination: "default", Via: "10.77.1.1", Segment: "client-lan", Metric: 100, Family: "ipv4"}}
	for name, route := range map[string]KernelRoute{
		"other gateway": {Destination: "default", Via: "10.77.1.2", Segment: "client-lan", Metric: 100},
		"other segment": {Destination: "default", Via: "10.77.1.1", Segment: "upstream", Metric: 100},
		"other metric":  {Destination: "default", Via: "10.77.1.1", Segment: "client-lan"},
	} {
		rows := slices.Clone(declared)
		markInstalledRoutes(rows, []RouteTableEvidence{{Node: "client", Family: "ipv4", Routes: []KernelRoute{route}}})
		if rows[0].Installed == nil || *rows[0].Installed {
			t.Errorf("%s: a route that differs in one attribute was reported installed: %+v", name, rows[0].Installed)
		}
	}
}

func TestRouteTableNodesCoverTestNodesThenScheduledLinkNodes(t *testing.T) {
	e := &netnsEnv{scenario: &Scenario{
		Tests: []Test{{Node: "client"}, {Node: "client"}},
		Faults: []Fault{
			{Type: FaultScheduledLink, Node: "target"},
			{Type: FaultLinkDown, Node: "gateway"},
			{Type: FaultScheduledLink, Node: "gateway"},
			{Type: FaultScheduledLink, Node: "target"},
			{Type: FaultScheduledLink, Node: "client"},
		},
	}}
	got := e.routeTableNodes()
	want := []string{"client", "gateway", "target"}
	if !slices.Equal(got, want) {
		t.Errorf("routeTableNodes() = %v, want %v: test nodes first, then scheduled-link nodes sorted, each once, and no node read for a permanent down", got, want)
	}
}

// The simulator adds a route without a metric when none is declared, and the
// kernel stores an IPv6 route at 1024 but an IPv4 route at 0. Matching a declared
// zero metric against the raw value would report a present IPv6 route as absent.
func TestMarkInstalledRoutesTreatsAnUnsetMetricAsTheKernelDefault(t *testing.T) {
	declared := []RouteEvidence{
		// Declared as "::/0", which the kernel prints as "default".
		{Node: "client", Destination: "::/0", Via: "2001:db8::1", Segment: "client-lan", Family: "ipv6"},
		{Node: "client", Destination: "default", Via: "10.77.1.1", Segment: "client-lan", Family: "ipv4"},
	}
	tables := []RouteTableEvidence{
		{Node: "client", Family: "ipv6", Routes: []KernelRoute{
			{Destination: "default", Via: "2001:db8::1", Segment: "client-lan", Metric: 1024},
		}},
		{Node: "client", Family: "ipv4", Routes: []KernelRoute{
			{Destination: "default", Via: "10.77.1.1", Segment: "client-lan", Metric: 1024},
		}},
	}
	markInstalledRoutes(declared, tables)
	if declared[0].Installed == nil || !*declared[0].Installed {
		t.Errorf("IPv6 default with no declared metric, kernel metric 1024: installed = %v, want true", declared[0].Installed)
	}
	if declared[1].Installed == nil || *declared[1].Installed {
		t.Errorf("IPv4 default with no declared metric, kernel metric 1024: installed = %v, want false", declared[1].Installed)
	}
}

func ptrBool(v bool) *bool { return &v }
