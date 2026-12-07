package simulation

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
)

func TestScriptedNoDefaultDryPlanDoesNotReportAnExecutedCommand(t *testing.T) {
	e, k := newScriptedEnv(t)
	var plan bytes.Buffer
	e.backend.dry, e.backend.log = true, &plan
	info, err := e.ApplyFaults(context.Background(), []Fault{{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"}})
	if err != nil || len(info) != 1 {
		t.Fatalf("dry plan: info=%+v err=%v", info, err)
	}
	if len(info[0].Command) != 0 || !strings.HasPrefix(info[0].Summary, "would remove ") {
		t.Errorf("dry plan reported an executed fault: %+v", info[0])
	}
	if len(k.nodes[4002].log) != 0 || !strings.Contains(plan.String(), "ip -4 route flush table main exact default") {
		t.Errorf("dry plan=%q, executed=%v", plan.String(), k.nodes[4002].log)
	}
}

func TestScriptedNoDefaultRemovesBothPaths(t *testing.T) {
	for _, base := range []struct{ name, family, otherFamily, flag string }{
		{"two-path-healthy", "ipv4", "ipv6", "-4"},
		{"two-path-ipv6-healthy", "ipv6", "ipv4", "-6"},
	} {
		remove := Fault{Type: FaultNoDefaultRoute, Node: "client", Family: base.family}
		down := Fault{Type: FaultLinkDown, Node: "client", Segment: "preferred-lan"}
		for _, order := range []struct {
			name   string
			faults []Fault
		}{
			{"remove first", []Fault{remove, down}},
			{"down first", []Fault{down, remove}},
		} {
			t.Run(base.name+"/"+order.name, func(t *testing.T) {
				ctx := context.Background()
				s := loadHuntBase(t, base.name)
				canonicalScenarioInput(s)
				s.Faults = append(slices.Clone(order.faults), remove, Fault{
					Type: FaultScheduledLink, Node: down.Node, Segment: down.Segment,
					Events: []ScheduledEvent{{At: "1s", State: LinkStateUp}},
				})
				if err := s.Validate(); err != nil {
					t.Fatalf("shipped scenario with setup faults: %v", err)
				}

				e, k := newScriptedEnv(t)
				np, client := e.byName["client"], k.nodes[4002]
				np.node = s.Client()
				for i, iface := range np.ifaces {
					iface.logical = &np.node.Interfaces[i]
					for _, addr := range iface.logical.prefixes() {
						if _, stderr, rc := client.addAddr(iface.iface, addr, addr.Addr().Is6()); rc != 0 {
							t.Fatalf("seed %s: %s", addr, stderr)
						}
					}
				}
				s.Topology.Routes = slices.DeleteFunc(s.Topology.Routes, func(r Route) bool { return r.Node != np.node.Name })
				e.scenario = s
				if err := e.installRoutes(ctx); err != nil {
					t.Fatal(err)
				}
				// Add controls on the alternate link and on a separate node.
				client.routes = append(client.routes, fakeRoute{family: base.otherFamily, dst: "default", dev: "calt"})
				other := k.nodes[4001]
				other.routes = append(other.routes, fakeRoute{family: base.family, dst: "default", dev: "gwlan"})
				otherBefore := slices.Clone(other.routes)
				want := slices.DeleteFunc(slices.Clone(client.routes), func(r fakeRoute) bool {
					return r.family == base.family && r.dst == "default"
				})
				if len(client.routes)-len(want) != 2 {
					t.Fatalf("fixture must start with two %s defaults: %+v", base.family, client.routes)
				}

				info, err := e.ApplyFaults(ctx, order.faults)
				if err != nil {
					t.Fatal(err)
				}
				if len(info) != len(order.faults) {
					t.Fatalf("setup fault evidence = %+v, want one record per fault", info)
				}
				for _, fault := range info {
					if fault.Type != FaultNoDefaultRoute {
						continue
					}
					wantArgs := []string{"ip", base.flag, "route", "flush", "table", "main", "exact", "default"}
					if !slices.Equal(fault.Command, inNode(np, wantArgs...)) {
						t.Errorf("mutation evidence = %v, want the exact main-table flush", fault.Command)
					}
					if !slices.Contains(client.log, strings.Join(wantArgs, " ")) {
						t.Errorf("main-table flush was not executed: %v", client.log)
					}
				}
				if slices.ContainsFunc(client.routes, func(r fakeRoute) bool { return r.family == base.family && r.dst == "default" }) {
					t.Errorf("a %s default survived setup: %+v", base.family, client.routes)
				}
				mustLinkEvent(t, e, down.Node, down.Segment, LinkStateUp)
				if len(client.routes) != len(want) {
					t.Errorf("routes after restoration = %+v, want %+v", client.routes, want)
				}
				for _, route := range want {
					if !slices.Contains(client.routes, route) {
						t.Errorf("lost unrelated route %+v", route)
					}
				}
				if !slices.Equal(other.routes, otherBefore) || len(other.log) != 0 {
					t.Errorf("fault touched another node: routes=%+v commands=%v", other.routes, other.log)
				}
				start := len(client.log)
				info, err = e.ApplyFaults(ctx, []Fault{remove, remove})
				if err != nil || len(info) != 2 {
					t.Fatalf("repeat no-default: info=%+v err=%v", info, err)
				}
				for _, fault := range info {
					if fault.Command == nil || len(fault.Command) != 0 || !strings.Contains(fault.Summary, "already absent") {
						t.Errorf("repeated fault evidence = %+v", fault)
					}
				}
				if got := client.log[start:]; len(got) != 2 || !strings.Contains(got[0], " route show") || got[0] != got[1] {
					t.Errorf("repeated faults ran %v, want only two table reads", got)
				}
			})
		}
	}
}

func TestScriptedNoDefaultRequiresVerifiedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readback string
		partial  bool
		wantErr  string
	}{
		{name: "partial removal", partial: true, wantErr: "default routes remain"},
		{name: "refused verification", wantErr: "read refused"},
		{name: "malformed verification", readback: "[", wantErr: "routing table"},
		{name: "null verification", readback: "null", wantErr: "routing table"},
		{name: "missing destination", readback: "[{}]", wantErr: "routing table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			e, k := newScriptedEnv(t)
			seedClient(t, e)
			client := k.nodes[4002]
			for _, metric := range []int{10, 20} {
				if _, stderr, rc := client.addRoute("ipv4", "default", "10.30.0.1", "calt", metric); rc != 0 {
					t.Fatalf("seed alternate default: %s", stderr)
				}
			}
			if _, err := e.ApplyFaults(ctx, []Fault{{Type: FaultLinkDown, Node: "client", Segment: "lan"}}); err != nil {
				t.Fatal(err)
			}
			mutated := false
			e.command = func(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
				if slices.Contains(argv, "route") && (slices.Contains(argv, "flush") || slices.Contains(argv, "del")) {
					mutated = true
					if tc.partial {
						out, stderr, rc := client.route([]string{"del", "default"}, false, "ipv4")
						return out, stderr, rc, nil
					}
				}
				if mutated && !tc.partial && slices.Contains(argv, "route") && slices.Contains(argv, "show") {
					if tc.readback == "" {
						return nil, []byte("read refused"), 2, nil
					}
					return []byte(tc.readback), nil, 0, nil
				}
				return k.command(ctx, argv)
			}
			info, err := e.ApplyFaults(ctx, []Fault{{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"}})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || len(info) != 0 {
				t.Errorf("unverified removal: info=%+v err=%v, want error containing %q and no fault record", info, err, tc.wantErr)
			}
			if pending := e.pending["client\x00clan"]; !slices.ContainsFunc(pending.routes, func(r ifaceRoute) bool {
				return r.Family == "ipv4" && r.Destination == "default"
			}) {
				t.Errorf("unverified removal superseded the captured default: %+v", pending)
			}
		})
	}
}
