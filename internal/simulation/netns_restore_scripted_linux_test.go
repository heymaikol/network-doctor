//go:build linux

package simulation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// These tests drive the restore path through the scripted kernel. The kernel is
// a model of the Linux behaviour in the kernel-admin-down-loss note, so every
// assertion is about the state the model holds after the simulator's commands,
// not about the note text alone.

func gatewayUplinkEvent(state string) TimedEvent {
	return TimedEvent{Type: FaultScheduledLink, Node: "gateway", Segment: "upstream", State: state}
}

// mustEvent applies one gateway uplink transition and returns its note.
func mustEvent(t *testing.T, e *netnsEnv, state string) string {
	t.Helper()
	note, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(state))
	if err != nil {
		t.Fatalf("%s: %v", state, err)
	}
	return note
}

// refuseRouteAdd makes the kernel refuse the route add for one destination.
func refuseRouteAdd(gw *fakeNode, dst string) {
	gw.fail = func(cmd []string) (string, int) {
		if isRouteAddFor(cmd, dst) {
			return "RTNETLINK answers: No route to host", 2
		}
		return "", 0
	}
}

// silentlyDropRouteAdd makes the kernel report success for one route add and keep
// nothing, the failure the read-back verification must catch.
func silentlyDropRouteAdd(gw *fakeNode, dst string) {
	gw.silent = func(cmd []string) bool { return isRouteAddFor(cmd, dst) }
}

func isRouteAddFor(cmd []string, dst string) bool {
	return slices.Contains(cmd, "route") && slices.Contains(cmd, "add") && slices.Contains(cmd, dst)
}

func TestScriptedFlapRestoresWhatTheDownRemoved(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	mustEvent(t, e, LinkStateDown)
	if gw.state("gwup") == before {
		t.Fatal("the scripted down removed nothing, so the flap exercises no restore")
	}
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up note %q, want the IPv6 address and both static routes restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the up differs from the state before the down:\n got:\n%s\nwant:\n%s", after, before)
	}
}

func TestScriptedPermanentLinkDownIsRestoredByItsScheduledUp(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	if _, err := e.ApplyFaults(context.Background(), []Fault{{Type: FaultLinkDown, Node: "gateway", Segment: "upstream"}}); err != nil {
		t.Fatalf("permanent link_down: %v", err)
	}
	if gw.links["gwup"].up {
		t.Fatal("permanent link_down left the link up")
	}
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up note %q, want what the permanent down removed restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the up differs from the state before the permanent down:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// A route the kernel refuses on one up must be restored by the next up. The first
// up restores the IPv6 address and the IPv4 route, then fails on the IPv6 route.
func TestScriptedRefusedRouteRestoreIsFinishedByTheNextUp(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	mustEvent(t, e, LinkStateDown)
	refuseRouteAdd(gw, "2001:db8:9::/48")
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "No route to host") {
		t.Fatalf("up with a refused route: err %v, want the refused command", err)
	}
	gw.fail = nil

	mustEvent(t, e, LinkStateDown)
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("retrying up note %q, want the address and both routes restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the retry differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

func TestScriptedDirectUpFinishesOnlyTheMissingRoute(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	mustEvent(t, e, LinkStateDown)
	refuseRouteAdd(gw, "2001:db8:9::/48")
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "No route to host") {
		t.Fatalf("first up: %v, want a refused IPv6 route", err)
	}
	gw.fail = nil
	gw.log = nil
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 0 address(es) and 1 route(s), verified") {
		t.Errorf("direct retry reported %q", note)
	}
	var adds []string
	for _, cmd := range gw.log {
		if strings.Contains(cmd, " add ") {
			adds = append(adds, cmd)
		}
	}
	want := "ip -6 route add 2001:db8:9::/48 via 2001:db8:1::2 dev gwup metric 1024"
	if !slices.Equal(adds, []string{want}) {
		t.Errorf("direct retry issued adds %v, want only %q", adds, want)
	}
	if after := gw.state("gwup"); after != before || len(e.pending) != 0 {
		t.Errorf("after retry: state %q, want %q and no pending capture; pending=%v", after, before, e.pending)
	}
}

// A restore the kernel reports as done but did not do must fail verification,
// and the next up must still restore what is missing.
func TestScriptedUnverifiedRestoreKeepsItsCaptureForTheNextUp(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	mustEvent(t, e, LinkStateDown)
	silentlyDropRouteAdd(gw, "2001:db8:9::/48")
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("up with an unverified route: err %v, want a verification failure", err)
	}
	gw.silent = nil

	mustEvent(t, e, LinkStateDown)
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("retrying up note %q, want the address and both routes restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the retry differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// A cancelled restore issues no command after the cancellation, and leaves its
// capture in place. Nothing retries it inside the cancelled run.
func TestScriptedCancelledRestoreIssuesNoFurtherCommands(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	mustEvent(t, e, LinkStateDown)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw.silent = func(cmd []string) bool {
		if isRouteAddFor(cmd, "10.66.0.0/24") {
			// The cancellation arrives while the first route is being restored.
			cancel()
		}
		return false
	}
	gw.log = nil
	if _, err := e.ApplyTimedEvent(ctx, gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("cancelled up: err %v, want a cancellation", err)
	}
	for _, line := range gw.log {
		if strings.Contains(line, "2001:db8:9::/48") {
			t.Errorf("a restore command ran after the cancellation: %q", line)
		}
	}
	if _, kept := e.pending["gateway\x00gwup"]; !kept {
		t.Error("cancelled restore dropped its capture; a later up could not finish it")
	}
	gw.silent = nil

	mustEvent(t, e, LinkStateDown)
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up after the cancelled one, note %q, want the rest restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the later up differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// A live route that blocks a captured one is preserved, never replaced, and the
// capture waits for the conflict to clear before it is dropped.
func TestScriptedBlockedRouteIsPreservedAndRestoredWhenFree(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")

	mustEvent(t, e, LinkStateDown)
	conflict := fakeRoute{family: "ipv4", dst: "10.66.0.0/24", via: "10.55.1.3", dev: "gwlan", metric: 5}
	gw.routes = append(gw.routes, conflict)
	// The link comes up, so the observation says so. The restore is not complete, so the
	// event is a failure that names the blocked route, and it is not a verified recovery.
	note, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp))
	if !errors.Is(err, errRestoreIncomplete) || !strings.Contains(err.Error(), "10.66.0.0/24 via 10.55.1.2 dev gwup metric 5") {
		t.Fatalf("up with a blocked route: err = %v, want errRestoreIncomplete naming the blocked route", err)
	}
	if !strings.HasPrefix(note, "kernel link up=true") {
		t.Errorf("observed %q for a blocked up, want the link state the kernel confirmed first", note)
	}
	if !gw.links["gwup"].up {
		t.Error("the link is down after an up that the kernel accepted")
	}
	if !slices.Contains(gw.routes, conflict) {
		t.Error("the live conflicting route was overwritten or removed")
	}

	gw.routes = slices.DeleteFunc(gw.routes, func(r fakeRoute) bool { return r == conflict })
	mustEvent(t, e, LinkStateDown)
	note = mustEvent(t, e, LinkStateUp)
	if strings.Contains(note, "restore incomplete") {
		t.Errorf("up note %q after the conflict cleared still calls the restore incomplete", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the conflict cleared differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// A restore that completed leaves no capture, so an up that follows it restores
// nothing and says so.
func TestScriptedCompletedRestoreLeavesNothingToRestoreAgain(t *testing.T) {
	e, _ := newScriptedEnv(t)
	seedGateway(t, e)
	mustEvent(t, e, LinkStateDown)
	mustEvent(t, e, LinkStateUp)
	if note := mustEvent(t, e, LinkStateUp); !strings.HasSuffix(note, "; no captured state to restore") {
		t.Errorf("second up note %q, want no captured state", note)
	}
}

func TestScriptedNullCaptureRefusesLinkDown(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  []string
	}{
		{"addresses", []string{"ip", "-j", "addr", "show", "dev", "gwup"}},
		{"ipv4 routes", []string{"ip", "-j", "-4", "route", "show"}},
		{"ipv6 routes", []string{"ip", "-j", "-6", "route", "show"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, k := newScriptedEnv(t)
			seedGateway(t, e)
			gw := k.nodes[4001]
			before := gw.state("gwup")
			e.command = func(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
				if slices.Equal(argv[slices.Index(argv, "--")+1:], tc.cmd) {
					return []byte("null"), nil, 0, nil
				}
				return k.command(ctx, argv)
			}
			_, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateDown))
			if err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Errorf("down with null %s: got %v, want capture error", tc.name, err)
			}
			if !gw.links["gwup"].up || gw.state("gwup") != before || len(e.pending) != 0 || slices.Contains(gw.log, "ip link set gwup down") {
				t.Error("invalid capture changed the link, attempted a down or left pending state")
			}
		})
	}
}

// A down the kernel refuses while the link stays up changed nothing, so it must
// leave no capture: the next up would otherwise report a restore of state that was
// never removed.
func TestScriptedRefusedDownLeavesNoCaptureBehind(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	gw.fail = func(cmd []string) (string, int) {
		if slices.Contains(cmd, "down") && slices.Contains(cmd, "gwup") {
			return "RTNETLINK answers: Device or resource busy", 2
		}
		return "", 0
	}
	_, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateDown))
	if err == nil || !strings.Contains(err.Error(), "still up") {
		t.Fatalf("refused down: err %v, want the failure to say the link is still up", err)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("a refused down changed the device:\n got:\n%s\nwant:\n%s", after, before)
	}
	if _, kept := e.pending["gateway\x00gwup"]; kept {
		t.Error("a refused down left a capture for an outage that never began")
	}
	gw.fail = nil
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; no captured state to restore") {
		t.Errorf("up after a refused down, note %q, want nothing to restore", note)
	}
}

// A down that reports failure after the link went down changed state, so its
// capture is kept and the next up restores it.
func TestScriptedDownThatFailedAfterTakingEffectKeepsItsCapture(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	gw.fail = func(cmd []string) (string, int) {
		if slices.Contains(cmd, "down") && slices.Contains(cmd, "gwup") {
			gw.setLink("gwup", gw.links["gwup"], false)
			return "RTNETLINK answers: Interrupted system call", 4
		}
		return "", 0
	}
	_, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateDown))
	if err == nil || !strings.Contains(err.Error(), "kept for the next up") {
		t.Fatalf("down that took effect: err %v, want the failure to say its state is kept", err)
	}
	gw.fail = nil
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up after a partial down, note %q, want the removed state restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the up differs from the state before the down:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// A restored IPv6 address the kernel leaves tentative has not been restored. The
// up fails verification, keeps its capture, and an up that finds the address
// already present still fails until it settles, rather than dropping the capture.
func TestScriptedTentativeRestoredAddressIsNotReportedRestored(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	gw.dadAlways = true

	mustEvent(t, e, LinkStateDown)
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "not settled") {
		t.Fatalf("up with a tentative restored address: err %v, want a settle failure", err)
	}
	if _, kept := e.pending["gateway\x00gwup"]; !kept {
		t.Error("an unsettled restore dropped its capture")
	}
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "not settled") {
		t.Fatalf("second up with the address still tentative: err %v, want the same settle failure", err)
	}

	gw.dadAlways = false
	mustEvent(t, e, LinkStateDown)
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up once the kernel honours nodad, note %q, want the address and both routes restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the settled restore differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

// seedClient gives the client its addresses and the default route it starts with:
// via the lan gateway, at metric 5.
func seedClient(t *testing.T, e *netnsEnv) {
	t.Helper()
	for _, argv := range [][]string{
		{"ip", "-4", "addr", "add", "10.20.0.2/24", "dev", "clan"},
		{"ip", "-4", "addr", "add", "10.30.0.2/24", "dev", "calt"},
		{"ip", "-4", "route", "add", "default", "via", "10.20.0.1", "dev", "clan", "metric", "5"},
	} {
		if err := e.run(context.Background(), inNode(e.byName["client"], argv...)...); err != nil {
			t.Fatalf("seed %v: %v", argv, err)
		}
	}
}

// defaultsOf lists a node's IPv4 default routes as device and gateway.
func defaultsOf(n *fakeNode) []string {
	var out []string
	for _, r := range n.routes {
		if r.family == "ipv4" && r.dst == "default" {
			out = append(out, r.dev+" via "+r.via)
		}
	}
	return out
}

// A route fault that replaces the default route, in either order against a link
// down, must leave the replacement alone when the link comes back. The capture of
// the lan link holds the old default; restoring it would put that default back
// beside the replacement, undoing the fault.
func TestReplacedDefaultIsNotUndoneByAScheduledUpOfAnEarlierCapture(t *testing.T) {
	want := []string{"calt via 10.30.0.1"}
	replace := Fault{Type: FaultReplaceDefaultRoute, Node: "client", Family: "ipv4", Via: "10.30.0.1"}
	down := Fault{Type: FaultLinkDown, Node: "client", Segment: "lan"}
	orders := []struct {
		name   string
		faults []Fault
	}{
		{"link down, then replace", []Fault{down, replace}},
		{"replace, then link down", []Fault{replace, down}},
	}
	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			e, k := newScriptedEnv(t)
			seedClient(t, e)
			if _, err := e.ApplyFaults(context.Background(), order.faults); err != nil {
				t.Fatalf("setup: %v", err)
			}
			mustLinkEvent(t, e, "client", "lan", LinkStateUp)
			if got := defaultsOf(k.nodes[4002]); !slices.Equal(got, want) {
				t.Errorf("default routes after the scheduled up = %v, want %v: the up undid the replacement", got, want)
			}
		})
	}
}

// A flap of the link a client default used must leave the client's defaults as
// the setup fault left them. The removed default was gone before the flap, so the
// flap never captured it and the restore must not bring it back. The replaced
// case is the control: the flap restores nothing that would sit beside the
// replacement.
func TestScriptedSameLinkFlapRestoresNoDefaultTheFaultRemoved(t *testing.T) {
	cases := []struct {
		name   string
		faults []Fault
		want   []string
	}{
		{"missing default", []Fault{{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"}}, nil},
		{"replaced default control", []Fault{{Type: FaultReplaceDefaultRoute, Node: "client", Family: "ipv4", Via: "10.30.0.1"}}, []string{"calt via 10.30.0.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, k := newScriptedEnv(t)
			seedClient(t, e)
			if _, err := e.ApplyFaults(context.Background(), tc.faults); err != nil {
				t.Fatalf("setup: %v", err)
			}
			mustLinkEvent(t, e, "client", "lan", LinkStateDown)
			mustLinkEvent(t, e, "client", "lan", LinkStateUp)
			if got := defaultsOf(k.nodes[4002]); !slices.Equal(got, tc.want) {
				t.Errorf("client default routes after the flap = %v, want %v", got, tc.want)
			}
		})
	}
}

// mustLinkEvent applies one scheduled link transition on a node's segment.
func mustLinkEvent(t *testing.T, e *netnsEnv, node, segment, state string) string {
	t.Helper()
	note, err := e.ApplyTimedEvent(context.Background(), TimedEvent{Type: FaultScheduledLink, Node: node, Segment: segment, State: state})
	if err != nil {
		t.Fatalf("%s %s/%s: %v", state, node, segment, err)
	}
	return note
}

// A no_default_route fault and a link down on the same segment can run in either
// order. A down removes the default that the fault would delete, so the fault finds
// the kernel already without it. The fault still succeeds, its capture is superseded,
// and a scheduled up restores no default, whichever order the setup used.
func TestScriptedNoDefaultIsSatisfiedWhenALinkDownAlreadyRemovedIt(t *testing.T) {
	down := Fault{Type: FaultLinkDown, Node: "client", Segment: "lan"}
	noDefault := Fault{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"}
	orders := []struct {
		name   string
		faults []Fault
	}{
		{"link down, then no default", []Fault{down, noDefault}},
		{"no default, then link down", []Fault{noDefault, down}},
	}
	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			e, k := newScriptedEnv(t)
			seedClient(t, e)
			client := k.nodes[4002]
			start := len(client.log)
			info, err := e.ApplyFaults(context.Background(), order.faults)
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			if order.faults[0].Type == FaultLinkDown {
				if len(info) != 2 || info[1].Command == nil || len(info[1].Command) != 0 ||
					!strings.Contains(info[1].Summary, "already absent") {
					t.Errorf("already-absent fault evidence = %+v, want an empty command and an absence summary", info)
				}
				for _, cmd := range client.log[start:] {
					if strings.Contains(cmd, " route del ") || strings.Contains(cmd, " route flush ") {
						t.Errorf("already-absent fault ran %q", cmd)
					}
				}
			}
			mustLinkEvent(t, e, "client", "lan", LinkStateUp)
			if got := defaultsOf(client); len(got) != 0 {
				t.Errorf("default routes after the scheduled up = %v, want none: the removed default came back", got)
			}
		})
	}
}

// The gate skips a removal only when a read of the kernel shows no default. A read
// that fails establishes nothing and fails the fault. A refused removal of a default
// that is present is a real failure and is not suppressed.
func TestScriptedNoDefaultDoesNotSkipWhatItCannotVerify(t *testing.T) {
	noDefault := []Fault{{Type: FaultNoDefaultRoute, Node: "client", Family: "ipv4"}}
	t.Run("read refused", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		k.nodes[4002].fail = func(cmd []string) (string, int) {
			if slices.Contains(cmd, "show") {
				return "RTNETLINK answers: Operation not permitted", 2
			}
			return "", 0
		}
		if _, err := e.ApplyFaults(context.Background(), noDefault); err == nil {
			t.Fatal("a refused read was taken as proof that the default is absent")
		}
		if got := defaultsOf(k.nodes[4002]); len(got) != 1 {
			t.Errorf("default routes after the refused read = %v, want the default untouched", got)
		}
	})
	t.Run("removal refused while the default is present", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		k.nodes[4002].fail = func(cmd []string) (string, int) {
			if slices.Contains(cmd, "flush") {
				return "RTNETLINK answers: Operation not permitted", 2
			}
			return "", 0
		}
		if _, err := e.ApplyFaults(context.Background(), noDefault); err == nil {
			t.Fatal("a refused removal of a present default did not fail the fault")
		}
	})
}

// A scheduled link event reports what the kernel confirmed and nothing more. A command
// the kernel accepted may still leave a state that cannot be read or does not match,
// and the event must say that, with the capture where the event left it.
func TestScriptedUnconfirmedLinkStateIsReportedAsUnverified(t *testing.T) {
	const key = "client\x00clan"
	lanEvent := func(e *netnsEnv, state string) error {
		_, err := e.ApplyTimedEvent(context.Background(), TimedEvent{Type: FaultScheduledLink, Node: "client", Segment: "lan", State: state})
		return err
	}
	t.Run("down accepted, state cannot be read", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		k.nodes[4002].fail = func(cmd []string) (string, int) {
			if slices.Contains(cmd, "link") && slices.Contains(cmd, "show") {
				return "RTNETLINK answers: Operation not permitted", 2
			}
			return "", 0
		}
		err := lanEvent(e, LinkStateDown)
		for _, want := range []string{"was accepted", "could not be read back", "unverified", "kept for the next up"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("down with an unreadable state: err = %v, want it to contain %q", err, want)
			}
		}
		if k.nodes[4002].links["clan"].up {
			t.Error("the accepted down left the link up: the fake did not take it down")
		}
		if _, kept := e.pending[key]; !kept {
			t.Error("the accepted down dropped its capture although its state is unverified")
		}
	})
	t.Run("down accepted, link reads up", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		k.nodes[4002].silent = func(cmd []string) bool { return slices.Contains(cmd, "down") }
		err := lanEvent(e, LinkStateDown)
		for _, want := range []string{"was accepted", "reads up", "unverified", "kept for the next up"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("down that reads up: err = %v, want it to contain %q", err, want)
			}
		}
		if _, kept := e.pending[key]; !kept {
			t.Error("the accepted down dropped its capture although the link reads up")
		}
	})
	t.Run("up accepted, state cannot be read", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		mustLinkEvent(t, e, "client", "lan", LinkStateDown)
		k.nodes[4002].fail = func(cmd []string) (string, int) {
			if slices.Contains(cmd, "link") && slices.Contains(cmd, "show") {
				return "RTNETLINK answers: Operation not permitted", 2
			}
			return "", 0
		}
		err := lanEvent(e, LinkStateUp)
		for _, want := range []string{"was accepted", "could not be read back", "restore did not run", "kept for the next up"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("up with an unreadable state: err = %v, want it to contain %q", err, want)
			}
		}
		if _, kept := e.pending[key]; !kept {
			t.Error("the up dropped the capture although the restore did not run")
		}
	})
	t.Run("up accepted, link reads down", func(t *testing.T) {
		e, k := newScriptedEnv(t)
		seedClient(t, e)
		mustLinkEvent(t, e, "client", "lan", LinkStateDown)
		k.nodes[4002].silent = func(cmd []string) bool { return slices.Contains(cmd, "up") }
		err := lanEvent(e, LinkStateUp)
		for _, want := range []string{"was accepted", "reads down", "unverified", "kept for the next up"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("up that reads down: err = %v, want it to contain %q", err, want)
			}
		}
		if _, kept := e.pending[key]; !kept {
			t.Error("the up dropped the capture although the link reads down")
		}
	})
}

// An address whose duplicate detection failed is not settled either. The kernel
// reports it dadfailed, not tentative, so the check must read that flag as well. The
// restore must not report it restored, must keep its capture, and must finish once
// the kernel stops failing detection.
func TestScriptedDADFailedRestoredAddressIsNotReportedRestored(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	gw.dadFail = true

	mustEvent(t, e, LinkStateDown)
	if _, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp)); err == nil || !strings.Contains(err.Error(), "not settled") {
		t.Fatalf("up with a dadfailed restored address: err %v, want a settle failure", err)
	}
	if _, kept := e.pending["gateway\x00gwup"]; !kept {
		t.Error("an unsettled restore dropped its capture")
	}

	gw.dadFail = false
	mustEvent(t, e, LinkStateDown)
	note := mustEvent(t, e, LinkStateUp)
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s), verified") {
		t.Errorf("up once detection succeeds, note %q, want the address and both routes restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the settled restore differs from the state before the flap:\n got:\n%s\nwant:\n%s", after, before)
	}
}

func TestScriptedNullListingDuringRestore(t *testing.T) {
	for _, tc := range []struct {
		listing string
		command []string
	}{
		{"addresses", []string{"ip", "-j", "addr", "show", "dev", "gwup"}},
		{"ipv4 routes", []string{"ip", "-j", "-4", "route", "show"}},
		{"ipv6 routes", []string{"ip", "-j", "-6", "route", "show"}},
	} {
		for _, stage := range []string{"planning", "verification"} {
			t.Run(stage+"/"+tc.listing, func(t *testing.T) {
				e, k := newScriptedEnv(t)
				seedGateway(t, e)
				gw := k.nodes[4001]
				// With no captured IPv6 static route, comparing restored items alone
				// cannot distinguish a null verification listing from a valid one.
				if stage == "verification" && tc.listing == "ipv6 routes" {
					gw.routes = slices.DeleteFunc(gw.routes, func(r fakeRoute) bool { return r.family == "ipv6" && !r.kernel })
				}
				before := gw.state("gwup")
				mustEvent(t, e, LinkStateDown)
				conflict := fakeRoute{family: "ipv4", dst: "10.66.0.0/24", via: "10.55.1.3", dev: "gwlan", metric: 5}
				injectAt := 2
				if stage == "planning" {
					injectAt = 1
					gw.routes = append(gw.routes, conflict)
				}
				var reads int
				e.command = func(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
					if sep := slices.Index(argv, "--"); sep >= 0 && slices.Equal(argv[sep+1:], tc.command) {
						reads++
						if reads == injectAt {
							return []byte("null"), nil, 0, nil
						}
					}
					return k.command(ctx, argv)
				}
				gw.log = nil
				note, err := e.ApplyTimedEvent(context.Background(), gatewayUplinkEvent(LinkStateUp))
				if reads != injectAt || err == nil || !strings.Contains(err.Error(), "parse "+tc.listing+": expected a JSON array") || note != "" {
					t.Errorf("up with null listing: reads=%d, note=%q, error=%v", reads, note, err)
				}
				if _, ok := e.pending["gateway\x00gwup"]; !ok {
					t.Error("failed restore discarded the capture")
				}
				if stage == "planning" {
					assertNoRestoreWrites(t, gw.log)
					if !slices.Contains(gw.routes, conflict) {
						t.Fatal("failed planning removed the live conflicting route")
					}
					gw.routes = slices.DeleteFunc(gw.routes, func(r fakeRoute) bool { return r == conflict })
				} else if gw.state("gwup") != before || !slices.ContainsFunc(gw.log, func(cmd string) bool { return strings.Contains(cmd, " addr add ") }) {
					t.Fatal("verification failure did not follow completed restoration writes")
				}

				gw.log = nil
				readsBeforeRetry := reads
				mustEvent(t, e, LinkStateUp)
				if reads != readsBeforeRetry+2 || gw.state("gwup") != before || len(e.pending) != 0 {
					t.Errorf("direct retry: listing reads=%d, state=%q, pending=%v", reads-readsBeforeRetry, gw.state("gwup"), e.pending)
				}
				if stage == "verification" {
					assertNoRestoreWrites(t, gw.log)
				}
			})
		}
	}
}

func assertNoRestoreWrites(t *testing.T, commands []string) {
	t.Helper()
	for _, cmd := range commands {
		switch cmd {
		case "ip link set gwup up", "ip -o link show dev gwup", "ip -j addr show dev gwup", "ip -j -4 route show", "ip -j -6 route show":
		default:
			t.Errorf("unexpected command during read-only restoration: %q", cmd)
		}
	}
}
