//go:build linux

package simulation

import (
	"context"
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

func TestScriptedFlapRestoresWhatTheDownRemoved(t *testing.T) {
	e, k := newScriptedEnv(t)
	seedGateway(t, e)
	gw := k.nodes[4001]
	before := gw.state("gwup")
	ctx := context.Background()

	if _, err := e.ApplyTimedEvent(ctx, gatewayUplinkEvent(LinkStateDown)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if gw.state("gwup") == before {
		t.Fatal("the scripted down removed nothing, so the flap exercises no restore")
	}
	note, err := e.ApplyTimedEvent(ctx, gatewayUplinkEvent(LinkStateUp))
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s)") {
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
	ctx := context.Background()

	if _, err := e.ApplyFaults(ctx, []Fault{{Type: FaultLinkDown, Node: "gateway", Segment: "upstream"}}); err != nil {
		t.Fatalf("permanent link_down: %v", err)
	}
	if gw.links["gwup"].up {
		t.Fatal("permanent link_down left the link up")
	}
	note, err := e.ApplyTimedEvent(ctx, gatewayUplinkEvent(LinkStateUp))
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if !strings.HasSuffix(note, "; restored 1 address(es) and 2 route(s)") {
		t.Errorf("up note %q, want what the permanent down removed restored", note)
	}
	if after := gw.state("gwup"); after != before {
		t.Errorf("state after the up differs from the state before the permanent down:\n got:\n%s\nwant:\n%s", after, before)
	}
}
