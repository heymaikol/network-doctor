package frrbgp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"unicode/utf8"
)

// CommandCorrelation is the manifest command of a correlation bundle: the JSON
// file the packager in contrib/frr-correlation/v1 writes from the instrumented
// FRR 10.7.0 producer's closed histories. It is not a vty transcript, and it is
// the bundle's own schema name.
const CommandCorrelation = "netdoc-frr-correlation/v2"

// Correlation is a decoded correlation bundle. Every identity in it is the
// producer's, and every edge is one the producer recorded: nothing here is
// joined from equal prefixes or addresses. It is read as the manifest declares
// it. DecodeCorrelation checks its form, not who produced it.
type Correlation struct {
	Schema   string `json:"schema"`
	Producer struct {
		BuildID string `json:"build_id"`
	} `json:"producer"`
	Capture struct {
		Complete bool              `json:"complete"`
		Gaps     []json.RawMessage `json:"gaps"`
	} `json:"capture"`
	Sources     []CorrelationSource     `json:"sources"`
	Paths       []CorrelationPath       `json:"bgp_paths"`
	Routes      []CorrelationRoute      `json:"routes"`
	Resolutions []CorrelationResolution `json:"resolutions"`
	Claims      []CorrelationClaim      `json:"claims"`
	Refusals    []struct {
		Reason string `json:"reason"`
	} `json:"refusals"`
	Selections []CorrelationSelection `json:"selections"`
	Operations []CorrelationOperation `json:"operations"`
}

// CorrelationSource is one closed producer history.
type CorrelationSource struct {
	Daemon           string `json:"daemon"`
	Epoch            string `json:"epoch"`
	StartMonotonicNS uint64 `json:"start_monotonic_ns"`
	EndMonotonicNS   uint64 `json:"end_monotonic_ns"`
}

// CorrelationPath is one BGP path snapshot bgpd submitted to zebra.
type CorrelationPath struct {
	PathID      string `json:"path_id"`
	Revision    uint64 `json:"revision"`
	PeerID      string `json:"peer_id"`
	SessionID   string `json:"session_id"`
	PeerAddress string `json:"peer_address"`
	NextHop     string `json:"nexthop"`
	Prefix      string `json:"prefix"`
	LocalAS     uint32 `json:"local_as"`
	UTCNS       uint64 `json:"utc_ns"`
	MonotonicNS uint64 `json:"monotonic_ns"`
}

// CorrelationContributor is one path a zebra route generation records as its source.
type CorrelationContributor struct {
	PathID    string `json:"path_id"`
	Revision  uint64 `json:"revision"`
	PeerID    string `json:"peer_id"`
	SessionID string `json:"session_id"`
}

// CorrelationRoute is one zebra route generation. Origin is the producer's label.
type CorrelationRoute struct {
	RouteID      string                   `json:"route_id"`
	Generation   uint64                   `json:"generation"`
	Prefix       string                   `json:"prefix"`
	VRF          uint64                   `json:"vrf"`
	Table        uint64                   `json:"table"`
	SAFI         uint64                   `json:"safi"`
	Origin       string                   `json:"origin"`
	Contributors []CorrelationContributor `json:"contributors"`
	UTCNS        uint64                   `json:"utc_ns"`
	MonotonicNS  uint64                   `json:"monotonic_ns"`
}

// CorrelationResolution is one next-hop resolution zebra recorded for a route
// leg. What it resolved through is a ClaimResolved edge, never this record.
type CorrelationResolution struct {
	ResolutionID string `json:"resolution_id"`
	Gateway      string `json:"gateway"`
	UTCNS        uint64 `json:"utc_ns"`
	MonotonicNS  uint64 `json:"monotonic_ns"`
}

// The claim types a bundle carries.
const (
	ClaimSubmitted = "path_submitted_as_route"
	ClaimResolved  = "route_leg_resolved_by_route"
	ClaimInstalled = "route_installed_as_fib"
)

// CorrelationClaim is one edge the packager proved. Which fields are set
// depends on Type. ResolutionIDs are the resolutions an installation used.
type CorrelationClaim struct {
	Type               string   `json:"type"`
	RouteID            string   `json:"route_id"`
	Generation         uint64   `json:"generation"`
	PathID             string   `json:"path_id"`
	PathRevision       uint64   `json:"path_revision"`
	PeerID             string   `json:"peer_id"`
	SessionID          string   `json:"session_id"`
	ResolverID         string   `json:"resolver_id"`
	ResolverGeneration uint64   `json:"resolver_generation"`
	ResolutionID       string   `json:"resolution_id"`
	OperationID        string   `json:"operation_id"`
	ResolutionIDs      []string `json:"resolution_ids"`
}

// CorrelationSelection is one change of the route zebra selected for a
// destination. RouteID is nil when the destination has no selected route.
type CorrelationSelection struct {
	DestinationID string  `json:"destination_id"`
	Prefix        string  `json:"prefix"`
	VRF           uint64  `json:"vrf"`
	Table         uint64  `json:"table"`
	SAFI          uint64  `json:"safi"`
	RouteID       *string `json:"route_id"`
	Generation    uint64  `json:"generation"`
	UTCNS         uint64  `json:"utc_ns"`
	MonotonicNS   uint64  `json:"monotonic_ns"`
}

// CorrelationOperation is one dataplane operation and what was recorded of its
// outcome. A nil field was not recorded.
type CorrelationOperation struct {
	OperationID          string  `json:"operation_id"`
	RouteID              string  `json:"route_id"`
	Generation           uint64  `json:"generation"`
	Operation            string  `json:"operation"`
	Result               *string `json:"result"`
	AcceptedGeneration   *bool   `json:"accepted_generation"`
	KernelAckError       *int64  `json:"kernel_ack_error"`
	Prefix               string  `json:"prefix"`
	VRF                  uint64  `json:"vrf"`
	Table                uint64  `json:"table"`
	SAFI                 uint64  `json:"safi"`
	QueuedUTCNS          uint64  `json:"queued_utc_ns"`
	QueuedMonotonicNS    uint64  `json:"queued_monotonic_ns"`
	CompletedUTCNS       *uint64 `json:"completed_utc_ns"`
	CompletedMonotonicNS *uint64 `json:"completed_monotonic_ns"`
}

// DecodeCorrelation decodes a correlation bundle. It refuses input over
// routeMaxBytes, invalid UTF-8, a key repeated in one object (ignoring case),
// nesting deeper than routeMaxDepth, data after the object, a schema other than
// CommandCorrelation, and a record with an empty identity, a zero generation, a
// zero clock, a monotonic time past its wall time, or a prefix with host bits
// set. It refuses an operation or resolution ID used twice, and a second
// installation or resolution claim for one, so no record can stand in for
// another. Selections and operations must be in time order. A bundle the
// packager refused decodes, with Capture.Complete false and no records, so the
// caller can report why. Fields it does not read are skipped.
func DecodeCorrelation(data []byte) (Correlation, error) {
	if len(data) > routeMaxBytes {
		return Correlation{}, fmt.Errorf("correlation bundle is %d bytes, limit is %d", len(data), routeMaxBytes)
	}
	if !utf8.Valid(data) {
		return Correlation{}, errors.New("correlation bundle is not valid UTF-8")
	}
	if err := routeCheckJSON(data, "bundle"); err != nil {
		return Correlation{}, fmt.Errorf("correlation bundle: %w", err)
	}
	var c Correlation
	if err := json.Unmarshal(data, &c); err != nil {
		return Correlation{}, fmt.Errorf("correlation bundle: %w", err)
	}
	if c.Schema != CommandCorrelation {
		return Correlation{}, fmt.Errorf("correlation bundle schema %q is not %q", c.Schema, CommandCorrelation)
	}
	if !c.Capture.Complete {
		return c, nil
	}
	var bad []string
	need := func(ok bool, what string) {
		if !ok {
			bad = append(bad, what)
		}
	}
	// clock holds a record's times: neither zero, and the monotonic time, from
	// boot, not past the wall time, from 1970.
	clock := func(utc, mono uint64) bool { return mono > 0 && mono <= utc }
	prefix := func(s string) bool {
		p, err := netip.ParsePrefix(s)
		return err == nil && p == p.Masked()
	}
	once := func(seen map[string]bool, id string) bool {
		ok := id != "" && !seen[id]
		seen[id] = true
		return ok
	}
	for _, s := range c.Sources {
		need(s.Epoch != "" && s.StartMonotonicNS > 0 && s.EndMonotonicNS >= s.StartMonotonicNS, "sources")
	}
	for _, p := range c.Paths {
		need(p.PathID != "" && p.Revision > 0 && p.PeerID != "" && p.SessionID != "" && clock(p.UTCNS, p.MonotonicNS) && prefix(p.Prefix), "bgp_paths")
	}
	for _, r := range c.Routes {
		need(r.RouteID != "" && r.Generation > 0 && r.Origin != "" && clock(r.UTCNS, r.MonotonicNS) && prefix(r.Prefix), "routes")
	}
	resolutions := map[string]bool{}
	for _, r := range c.Resolutions {
		need(once(resolutions, r.ResolutionID) && clock(r.UTCNS, r.MonotonicNS), "resolutions")
	}
	// Selections and operations are read in order, so each list must be in
	// the order zebra recorded it.
	for i, s := range c.Selections {
		need(s.DestinationID != "" && clock(s.UTCNS, s.MonotonicNS) && prefix(s.Prefix) && (s.RouteID == nil || *s.RouteID != "" && s.Generation > 0) &&
			(i == 0 || c.Selections[i-1].UTCNS <= s.UTCNS), "selections")
	}
	operations := map[string]bool{}
	for i, o := range c.Operations {
		need(once(operations, o.OperationID) && o.RouteID != "" && o.Generation > 0 && clock(o.QueuedUTCNS, o.QueuedMonotonicNS) && prefix(o.Prefix) &&
			(o.CompletedUTCNS == nil) == (o.CompletedMonotonicNS == nil) && (o.CompletedUTCNS == nil || clock(*o.CompletedUTCNS, *o.CompletedMonotonicNS) && *o.CompletedUTCNS >= o.QueuedUTCNS && *o.CompletedMonotonicNS >= o.QueuedMonotonicNS) &&
			(i == 0 || c.Operations[i-1].QueuedUTCNS <= o.QueuedUTCNS), "operations")
	}
	installed, resolved := map[string]bool{}, map[string]bool{}
	for _, cl := range c.Claims {
		ok := cl.RouteID != "" && cl.Generation > 0
		switch cl.Type {
		case ClaimInstalled:
			ok = ok && once(installed, cl.OperationID)
		case ClaimResolved:
			ok = ok && once(resolved, cl.ResolutionID)
		}
		need(ok, "claims")
	}
	if len(bad) > 0 {
		return Correlation{}, fmt.Errorf("correlation bundle has %d incomplete, repeated, or misordered records, the first in %s", len(bad), bad[0])
	}
	return c, nil
}
