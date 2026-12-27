package app

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/frrbgp"
	"github.com/heymaikol/network-doctor/v2/internal/frrospf"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// The forwarding ratings a correlation bundle can give one selected row of the
// node. They keep routepath's names, read at the node: reachability_lost means
// the row loses everything it rests on and nothing recorded at the node takes
// its place, which is the --fail-next-hop reading of a node left with no route.
// withdrawUnknown is the fourth.
const (
	fwdNone             = "none"
	fwdRedundancyLost   = "redundancy_lost"
	fwdReachabilityLost = "reachability_lost"
)

// fwdBasis is the evidence basis of every forwarding reading: a bundle read as
// the manifest declares it. netdoc checks its form, its references, and its
// clock, and cannot authenticate who produced it, so no reading is ever
// reported as authenticated or independently verified forwarding state.
const fwdBasis = "declared_correlation_bundle"

// fwdQuiet is how close to the route table's collection time the bundle may
// record no route event, and how far the producer's wall clock may move against
// its monotonic clock during the capture. The table's time is stamped before its
// command runs, and zebra follows bgpd by milliseconds; one second covers both.
const fwdQuiet = uint64(time.Second)

// fwdOrigins are the origin labels the producer maps. Any other label is read
// as no protocol's, never as static.
var fwdOrigins = []string{"bgp", "ospf", "connected", "static", "local"}

// frrBGPForwardingLimitations replace a counterfactual's "always unknown"
// forwarding limitation when the manifest names a correlation bundle for its node.
var frrBGPForwardingLimitations = []string{
	"forwarding is read from a correlation bundle as the manifest declares it: netdoc checks its form, its internal references, its clock, and that it records no route event within a second of the route table's collection time, read on the producer's wall clock, but it cannot authenticate which router, build, or capture produced it, so a rating is evidence-relative and is not independently verified forwarding state",
	"a rating ties a selected row to BGP paths only through edges the producer recorded: a path submitted as that route generation, its kernel-acknowledged installation as the last operation before the table's collection time, and the next-hop resolutions that installation used; equal prefixes and addresses tie nothing, and a row missing an edge is unknown",
	"only selected rows in table 254 (main), VRF 0, IPv4 unicast are rated; other tables, VRFs, families, and policy routing rules are not read, and their rows are counted as not rated",
	"a rating is the node's own rows, as zebra recorded them, right after the removal; a kernel change zebra did not record is not seen, and best-path selection among other remaining paths, zebra's choice among other protocols' routes, and resolution through another route are not computed, each making a row unknown; paths other peers may send later are not in the evidence, and reachability_lost names no other node's forwarding",
}

// frrBGPForwarding is what a counterfactual does to the node's selected rows,
// read from a declared correlation bundle at the route table's collection time.
// Considered counts the selected rows in scope at that time and NotRated those
// outside it. Rows lists each row the counterfactual can change, and the
// withdrawn prefix's row even when it is none.
type frrBGPForwarding struct {
	Basis      string                `json:"basis"`
	Bundle     frrBGPEvidence        `json:"bundle"`
	BuildID    string                `json:"build_id"`
	ReadAt     string                `json:"read_at"`
	Considered int                   `json:"considered"`
	NotRated   int                   `json:"not_rated"`
	Rows       []frrBGPForwardingRow `json:"rows"`
}

// frrBGPForwardingRow is one selected row. Paths are the recorded sources of a
// BGP row, and ResolvesThrough is the selected row a recorded edge resolves its
// next hop through, when the rating rests on it.
type frrBGPForwardingRow struct {
	Prefix          string                 `json:"prefix"`
	Origin          string                 `json:"origin"`
	Impact          string                 `json:"impact"`
	Reason          string                 `json:"reason"`
	RouteID         string                 `json:"route_id,omitempty"`
	Generation      uint64                 `json:"generation,omitempty"`
	Paths           []frrBGPForwardingPath `json:"paths,omitempty"`
	ResolvesThrough string                 `json:"resolves_through,omitempty"`
}

// frrBGPForwardingPath is one recorded source of a BGP row.
type frrBGPForwardingPath struct {
	Peer      string `json:"peer"`
	NextHop   string `json:"next_hop"`
	PathID    string `json:"path_id"`
	SessionID string `json:"session_id"`
	Removed   bool   `json:"removed"`
}

// fwdDest names one zebra destination.
type fwdDest struct {
	prefix           string
	vrf, table, safi uint64
}

// fwdRow is the route zebra recorded as selected for one in-scope destination
// at the instant read. problem says why its installation or origin is not
// proven, and is empty when both are. legs are the next-hop resolutions its
// last installation used, and are nil when one of them is not recorded.
type fwdRow struct {
	prefix  netip.Prefix
	route   *frrbgp.CorrelationRoute
	origin  string
	problem string
	legs    []fwdLeg
}

// fwdLeg is one next hop an installation used: its gateway, and the route
// generation a recorded edge resolves it through, or the zero key when none does.
type fwdLeg struct {
	gateway  netip.Addr
	resolver fwdKey
}

// fwdKey names one route generation or path revision.
type fwdKey struct {
	id string
	n  uint64
}

// fwdEdge is one path_submitted_as_route claim.
type fwdEdge struct {
	route, path   fwdKey
	peer, session string
}

// fwdView is a bundle read at one instant. order holds the rows' prefixes
// sorted, so every pass over them, and so every reason, is deterministic.
type fwdView struct {
	rows     map[netip.Prefix]*fwdRow
	order    []netip.Prefix
	byKey    map[fwdKey]netip.Prefix // selected route generation to its prefix
	notRated int
	paths    map[fwdKey]*frrbgp.CorrelationPath
	edges    map[fwdEdge]bool
	others   map[netip.Prefix][]*frrbgp.CorrelationRoute // every in-scope route zebra recorded by the instant
}

// seconds writes a span of nanoseconds, which a bundle may make any size.
func seconds(ns uint64) string { return fmt.Sprintf("%.3fs", float64(ns)/1e9) }

// nodeCorrelation returns the node's correlation bundle and its manifest
// entry, or nil when the manifest names none. buildFRRBGPReport accepts at most
// one per node.
func nodeCorrelation(node string, m frrospf.Manifest, captures []frrospf.Capture) (*frrbgp.Correlation, frrospf.ManifestCapture, error) {
	for i, c := range captures {
		if c.Node == node && c.Command == frrbgp.CommandCorrelation {
			b, err := frrbgp.DecodeCorrelation(c.Data)
			return &b, m.Captures[i], err
		}
	}
	return nil, frrospf.ManifestCapture{}, nil
}

// readCorrelation reads b at the instant at, the route table's collection
// time. It returns a reason, and no view, when the bundle cannot be placed at
// that instant: the producer refused it, it records a gap, it does not hold
// one history of each daemon, a record lies outside its daemon's history, its
// histories do not cover the instant, its clock moved, it records a route
// event too close to the instant, or its paths name another local AS than the
// table.
func readCorrelation(b *frrbgp.Correlation, at time.Time, localAS uint32) (*fwdView, string) {
	if !b.Capture.Complete {
		why := "no reason recorded"
		if len(b.Refusals) > 0 {
			why = textsafe.Clean(b.Refusals[0].Reason)
		}
		return nil, "the producer refused this capture (" + why + "), so no row is tied to a BGP path"
	}
	if len(b.Capture.Gaps) > 0 {
		return nil, "the bundle records gaps in the producer's histories"
	}
	ns := at.UnixNano()
	if ns <= 0 || !time.Unix(0, ns).Equal(at) {
		return nil, "the route table's collection time cannot be placed against the bundle's clock"
	}
	t := uint64(ns)
	hist := map[string]frrbgp.CorrelationSource{}
	for _, s := range b.Sources {
		hist[s.Daemon] = s
	}
	if len(b.Sources) != 2 || hist["bgpd"].Daemon != "bgpd" || hist["zebra"].Daemon != "zebra" {
		return nil, "the bundle does not hold exactly one bgpd and one zebra history"
	}
	// DecodeCorrelation holds every monotonic time at or below its wall time,
	// so each offset is the wall time at boot and cannot wrap.
	lo, hi, near, outside := uint64(math.MaxUint64), uint64(0), fwdQuiet, ""
	clock := func(daemon string, utc, mono uint64) {
		if s := hist[daemon]; mono < s.StartMonotonicNS || mono > s.EndMonotonicNS {
			outside = daemon
		}
		lo, hi = min(lo, utc-mono), max(hi, utc-mono)
		near = min(near, max(utc, t)-min(utc, t))
	}
	for _, s := range b.Selections {
		clock("zebra", s.UTCNS, s.MonotonicNS)
	}
	for _, o := range b.Operations {
		clock("zebra", o.QueuedUTCNS, o.QueuedMonotonicNS)
		if o.CompletedUTCNS != nil {
			clock("zebra", *o.CompletedUTCNS, *o.CompletedMonotonicNS)
		}
	}
	for _, r := range b.Routes {
		clock("zebra", r.UTCNS, r.MonotonicNS)
	}
	for _, p := range b.Paths {
		clock("bgpd", p.UTCNS, p.MonotonicNS)
	}
	for _, r := range b.Resolutions {
		clock("zebra", r.UTCNS, r.MonotonicNS)
	}
	if lo > hi {
		return nil, "the bundle records no route event, so nothing places it in time"
	}
	if outside != "" {
		return nil, fmt.Sprintf("the bundle holds a %s record outside the %s history, so its records cannot be placed in time", outside, outside)
	}
	if hi-lo > fwdQuiet {
		return nil, fmt.Sprintf("the producer's wall clock moved %s against its monotonic clock during the capture, so its records cannot be placed against the route table's collection time", seconds(hi-lo))
	}
	for _, d := range []string{"bgpd", "zebra"} {
		s := hist[d]
		if sat(sat(s.StartMonotonicNS, hi), fwdQuiet) > t || t+fwdQuiet > sat(s.EndMonotonicNS, lo) {
			return nil, fmt.Sprintf("the %s history in the bundle does not cover the route table's collection time with a second to spare", d)
		}
	}
	if near < fwdQuiet {
		return nil, fmt.Sprintf("the bundle records a route event %s from the route table's collection time, so which route was selected then is not settled", seconds(near))
	}
	for _, p := range b.Paths {
		if localAS != 0 && p.LocalAS != localAS {
			return nil, fmt.Sprintf("the bundle's BGP paths name local AS %d, and the route table names %d", p.LocalAS, localAS)
		}
	}

	v := &fwdView{rows: map[netip.Prefix]*fwdRow{}, byKey: map[fwdKey]netip.Prefix{}, paths: map[fwdKey]*frrbgp.CorrelationPath{},
		edges: map[fwdEdge]bool{}, others: map[netip.Prefix][]*frrbgp.CorrelationRoute{}}
	routes := map[fwdKey][]*frrbgp.CorrelationRoute{}
	for i := range b.Routes {
		r := &b.Routes[i]
		k := fwdKey{r.RouteID, r.Generation}
		routes[k] = append(routes[k], r)
		if p, err := netip.ParsePrefix(r.Prefix); err == nil && inScope(p, r.VRF, r.Table, r.SAFI) && r.UTCNS <= t {
			v.others[p] = append(v.others[p], r)
		}
	}
	for i := range b.Paths {
		p := &b.Paths[i]
		k := fwdKey{p.PathID, p.Revision}
		if v.paths[k] != nil {
			p = &frrbgp.CorrelationPath{} // two snapshots under one identity name no path
		}
		v.paths[k] = p
	}
	installs := map[string]frrbgp.CorrelationClaim{}
	resolvedBy := map[string]frrbgp.CorrelationClaim{}
	for _, c := range b.Claims {
		switch c.Type {
		case frrbgp.ClaimSubmitted:
			v.edges[fwdEdge{fwdKey{c.RouteID, c.Generation}, fwdKey{c.PathID, c.PathRevision}, c.PeerID, c.SessionID}] = true
		case frrbgp.ClaimResolved:
			resolvedBy[c.ResolutionID] = c
		case frrbgp.ClaimInstalled:
			installs[c.OperationID] = c
		}
	}
	// A resolution counts only when recorded by the time the installation
	// that used it was queued.
	type gateway struct {
		addr netip.Addr
		utc  uint64
	}
	gateways := map[string]gateway{}
	for _, r := range b.Resolutions {
		if gw, err := netip.ParseAddr(r.Gateway); err == nil {
			gateways[r.ResolutionID] = gateway{gw, r.UTCNS}
		}
	}

	// The last selection of each destination at or before the instant, in
	// zebra's order, which DecodeCorrelation checks.
	latest := map[string]frrbgp.CorrelationSelection{}
	var order []string
	for _, s := range b.Selections {
		if s.UTCNS > t {
			break
		}
		if _, seen := latest[s.DestinationID]; !seen {
			order = append(order, s.DestinationID)
		}
		latest[s.DestinationID] = s
	}
	// The last operation of each destination completed by the instant, whether
	// one queued by then had not completed, and whether one completed before
	// an operation queued ahead of it, on either clock.
	type opState struct {
		last                 *frrbgp.CorrelationOperation
		inFlight, disordered bool
	}
	ops := map[fwdDest]*opState{}
	for i := range b.Operations {
		o := &b.Operations[i]
		if o.QueuedUTCNS > t {
			break
		}
		d := fwdDest{o.Prefix, o.VRF, o.Table, o.SAFI}
		if ops[d] == nil {
			ops[d] = &opState{}
		}
		st := ops[d]
		switch {
		case o.CompletedUTCNS == nil || *o.CompletedUTCNS > t:
			st.inFlight = true
		case st.last != nil && (*o.CompletedUTCNS < *st.last.CompletedUTCNS || *o.CompletedMonotonicNS < *st.last.CompletedMonotonicNS):
			st.disordered = true
		default:
			st.last = o
		}
	}
	for _, id := range order {
		s := latest[id]
		if s.RouteID == nil {
			continue
		}
		p, err := netip.ParsePrefix(s.Prefix)
		if err != nil || !inScope(p, s.VRF, s.Table, s.SAFI) {
			v.notRated++
			continue
		}
		if v.rows[p] != nil {
			v.rows[p].problem = "zebra recorded more than one selected destination for the prefix"
			continue
		}
		row := &fwdRow{prefix: p}
		v.rows[p] = row
		k := fwdKey{*s.RouteID, s.Generation}
		switch held := routes[k]; {
		case len(held) != 1:
			row.problem = "the selection names a route generation the bundle does not hold exactly once"
			continue
		case held[0].Prefix != s.Prefix || held[0].VRF != s.VRF || held[0].Table != s.Table || held[0].SAFI != s.SAFI:
			row.problem = "the selected route generation names another destination"
			continue
		case held[0].UTCNS > s.UTCNS:
			row.problem = "the selected route generation is recorded after its selection, so the bundle's records are not in causal order"
			continue
		case !slices.Contains(fwdOrigins, held[0].Origin):
			row.problem = fmt.Sprintf("its origin label %q is outside the producer's mapping (%s), so it is read as no protocol's, never as static", textsafe.Clean(held[0].Origin), strings.Join(fwdOrigins, ", "))
			continue
		default:
			row.route, row.origin = held[0], held[0].Origin
			v.byKey[k] = p
		}
		if row.origin == "connected" || row.origin == "local" {
			continue // zebra installs these without a dataplane result and resolves nothing through another route
		}
		st := ops[fwdDest{s.Prefix, s.VRF, s.Table, s.SAFI}]
		var install frrbgp.CorrelationClaim
		// The claim counts only when the operation it names is that last one:
		// a successful install or update of the selected generation.
		if st != nil && st.last != nil {
			if last := st.last; (last.Operation == "ROUTE_INSTALL" || last.Operation == "ROUTE_UPDATE") &&
				last.Result != nil && *last.Result == "SUCCESS" && last.AcceptedGeneration != nil && *last.AcceptedGeneration &&
				last.KernelAckError != nil && *last.KernelAckError == 0 &&
				(fwdKey{last.RouteID, last.Generation}) == k && row.route.UTCNS <= last.QueuedUTCNS {
				install = installs[last.OperationID]
			}
		}
		switch {
		case st != nil && st.inFlight:
			row.problem = "a dataplane operation for it was queued and had not completed by the route table's collection time"
			continue
		case st != nil && st.disordered:
			row.problem = "zebra recorded a dataplane operation for it completing before one queued ahead of it, so which one the kernel applied last is not settled"
			continue
		case install.OperationID == "" || (fwdKey{install.RouteID, install.Generation}) != k:
			row.problem = "the last operation recorded for it before the route table's collection time is not an accepted, kernel-acknowledged installation of the selected route generation"
			continue
		}
		for _, id := range install.ResolutionIDs {
			g, ok := gateways[id]
			res := resolvedBy[id]
			if !ok || g.utc > st.last.QueuedUTCNS {
				row.legs = nil
				break
			}
			leg := fwdLeg{gateway: g.addr}
			if res.ResolutionID != "" && (fwdKey{res.RouteID, res.Generation}) == k {
				leg.resolver = fwdKey{res.ResolverID, res.ResolverGeneration}
			}
			row.legs = append(row.legs, leg)
		}
	}
	v.order = slices.SortedFunc(maps.Keys(v.rows), comparePrefix)
	return v, ""
}

// sat adds without wrapping: a bundle may hold any time.
func sat(a, b uint64) uint64 {
	if a+b < a {
		return math.MaxUint64
	}
	return a + b
}

func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// inScope says a destination is in the one context the producer attributes:
// table 254, VRF 0, IPv4 unicast.
func inScope(p netip.Prefix, vrf, table, safi uint64) bool {
	return vrf == 0 && table == 254 && safi == 1 && p.Addr().Is4()
}

// fwdSource is one recorded source of a BGP row, with the peer it names.
type fwdSource struct {
	frrBGPForwardingPath
	peer netip.Addr
}

// sources reads a proven BGP row's recorded sources, or says why they are not proven.
func (v *fwdView) sources(r *fwdRow) ([]fwdSource, string) {
	if len(r.route.Contributors) == 0 {
		return nil, "its BGP route generation records no submission identity, so no path or peer is tied to it; a kernel installation alone does not name its BGP source"
	}
	route := fwdKey{r.route.RouteID, r.route.Generation}
	var out []fwdSource
	for _, c := range r.route.Contributors {
		path := fwdKey{c.PathID, c.Revision}
		p := v.paths[path]
		if p == nil || p.PathID == "" || p.PeerID != c.PeerID || p.SessionID != c.SessionID ||
			!v.edges[fwdEdge{route, path, c.PeerID, c.SessionID}] {
			return nil, "a path it records as a source has no recorded submission edge to this route generation, or names another peer or session"
		}
		if p.UTCNS > r.route.UTCNS {
			return nil, "a path it records as a source is recorded after this route generation, so the bundle's records are not in causal order"
		}
		if p.Prefix != r.route.Prefix {
			return nil, "a path it records as a source is recorded for another prefix than this route generation"
		}
		peer, err := netip.ParseAddr(p.PeerAddress)
		if err != nil || !peer.Is4() {
			return nil, "a path it records as a source names no IPv4 peer address"
		}
		for _, o := range out {
			if o.peer == peer {
				return nil, "two of its recorded sources name the same peer, so their paths cannot be told apart"
			}
		}
		out = append(out, fwdSource{frrBGPForwardingPath{Peer: peer.String(), NextHop: textsafe.Clean(p.NextHop), PathID: c.PathID, SessionID: c.SessionID}, peer})
	}
	return out, ""
}

// overlap returns the first selected row in prefix order, other than q, that
// shares an address with q, or the zero prefix. Rows are masked IPv4, so the
// rows holding q are its shorter masks, shortest first, and the first row q
// holds is the one after it in order.
func (v *fwdView) overlap(q netip.Prefix) netip.Prefix {
	for bits := range q.Bits() {
		if c := netip.PrefixFrom(q.Addr(), bits).Masked(); v.rows[c] != nil {
			return c
		}
	}
	i, found := slices.BinarySearchFunc(v.order, q, comparePrefix)
	if found {
		i++
	}
	if i < len(v.order) && q.Overlaps(v.order[i]) {
		return v.order[i]
	}
	return netip.Prefix{}
}

// otherRoute returns the origin of a route zebra recorded for r's prefix by the
// instant, other than r's own route and, when skipBGP, other than BGP's.
func (v *fwdView) otherRoute(r *fwdRow, skipBGP bool) string {
	for _, o := range v.others[r.prefix] {
		if o.RouteID != r.route.RouteID && (!skipBGP || o.Origin != "bgp") {
			return textsafe.Clean(o.Origin)
		}
	}
	return ""
}

// lost rates a row whose only forwarding is gone: reachability_lost, unless
// something recorded at the node may take its place.
func (v *fwdView) lost(r *fwdRow, what string, skipBGP bool) (string, string) {
	p := r.prefix
	if o := v.otherRoute(r, skipBGP); o != "" {
		return withdrawUnknown, fmt.Sprintf("%s, and zebra recorded a %s route for %s, which may take its place", what, o, p)
	}
	if c := v.overlap(p); c.IsValid() {
		return withdrawUnknown, fmt.Sprintf("%s, and the selected row %s shares addresses with %s, so flows to them would follow it; where it leads is not rated", what, c, p)
	}
	return fwdReachabilityLost, fmt.Sprintf("%s, zebra recorded no other route for %s, and no other selected row shares an address with it, so, as the bundle records the node, it is left with no route to %s", what, p, p)
}

// rateForwarding rates the node's selected rows when peer's paths are removed:
// every one, or only those for *only on a withdrawal. table holds the route
// table's paths by prefix. It lists each row the removal can change, and the
// withdrawn prefix's row.
func rateForwarding(v *fwdView, table map[netip.Prefix][]frrbgp.RoutePath, peer netip.Addr, only *netip.Prefix) []frrBGPForwardingRow {
	rated := map[netip.Prefix]frrBGPForwardingRow{}
	fromPeer := func(p netip.Prefix) bool {
		return slices.ContainsFunc(table[p], func(x frrbgp.RoutePath) bool { return x.Source == frrbgp.RouteSourceLearned && x.Peer == peer })
	}
	// The rows the removal touches directly. A connected or local row with a
	// problem is listed in a session loss only when the peer sends its prefix.
	for _, p := range v.order {
		r := v.rows[p]
		subject := only != nil && p == *only
		switch {
		case r.problem != "" && (subject || only == nil && (fromPeer(p) || r.origin != "connected" && r.origin != "local")):
			rated[p] = unknownRow(r, r.problem)
		case r.problem != "":
		case r.origin == "bgp" && (only == nil || subject):
			if row, ok := rateDirect(v, r, table[p], peer); ok {
				rated[p] = row
			}
		case subject:
			rated[p] = frrBGPForwardingRow{Prefix: p.String(), Origin: r.origin, Impact: fwdNone, RouteID: r.route.RouteID, Generation: r.route.Generation,
				Reason: fmt.Sprintf("zebra selected a %s route for %s, not a BGP one, so removing a BGP path for it leaves that selection", r.origin, p)}
		}
	}
	// A prefix the table lists a path for from peer, with no selected row,
	// may still have been installed before the history or outside it.
	for p := range table {
		if (only == nil || p == *only) && v.rows[p] == nil && fromPeer(p) {
			rated[p] = frrBGPForwardingRow{Prefix: p.String(), Origin: "none", Impact: withdrawUnknown,
				Reason: fmt.Sprintf("zebra recorded no selected route for %s in table 254 at the route table's collection time, while the table lists paths for it; whether any was installed is unknown", p)}
		}
	}
	// The rows whose next hops may resolve through a changed row. changed holds
	// the rated rows other than none, sorted. A rating only rises, so this ends,
	// and an unknown row cannot rise. A chain of resolutions running against
	// prefix order takes a pass per link: about a second for the longest chain
	// a bundle can hold.
	direct := maps.Clone(rated)
	var changed []netip.Prefix
	for p, row := range rated {
		if row.Impact != fwdNone {
			changed = append(changed, p)
		}
	}
	slices.SortFunc(changed, comparePrefix)
	for again := true; again; {
		again = false
		for _, p := range v.order {
			prior, had := rated[p]
			if prior.Impact == withdrawUnknown {
				continue
			}
			row, ok := rateDependent(v, v.rows[p], direct, rated, changed)
			if ok && (!had || fwdSeverity[row.Impact] > fwdSeverity[prior.Impact]) {
				if !had || prior.Impact == fwdNone {
					i, _ := slices.BinarySearchFunc(changed, p, comparePrefix)
					changed = slices.Insert(changed, i, p)
				}
				rated[p], again = row, true
			}
		}
	}
	out := make([]frrBGPForwardingRow, 0, len(rated))
	for _, p := range slices.SortedFunc(maps.Keys(rated), comparePrefix) {
		out = append(out, rated[p])
	}
	return out
}

func unknownRow(r *fwdRow, why string) frrBGPForwardingRow {
	row := frrBGPForwardingRow{Prefix: r.prefix.String(), Origin: cmp.Or(r.origin, "unmapped"), Impact: withdrawUnknown,
		Reason: why + "; whether the removal changes it is unknown"}
	if r.route != nil {
		row.RouteID, row.Generation = r.route.RouteID, r.route.Generation
	}
	return row
}

// rateDirect rates a proven BGP row against the removal of peer's paths for
// its prefix. paths are the route table's paths for the prefix. It returns
// false when the removal leaves the row's paths as they are.
func rateDirect(v *fwdView, r *fwdRow, paths []frrbgp.RoutePath, peer netip.Addr) (frrBGPForwardingRow, bool) {
	p := r.prefix
	row := frrBGPForwardingRow{Prefix: p.String(), Origin: "bgp", RouteID: r.route.RouteID, Generation: r.route.Generation}
	listed := map[netip.Addr]bool{}
	var remaining []frrbgp.RoutePath
	for _, path := range paths {
		if path.Source == frrbgp.RouteSourceLearned {
			listed[path.Peer] = true
			if path.Peer == peer {
				continue
			}
		}
		remaining = append(remaining, path)
	}
	srcs, why := v.sources(r)
	if why != "" {
		if !listed[peer] {
			return row, false // the table lists no path for p from peer, so its paths are as they were
		}
		row.Impact, row.Reason = withdrawUnknown, why+"; whether the removal changes it is unknown"
		return row, true
	}
	removed := 0
	survivors := map[netip.Addr]string{} // a surviving source's peer to its recorded next hop
	for _, s := range srcs {
		s.Removed = s.peer == peer
		if s.Removed {
			removed++
		} else {
			survivors[s.peer] = s.NextHop
		}
		row.Paths = append(row.Paths, s.frrBGPForwardingPath)
	}
	if removed == 0 && !listed[peer] {
		return row, false
	}
	row.Impact, row.Reason = rateSources(v, r, srcs, removed, survivors, listed, remaining)
	return row, true
}

// rateSources rates a proven BGP row from its recorded sources, removed of
// them gone, and the route table's paths: listed names each peer the table
// lists a path from, and remaining are its paths that stay.
func rateSources(v *fwdView, r *fwdRow, srcs []fwdSource, removed int, survivors map[netip.Addr]string, listed map[netip.Addr]bool, remaining []frrbgp.RoutePath) (string, string) {
	p := r.prefix
	for _, s := range srcs {
		if !listed[s.peer] {
			return withdrawUnknown, fmt.Sprintf("the bundle records a path from peer %s as a source of the selected row, and the route table lists no path for %s from that peer, so the two do not describe one moment", s.peer, p)
		}
	}
	if removed == len(srcs) {
		if len(remaining) > 0 {
			return withdrawUnknown, fmt.Sprintf("every path the selected row rests on is removed, and the route table lists %s for %s; which one FRR would select and install is not computed", countOf(len(remaining), "other path", "other paths"), p)
		}
		return v.lost(r, "every path the selected row rests on is removed and the route table lists no other path", true)
	}
	// Some sources survive. Removing a path can change which of the rest BGP
	// selects, even when it was not a source, so a rating needs the paths that
	// stay to be exactly the surviving sources.
	for _, path := range remaining {
		nh, survives := survivors[path.Peer]
		if path.Source != frrbgp.RouteSourceLearned || path.Stale == frrbgp.StaleTrue || !survives {
			return withdrawUnknown, fmt.Sprintf("the route table lists a path for %s besides the surviving recorded sources, so which paths FRR would select is not computed", p)
		}
		if a, err := netip.ParseAddr(nh); err != nil || !slices.Equal(path.NextHops, []netip.Addr{a}) {
			return withdrawUnknown, fmt.Sprintf("the route table's path for %s from peer %s does not use the next hop the bundle records for that source, so the two do not describe one path", p, path.Peer)
		}
	}
	if len(remaining) != len(survivors) {
		return withdrawUnknown, fmt.Sprintf("the route table does not list exactly one path for %s from each surviving recorded source", p)
	}
	if removed == 0 {
		return fwdNone, fmt.Sprintf("the removed path is not one the selected row rests on, and the paths that stay for %s are exactly its recorded sources, so the selection stands", p)
	}
	// The row keeps its next hop only when every source, every path that
	// stays, and every leg its installation used name one address.
	nh, err := netip.ParseAddr(srcs[0].NextHop)
	same := err == nil && nh.Is4() && r.legs != nil
	for _, s := range srcs {
		same = same && s.NextHop == srcs[0].NextHop
	}
	for _, path := range remaining {
		same = same && slices.Equal(path.NextHops, []netip.Addr{nh})
	}
	for _, leg := range r.legs {
		same = same && leg.gateway == nh
	}
	if !same {
		return withdrawUnknown, "its recorded sources, the paths that stay in the route table, and the legs its installation used do not all name one next hop, which the producer's attribution does not tie to forwarding legs, so which legs survive is unknown"
	}
	return fwdRedundancyLost, fmt.Sprintf("%d of the %d paths the selected row rests on are removed; the surviving ones, the paths that stay, and its installed legs all use next hop %s, and the route table lists no other path for %s, so the row keeps its next hop with fewer sources", removed, len(srcs), nh, p)
}

// rateDependent rates a row by what its next hops resolve through, against
// the rows rated so far; direct holds the ratings of rows whose own paths the
// removal touches, and changed the rated rows other than none, sorted. It
// returns false when no next hop of the row can resolve through a changed row.
func rateDependent(v *fwdView, r *fwdRow, direct, rated map[netip.Prefix]frrBGPForwardingRow, changed []netip.Prefix) (frrBGPForwardingRow, bool) {
	first := slices.IndexFunc(changed, func(p netip.Prefix) bool { return p != r.prefix })
	if r.origin == "connected" || r.origin == "local" || first < 0 {
		return frrBGPForwardingRow{}, false
	}
	isChanged := func(p netip.Prefix) bool {
		row, ok := rated[p]
		return ok && p != r.prefix && row.Impact != fwdNone
	}
	switch {
	case r.problem != "":
		return unknownRow(r, r.problem+", so whether it resolves through "+changed[first].String()+", which the removal changes, is not known"), true
	case r.legs == nil:
		return unknownRow(r, "a next-hop resolution its installation used is not recorded, so whether it resolves through "+changed[first].String()+", which the removal changes, is not known"), true
	}
	// A leg resolves through a row only by a recorded edge to a selected row
	// that contains its gateway. A changed row holding the gateway that no
	// such edge names leaves the leg unknown.
	var through netip.Prefix
	for _, leg := range r.legs {
		q, named := v.byKey[leg.resolver] // never the zero key: a selected route has an ID
		ok := named && q.Contains(leg.gateway)
		if named && !ok && isChanged(q) {
			return unknownRow(r, fmt.Sprintf("a recorded edge resolves its gateway %s through %s, which the removal changes and which does not hold that gateway", leg.gateway, q)), true
		}
		// Every rated prefix is masked IPv4, so the rows holding the gateway
		// are its masks, which run in prefix order from the shortest.
		for bits := 0; leg.gateway.Is4() && bits <= 32; bits++ {
			if c := netip.PrefixFrom(leg.gateway, bits).Masked(); isChanged(c) && (!ok || c != q) {
				return unknownRow(r, fmt.Sprintf("its gateway %s lies in %s, which the removal changes, and no recorded edge resolves it through that row", leg.gateway, c)), true
			}
		}
		if ok && isChanged(q) {
			through = q
		}
	}
	if !through.IsValid() {
		return frrBGPForwardingRow{}, false
	}
	resolver := rated[through]
	row := unknownRow(r, "")
	row.ResolvesThrough = through.String()
	gw := r.legs[0].gateway
	switch prior, touched := direct[r.prefix]; {
	case len(r.legs) != 1:
		row.Reason = fmt.Sprintf("it has %d next hops and one resolves, by a recorded edge, through %s, which the removal changes; rows with more than one next hop resolving through a changed row are not rated", len(r.legs), through)
	case touched && prior.Impact != fwdNone:
		row.Reason = fmt.Sprintf("its own paths change and its next hop %s also resolves, by a recorded edge, through %s, which the removal changes; the two together are not rated", gw, through)
	case resolver.Impact == fwdRedundancyLost:
		row.Impact, row.Reason = fwdRedundancyLost, fmt.Sprintf("its next hop %s resolves, by a recorded edge, through %s, which keeps its next hop with fewer sources", gw, through)
	case resolver.Impact == fwdReachabilityLost && r.origin == "static":
		// through is reachability_lost only when no other selected row shares
		// an address with it, so none holds the gateway either.
		row.Impact, row.Reason = v.lost(r, fmt.Sprintf("its gateway %s resolves, by a recorded edge, only through %s, which loses everything it rests on, and no other selected row holds the gateway", gw, through), false)
	case resolver.Impact == fwdReachabilityLost:
		row.Reason = fmt.Sprintf("its BGP next hop %s resolves, by a recorded edge, through %s, which loses everything it rests on; BGP's next-hop tracking and best path are not computed", gw, through)
	default:
		row.Reason = fmt.Sprintf("its next hop %s resolves, by a recorded edge, through %s, whose rating is unknown", gw, through)
	}
	return row, true
}

// fwdSeverity orders ratings for the summary: any unknown row makes the
// summary unknown, and otherwise the most severe row decides it.
var fwdSeverity = map[string]int{fwdNone: 0, fwdRedundancyLost: 1, fwdReachabilityLost: 2, withdrawUnknown: 3}

// correlateForwarding rates a counterfactual's forwarding from the node's
// correlation bundle b, read at the collection time of the route table t. bc
// and tc are their manifest entries. It returns the summary rating, its
// reason, and the reading.
func correlateForwarding(b *frrbgp.Correlation, bc, tc frrospf.ManifestCapture, t frrbgp.RouteTable, peer netip.Addr, only *netip.Prefix) (string, string, *frrBGPForwarding) {
	fwd := &frrBGPForwarding{
		Basis:   fwdBasis,
		Bundle:  frrBGPEvidence{Source: bc.Source, CollectedAt: bc.CollectedAt.Format(time.RFC3339Nano)},
		BuildID: textsafe.Clean(b.Producer.BuildID),
		ReadAt:  tc.CollectedAt.Format(time.RFC3339Nano),
		Rows:    []frrBGPForwardingRow{},
	}
	v, why := readCorrelation(b, tc.CollectedAt, t.LocalAS)
	if why != "" {
		return withdrawUnknown, "the declared correlation bundle cannot rate forwarding here: " + why, fwd
	}
	paths := map[netip.Prefix][]frrbgp.RoutePath{}
	for _, e := range t.Routes {
		paths[e.Prefix] = e.Paths
	}
	fwd.Considered, fwd.NotRated = len(v.rows), v.notRated
	fwd.Rows = rateForwarding(v, paths, peer, only)
	worst := fwdNone
	counts := map[string]int{}
	for _, r := range fwd.Rows {
		counts[r.Impact]++
		if fwdSeverity[r.Impact] > fwdSeverity[worst] {
			worst = r.Impact
		}
	}
	reason := fmt.Sprintf("read from the declared correlation bundle at the route table's collection time, not authenticated: of %d selected rows in table 254, %d %s, %d %s, %d %s, and %d listed %s; the rest are untouched, and %d other selected rows are outside the rated scope",
		fwd.Considered, counts[fwdReachabilityLost], fwdReachabilityLost, counts[fwdRedundancyLost], fwdRedundancyLost,
		counts[withdrawUnknown], withdrawUnknown, counts[fwdNone], fwdNone, fwd.NotRated)
	return worst, reason, fwd
}

// renderFRRBGPForwarding writes the rated rows of a counterfactual after its
// forwarding impact line. It lists frrBGPLearnedLimit rows; the JSON keeps all.
func renderFRRBGPForwarding(b *strings.Builder, f *frrBGPForwarding) {
	if f == nil {
		return
	}
	clean := textsafe.Clean
	fmt.Fprintf(b, "  forwarding read from correlation bundle %s, collected %s, at %s: declared evidence, not authenticated; producer build %s\n",
		clean(f.Bundle.Source), clean(f.Bundle.CollectedAt), clean(f.ReadAt), clean(f.BuildID))
	for i, r := range f.Rows {
		if i == frrBGPLearnedLimit {
			fmt.Fprintf(b, "  %d more forwarding rows; see --json\n", len(f.Rows)-i)
			break
		}
		fmt.Fprintf(b, "  forwarding row %s (%s) %s: %s\n", clean(r.Prefix), clean(r.Origin), r.Impact, clean(r.Reason))
		for _, p := range r.Paths {
			state := "kept"
			if p.Removed {
				state = "removed"
			}
			fmt.Fprintf(b, "    recorded source: path from peer %s, next hop %s, %s\n", clean(p.Peer), clean(p.NextHop), state)
		}
	}
}

// correlatedLines replace the lines of a counterfactual's limitations and of
// the report's not-read list that a correlation bundle supersedes.
var correlatedLines = map[string][]string{
	frrBGPWithdrawForwardingLimit:    frrBGPForwardingLimitations,
	frrBGPSessionForwardingLimit:     frrBGPForwardingLimitations,
	frrBGPWithdrawOtherPrefixesLimit: {"other prefixes are rated only at this node, through the next-hop resolutions the correlation bundle records; aggregation, conditional advertisement, and policy are not in the evidence"},
	frrBGPSessionScopeLimit:          {"only IPv4 unicast in the default VRF is read, though the same session may carry other families or VRFs; routes at other routers, aggregates, and conditional advertisement are not rated, and a next hop that resolves through a removed prefix is rated only at this node, through the correlation bundle's recorded resolutions"},
	frrBGPNotReadInstallation:        {"kernel routing table and FIB: not read; installation is read only from the correlation bundle's declared records, for forwarding ratings, and a learned route is FRR's BGP table, not an installed route"},
}

// correlatedLimits returns base with the lines a correlation bundle
// supersedes replaced.
func correlatedLimits(base []string) []string {
	var out []string
	for _, l := range base {
		if r, ok := correlatedLines[l]; ok {
			out = append(out, r...)
		} else {
			out = append(out, l)
		}
	}
	return out
}
