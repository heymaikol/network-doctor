//go:build linux

package diagnostic

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Route intelligence on Linux asks the kernel the same question `ip route get`
// asks: an RTM_GETROUTE request carrying one destination, answered by the FIB
// lookup the kernel would perform for a real packet. That is deliberate. The
// alternative is reading every table and every policy rule and reimplementing
// the selection, which would be a second, worse copy of the kernel's answer,
// and which would be wrong the moment a rule netdoc did not model exists.
//
// The socket is netlink, not a subprocess. The routing table is not
// human-readable output to parse here: it is a machine interface the kernel
// serves without privileges, and it is namespace-aware, so a lookup made
// inside one of the simulator's network namespaces answers for that namespace.

// netlinkTimeout bounds one kernel exchange. A local socket answers in
// microseconds; this exists so a wedged one cannot spend a probe's budget.
const netlinkTimeout = 500 * time.Millisecond

// netlinkReplyMax bounds one reply or route dump. A route answer is a few
// hundred bytes and a link answer with all its statistics is a few thousand.
// Non-dump exchanges start with netlinkInitialReply and retry once at
// netlinkReplyMax if MSG_TRUNC reports a larger reply.
const (
	netlinkInitialReply = 4 << 10
	netlinkDumpChunk    = 32 << 10
	netlinkReplyMax     = 64 << 10
)

var (
	errNetlinkTruncated   = errors.New("netlink reply is truncated")
	errDumpChunkTruncated = errors.New("route dump chunk is truncated")
)

const (
	nlMsgHdrLen    = unix.SizeofNlMsghdr
	rtMsgLen       = unix.SizeofRtMsg
	ifInfoMsgLen   = unix.SizeofIfInfomsg
	rtAttrHdrLen   = unix.SizeofRtAttr
	iflaAddress    = 0x1  // IFLA_ADDRESS
	iflaLinkInfo   = 0x12 // IFLA_LINKINFO
	iflaInfoKind   = 0x1  // IFLA_INFO_KIND, nested inside IFLA_LINKINFO
	iflaIfName     = 0x3  // IFLA_IFNAME
	iflaMTU        = 0x4  // IFLA_MTU
	rtmFLookupTbl  = 0x1000
	rtaNHID        = 30 // RTA_NH_ID, a nexthop object rather than an inline gateway
	netlinkAlignTo = 4
	// IP tunnel ARP hardware types whose IFLA_ADDRESS holds an IP prefix rather
	// than a link-layer address, matching net/interface_linux.go.
	arphrdIPv4IPv4 = 768
	arphrdIPv6IPv6 = 769
	arphrdIPv6IPv4 = 776
	arphrdGREIPv4  = 778
	arphrdGREIPv6  = 823
)

func nlAlign(n int) int { return (n + netlinkAlignTo - 1) &^ (netlinkAlignTo - 1) }

// routeFailureCause and the route decision below read different things for
// different questions, so they stay separate: one classifies a failed default
// path from the whole table, the other asks about one destination.

// lookupRouteDecision asks the kernel which route one destination takes, for
// the flow this run actually makes.
//
// source is the local address the pass binds its dials to, and it is part of
// the question rather than decoration: `ip rule from <address> lookup <table>`
// is policy routing's commonest shape, and the FIB lookup resolves it only
// when the lookup carries the source the packet would carry. Asking without
// one under --iface would describe a path the run never took.
//
// A kernel that refuses the constrained question is asked the plain one
// instead. The answer is then the machine's own decision rather than this
// flow's, which is exactly what every unbound run already records, and is
// better than reporting no route intelligence at all.
//
// "No route" is deliberately not one of the refusals. The kernel answering
// that nothing leads to the destination from this source is an answer, and it
// is the right one: the source is an address of this machine that the run's
// own sockets bind to, so a flow the kernel will not route is a flow the probe
// will not make either. Retrying unconstrained there would replace the truth
// about this run with a path it never used.
func lookupRouteDecision(dst, source net.IP) (RouteDecision, bool) {
	return lookupRouteDecisionWith(nil, dst, source)
}

// lookupRouteDecisionWith is lookupRouteDecision reading interface facts
// through links, which a pass shares across its lookups. A nil links reads
// them every time.
func lookupRouteDecisionWith(links *linkCache, dst, source net.IP) (RouteDecision, bool) {
	addr, ok := netip.AddrFromSlice(dst)
	if !ok {
		return RouteDecision{}, false
	}
	addr = addr.Unmap()
	src := routeQuerySource(addr, source)
	decision, ok := routeLookup(addr, src, 0, links)
	if !ok && src.IsValid() {
		return routeLookup(addr, netip.Addr{}, 0, links)
	}
	return decision, ok
}

// lookupScopedRouteDecision is lookupRouteDecision for a link-local
// destination reached through the interface its zone names. The lookup
// carries that interface as RTA_OIF, which is what a socket connected to
// fe80::1%eth0 is bound to, and the kernel matches a link-local destination
// strictly against it. An answer naming any other interface is discarded
// rather than reported: no route evidence beats evidence for another link.
func lookupScopedRouteDecision(dst, source net.IP, zone string) (RouteDecision, bool) {
	return lookupScopedRouteDecisionWith(nil, dst, source, zone)
}

// lookupScopedRouteDecisionWith is lookupScopedRouteDecision reading interface
// facts through links, as lookupRouteDecisionWith does.
func lookupScopedRouteDecisionWith(links *linkCache, dst, source net.IP, zone string) (RouteDecision, bool) {
	addr, ok := netip.AddrFromSlice(dst)
	ifi, err := zoneInterface(zone)
	if !ok || err != nil {
		return RouteDecision{}, false
	}
	addr = addr.Unmap()
	src := routeQuerySource(addr, source)
	decision, ok := routeLookup(addr, src, ifi.Index, links)
	if !ok && src.IsValid() {
		decision, ok = routeLookup(addr, netip.Addr{}, ifi.Index, links)
	}
	if !ok || !decision.Unreachable && decision.Iface != ifi.Name {
		return RouteDecision{}, false
	}
	return decision, true
}

// zoneInterface reads a zone the way Go's dialer does: an interface name
// first, then a numeric index.
func zoneInterface(zone string) (*net.Interface, error) {
	ifi, err := net.InterfaceByName(zone)
	if err == nil {
		return ifi, nil
	}
	index, convErr := strconv.Atoi(zone)
	if convErr != nil {
		return nil, err
	}
	return net.InterfaceByIndex(index)
}

// routeQuerySource is the source address a lookup for dst may carry: the
// pass's own binding, when there is one and it is in dst's family. A source in
// the other family is not a constraint the kernel could apply to this lookup,
// so it is dropped rather than sent.
func routeQuerySource(dst netip.Addr, source net.IP) netip.Addr {
	src, ok := netip.AddrFromSlice(source)
	if !ok {
		return netip.Addr{}
	}
	if src = src.Unmap(); src.Is4() != dst.Is4() {
		return netip.Addr{}
	}
	return src
}

// routeLookupRequest builds the rtmsg body of one lookup: a destination, the
// source the flow would carry when there is one, and the output interface a
// scoped destination is bound to when oif is not 0.
//
// dst_len is the length of the address supplied, which is how a lookup asks
// about one host rather than about a prefix. src_len says the same about the
// source, and both have to be set or the kernel reads the attribute as a
// prefix of length zero and the constraint is silently lost.
func routeLookupRequest(dst, src netip.Addr, oif int) []byte {
	family, raw := uint8(unix.AF_INET), dst.AsSlice()
	if !dst.Is4() {
		family = unix.AF_INET6
	}
	body := make([]byte, rtMsgLen)
	body[0] = family
	body[1] = uint8(len(raw) * 8) // #nosec G115 -- an IP address is 4 or 16 bytes, so this is 32 or 128
	binary.NativeEndian.PutUint32(body[8:], rtmFLookupTbl)
	body = append(body, rtAttr(unix.RTA_DST, raw)...)
	if src.IsValid() {
		srcRaw := src.AsSlice()
		body[2] = uint8(len(srcRaw) * 8) // #nosec G115 -- an IP address is 4 or 16 bytes
		body = append(body, rtAttr(unix.RTA_SRC, srcRaw)...)
	}
	if oif > 0 {
		body = append(body, rtAttr(unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(oif)))...) // #nosec G115 -- a positive interface index
	}
	return body
}

// routeLookup performs one RTM_GETROUTE exchange, optionally constrained to a
// source address and an output interface.
func routeLookup(dst, src netip.Addr, oif int, links *linkCache) (RouteDecision, bool) {
	var scratch [netlinkInitialReply]byte
	raw, seq, err := netlinkExchangeRaw(unix.RTM_GETROUTE, routeLookupRequest(dst, src, oif), scratch[:], netlinkReplyMax)
	if err != nil {
		return RouteDecision{}, false
	}
	decision, ok, err := parseRouteReplyRaw(raw, seq, links)
	if err != nil {
		if unreachableNetlinkError(err) {
			return RouteDecision{Unreachable: true}, true
		}
		return RouteDecision{}, false
	}
	// A lookup that supplied the source is answered without RTA_PREFSRC,
	// since the kernel has no selection left to report. The address the flow
	// leaves from is still known: it is the one the question carried.
	if ok && decision.Source == nil && !decision.Unreachable && src.IsValid() {
		decision.Source = net.IP(src.AsSlice())
	}
	return decision, ok
}

// parseRouteReply reads the kernel's answer into a decision. It takes the
// first RTM_NEWROUTE in the reply after validating every route message in it:
// a lookup for one destination is answered with one route, and a multipath
// route reports its chosen next hop there.
func parseRouteReply(replies []netlinkMessage, dst netip.Addr, links *linkCache) (RouteDecision, bool) {
	var first RouteDecision
	var firstOIF int
	var firstHasOIF bool
	var hasFirst bool
	for _, msg := range replies {
		dec, oif, hasOIF, ok, err := parseRouteMessageFields(msg)
		if err != nil {
			return RouteDecision{}, false
		}
		if ok && !hasFirst {
			first, firstOIF, firstHasOIF, hasFirst = dec, oif, hasOIF, true
		}
	}
	if !hasFirst {
		return RouteDecision{}, false
	}
	return finishRouteDecision(first, firstOIF, firstHasOIF, links), true
}

func parseRouteReplyRaw(raw []byte, seq uint32, links *linkCache) (RouteDecision, bool, error) {
	var first RouteDecision
	var firstOIF int
	var firstHasOIF bool
	var hasFirst bool
	var multi bool
	var terminated bool
	for len(raw) > 0 {
		msg, rest, done, err := nextNetlinkMessage(raw, seq)
		if err != nil {
			return RouteDecision{}, false, err
		}
		if done {
			terminated = msg.Type == unix.NLMSG_DONE
			break
		}
		if msg.Flags&unix.NLM_F_MULTI != 0 {
			multi = true
		}
		if msg.Type == unix.RTM_NEWROUTE {
			dec, oif, hasOIF, ok, err := parseRouteMessageFields(msg)
			if err != nil {
				return RouteDecision{}, false, err
			}
			if ok && !hasFirst {
				first, firstOIF, firstHasOIF, hasFirst = dec, oif, hasOIF, true
			}
		}
		raw = rest
	}
	if multi && !terminated {
		return RouteDecision{}, false, errNetlinkTruncated
	}
	if !hasFirst {
		return RouteDecision{}, false, nil
	}
	return finishRouteDecision(first, firstOIF, firstHasOIF, links), true, nil
}

func finishRouteDecision(out RouteDecision, oif int, hasOIF bool, links *linkCache) RouteDecision {
	if out.Unreachable {
		return out
	}
	var facts ifaceFacts
	if hasOIF {
		out.Iface, out.MTU, facts = links.get(oif)
	}
	out.Tunnel, out.TunnelKind = classifyTunnel(facts)
	return out
}

func parseRouteMessageFields(msg netlinkMessage) (out RouteDecision, oif int, hasOIF bool, ok bool, err error) {
	if msg.Type != unix.RTM_NEWROUTE {
		return RouteDecision{}, 0, false, false, nil
	}
	if len(msg.Data) < rtMsgLen {
		return RouteDecision{}, 0, false, false, errNetlinkTruncated
	}
	// The three route types that answer "nothing leads there". RTN_THROW
	// is deliberately not among them: it tells the kernel to abandon this
	// table and carry on with the next rule, so a later table may well
	// route the destination, and reporting it as no route would be netdoc
	// answering a question the lookup had not finished asking. An
	// unresolved throw comes back as ENETUNREACH instead, which is caught
	// where the exchange fails.
	unreachable := false
	switch msg.Data[7] { // rtm_type
	case unix.RTN_UNREACHABLE, unix.RTN_BLACKHOLE, unix.RTN_PROHIBIT:
		unreachable = true
	}
	// The matched prefix is deliberately not read here. A route lookup
	// reply carries rtm_dst_len, but the kernel echoes the length the
	// request asked about rather than the length of the entry it matched:
	// every answer to a host lookup comes back as /32 or /128, whatever
	// the table holds. Reconstructing a prefix from it would report every
	// destination as a host route, so Prefix stays unset on this platform
	// and routeReason answers from the path instead.
	// rtm_table is a byte and saturates at 253 for a table id that needs
	// RTA_TABLE to be expressed, so the attribute wins where both exist.
	table := uint32(msg.Data[4])
	for attrs := msg.Data[rtMsgLen:]; len(attrs) > 0; {
		attr, rest, attrErr := nextNetlinkAttr(attrs)
		if attrErr != nil {
			return RouteDecision{}, 0, false, false, attrErr
		}
		attrs = rest
		switch attr.Type {
		case unix.RTA_OIF:
			if len(attr.Value) != 4 {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable {
				oif = int(binary.NativeEndian.Uint32(attr.Value))
				hasOIF = true
			}
		case unix.RTA_GATEWAY:
			if len(attr.Value) != net.IPv4len && len(attr.Value) != net.IPv6len {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable {
				out.Gateway = netlinkIP(attr.Value)
			}
		// A next hop in the other address family, which is how an IPv4
		// route reached through an IPv6 neighbour is expressed. It is a
		// next hop like any other, and reading only RTA_GATEWAY would
		// leave the decision looking gatewayless and be reported as
		// on-link when the kernel named a router.
		case unix.RTA_VIA:
			if len(attr.Value) < 2 {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			fam := binary.NativeEndian.Uint16(attr.Value)
			if (fam == unix.AF_INET && len(attr.Value)-2 != net.IPv4len) ||
				(fam == unix.AF_INET6 && len(attr.Value)-2 != net.IPv6len) {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable && out.Gateway == nil {
				out.Gateway = netlinkVia(attr.Value)
			}
		case unix.RTA_PREFSRC:
			if len(attr.Value) != net.IPv4len && len(attr.Value) != net.IPv6len {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable {
				out.Source = netlinkIP(attr.Value)
			}
		case unix.RTA_PRIORITY:
			if len(attr.Value) != 4 {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable {
				out.Metric, out.MetricKnown = int(binary.NativeEndian.Uint32(attr.Value)), true
			}
		case unix.RTA_TABLE:
			if len(attr.Value) != 4 {
				return RouteDecision{}, 0, false, false, errNetlinkTruncated
			}
			if !unreachable {
				table = binary.NativeEndian.Uint32(attr.Value)
			}
		}
	}
	if unreachable {
		return RouteDecision{Unreachable: true}, 0, false, true, nil
	}
	out.Table, out.TableKnown = routeTableName(table)
	return out, oif, hasOIF, true, nil
}

// linkAcquire is one acquisition of an interface: its name and MTU, and the
// facts that classify it. It is a variable so a test can count how often a
// decision reads an interface, without a live kernel.
var linkAcquire = func(index int) (string, int, ifaceFacts) {
	return linkFacts(index)
}

// linkCache holds the interfaces one diagnostic pass has read, one acquisition
// per interface index. Several destinations often leave by the same interface,
// and each would otherwise repeat the kernel exchange and the lookup by name.
//
// It is created per pass by newPassRouteLookups, so it lives exactly as long as
// the route cache beside it. Watch Mode reads every interface again on the
// next pass, and an index is never keyed by name, since a name can be reused.
type linkCache struct {
	// mu guards only the map, never an acquisition, so interfaces that differ
	// are read concurrently.
	mu    sync.Mutex
	links map[int]*linkAnswer
}

// linkAnswer is one interface's acquisition, readable once done is closed. A
// failed or partial read is kept too: the fallback is part of the answer, and
// asking again within the pass would only repeat it.
type linkAnswer struct {
	done  chan struct{}
	name  string
	mtu   int
	facts ifaceFacts
}

func newLinkCache() *linkCache {
	return &linkCache{links: map[int]*linkAnswer{}}
}

// get returns one interface's name, MTU, and classification facts, acquiring
// them once per index. A nil cache acquires them every time, as lookups made
// outside a pass always have.
func (c *linkCache) get(index int) (string, int, ifaceFacts) {
	if c == nil {
		return linkAcquire(index)
	}
	c.mu.Lock()
	answer, seen := c.links[index]
	if !seen {
		answer = &linkAnswer{done: make(chan struct{})}
		c.links[index] = answer
	}
	c.mu.Unlock()
	if seen {
		<-answer.done
		return answer.name, answer.mtu, answer.facts
	}
	defer close(answer.done)
	answer.name, answer.mtu, answer.facts = linkAcquire(index)
	return answer.name, answer.mtu, answer.facts
}

// newPassRouteLookups returns one pass's destination and zoned route lookups.
// Both draw interface facts from the same cache, created here, so the cache
// belongs to the pass that builds the probes and to no other.
var newPassRouteLookups = func() (
	func(dst, source net.IP) (RouteDecision, bool),
	func(dst, source net.IP, zone string) (RouteDecision, bool),
) {
	links := newLinkCache()
	return func(dst, source net.IP) (RouteDecision, bool) {
			return lookupRouteDecisionWith(links, dst, source)
		}, func(dst, source net.IP, zone string) (RouteDecision, bool) {
			return lookupScopedRouteDecisionWith(links, dst, source, zone)
		}
}

// routeTableName spells the routing table a decision came from, and says
// whether the kernel named one at all. The three the kernel reserves get their
// names; any other id is reported as its number, because a numbered table is
// exactly what policy routing installs and a diagnosis that hid the number
// would hide the whole point. The main table is spelled as empty, since a
// decision from it is the unremarkable case and saying so on every row would
// be noise.
//
// RT_TABLE_UNSPEC is the one id that is not an answer. It is the kernel
// leaving the field alone, and it comes back as unknown rather than as the
// main table: "this came from main" and "nobody said" are different facts, and
// only the first one distinguishes a flow that stayed in the ordinary routing
// domain from one that a rule sent elsewhere.
func routeTableName(id uint32) (string, bool) {
	switch id {
	case unix.RT_TABLE_UNSPEC:
		return "", false
	case unix.RT_TABLE_MAIN:
		return "", true
	case unix.RT_TABLE_LOCAL:
		return "local", true
	case unix.RT_TABLE_DEFAULT:
		return "default", true
	}
	return "table " + strconv.FormatUint(uint64(id), 10), true
}

// linkFacts reads one interface's name, MTU, and classification facts by
// index from a single RTM_GETLINK exchange. Everything it cannot read stays
// zero, which every caller reads as unknown rather than as a value.
func linkFacts(index int) (name string, mtu int, facts ifaceFacts) {
	if index <= 0 {
		return "", 0, ifaceFacts{}
	}
	body := make([]byte, ifInfoMsgLen)
	body[0] = unix.AF_UNSPEC
	// #nosec G115 -- guarded above: a positive interface index is a uint32 in the kernel
	binary.NativeEndian.PutUint32(body[4:], uint32(index)) // ifi_index
	var scratch [netlinkInitialReply]byte
	raw, seq, err := netlinkExchangeRaw(unix.RTM_GETLINK, body, scratch[:], netlinkReplyMax)
	if err == nil {
		if name, mtu, facts, err = parseLinkReplyRaw(raw, seq); err == nil {
			return name, mtu, facts
		}
	}
	// The kernel knows this index; a failed query or unusable reply is not a
	// missing interface, so fall back to the portable interface list rather
	// than reporting an unnamed path.
	if ifi, ifErr := net.InterfaceByIndex(index); ifErr == nil {
		return ifi.Name, ifi.MTU, ifaceFacts{
			Name:         ifi.Name,
			PointToPoint: ifi.Flags&net.FlagPointToPoint != 0,
			Loopback:     ifi.Flags&net.FlagLoopback != 0,
			NoLinkLayer:  len(ifi.HardwareAddr) == 0,
		}
	}
	return "", 0, ifaceFacts{}
}

func parseLinkReplyRaw(raw []byte, seq uint32) (name string, mtu int, facts ifaceFacts, err error) {
	var hasFirst bool
	var multi bool
	var terminated bool
	for len(raw) > 0 {
		msg, rest, done, msgErr := nextNetlinkMessage(raw, seq)
		if msgErr != nil {
			return "", 0, ifaceFacts{}, msgErr
		}
		if done {
			terminated = msg.Type == unix.NLMSG_DONE
			break
		}
		if msg.Flags&unix.NLM_F_MULTI != 0 {
			multi = true
		}
		if msg.Type == unix.RTM_NEWLINK {
			n, m, f, linkErr := parseLinkMessage(msg.Data)
			if linkErr != nil {
				return "", 0, ifaceFacts{}, linkErr
			}
			if !hasFirst {
				name, mtu, facts, hasFirst = n, m, f, true
			}
		}
		raw = rest
	}
	if multi && !terminated {
		return "", 0, ifaceFacts{}, errNetlinkTruncated
	}
	if !hasFirst {
		return "", 0, ifaceFacts{}, errNetlinkTruncated
	}
	return name, mtu, facts, nil
}

func parseLinkMessage(data []byte) (name string, mtu int, facts ifaceFacts, err error) {
	if len(data) < ifInfoMsgLen {
		return "", 0, ifaceFacts{}, errNetlinkTruncated
	}
	ifiType := binary.NativeEndian.Uint16(data[2:4])
	ifiFlags := binary.NativeEndian.Uint32(data[8:12])
	hasLinkLayer := false
	var kind string
	for attrs := data[ifInfoMsgLen:]; len(attrs) > 0; {
		attr, rest, attrErr := nextNetlinkAttr(attrs)
		if attrErr != nil {
			return "", 0, ifaceFacts{}, attrErr
		}
		attrs = rest
		switch attr.Type {
		case iflaAddress:
			if hasHardwareAddr(ifiType, attr.Value) {
				hasLinkLayer = true
			}
		case iflaIfName:
			name = nullTerminated(attr.Value)
		case iflaMTU:
			if len(attr.Value) != 4 {
				return "", 0, ifaceFacts{}, errNetlinkTruncated
			}
			mtu = int(binary.NativeEndian.Uint32(attr.Value))
		case iflaLinkInfo:
			// IFLA_INFO_KIND is the kernel's own name for the device type
			// ("wireguard", "tun", "gre", "bridge"). It is the structural
			// answer that keeps tunnel detection off interface names.
			for nested := attr.Value; len(nested) > 0; {
				na, nRest, nErr := nextNetlinkAttr(nested)
				if nErr != nil {
					return "", 0, ifaceFacts{}, nErr
				}
				nested = nRest
				if na.Type == iflaInfoKind {
					kind = nullTerminated(na.Value)
				}
			}
		}
	}
	if name == "" {
		return "", 0, ifaceFacts{}, errNetlinkTruncated
	}
	facts = ifaceFacts{
		Name:         name,
		Kind:         kind,
		PointToPoint: ifiFlags&unix.IFF_POINTOPOINT != 0,
		Loopback:     ifiFlags&unix.IFF_LOOPBACK != 0,
		NoLinkLayer:  !hasLinkLayer,
	}
	return name, mtu, facts, nil
}

// hasHardwareAddr reports whether an IFLA_ADDRESS value represents a real
// hardware address, using the same IP-tunnel and all-zero filters as Go's
// net/interface_linux.go.
func hasHardwareAddr(ifiType uint16, addr []byte) bool {
	switch len(addr) {
	case net.IPv4len:
		switch ifiType {
		case arphrdIPv4IPv4, arphrdGREIPv4, arphrdIPv6IPv4:
			return false
		}
	case net.IPv6len:
		switch ifiType {
		case arphrdIPv6IPv6, arphrdGREIPv6:
			return false
		}
	}
	for _, b := range addr {
		if b != 0 {
			return true
		}
	}
	return false
}

// defaultRoutesFor reads main-table defaults only. IPv4's /proc view has that
// scope; IPv6's spans tables without identifying them, so use netlink there.
// Policy-selected decisions cannot be compared against this inventory.
func defaultRoutesFor(family string) []defaultRouteState {
	if family == counterfactualIPv6 {
		body := make([]byte, rtMsgLen)
		body[0] = unix.AF_INET6
		replies, err := netlinkExchangeFlags(unix.RTM_GETROUTE, body, unix.NLM_F_DUMP)
		if err != nil {
			return nil
		}
		return mainIPv6Defaults(replies, func(index int) string {
			if iface, err := net.InterfaceByIndex(index); err == nil {
				return iface.Name
			}
			return ""
		})
	}
	raw, err := os.ReadFile(procIPv4Routes)
	if err != nil {
		return nil
	}
	return parseDefaultRoutes(raw)
}

func mainIPv6Defaults(replies []netlinkMessage, interfaceName func(int) string) []defaultRouteState {
	var out []defaultRouteState
	for _, msg := range replies {
		if msg.Type != unix.RTM_NEWROUTE {
			continue
		}
		if len(msg.Data) < rtMsgLen {
			return nil
		}
		if msg.Data[0] != unix.AF_INET6 || msg.Data[1] != 0 || msg.Data[2] != 0 || msg.Data[7] != unix.RTN_UNICAST {
			continue
		}
		table := uint32(msg.Data[4])
		var route defaultRouteState
		var oif int
		var hasOIF bool
		multipath := false
		for attrs := msg.Data[rtMsgLen:]; len(attrs) > 0; {
			attr, attrRest, err := nextNetlinkAttr(attrs)
			if err != nil {
				return nil
			}
			attrs = attrRest
			switch attr.Type {
			case unix.RTA_TABLE:
				if len(attr.Value) != 4 {
					return nil
				}
				table = binary.NativeEndian.Uint32(attr.Value)
			case unix.RTA_OIF:
				if len(attr.Value) != 4 {
					return nil
				}
				oif = int(binary.NativeEndian.Uint32(attr.Value))
				hasOIF = true
			case unix.RTA_GATEWAY:
				if len(attr.Value) != net.IPv4len && len(attr.Value) != net.IPv6len {
					return nil
				}
				route.gateway = netlinkIP(attr.Value)
			case unix.RTA_PRIORITY:
				if len(attr.Value) != 4 {
					return nil
				}
				route.metric = uint64(binary.NativeEndian.Uint32(attr.Value))
			case unix.RTA_MULTIPATH, rtaNHID:
				multipath = true
			}
		}
		if table != unix.RT_TABLE_MAIN {
			continue
		}
		// An unrepresented competitor could win. Do not rank a partial set.
		if multipath || !hasOIF {
			return nil
		}
		route.iface = interfaceName(oif)
		if route.iface == "" {
			return nil
		}
		out = append(out, route)
	}
	return out
}

// netlinkMessage is one message out of a netlink reply, split from the stream
// here rather than borrowed from a helper so the same walker serves route
// messages, link messages, and the nested attributes inside them.
type netlinkMessage struct {
	Type  uint16
	Flags uint16
	Data  []byte
}

type netlinkAttr struct {
	Type  uint16
	Value []byte
}

// nextNetlinkAttr decodes the next rtattr from b without allocating a slice.
// Any truncated header, invalid length, or incomplete alignment padding fails
// with errNetlinkTruncated so callers never accept partial evidence.
func nextNetlinkAttr(b []byte) (attr netlinkAttr, rest []byte, err error) {
	if len(b) < rtAttrHdrLen {
		return netlinkAttr{}, nil, errNetlinkTruncated
	}
	length := int(binary.NativeEndian.Uint16(b[0:2]))
	if length < rtAttrHdrLen || length > len(b) {
		return netlinkAttr{}, nil, errNetlinkTruncated
	}
	aligned := nlAlign(length)
	if aligned > len(b) {
		return netlinkAttr{}, nil, errNetlinkTruncated
	}
	attr = netlinkAttr{
		Type:  binary.NativeEndian.Uint16(b[2:4]) & 0x3fff, // strip NESTED/BYTEORDER
		Value: b[rtAttrHdrLen:length],
	}
	if aligned < len(b) {
		rest = b[aligned:]
	}
	return attr, rest, nil
}

// netlinkAttrs walks a run of rtattr structures. A length that does not fit
// what is left ends the walk rather than panicking: this parses bytes from the
// kernel, and a parser for kernel bytes still has to be a parser.
func netlinkAttrs(b []byte) []netlinkAttr {
	var out []netlinkAttr
	for len(b) > 0 {
		attr, rest, err := nextNetlinkAttr(b)
		if err != nil {
			return out
		}
		out = append(out, attr)
		b = rest
	}
	return out
}

// nextNetlinkMessage decodes one message from b, validating framing, sequence
// numbers, and kernel error payloads without allocating a message slice.
func nextNetlinkMessage(b []byte, wantSeq uint32) (msg netlinkMessage, rest []byte, done bool, err error) {
	if len(b) < nlMsgHdrLen {
		return netlinkMessage{}, nil, false, errNetlinkTruncated
	}
	rawLen := binary.NativeEndian.Uint32(b[0:4])
	if rawLen < nlMsgHdrLen || uint64(rawLen) > uint64(len(b)) {
		return netlinkMessage{}, nil, false, errNetlinkTruncated
	}
	length := int(rawLen)
	aligned := nlAlign(length)
	if aligned > len(b) {
		return netlinkMessage{}, nil, false, errNetlinkTruncated
	}
	msgType := binary.NativeEndian.Uint16(b[4:6])
	flags := binary.NativeEndian.Uint16(b[6:8])
	seq := binary.NativeEndian.Uint32(b[8:12])
	if wantSeq != 0 && seq != wantSeq {
		return netlinkMessage{}, nil, false, errors.New("unexpected netlink reply sequence")
	}
	if flags&unix.NLM_F_DUMP_INTR != 0 {
		return netlinkMessage{}, nil, false, errors.New("interrupted netlink dump")
	}
	if aligned < len(b) {
		rest = b[aligned:]
	}
	data := b[nlMsgHdrLen:length]
	switch msgType {
	case unix.NLMSG_DONE:
		if len(data) > 0 && len(data) < 4 {
			return netlinkMessage{}, nil, false, errNetlinkTruncated
		}
		if len(data) >= 4 && binary.NativeEndian.Uint32(data[0:4]) != 0 {
			return netlinkMessage{}, nil, false, errors.New("netlink dump failed")
		}
		if len(rest) != 0 {
			return netlinkMessage{}, nil, false, errNetlinkTruncated
		}
		return netlinkMessage{Type: msgType, Flags: flags}, nil, true, nil
	case unix.NLMSG_ERROR:
		if err := netlinkErrorPayload(data); err != nil {
			return netlinkMessage{}, nil, false, err
		}
		if len(rest) != 0 {
			return netlinkMessage{}, nil, false, errNetlinkTruncated
		}
		return netlinkMessage{Type: msgType, Flags: flags}, nil, true, nil
	}
	return netlinkMessage{Type: msgType, Flags: flags, Data: data}, rest, false, nil
}

// netlinkMessages splits a reply buffer into messages, and reports the kernel's
// own error when the reply is one. Any truncated framing is rejected.
func netlinkMessages(b []byte) ([]netlinkMessage, error) {
	return netlinkMessagesSeq(b, 0)
}

func netlinkMessagesSeq(b []byte, wantSeq uint32) ([]netlinkMessage, error) {
	var out []netlinkMessage
	for len(b) > 0 {
		msg, rest, done, err := nextNetlinkMessage(b, wantSeq)
		if err != nil {
			return nil, err
		}
		if done {
			return out, nil
		}
		out = append(out, msg)
		b = rest
	}
	return out, nil
}

// netlinkErrorPayload decodes an NLMSG_ERROR payload: negated errno, or zero
// for a success acknowledgement.
func netlinkErrorPayload(data []byte) error {
	if len(data) < 4 {
		return errors.New("netlink error message is truncated")
	}
	// The kernel reports errno negated. Zero is the acknowledgement
	// that a request with no reply body succeeded.
	// #nosec G115 -- the kernel writes a negated errno here, so the
	// round trip through int32 is the documented encoding rather than
	// a narrowing conversion.
	code := int32(binary.NativeEndian.Uint32(data[0:4]))
	if code != 0 {
		return unix.Errno(-code) // #nosec G115 -- a negated errno is small and positive once flipped
	}
	return nil
}

// netlinkExchangeFlags sends one request and reads its reply. The socket is
// opened and closed per exchange: the run's route cache means a pass makes a
// handful of these, and a short-lived socket cannot outlive the namespace it
// was opened in.
func netlinkExchangeFlags(msgType uint16, body []byte, flags uint16) ([]netlinkMessage, error) {
	if flags&unix.NLM_F_DUMP != 0 {
		return netlinkExchangeDump(msgType, body, flags, min(netlinkDumpChunk, netlinkReplyMax), netlinkReplyMax)
	}
	raw, seq, err := netlinkExchangeRaw(msgType, body, make([]byte, netlinkInitialReply), netlinkReplyMax)
	if err != nil {
		return nil, err
	}
	return netlinkMessagesSeq(raw, seq)
}

func openNetlinkSocket(timeout time.Duration) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if err := setNetlinkRecvTimeout(fd, timeout); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func sendNetlinkRequest(fd int, msgType, flags uint16, seq uint32, body []byte) error {
	request := make([]byte, nlMsgHdrLen+len(body))
	// #nosec G115 -- the request is a header plus a body this file builds, tens of bytes
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], msgType)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST|flags)
	binary.NativeEndian.PutUint32(request[8:12], seq)
	copy(request[nlMsgHdrLen:], body)
	return unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func setNetlinkRecvTimeout(fd int, rem time.Duration) error {
	if rem <= 0 {
		return unix.EAGAIN
	}
	// SO_RCVTIMEO of 0 means no timeout on Linux; clamp tiny remainders up.
	if rem < time.Microsecond {
		rem = time.Microsecond
	}
	timeout := unix.NsecToTimeval(int64(rem))
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout)
}

// netlinkExchangeRaw sends one bounded non-dump request and reads the raw
// kernel reply into scratch, retrying once with a maxBuf allocation if
// MSG_TRUNC reports that the reply exceeded scratch.
func netlinkExchangeRaw(msgType uint16, body, scratch []byte, maxBuf int) ([]byte, uint32, error) {
	if maxBuf < nlMsgHdrLen {
		return nil, 0, errNetlinkTruncated
	}
	deadline := time.Now().Add(netlinkTimeout)
	fd, err := openNetlinkSocket(netlinkTimeout)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = unix.Close(fd) }()

	seq := uint32(1)
	if err := sendNetlinkRequest(fd, msgType, 0, seq, body); err != nil {
		return nil, 0, err
	}

	buf := scratch
	if len(buf) < nlMsgHdrLen {
		buf = make([]byte, min(netlinkInitialReply, maxBuf))
	} else if len(buf) > maxBuf {
		buf = buf[:maxBuf]
	}
	for attempt := range 2 {
		n, truncated, err := recvNetlinkReply(fd, buf, seq, deadline)
		if err != nil {
			return nil, 0, err
		}
		if !truncated {
			return buf[:n], seq, nil
		}
		if attempt == 1 || n > maxBuf || len(buf) >= maxBuf {
			return nil, 0, errNetlinkTruncated
		}
		buf = make([]byte, maxBuf)
		seq++
		if err := setNetlinkRecvTimeout(fd, time.Until(deadline)); err != nil {
			return nil, 0, err
		}
		if err := sendNetlinkRequest(fd, msgType, 0, seq, body); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, errNetlinkTruncated
}

// netlinkExchangeDump runs a multipart dump using chunkSize per recvmsg and
// retries once at maxBuf if a single kernel chunk exceeds chunkSize.
func netlinkExchangeDump(msgType uint16, body []byte, flags uint16, chunkSize, maxBuf int) ([]netlinkMessage, error) {
	if maxBuf < nlMsgHdrLen {
		return nil, errNetlinkTruncated
	}
	if chunkSize < nlMsgHdrLen || chunkSize > maxBuf {
		chunkSize = maxBuf
	}
	deadline := time.Now().Add(netlinkTimeout)
	for attempt := range 2 {
		msgs, err := runRouteDumpOnce(msgType, body, flags, chunkSize, maxBuf, deadline)
		if !errors.Is(err, errDumpChunkTruncated) || attempt == 1 || chunkSize >= maxBuf {
			return msgs, err
		}
		chunkSize = maxBuf
	}
	return nil, errNetlinkTruncated
}

func runRouteDumpOnce(msgType uint16, body []byte, flags uint16, chunkSize, maxBuf int, deadline time.Time) ([]netlinkMessage, error) {
	rem := time.Until(deadline)
	if rem <= 0 {
		return nil, errors.New("route dump timed out")
	}
	fd, err := openNetlinkSocket(rem)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	const seq = uint32(1)
	if err := sendNetlinkRequest(fd, msgType, flags, seq, body); err != nil {
		return nil, err
	}
	buf := make([]byte, chunkSize)
	return readRouteDump(fd, buf, seq, maxBuf, deadline)
}

// recvNetlinkReply reads one kernel datagram matching seq. MSG_TRUNC makes
// Linux report the full datagram length even when it exceeds len(buf), so a
// short buffer is detected rather than silently truncated.
func recvNetlinkReply(fd int, buf []byte, seq uint32, deadline time.Time) (int, bool, error) {
	first := true
	for {
		if !first {
			if err := setNetlinkRecvTimeout(fd, time.Until(deadline)); err != nil {
				return 0, false, err
			}
		} else if !time.Now().Before(deadline) {
			return 0, false, unix.EAGAIN
		}
		first = false
		n, _, recvFlags, from, err := unix.Recvmsg(fd, buf, nil, unix.MSG_TRUNC)
		if err != nil {
			if errors.Is(err, unix.EINTR) && time.Now().Before(deadline) {
				continue
			}
			return 0, false, err
		}
		sa, ok := from.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			if time.Now().Before(deadline) {
				continue
			}
			return 0, false, errors.New("netlink reply timed out")
		}
		if n == 0 {
			return 0, false, errNetlinkTruncated
		}
		if min(n, len(buf)) >= nlMsgHdrLen && seq != 0 && binary.NativeEndian.Uint32(buf[8:12]) != seq {
			if time.Now().Before(deadline) {
				continue
			}
			return 0, false, errors.New("netlink reply timed out")
		}
		return n, recvFlags&unix.MSG_TRUNC != 0 || n > len(buf), nil
	}
}

// validateDumpChunk checks framing, sequence numbers, interruption flags, and
// error messages in one received dump datagram, returning the byte offset of
// the last validated message and whether NLMSG_DONE ended the dump.
func validateDumpChunk(chunk []byte, seq uint32) (validEnd int, done bool, err error) {
	if len(chunk) == 0 {
		return 0, false, errNetlinkTruncated
	}
	for offset := 0; offset+nlMsgHdrLen <= len(chunk); {
		rem := chunk[offset:]
		rawLen := binary.NativeEndian.Uint32(rem[:4])
		if rawLen < nlMsgHdrLen || uint64(rawLen) > uint64(len(rem)) {
			return 0, false, errors.New("truncated route dump")
		}
		length := int(rawLen)
		step := nlAlign(length)
		if step > len(rem) {
			return 0, false, errors.New("truncated route dump alignment")
		}
		if seq != 0 && binary.NativeEndian.Uint32(rem[8:12]) != seq {
			return 0, false, errors.New("unexpected route dump sequence")
		}
		if binary.NativeEndian.Uint16(rem[6:8])&unix.NLM_F_DUMP_INTR != 0 {
			return 0, false, errors.New("interrupted route dump")
		}
		msgType := binary.NativeEndian.Uint16(rem[4:6])
		if msgType == unix.NLMSG_DONE {
			if length > nlMsgHdrLen && length < nlMsgHdrLen+4 {
				return 0, false, errNetlinkTruncated
			}
			if length >= nlMsgHdrLen+4 && binary.NativeEndian.Uint32(rem[nlMsgHdrLen:]) != 0 {
				return 0, false, errors.New("route dump failed")
			}
			if offset+step != len(chunk) {
				return 0, false, errors.New("trailing bytes after route dump terminator")
			}
			return validEnd, true, nil
		}
		if msgType == unix.NLMSG_ERROR {
			if err := netlinkErrorPayload(rem[nlMsgHdrLen:length]); err != nil {
				return 0, false, err
			}
			return 0, false, errors.New("unexpected netlink acknowledgement in route dump")
		}
		offset += step
		validEnd = offset
	}
	if validEnd != len(chunk) {
		return 0, false, errors.New("truncated route dump header")
	}
	return validEnd, false, nil
}

// A dump must finish within one exchange's time and byte budgets. Partial or
// interrupted inventories cannot establish which default is preferred.
func readRouteDump(fd int, buf []byte, seq uint32, maxBuf int, deadline time.Time) ([]netlinkMessage, error) {
	var raw []byte
	first := true
	for time.Now().Before(deadline) {
		if !first {
			if err := setNetlinkRecvTimeout(fd, time.Until(deadline)); err != nil {
				return nil, err
			}
		}
		first = false
		n, _, recvFlags, from, err := unix.Recvmsg(fd, buf, nil, unix.MSG_TRUNC)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		sa, ok := from.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			continue
		}
		if recvFlags&unix.MSG_TRUNC != 0 || n > len(buf) {
			if len(raw)+n < maxBuf && len(buf) < maxBuf {
				return nil, errDumpChunkTruncated
			}
			return nil, errNetlinkTruncated
		}
		if n == 0 || len(raw)+n >= maxBuf {
			return nil, errors.New("route dump exceeds reply budget")
		}
		validEnd, done, err := validateDumpChunk(buf[:n], seq)
		if err != nil {
			return nil, err
		}
		if validEnd > 0 {
			raw = append(raw, buf[:validEnd]...)
		}
		if done {
			return netlinkMessagesSeq(raw, seq)
		}
	}
	return nil, errors.New("route dump timed out")
}

// rtAttr encodes one attribute, padded to the netlink alignment.
func rtAttr(attrType uint16, value []byte) []byte {
	out := make([]byte, nlAlign(rtAttrHdrLen+len(value)))
	// #nosec G115 -- every attribute this file writes is an address or a word
	binary.NativeEndian.PutUint16(out[0:2], uint16(rtAttrHdrLen+len(value)))
	binary.NativeEndian.PutUint16(out[2:4], attrType)
	copy(out[rtAttrHdrLen:], value)
	return out
}

// unreachableNetlinkError separates the kernel saying "there is no route" from
// every other reason a query can fail. Only the first is evidence; the rest
// leave route intelligence silent rather than reporting an outage that is
// really a broken socket.
func unreachableNetlinkError(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.ENETDOWN)
}

func netlinkIP(b []byte) net.IP {
	if len(b) != net.IPv4len && len(b) != net.IPv6len {
		return nil
	}
	ip := append(net.IP(nil), b...)
	if ip.IsUnspecified() {
		return nil
	}
	return ip
}

// netlinkVia reads an rtvia: a two-byte address family followed by an address
// in that family. Anything else, including a family whose address length does
// not match, is no next hop rather than a guess at one.
func netlinkVia(b []byte) net.IP {
	if len(b) < 2 {
		return nil
	}
	addr := b[2:]
	switch binary.NativeEndian.Uint16(b) {
	case unix.AF_INET:
		if len(addr) != net.IPv4len {
			return nil
		}
	case unix.AF_INET6:
		if len(addr) != net.IPv6len {
			return nil
		}
	default:
		return nil
	}
	return netlinkIP(addr)
}

func nullTerminated(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
