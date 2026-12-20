package diagnostic

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
)

// ResolveSource resolves an interface name to one usable address per family,
// or an exact local IP to only that address's family.
// Interface names prefer non-link-local addresses within each family.
func ResolveSource(iface string) (*SourceAddresses, error) {
	if want := net.ParseIP(iface); want != nil {
		return resolveExactSource(want, net.Interfaces, (*net.Interface).Addrs)
	}
	chosen, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}
	addrs, err := chosen.Addrs()
	if err != nil {
		return nil, fmt.Errorf("addresses for interface %q: %w", iface, err)
	}
	if sources := sourceAddresses(addrs); sources != nil {
		sources.Iface = chosen.Name
		sources.Zone = chosen.Name
		return sources, nil
	}
	return nil, fmt.Errorf("interface %q has no usable IP address", iface)
}

// resolveExactSource never turns an incomplete address inventory into a
// negative result or guesses the interface zone of a link-local address.
func resolveExactSource(want net.IP, interfaces func() ([]net.Interface, error), addresses func(*net.Interface) ([]net.Addr, error)) (*SourceAddresses, error) {
	ifaces, err := interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	linkLocal := want.To4() == nil && want.IsLinkLocalUnicast()
	var holders []string
	var firstErr error
	for i := range ifaces {
		addrs, err := addresses(&ifaces[i])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, addr := range addrs {
			if !ipFromAddr(addr).Equal(want) {
				continue
			}
			if !linkLocal {
				return sourceAddresses([]net.Addr{&net.IPAddr{IP: want}}), nil
			}
			holders = append(holders, ifaces[i].Name)
			break
		}
	}
	// Two positive observations establish ambiguity even if another read failed.
	if len(holders) > 1 {
		return nil, fmt.Errorf("source IP %s is assigned to %d interfaces (%s); name the interface with --iface instead", want, len(holders), strings.Join(holders, ", "))
	}
	if firstErr != nil {
		return nil, fmt.Errorf("cannot verify source IP %s: interface address inventory incomplete: %w", want, firstErr)
	}
	if len(holders) == 0 {
		return nil, fmt.Errorf("source IP %s is not assigned to a local interface", want)
	}
	sources := sourceAddresses([]net.Addr{&net.IPAddr{IP: want}})
	sources.Zone = holders[0]
	return sources, nil
}

func ipFromAddr(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.IPNet:
		return a.IP
	case *net.IPAddr:
		return a.IP
	}
	return nil
}

func sourceAddresses(addrs []net.Addr) *SourceAddresses {
	var sources SourceAddresses
	for _, addr := range addrs {
		ip := ipFromAddr(addr)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if sources.IPv4 == nil || sources.IPv4.IsLinkLocalUnicast() && !ip4.IsLinkLocalUnicast() {
				sources.IPv4 = append(net.IP(nil), ip4...)
			}
		} else if sources.IPv6 == nil || sources.IPv6.IsLinkLocalUnicast() && !ip.IsLinkLocalUnicast() {
			sources.IPv6 = append(net.IP(nil), ip...)
		}
	}
	if sources.IPv4 == nil && sources.IPv6 == nil {
		return nil
	}
	return &sources
}

func (s SourceAddresses) primary() net.IP {
	if s.IPv4 != nil {
		return s.IPv4
	}
	return s.IPv6
}

func containsSources(addrs []net.Addr, want *SourceAddresses) bool {
	found4, found6 := want.IPv4 == nil, want.IPv6 == nil
	for _, addr := range addrs {
		ip := ipFromAddr(addr)
		found4 = found4 || ip.Equal(want.IPv4)
		found6 = found6 || ip.Equal(want.IPv6)
	}
	return found4 && found6
}

// routedInterface names the interface that carries general Internet traffic,
// when the run's reference routes identify one and that route lands on a
// usable interface. referenceRouteDecisions come back ordered IPv4 then IPv6,
// which is the preference: IPv4 is the default route almost every machine has,
// and a v6-only host still yields a v6 decision. A routed interface that is not
// usable (down, loopback, or a name the kernel and the interface list do not
// share) is skipped.
//
// usable lists the interfaces that are up, running, and not loopback, as
// discovered once in ifaceProbe. It answers "" when routing cannot name a
// usable interface, which leaves the enumeration-order fallback, and when the
// interface was pinned by --iface or a source, which already names the
// interface on purpose.
//
// ponytail: this reads referenceRouteDecisions, the reference routes the iface
// probe already reports, so it reuses the kernel lookup the pass collected
// rather than asking the routing table a second time.
func (o *netops) routedInterface(usable []string) string {
	if o.sources != nil {
		return ""
	}
	set := map[string]bool{}
	for _, name := range usable {
		set[name] = true
	}
	for _, d := range o.referenceRouteDecisions() {
		if d.Iface != "" && set[d.Iface] {
			return d.Iface
		}
	}
	return ""
}

// These reasons travel on the existing optional cause field. Only a read
// that completed can establish absence; only observed flags establish state.
const (
	ifaceInventoryUnavailable = "interface_inventory_unavailable"
	ifaceAddressesUnavailable = "interface_addresses_unavailable"
	ifaceSourceUnassigned     = "interface_source_unassigned"
	ifaceNoUsableLink         = "interface_no_usable_link"
	ifaceNoNonLoopback        = "interface_no_non_loopback"
	ifaceBoundLinkDown        = "interface_bound_link_down"
	ifaceSourceScopeUnknown   = "interface_source_scope_unknown"
)

func isIfaceCause(cause string) bool {
	switch cause {
	case ifaceInventoryUnavailable, ifaceAddressesUnavailable, ifaceSourceUnassigned,
		ifaceNoUsableLink, ifaceNoNonLoopback, ifaceBoundLinkDown, ifaceSourceScopeUnknown:
		return true
	}
	return false
}

func ifaceUp(ifi net.Interface) bool {
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagRunning != 0
}

func (o *netops) ifaceProbe(_ context.Context, _ map[ProbeID]ProbeResult) ProbeResult {
	var r ProbeResult
	ifaces, err := o.interfaces()
	if err != nil {
		r.Status, r.Cause = StatusFail, ifaceInventoryUnavailable
		r.Detail, r.Fix = "cannot list interfaces: "+err.Error(), "check permissions / network stack"
		return r
	}
	if o.sources != nil {
		return o.boundIfaceProbe(ifaces)
	}
	// Prefer the interface the routing table says carries general Internet
	// traffic; only fall back to kernel enumeration order when routing names
	// none. Enumeration order is not the routing table's opinion, and with
	// Wi-Fi and Ethernet both up it may name the one traffic does not use,
	// which is what makes SSID detection pick the wrong link.
	var usable []string
	var sawNonLoopback bool
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		sawNonLoopback = true
		if ifaceUp(ifi) {
			usable = append(usable, ifi.Name)
		}
	}
	if !sawNonLoopback {
		r.Status, r.Cause = StatusFail, ifaceNoNonLoopback
		r.Detail = "no non-loopback interface was observed"
		return r
	}
	if len(usable) == 0 {
		r.Status, r.Cause = StatusFail, ifaceNoUsableLink
		r.Detail, r.Fix = "no interface up", ifaceFix(runtime.GOOS)
		return r
	}
	iface := usable[0]
	if routed := o.routedInterface(usable); routed != "" {
		iface = routed
	}
	r.Status, r.Iface, r.Detail = StatusPass, iface, "interface "+iface+" is up"
	r.Medium = o.interfaceMedium(iface)
	return r
}

func (o *netops) boundIfaceProbe(ifaces []net.Interface) ProbeResult {
	src := o.sources
	var matches []net.Interface
	var firstErr error
	for i := range ifaces {
		// An explicit named interface is the scope, not merely a hint. A
		// different interface carrying the same IP does not satisfy it.
		if src.Iface != "" && ifaces[i].Name != src.Iface {
			continue
		}
		addrs, err := o.interfaceAddrs(&ifaces[i])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if containsSources(addrs, src) {
			matches = append(matches, ifaces[i])
		}
	}
	primary := src.primary()
	// An exact IPv6 link-local address needs a proved unique current holder,
	// and it must still be the zone resolved at setup. A named binding has
	// already told us which scope to use.
	needsZone := src.Iface == "" && src.IPv6 != nil && src.IPv6.IsLinkLocalUnicast()
	unknownAddresses := func() ProbeResult {
		return ProbeResult{Status: StatusFail, Cause: ifaceAddressesUnavailable,
			Detail: "cannot verify selected source: interface address inventory incomplete: " + firstErr.Error(),
			Fix:    "check access to interface addresses in this environment"}
	}
	if needsZone && (len(matches) > 1 || len(matches) == 1 && firstErr == nil && matches[0].Name != src.Zone) {
		return ProbeResult{Status: StatusFail, Cause: ifaceSourceScopeUnknown,
			Detail: "cannot verify the selected source's IPv6 link-local zone",
			Fix:    "select the intended interface by name with --iface"}
	}
	if len(matches) > 1 {
		return ProbeResult{Status: StatusWarn, Source: primary, ifaceAmbiguous: true,
			Detail: "selected source address is assigned to multiple interfaces"}
	}
	if firstErr != nil {
		if needsZone || len(matches) == 0 || !ifaceUp(matches[0]) {
			return unknownAddresses()
		}
		// The known usable match is enough for an exact non-link-local IP
		// bind. It does not prove a unique interface name for attribution.
		return ProbeResult{Status: StatusPass, Source: primary,
			Detail: "selected source addresses were observed on a usable interface; unique interface ownership could not be verified"}
	}
	if len(matches) == 0 {
		return ProbeResult{Status: StatusFail, Cause: ifaceSourceUnassigned,
			Detail: "no matching interface for the selected source addresses in the inspected scope",
			Fix:    "choose an active interface with --iface"}
	}
	m := matches[0]
	if !ifaceUp(m) {
		return ProbeResult{Status: StatusFail, Cause: ifaceBoundLinkDown, Source: primary, Iface: m.Name,
			Detail: "interface " + m.Name + " was not reported both up and running", Fix: ifaceFix(runtime.GOOS)}
	}
	r := ProbeResult{Status: StatusPass, Source: primary, Iface: m.Name, Medium: o.interfaceMedium(m.Name), Detail: "using " + m.Name + " source " + primary.String()}
	if src.IPv4 != nil && src.IPv6 != nil {
		r.Detail = "using " + m.Name + " sources " + src.IPv4.String() + ", " + src.IPv6.String()
	}
	return r
}

// interfaceMedium asks only about the already-selected interface. Test netops
// without a metadata reader remain hermetic rather than consulting host sysfs.
func (o *netops) interfaceMedium(iface string) LinkMedium {
	if o.linkMedium == nil {
		return LinkMediumUnknown
	}
	return o.linkMedium(iface)
}

func (o *netops) ssidProbe(ctx context.Context, deps map[ProbeID]ProbeResult) ProbeResult {
	iface := deps[ProbeIface].Iface
	if iface == "" {
		return ProbeResult{Status: StatusNA, Detail: "Wi-Fi interface could not be verified"}
	}
	network := o.ssid(ctx, iface)
	if network == "" {
		return ProbeResult{Status: StatusNA, Detail: "Wi-Fi network unavailable"}
	}
	return ProbeResult{Status: StatusPass, Network: network, Detail: "connected to " + network}
}

// hasGlobalUnicast reports whether any live non-loopback interface holds a
// global unicast address of the given family. The machine was configured for
// it (statically, by DHCP, or by a router advertisement), so the network
// claimed to carry that family.
//
// Each family excludes the range that is routable on the LAN but never to the
// internet, where no egress is the design rather than a black hole: fc00::/7
// for IPv6, which Docker hands out and which would otherwise warn on every
// v4-only machine running a v6-enabled bridge, and 169.254.0.0/16 for IPv4,
// which is what a host self-assigns when DHCP never answered.
func (o *netops) hasGlobalUnicast(v4 bool) bool {
	if o.sources != nil {
		ip := o.sources.IPv6
		if v4 {
			ip = o.sources.IPv4
		}
		return ip != nil && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() && (v4 || ip[0]&0xfe != 0xfc)
	}
	ifaces, err := o.interfaces()
	if err != nil {
		return false
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := o.interfaceAddrs(&ifi)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || !n.IP.IsGlobalUnicast() {
				continue
			}
			if v4 && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				return true
			}
			if !v4 && n.IP.To4() == nil && n.IP[0]&0xfe != 0xfc {
				return true
			}
		}
	}
	return false
}

// ifaceForIP maps a source IP back to a verified interface name. Multiple
// distinct holders make the mapping ambiguous; a missing or incomplete
// mapping has no name and does not itself establish multiple holders.
// A presentation placeholder must not be recorded as an interface identity.
func (o *netops) ifaceForIP(ip net.IP) (string, bool) {
	ifaces, err := o.interfaces()
	if err != nil {
		return "", false
	}
	name, count := "", 0
	incomplete := false
	for _, ifi := range ifaces {
		addrs, err := o.interfaceAddrs(&ifi)
		if err != nil {
			incomplete = true
			continue
		}
		for _, a := range addrs {
			if ipFromAddr(a).Equal(ip) {
				name, count = ifi.Name, count+1
				break // Count holders, not repeated address records on one interface.
			}
		}
	}
	switch {
	case count > 1:
		return "", true
	case incomplete || count == 0:
		return "", false
	default:
		return name, false
	}
}
