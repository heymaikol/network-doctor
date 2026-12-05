//go:build linux

package simulation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// scriptedKernel answers the iproute2 commands the simulator issues for each node,
// against a model of that node's links, addresses and main-table routes. The model
// follows the behaviour recorded in the kernel-admin-down-loss note: an
// administrative down removes every route bound to the device and every IPv6
// address on it, and IPv4 addresses survive; an up regenerates the IPv4 connected
// routes and the link-local route; a route through a gateway needs an on-link
// address for that gateway; a route added without a metric is stored at 1024 for
// IPv6 and 0 for IPv4; a route whose key is already present fails with File
// exists. Its output is the JSON the simulator parses, shaped as iproute2 7.0
// prints it.
type scriptedKernel struct {
	nodes map[int]*fakeNode
}

type fakeNode struct {
	links  map[string]*fakeLink
	routes []fakeRoute
	// fail, when set, may refuse a command before it runs. It returns the stderr
	// text and a non-zero status, or an empty stderr to let the command run.
	fail func(cmd []string) (stderr string, code int)
	// silent, when set, may make a command report success without doing anything,
	// which is the failure a read-back verification exists to catch.
	silent func(cmd []string) bool
	// log records every command the node was asked to run, in order.
	log []string
	// dadAlways makes the kernel ignore nodad: every IPv6 address added while the
	// link is up is tentative, as a kernel without the flag would leave it.
	dadAlways bool
	// dadFail makes duplicate address detection fail for every IPv6 address added while
	// the link is up. The kernel reports such an address as dadfailed, not tentative.
	dadFail bool
}

type fakeLink struct {
	up    bool
	addrs []fakeAddr
}

type fakeAddr struct {
	prefix    netip.Prefix
	nodad     bool
	tentative bool
	dadFailed bool
}

type fakeRoute struct {
	family string // "ipv4" or "ipv6"
	dst    string // "default" or a canonical prefix
	via    string
	dev    string
	metric int
	kernel bool
}

type fakeAddrJSON struct {
	Family    string `json:"family"`
	Local     string `json:"local"`
	PrefixLen int    `json:"prefixlen"`
	Scope     string `json:"scope"`
	NoDAD     bool   `json:"nodad,omitempty"`
	Tentative bool   `json:"tentative,omitempty"`
	DADFailed bool   `json:"dadfailed,omitempty"`
}

type fakeLinkJSON struct {
	IfName   string         `json:"ifname"`
	AddrInfo []fakeAddrJSON `json:"addr_info"`
}

type fakeRouteJSON struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway,omitempty"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol,omitempty"`
	Metric   int    `json:"metric,omitempty"`
}

// add creates a node whose named links exist and are up.
func (k *scriptedKernel) add(pid int, links ...string) *fakeNode {
	n := &fakeNode{links: map[string]*fakeLink{}}
	for _, name := range links {
		n.links[name] = &fakeLink{up: true}
		// A link that is up already carries its link-local route.
		n.addConnected(name, netip.MustParsePrefix("fe80::/64"))
	}
	if k.nodes == nil {
		k.nodes = map[int]*fakeNode{}
	}
	k.nodes[pid] = n
	return n
}

// command is the seam netnsEnv calls in place of a process. argv names its node
// with nsenter, as the production argv does.
func (k *scriptedKernel) command(_ context.Context, argv []string) ([]byte, []byte, int, error) {
	if len(argv) < 4 || argv[0] != "nsenter" || argv[1] != "-t" {
		return nil, []byte("scripted kernel: not a namespaced command"), 127, nil
	}
	pid, err := strconv.Atoi(argv[2])
	if err != nil {
		return nil, nil, 0, err
	}
	node := k.nodes[pid]
	if node == nil {
		return nil, []byte("scripted kernel: no such namespace"), 1, nil
	}
	sep := slices.Index(argv, "--")
	if sep < 0 || sep+1 >= len(argv) {
		return nil, []byte("scripted kernel: no command"), 1, nil
	}
	cmd := argv[sep+1:]
	node.log = append(node.log, strings.Join(cmd, " "))
	if node.silent != nil && node.silent(cmd) {
		return nil, nil, 0, nil
	}
	if node.fail != nil {
		if stderr, code := node.fail(cmd); code != 0 {
			return nil, []byte(stderr), code, nil
		}
	}
	if cmd[0] != "ip" {
		return nil, []byte("scripted kernel: unsupported command " + cmd[0]), 127, nil
	}
	stdout, stderr, code := node.ip(cmd[1:])
	return stdout, stderr, code, nil
}

func (n *fakeNode) ip(args []string) ([]byte, []byte, int) {
	var asJSON, oneline bool
	family := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-j":
			asJSON = true
		case "-o":
			oneline = true
		case "-4":
			family = "ipv4"
		case "-6":
			family = "ipv6"
		default:
			return nil, []byte("scripted kernel: unsupported option " + args[0]), 1
		}
		args = args[1:]
	}
	if len(args) < 2 {
		return nil, []byte("scripted kernel: incomplete command"), 1
	}
	switch args[0] {
	case "link":
		return n.link(args[1:], oneline)
	case "addr":
		return n.addr(args[1:], asJSON)
	case "route":
		return n.route(args[1:], asJSON, family)
	}
	return nil, []byte("scripted kernel: unsupported object " + args[0]), 1
}

func (n *fakeNode) link(args []string, oneline bool) ([]byte, []byte, int) {
	switch {
	case args[0] == "set" && len(args) == 3 && (args[2] == "up" || args[2] == "down"):
		l := n.links[args[1]]
		if l == nil {
			return nil, []byte(`Cannot find device "` + args[1] + `"`), 1
		}
		n.setLink(args[1], l, args[2] == "up")
		return nil, nil, 0
	case args[0] == "show" && len(args) == 3 && args[1] == "dev" && oneline:
		l := n.links[args[2]]
		if l == nil {
			return nil, []byte(`Cannot find device "` + args[2] + `"`), 1
		}
		flags := "BROADCAST,MULTICAST"
		if l.up {
			flags += ",UP,LOWER_UP"
		}
		return []byte(fmt.Sprintf("1: %s: <%s> mtu 1500\n", args[2], flags)), nil, 0
	}
	return nil, []byte("scripted kernel: unsupported link command"), 1
}

func (n *fakeNode) addr(args []string, asJSON bool) ([]byte, []byte, int) {
	switch {
	case args[0] == "add" && len(args) >= 4 && args[2] == "dev":
		prefix, err := netip.ParsePrefix(args[1])
		if err != nil {
			return nil, []byte("scripted kernel: bad prefix " + args[1]), 1
		}
		return n.addAddr(args[3], prefix, slices.Contains(args[4:], "nodad"))
	case args[0] == "show" && len(args) == 3 && args[1] == "dev" && asJSON:
		l := n.links[args[2]]
		if l == nil {
			return nil, []byte(`Cannot find device "` + args[2] + `"`), 1
		}
		var info []fakeAddrJSON
		for _, a := range l.addrs {
			entry := fakeAddrJSON{Family: "inet", Local: a.prefix.Addr().String(), PrefixLen: a.prefix.Bits(),
				Scope: "global", NoDAD: a.nodad, Tentative: a.tentative, DADFailed: a.dadFailed}
			if a.prefix.Addr().Is6() {
				entry.Family = "inet6"
			}
			info = append(info, entry)
		}
		out, _ := json.Marshal([]fakeLinkJSON{{IfName: args[2], AddrInfo: info}})
		return out, nil, 0
	}
	return nil, []byte("scripted kernel: unsupported addr command"), 1
}

func (n *fakeNode) route(args []string, asJSON bool, family string) ([]byte, []byte, int) {
	switch args[0] {
	case "show":
		if !asJSON {
			return nil, []byte("scripted kernel: text route output is not modelled"), 1
		}
		out := []fakeRouteJSON{}
		for _, r := range n.routes {
			if family != "" && r.family != family {
				continue
			}
			entry := fakeRouteJSON{Dst: r.dst, Gateway: r.via, Dev: r.dev, Metric: r.metric}
			if r.kernel {
				entry.Protocol = "kernel"
			}
			out = append(out, entry)
		}
		body, _ := json.Marshal(out)
		return body, nil, 0
	case "del":
		idx := slices.IndexFunc(n.routes, func(r fakeRoute) bool { return r.family == family && r.dst == "default" })
		if idx < 0 {
			return nil, []byte("RTNETLINK answers: No such process"), 2
		}
		n.routes = slices.Delete(n.routes, idx, idx+1)
		return nil, nil, 0
	case "flush":
		if !slices.Equal(args, []string{"flush", "default"}) &&
			!slices.Equal(args, []string{"flush", "table", "main", "exact", "default"}) {
			return nil, []byte("scripted kernel: unsupported route flush selector"), 1
		}
		n.routes = slices.DeleteFunc(n.routes, func(r fakeRoute) bool { return r.family == family && r.dst == "default" })
		return nil, nil, 0
	case "add":
		if len(args) < 2 {
			return nil, []byte("scripted kernel: route add needs a destination"), 1
		}
		var via, dev string
		metric := 0
		for i := 2; i+1 < len(args); i += 2 {
			switch args[i] {
			case "via":
				via = args[i+1]
			case "dev":
				dev = args[i+1]
			case "metric":
				m, err := strconv.Atoi(args[i+1])
				if err != nil {
					return nil, []byte("scripted kernel: bad metric " + args[i+1]), 1
				}
				metric = m
			}
		}
		return n.addRoute(family, args[1], via, dev, metric)
	}
	return nil, []byte("scripted kernel: unsupported route command"), 1
}

// setLink is an administrative up or down. A down removes what the kernel removes
// and nothing it keeps; an up regenerates the connected routes of the addresses
// that survived.
func (n *fakeNode) setLink(dev string, l *fakeLink, up bool) {
	if l.up == up {
		return
	}
	l.up = up
	if !up {
		n.routes = slices.DeleteFunc(n.routes, func(r fakeRoute) bool { return r.dev == dev })
		l.addrs = slices.DeleteFunc(l.addrs, func(a fakeAddr) bool { return a.prefix.Addr().Is6() })
		return
	}
	for _, a := range l.addrs {
		n.addConnected(dev, a.prefix)
	}
	n.addConnected(dev, netip.MustParsePrefix("fe80::/64"))
}

func (n *fakeNode) addAddr(dev string, prefix netip.Prefix, nodad bool) ([]byte, []byte, int) {
	l := n.links[dev]
	if l == nil {
		return nil, []byte(`Cannot find device "` + dev + `"`), 1
	}
	if slices.ContainsFunc(l.addrs, func(a fakeAddr) bool { return a.prefix == prefix }) {
		return nil, []byte("RTNETLINK answers: File exists"), 2
	}
	a := fakeAddr{prefix: prefix}
	if prefix.Addr().Is6() {
		a.nodad = nodad
		// Duplicate address detection runs unless the address is added nodad, and the
		// address is tentative until it finishes.
		a.tentative = l.up && (!nodad || n.dadAlways)
		a.dadFailed = l.up && n.dadFail
	}
	l.addrs = append(l.addrs, a)
	if l.up {
		n.addConnected(dev, prefix)
	}
	return nil, nil, 0
}

// addConnected installs the kernel's own route for a prefix on a device, if the
// table does not already hold it.
func (n *fakeNode) addConnected(dev string, prefix netip.Prefix) {
	family, metric := "ipv4", 0
	if prefix.Addr().Is6() {
		family, metric = "ipv6", 256
	}
	n.addKernelRoute(fakeRoute{family: family, dst: prefix.Masked().String(), dev: dev, metric: metric, kernel: true})
}

func (n *fakeNode) addKernelRoute(r fakeRoute) {
	if slices.ContainsFunc(n.routes, func(have fakeRoute) bool {
		return have.family == r.family && have.dst == r.dst && have.metric == r.metric
	}) {
		return
	}
	n.routes = append(n.routes, r)
}

func (n *fakeNode) addRoute(family, dst, via, dev string, metric int) ([]byte, []byte, int) {
	if n.links[dev] == nil {
		return nil, []byte(`Cannot find device "` + dev + `"`), 1
	}
	switch dst {
	case "default", "::/0", "0.0.0.0/0":
		dst = "default"
	default:
		prefix, err := netip.ParsePrefix(dst)
		if err != nil {
			return nil, []byte("scripted kernel: bad destination " + dst), 1
		}
		dst = prefix.Masked().String()
	}
	if via != "" {
		gw, err := netip.ParseAddr(via)
		if err != nil {
			return nil, []byte("scripted kernel: bad gateway " + via), 1
		}
		if !n.onLink(dev, gw) {
			if family == "ipv4" {
				return nil, []byte("Error: Nexthop has invalid gateway."), 2
			}
			return nil, []byte("RTNETLINK answers: No route to host"), 2
		}
	}
	if metric == 0 && family == "ipv6" {
		metric = 1024
	}
	if slices.ContainsFunc(n.routes, func(r fakeRoute) bool {
		return r.family == family && r.dst == dst && r.metric == metric
	}) {
		return nil, []byte("RTNETLINK answers: File exists"), 2
	}
	n.routes = append(n.routes, fakeRoute{family: family, dst: dst, via: via, dev: dev, metric: metric})
	return nil, nil, 0
}

// onLink reports whether gw lies on a prefix the device currently carries.
func (n *fakeNode) onLink(dev string, gw netip.Addr) bool {
	l := n.links[dev]
	if l == nil || !l.up {
		return false
	}
	for _, a := range l.addrs {
		if a.prefix.Contains(gw) {
			return true
		}
	}
	return false
}

// state is a stable rendering of one device's addresses and routes, for asserting
// that a restore left the device as it was.
func (n *fakeNode) state(dev string) string {
	var lines []string
	if l := n.links[dev]; l != nil {
		for _, a := range l.addrs {
			lines = append(lines, fmt.Sprintf("addr %s nodad=%t tentative=%t", a.prefix, a.nodad, a.tentative))
		}
	}
	for _, r := range n.routes {
		if r.dev != dev {
			continue
		}
		lines = append(lines, fmt.Sprintf("route %s %s dst=%s via=%s metric=%d kernel=%t",
			r.family, dev, r.dst, r.via, r.metric, r.kernel))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// newScriptedEnv returns a netns environment whose commands run against a scripted
// kernel. The gateway has an uplink to upstream and an interface on the LAN, and
// the client has one interface on the LAN.
func newScriptedEnv(t *testing.T) (*netnsEnv, *scriptedKernel) {
	t.Helper()
	k := &scriptedKernel{}
	k.add(4001, "gwup", "gwlan")
	k.add(4002, "clan", "calt")
	gateway := &nodeProc{node: &Node{Name: "gateway"}, pid: 4001, ifaces: []*interfaceProc{
		{logical: &Interface{Segment: "upstream"}, iface: "gwup"},
		{logical: &Interface{Segment: "lan"}, iface: "gwlan"},
	}}
	// The client has a second network, alt, so a route fault can point its default
	// route somewhere other than the link a capture came from. Route faults find
	// their interface through the node's declared addresses, so those are declared.
	client := &nodeProc{node: &Node{Name: "client", Interfaces: []Interface{
		{Segment: "lan", IPv4: "10.20.0.2/24"},
		{Segment: "alt", IPv4: "10.30.0.2/24"},
	}}, pid: 4002, ifaces: []*interfaceProc{
		{logical: &Interface{Segment: "lan"}, iface: "clan"},
		{logical: &Interface{Segment: "alt"}, iface: "calt"},
	}}
	e := &netnsEnv{
		backend: &netnsBackend{},
		command: k.command,
		tables:  map[string]bool{},
		byName:  map[string]*nodeProc{"gateway": gateway, "client": client},
	}
	return e, k
}

// seedGateway configures the gateway uplink as a scenario does: an IPv4 address
// and an IPv6 address added nodad, plus one static route per family through it.
func seedGateway(t *testing.T, e *netnsEnv) {
	t.Helper()
	ctx := context.Background()
	for _, argv := range [][]string{
		{"ip", "-4", "addr", "add", "10.55.1.1/24", "dev", "gwup"},
		{"ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "gwup", "nodad"},
		{"ip", "-4", "route", "add", "10.66.0.0/24", "via", "10.55.1.2", "dev", "gwup", "metric", "5"},
		{"ip", "-6", "route", "add", "2001:db8:9::/48", "via", "2001:db8:1::2", "dev", "gwup"},
	} {
		if err := e.run(ctx, inNode(e.byName["gateway"], argv...)...); err != nil {
			t.Fatalf("seed %v: %v", argv, err)
		}
	}
}
