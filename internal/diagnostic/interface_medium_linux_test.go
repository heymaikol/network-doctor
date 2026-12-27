package diagnostic

import (
	"context"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLinuxLinkMediumUsesPositiveFactsNotNames(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for _, tc := range []struct {
		name, iface string
		files       fstest.MapFS
		want        LinkMedium
	}{
		{"wifi reported by kernel", "enp3s0", fstest.MapFS{"enp3s0/uevent": file("INTERFACE=enp3s0\nDEVTYPE=wlan\n"), "enp3s0/device/class": file("0x020000\n")}, LinkMediumWiFi},
		{"modern wireless phy, SSID independent", "lab0", fstest.MapFS{"lab0/phy80211": {Mode: fs.ModeDir}}, LinkMediumWiFi},
		{"legacy wireless attribute", "test0", fstest.MapFS{"test0/wireless": {Mode: fs.ModeDir}}, LinkMediumWiFi},
		{"ordinary Ethernet despite misleading name", "wlo1", fstest.MapFS{"wlo1/device/class": file("0x020000\n")}, LinkMediumEthernet},
		{"routed Linux TUN", "lab0", fstest.MapFS{"lab0/tun_flags": file("0x1001\n")}, LinkMediumTunnel},
		{"virtual Ethernet framing alone", "veth0", fstest.MapFS{"veth0/type": file("1\n")}, LinkMediumUnknown},
		{"bluetooth PAN without specific medium metadata", "bnep0", fstest.MapFS{"bnep0/type": file("1\n")}, LinkMediumUnknown},
		{"TAP is not a physical Ethernet controller", "tap0", fstest.MapFS{"tap0/tun_flags": file("0x1002\n"), "tap0/device/class": file("0x020000\n")}, LinkMediumUnknown},
		{"non-Ethernet PCI network class with missing wireless attributes", "wlo1", fstest.MapFS{"wlo1/device/class": file("0x028000\n")}, LinkMediumUnknown},
		{"name alone", "wlo1", fstest.MapFS{}, LinkMediumUnknown},
		{"refuse non-interface path", "../enp3s0", fstest.MapFS{"enp3s0/uevent": file("DEVTYPE=wlan\n")}, LinkMediumUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := linuxLinkMedium(tc.files, tc.iface); got != tc.want {
				t.Errorf("medium = %v, want %v", got, tc.want)
			}
		})
	}
}

type hiddenMediumFS struct {
	fs.FS
	suffix string
}

func (f hiddenMediumFS) Open(name string) (fs.File, error) {
	if strings.HasSuffix(name, f.suffix) {
		return nil, fs.ErrPermission
	}
	return f.FS.Open(name)
}

func TestLinuxLinkMediumDoesNotClaimEthernetAfterAccessError(t *testing.T) {
	for _, path := range []string{"/uevent", "/phy80211", "/wireless", "/tun_flags"} {
		t.Run(path, func(t *testing.T) {
			sys := hiddenMediumFS{FS: fstest.MapFS{"test0/device/class": {Data: []byte("0x020000")}}, suffix: path}
			if got := linuxLinkMedium(sys, "test0"); got != LinkMediumUnknown {
				t.Fatalf("incomplete metadata reported medium %v", got)
			}
		})
	}
}

func TestLinkMediumReadsOnlyTheRouteSelectedInterface(t *testing.T) {
	var seen []string
	o := &netops{
		interfaces: func() ([]net.Interface, error) {
			return []net.Interface{
				{Name: "previous-first", Flags: net.FlagUp | net.FlagRunning},
				{Name: "radio-A", Flags: net.FlagUp | net.FlagRunning},
			}, nil
		},
		linkMedium: func(iface string) LinkMedium {
			seen = append(seen, iface)
			return LinkMediumWiFi
		},
		routeFor: func(net.IP, net.IP) (RouteDecision, bool) {
			return RouteDecision{Iface: "radio-A", Tunnel: TunnelDirect}, true
		},
		ssid: func(context.Context, string) string { return "" },
	}
	o.routes = newRouteCache(o.routeFor, o.sources)
	r := o.ifaceProbe(context.Background(), nil)
	if r.Status != StatusPass || r.Iface != "radio-A" || r.Medium != LinkMediumWiFi ||
		len(seen) != 1 || seen[0] != "radio-A" {
		t.Fatalf("selected route and classification diverged: %v %q %v, metadata reads %v", r.Status, r.Iface, r.Medium, seen)
	}
	if noSSID := o.ssidProbe(context.Background(), map[ProbeID]ProbeResult{ProbeIface: r}); noSSID.Status != StatusNA || noSSID.Network != "" {
		t.Fatalf("type evidence changed the independent SSID result: %+v", noSSID)
	}
}
