package ui

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestNetworkMapRenderParityAddressKinds(t *testing.T) {
	m := newModel(nil, false)
	m.width, m.height = 120, 40
	m.networkMap = true
	m.cur.name = lanDiscoveryName
	m.cur.status = JobDone
	m.cur.networkCIDR = "10.0.0.0/24"
	m.cur.lanSource = netip.MustParseAddr("10.0.0.1")
	m.cur.start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m.cur.dur = time.Second

	v4 := netip.MustParseAddr("10.0.0.10")
	v6 := netip.MustParseAddr("fe80::1%eth0")
	v6Plain := netip.MustParseAddr("2001:db8::42")
	var invalid netip.Addr

	m.cur.lanHosts = []diagnostic.LANObservation{
		{IP: v4, Evidence: diagnostic.LANTCP},
		{IP: v6, Evidence: diagnostic.LANNeighbor},
		{IP: v6Plain, Evidence: diagnostic.LANTCP},
		{IP: invalid, Evidence: diagnostic.LANNeighbor},
	}
	m.cur.lanNames = map[string]lanName{
		v4.String():      {label: "nas.Home.Arpa"},
		v6.String():      {label: "router.home.arpa"},
		v6Plain.String(): {label: "bastion.prod", sshAlias: true},
	}
	m.cur.lanPending = map[string]bool{
		invalid.String(): true,
	}
	m.mapSelected = 1

	got := m.networkMapViewRows(0)
	for _, want := range []string{
		"Domain: home.arpa",
		"10.0.0.10 (nas)",
		"fe80::1%eth0 (router)",
		"2001:db8::42 (SSH alias: bastion.prod)",
		"invalid IP",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("networkMapViewRows missing %q in:\n%s", want, got)
		}
	}

	// Mixed domains must suppress the common Domain header and keep full names.
	m.cur.lanNames[v6.String()] = lanName{label: "router.other.lan"}
	mixed := m.networkMapViewRows(0)
	if strings.Contains(mixed, "Domain:") {
		t.Fatalf("expected no Domain header with mixed domains, got:\n%s", mixed)
	}
	if !strings.Contains(mixed, "10.0.0.10 (nas.Home.Arpa)") || !strings.Contains(mixed, "fe80::1%eth0 (router.other.lan)") {
		t.Fatalf("expected full labels with mixed domains, got:\n%s", mixed)
	}
}
