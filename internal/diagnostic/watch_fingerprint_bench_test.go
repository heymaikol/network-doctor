package diagnostic

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type watchFingerprintFixture struct {
	name string
	r    ProbeResult
}

func watchFingerprintFixtures() []watchFingerprintFixture {
	v4a := net.ParseIP("198.51.100.7")
	v4b := net.ParseIP("198.51.100.8")
	gw4 := net.ParseIP("192.0.2.1")
	src4 := net.ParseIP("192.0.2.10")
	v6a := net.ParseIP("2001:db8::7")
	v6b := net.ParseIP("2001:db8::8")
	gw6 := net.ParseIP("fe80::1")
	src6 := net.ParseIP("2001:db8::10")

	manyAttempts := make([]Attempt, 16)
	for i := range manyAttempts {
		ip := v4a
		if i%2 == 1 {
			ip = v6a
		}
		var err error
		cause := ""
		if i < 15 {
			cause = ConnectionCauseTimeout
			err = errors.New("dial tcp: i/o timeout")
		}
		manyAttempts[i] = Attempt{
			IP:      ip,
			Dur:     time.Duration(i+1) * time.Millisecond,
			Err:     err,
			Cause:   cause,
			Aborted: i%3 == 0,
		}
	}

	complexRoutes := make([]RouteDecision, 8)
	for i := range complexRoutes {
		dest, gw, src, fam := v4a, gw4, src4, "ipv4"
		pfx := netip.MustParsePrefix("198.51.100.0/24")
		if i%2 == 1 {
			dest, gw, src, fam = v6a, gw6, src6, "ipv6"
			pfx = netip.MustParsePrefix("2001:db8::/32")
		}
		complexRoutes[i] = RouteDecision{
			Destination: dest,
			Family:      fam,
			Iface:       "wg0",
			Gateway:     gw,
			Source:      src,
			Prefix:      pfx,
			Metric:      100 + i*10,
			MetricKnown: true,
			Table:       "51820",
			TableKnown:  true,
			MTU:         1420,
			Tunnel:      TunnelKnown,
			TunnelKind:  "wireguard",
			Reason:      RouteReasonMoreSpecific,
			Competing: []CompetingRoute{
				{Iface: "eth0", Metric: 200},
				{Iface: "wlan0", Metric: 600},
				{Iface: "usb0", Metric: 700},
			},
		}
	}

	return []watchFingerprintFixture{
		{
			name: "empty_pass",
			r:    ProbeResult{Status: StatusPass, Dur: 5 * time.Millisecond},
		},
		{
			name: "ipv4_typical",
			r: ProbeResult{
				Status:     StatusPass,
				Iface:      "eth0",
				SelectedIP: v4a,
				Source:     src4,
				Addrs:      []net.IP{v4a},
				Routes: []RouteDecision{{
					Destination: v4a,
					Family:      "ipv4",
					Iface:       "eth0",
					Gateway:     gw4,
					Source:      src4,
					Prefix:      netip.MustParsePrefix("0.0.0.0/0"),
					Metric:      100,
					MetricKnown: true,
					TableKnown:  true,
					MTU:         1500,
					Tunnel:      TunnelDirect,
				}},
				Families: &FamilyConnectivity{IPv4: FamilyReachable},
				Attempts: []Attempt{{IP: v4a, Dur: 2 * time.Millisecond}},
				Dur:      5 * time.Millisecond,
			},
		},
		{
			name: "ipv6_dual_stack",
			r: ProbeResult{
				Status:          StatusPass,
				Iface:           "eth0",
				Network:         "corp-wifi",
				SelectedIP:      v6a,
				Source:          src6,
				Addrs:           []net.IP{v6a, v4a},
				ResolverTargets: []string{"192.0.2.53:53", "[2001:db8::53]:53"},
				Routes: []RouteDecision{
					{
						Destination: v6a,
						Family:      "ipv6",
						Iface:       "eth0",
						Gateway:     gw6,
						Source:      src6,
						Prefix:      netip.MustParsePrefix("::/0"),
						Metric:      100,
						MetricKnown: true,
						TableKnown:  true,
						MTU:         1500,
						Tunnel:      TunnelDirect,
					},
					{
						Destination: v4a,
						Family:      "ipv4",
						Iface:       "eth0",
						Gateway:     gw4,
						Source:      src4,
						Prefix:      netip.MustParsePrefix("0.0.0.0/0"),
						Metric:      100,
						MetricKnown: true,
						TableKnown:  true,
						MTU:         1500,
						Tunnel:      TunnelDirect,
					},
				},
				alternateDefaults: map[string][]defaultRouteState{
					"ipv4": {{iface: "wlan0", gateway: gw4, metric: 600}},
					"ipv6": {{iface: "wlan0", gateway: gw6, metric: 600}},
				},
				Families: &FamilyConnectivity{IPv4: FamilyReachable, IPv6: FamilyReachable},
				Attempts: []Attempt{
					{IP: v6a, Dur: 2 * time.Millisecond},
					{IP: v4a, Dur: 3 * time.Millisecond},
				},
				Dur: 5 * time.Millisecond,
			},
		},
		{
			name: "many_attempts",
			r: ProbeResult{
				Status:          StatusWarn,
				Cause:           ConnectionCauseTimeout,
				causeFamily:     "ipv6",
				Iface:           "eth0",
				SelectedIP:      v4a,
				Source:          src4,
				Addrs:           []net.IP{v6a, v6b, v4a, v4b},
				ResolverTargets: []string{"192.0.2.53:53", "198.51.100.53:53"},
				Portal:          &Portal{RedirectURL: "https://portal.example.test/login?next=1"},
				Attempts:        manyAttempts,
				Dur:             25 * time.Millisecond,
			},
		},
		{
			name: "complex_routes",
			r: ProbeResult{
				Status:          StatusPass,
				Iface:           "wg0",
				SelectedIP:      v6a,
				Source:          src6,
				Addrs:           []net.IP{v6a, v4a},
				ResolverTargets: []string{"192.0.2.53:53"},
				Routes:          complexRoutes,
				alternateDefaults: map[string][]defaultRouteState{
					"ipv4": {{iface: "eth0", gateway: gw4, metric: 200}, {iface: "wlan0", gateway: gw4, metric: 600}},
					"ipv6": {{iface: "eth0", gateway: gw6, metric: 200}, {iface: "wlan0", gateway: gw6, metric: 600}},
				},
				Families: &FamilyConnectivity{IPv4: FamilyReachable, IPv6: FamilyReachable},
				Attempts: []Attempt{{IP: v6a, Dur: time.Millisecond}},
				Dur:      5 * time.Millisecond,
			},
		},
	}
}

var (
	benchFingerprintSink string
	benchFingerprintEq   bool
	benchCloneSink       ProbeResult
)

// BenchmarkWatchFingerprint measures isolated fingerprint serialization across
// representative row shapes without Watch scheduling or network I/O.
func BenchmarkWatchFingerprint(b *testing.B) {
	for _, fx := range watchFingerprintFixtures() {
		b.Run(fx.name, func(b *testing.B) {
			sample := fingerprint(fx.r)
			if len(sample) == 0 {
				b.Fatal("empty fingerprint")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				benchFingerprintSink = fingerprint(fx.r)
			}
			b.ReportMetric(float64(len(sample)), "fp-bytes")
		})
	}
}

// BenchmarkWatchFingerprintCompare measures computing a fresh row's fingerprint
// and comparing it against a cached observation fingerprint in unchanged and
// changed states.
func BenchmarkWatchFingerprintCompare(b *testing.B) {
	var base ProbeResult
	found := false
	for _, fx := range watchFingerprintFixtures() {
		if fx.name == "ipv6_dual_stack" {
			base, found = fx.r, true
			break
		}
	}
	if !found {
		b.Fatal("ipv6_dual_stack fixture missing")
	}
	cached := fingerprint(base)

	unchanged := cloneProbeResult(base)
	unchanged.Dur = 99 * time.Millisecond
	unchanged.Detail = "different timing prose"
	unchanged.Attempts[0].Dur = 42 * time.Millisecond

	changedStatus := cloneProbeResult(base)
	changedStatus.Status = StatusWarn

	changedRoute := cloneProbeResult(base)
	changedRoute.Routes[1].Tunnel = TunnelKnown

	changedAttempt := cloneProbeResult(base)
	changedAttempt.Attempts[1].Cause = ConnectionCauseRefused

	cases := []struct {
		name string
		r    ProbeResult
		want bool
	}{
		{"unchanged", unchanged, true},
		{"changed_status", changedStatus, false},
		{"changed_route", changedRoute, false},
		{"changed_attempt", changedAttempt, false},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			if got := fingerprint(tc.r) == cached; got != tc.want {
				b.Fatalf("fingerprint equality = %t, want %t", got, tc.want)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				// Store fp to a package sink so the string allocation matches
				// WatchPass.setFingerprint instead of being elided by
				// slicebytetostringtmp on a non-escaping comparison.
				fp := fingerprint(tc.r)
				benchFingerprintSink = fp
				eq := fp == cached
				if eq != tc.want {
					b.Fatalf("fingerprint equality = %t, want %t", eq, tc.want)
				}
				benchFingerprintEq = eq
			}
		})
	}
}

// BenchmarkWatchCloneProbeResult measures isolated observation cloning across
// the same representative row shapes used by BenchmarkWatchFingerprint.
func BenchmarkWatchCloneProbeResult(b *testing.B) {
	for _, fx := range watchFingerprintFixtures() {
		b.Run(fx.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				benchCloneSink = cloneProbeResult(fx.r)
			}
		})
	}
}
