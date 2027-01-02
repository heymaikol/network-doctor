package diagnostic

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// legacyFingerprint preserves the pre-optimization fmt-based fingerprint so
// tests can verify exact equality/difference parity across the field matrix.
func legacyFingerprint(r ProbeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "status=%d cause=%q causeFamily=%q iface=%q ambiguous=%t network=%q",
		r.Status, r.Cause, r.causeFamily, r.Iface, r.ifaceAmbiguous, r.Network)
	fmt.Fprintf(&b, " selected=%v source=%v addrs=%v dnsNotFound=%t", r.SelectedIP, r.Source, r.Addrs, r.DNSNotFound)
	fmt.Fprintf(&b, " resolvers=%q resolver=%q routes=%+v", r.ResolverTargets, r.resolver, r.Routes)
	fmt.Fprintf(&b, " alternates=%v downgraded=%t timedOut=%t cleartext=%t", r.alternateDefaults, r.downgraded, r.timedOut, r.ConnectCleartext)
	if r.Families != nil {
		fmt.Fprintf(&b, " families=%+v", *r.Families)
	}
	if r.Portal != nil {
		fmt.Fprintf(&b, " portal=%q", r.Portal.RedirectURL)
	}
	for _, a := range r.Attempts {
		fmt.Fprintf(&b, " attempt=%v/%t/%q/%v", a.IP, a.Aborted, a.Cause, a.Err)
	}
	return b.String()
}

func fullFingerprintBaseline() ProbeResult {
	return ProbeResult{
		ID:          ProbeTargetTCP,
		Status:      StatusPass,
		Cause:       "none",
		causeFamily: "ipv4",
		Families:    &FamilyConnectivity{IPv4: FamilyReachable, IPv6: FamilyReachable},
		downgraded:  false,
		alternateDefaults: map[string][]defaultRouteState{
			"ipv4": {{iface: "wlan0", gateway: net.ParseIP("192.0.2.1"), metric: 600}},
			"ipv6": {{iface: "wlan0", gateway: net.ParseIP("fe80::1"), metric: 600}},
		},
		answerComparison: comparisonAgree,
		Portal:           &Portal{RedirectURL: "https://portal.example.test/auth"},
		Addrs:            []net.IP{net.ParseIP("198.51.100.7"), net.ParseIP("2001:db8::7")},
		DNSNameScope:     snapshot.DNSNameAbsolute,
		DNSNotFound:      false,
		ResolverTargets:  []string{"192.0.2.53:53", "[2001:db8::53]:53"},
		SelectedIP:       net.ParseIP("198.51.100.7"),
		Source:           net.ParseIP("192.0.2.10"),
		Iface:            "eth0",
		Network:          "office-wifi",
		Routes: []RouteDecision{{
			Destination: net.ParseIP("198.51.100.7"),
			Family:      "ipv4",
			Iface:       "eth0",
			Gateway:     net.ParseIP("192.0.2.1"),
			Source:      net.ParseIP("192.0.2.10"),
			Prefix:      netip.MustParsePrefix("198.51.100.0/24"),
			Metric:      100,
			MetricKnown: true,
			Table:       "100",
			TableKnown:  true,
			MTU:         1500,
			Tunnel:      TunnelDirect,
			TunnelKind:  "wireguard",
			Unreachable: false,
			Reason:      RouteReasonMoreSpecific,
			Competing:   []CompetingRoute{{Iface: "wlan0", Metric: 600}},
		}},
		Attempts: []Attempt{{
			IP:      net.ParseIP("198.51.100.7"),
			Dur:     2 * time.Millisecond,
			Err:     errors.New("transient"),
			Cause:   ConnectionCauseTimeout,
			Aborted: false,
		}},
		acquisition:      7,
		Dur:              5 * time.Millisecond,
		reusedFrom:       time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC),
		Detail:           "connected in 5ms",
		DetailKey:        "200",
		HTTPStatusCode:   200,
		Fix:              "no action needed",
		ConnectCleartext: false,
		timedOut:         false,
		clockOffset:      10 * time.Millisecond,
		resolver:         "1.1.1.1",
		ifaceAmbiguous:   false,
	}
}

func TestWatchFingerprintMatrix(t *testing.T) {
	base := fullFingerprintBaseline()
	baseFP := fingerprint(base)
	baseLegacy := legacyFingerprint(base)

	// Every field that affects reuse or diagnosis must change the fingerprint.
	mustDiffer := []struct {
		name   string
		mutate func(*ProbeResult)
	}{
		// Top-level outcome, cause, interface, and boolean flags
		{"status", func(r *ProbeResult) { r.Status = StatusWarn }},
		{"status_negative", func(r *ProbeResult) { r.Status = Status(-1) }},
		{"cause", func(r *ProbeResult) { r.Cause = "timeout" }},
		{"cause_family", func(r *ProbeResult) { r.causeFamily = "ipv6" }},
		{"iface", func(r *ProbeResult) { r.Iface = "wlan0" }},
		{"iface_ambiguous", func(r *ProbeResult) { r.ifaceAmbiguous = true }},
		{"network", func(r *ProbeResult) { r.Network = "guest-wifi" }},
		{"downgraded", func(r *ProbeResult) { r.downgraded = true }},
		{"timed_out", func(r *ProbeResult) { r.timedOut = true }},
		{"connect_cleartext", func(r *ProbeResult) { r.ConnectCleartext = true }},

		// Addresses and DNS evidence
		{"selected_ip_diff", func(r *ProbeResult) { r.SelectedIP = net.ParseIP("198.51.100.8") }},
		{"selected_ip_v6", func(r *ProbeResult) { r.SelectedIP = net.ParseIP("2001:db8::7") }},
		{"selected_ip_nil", func(r *ProbeResult) { r.SelectedIP = nil }},
		{"selected_ip_malformed", func(r *ProbeResult) { r.SelectedIP = net.IP{1, 2, 3} }},
		{"source_diff", func(r *ProbeResult) { r.Source = net.ParseIP("192.0.2.11") }},
		{"source_nil", func(r *ProbeResult) { r.Source = nil }},
		{"addrs_order", func(r *ProbeResult) { r.Addrs = []net.IP{net.ParseIP("2001:db8::7"), net.ParseIP("198.51.100.7")} }},
		{"addrs_extra", func(r *ProbeResult) { r.Addrs = append(r.Addrs, net.ParseIP("198.51.100.9")) }},
		{"addrs_nil", func(r *ProbeResult) { r.Addrs = nil }},
		{"addrs_single_nil_elem", func(r *ProbeResult) { r.Addrs = []net.IP{nil} }},
		{"dns_not_found", func(r *ProbeResult) { r.DNSNotFound = true }},
		{"resolver_targets_order", func(r *ProbeResult) { r.ResolverTargets = []string{"[2001:db8::53]:53", "192.0.2.53:53"} }},
		{"resolver_targets_nil", func(r *ProbeResult) { r.ResolverTargets = nil }},
		{"resolver_targets_empty_elem", func(r *ProbeResult) { r.ResolverTargets = []string{""} }},
		{"resolver", func(r *ProbeResult) { r.resolver = "8.8.8.8" }},

		// Every RouteDecision field
		{"route_destination", func(r *ProbeResult) { r.Routes[0].Destination = net.ParseIP("198.51.100.9") }},
		{"route_family", func(r *ProbeResult) { r.Routes[0].Family = "ipv6" }},
		{"route_iface", func(r *ProbeResult) { r.Routes[0].Iface = "wg0" }},
		{"route_gateway_diff", func(r *ProbeResult) { r.Routes[0].Gateway = net.ParseIP("192.0.2.2") }},
		{"route_gateway_nil", func(r *ProbeResult) { r.Routes[0].Gateway = nil }},
		{"route_source", func(r *ProbeResult) { r.Routes[0].Source = net.ParseIP("192.0.2.99") }},
		{"route_prefix_invalid", func(r *ProbeResult) { r.Routes[0].Prefix = netip.Prefix{} }},
		{"route_prefix_bits", func(r *ProbeResult) { r.Routes[0].Prefix = netip.MustParsePrefix("198.51.100.0/25") }},
		{"route_prefix_host_bits", func(r *ProbeResult) { r.Routes[0].Prefix = netip.MustParsePrefix("198.51.100.7/24") }},
		{"route_prefix_v6_default", func(r *ProbeResult) { r.Routes[0].Prefix = netip.MustParsePrefix("::/0") }},
		{"route_prefix_4in6", func(r *ProbeResult) { r.Routes[0].Prefix = netip.MustParsePrefix("::ffff:198.51.100.0/120") }},
		{"route_metric", func(r *ProbeResult) { r.Routes[0].Metric = 101 }},
		{"route_metric_negative", func(r *ProbeResult) { r.Routes[0].Metric = -1 }},
		{"route_metric_known", func(r *ProbeResult) { r.Routes[0].MetricKnown = false }},
		{"route_table", func(r *ProbeResult) { r.Routes[0].Table = "" }},
		{"route_table_known", func(r *ProbeResult) { r.Routes[0].TableKnown = false }},
		{"route_mtu", func(r *ProbeResult) { r.Routes[0].MTU = 1420 }},
		{"route_tunnel", func(r *ProbeResult) { r.Routes[0].Tunnel = TunnelKnown }},
		{"route_tunnel_unknown", func(r *ProbeResult) { r.Routes[0].Tunnel = TunnelUnknown }},
		{"route_tunnel_kind", func(r *ProbeResult) { r.Routes[0].TunnelKind = "tun" }},
		{"route_unreachable", func(r *ProbeResult) { r.Routes[0].Unreachable = true }},
		{"route_reason", func(r *ProbeResult) { r.Routes[0].Reason = RouteReasonDefault }},
		{"route_competing_iface", func(r *ProbeResult) { r.Routes[0].Competing[0].Iface = "usb0" }},
		{"route_competing_metric", func(r *ProbeResult) { r.Routes[0].Competing[0].Metric = 601 }},
		{"route_competing_nil", func(r *ProbeResult) { r.Routes[0].Competing = nil }},
		{"route_count", func(r *ProbeResult) { r.Routes = append(r.Routes, r.Routes[0]) }},

		// alternateDefaults map and defaultRouteState fields
		{"alternates_nil", func(r *ProbeResult) { r.alternateDefaults = nil }},
		{"alternates_missing_key", func(r *ProbeResult) { delete(r.alternateDefaults, "ipv6") }},
		{"alternates_extra_key", func(r *ProbeResult) { r.alternateDefaults["extra"] = nil }},
		{"alternates_iface", func(r *ProbeResult) { r.alternateDefaults["ipv4"][0].iface = "usb0" }},
		{"alternates_gateway", func(r *ProbeResult) { r.alternateDefaults["ipv4"][0].gateway = net.ParseIP("192.0.2.9") }},
		{"alternates_gateway_nil", func(r *ProbeResult) { r.alternateDefaults["ipv4"][0].gateway = nil }},
		{"alternates_metric", func(r *ProbeResult) { r.alternateDefaults["ipv4"][0].metric = 601 }},
		{"alternates_empty_slice_for_key", func(r *ProbeResult) { r.alternateDefaults["ipv4"] = nil }},

		// Families and Portal pointers and fields
		{"families_nil", func(r *ProbeResult) { r.Families = nil }},
		{"families_ipv4", func(r *ProbeResult) { r.Families.IPv4 = FamilyUnreachable }},
		{"families_ipv6", func(r *ProbeResult) { r.Families.IPv6 = "" }},
		{"portal_nil", func(r *ProbeResult) { r.Portal = nil }},
		{"portal_url", func(r *ProbeResult) { r.Portal.RedirectURL = "" }},

		// Attempt evidence
		{"attempt_ip", func(r *ProbeResult) { r.Attempts[0].IP = net.ParseIP("198.51.100.8") }},
		{"attempt_aborted", func(r *ProbeResult) { r.Attempts[0].Aborted = true }},
		{"attempt_cause", func(r *ProbeResult) { r.Attempts[0].Cause = ConnectionCauseRefused }},
		{"attempt_err_diff", func(r *ProbeResult) { r.Attempts[0].Err = errors.New("connection refused") }},
		{"attempt_err_nil", func(r *ProbeResult) { r.Attempts[0].Err = nil }},
		{"attempt_err_empty", func(r *ProbeResult) { r.Attempts[0].Err = errors.New("") }},
		{"attempt_count", func(r *ProbeResult) { r.Attempts = append(r.Attempts, r.Attempts[0]) }},
	}

	for _, tc := range mustDiffer {
		t.Run("diff/"+tc.name, func(t *testing.T) {
			r := cloneProbeResult(base)
			tc.mutate(&r)
			if fingerprint(r) == baseFP {
				t.Errorf("fingerprint did not change for %s", tc.name)
			}
			if legacyFingerprint(r) == baseLegacy {
				t.Errorf("legacy fingerprint unexpectedly equal for %s", tc.name)
			}
		})
	}

	// Non-evidence, timing, presentation, and provenance fields must not change the fingerprint.
	mustEqual := []struct {
		name   string
		mutate func(*ProbeResult)
	}{
		{"id", func(r *ProbeResult) { r.ID = ProbeTLS }},
		{"live_caption_medium", func(r *ProbeResult) { r.Medium = LinkMediumWiFi }},
		{"answer_comparison", func(r *ProbeResult) { r.answerComparison = comparisonDisagree }},
		{"dns_name_scope", func(r *ProbeResult) { r.DNSNameScope = snapshot.DNSNameRootedRelative }},
		{"acquisition", func(r *ProbeResult) { r.acquisition = 999 }},
		{"dur", func(r *ProbeResult) { r.Dur = 999 * time.Millisecond }},
		{"reused_from", func(r *ProbeResult) { r.reusedFrom = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"detail", func(r *ProbeResult) { r.Detail = "different prose" }},
		{"detail_key", func(r *ProbeResult) { r.DetailKey = "503" }},
		{"http_status_code", func(r *ProbeResult) { r.HTTPStatusCode = 503 }},
		{"fix", func(r *ProbeResult) { r.Fix = "different fix" }},
		{"clock_offset", func(r *ProbeResult) { r.clockOffset = -5 * time.Second }},
		{"attempt_dur", func(r *ProbeResult) { r.Attempts[0].Dur = 500 * time.Millisecond }},
		{"ipv4_4byte_vs_16byte_selected", func(r *ProbeResult) { r.SelectedIP = net.IP{198, 51, 100, 7} }},
		{"ipv4_4byte_vs_16byte_source", func(r *ProbeResult) { r.Source = net.IP{192, 0, 2, 10} }},
		{"ipv4_4byte_vs_16byte_addrs", func(r *ProbeResult) { r.Addrs[0] = net.IP{198, 51, 100, 7} }},
		{"ipv4_4byte_vs_16byte_route", func(r *ProbeResult) {
			r.Routes[0].Destination = net.IP{198, 51, 100, 7}
			r.Routes[0].Gateway = net.IP{192, 0, 2, 1}
			r.Routes[0].Source = net.IP{192, 0, 2, 10}
		}},
		{"ipv4_4byte_vs_16byte_attempt", func(r *ProbeResult) { r.Attempts[0].IP = net.IP{198, 51, 100, 7} }},
	}

	for _, tc := range mustEqual {
		t.Run("equal/"+tc.name, func(t *testing.T) {
			r := cloneProbeResult(base)
			tc.mutate(&r)
			if fingerprint(r) != baseFP {
				t.Errorf("fingerprint changed for ignored/equivalent field %s", tc.name)
			}
			if legacyFingerprint(r) != baseLegacy {
				t.Errorf("legacy fingerprint unexpectedly differed for %s", tc.name)
			}
		})
	}
}

func TestWatchFingerprintNilEmptyAndBoundarySemantics(t *testing.T) {
	// Nil vs non-nil empty pointers must stay distinct.
	if fingerprint(ProbeResult{}) == fingerprint(ProbeResult{Families: &FamilyConnectivity{}}) {
		t.Error("nil Families collided with empty non-nil Families")
	}
	if fingerprint(ProbeResult{}) == fingerprint(ProbeResult{Portal: &Portal{}}) {
		t.Error("nil Portal collided with empty non-nil Portal")
	}
	// Route unknown vs known zero/empty values must stay distinct.
	if fingerprint(ProbeResult{Routes: []RouteDecision{{Metric: 0, MetricKnown: false}}}) ==
		fingerprint(ProbeResult{Routes: []RouteDecision{{Metric: 0, MetricKnown: true}}}) {
		t.Error("unknown Metric 0 collided with known Metric 0")
	}
	if fingerprint(ProbeResult{Routes: []RouteDecision{{Table: "", TableKnown: false}}}) ==
		fingerprint(ProbeResult{Routes: []RouteDecision{{Table: "", TableKnown: true}}}) {
		t.Error("unknown empty Table collided with known main Table")
	}
	// Nil error vs non-nil empty error vs literal "<nil>" error must all stay distinct.
	aNil := ProbeResult{Attempts: []Attempt{{Err: nil}}}
	aEmpty := ProbeResult{Attempts: []Attempt{{Err: errors.New("")}}}
	aLitNil := ProbeResult{Attempts: []Attempt{{Err: errors.New("<nil>")}}}
	if fingerprint(aNil) == fingerprint(aEmpty) || fingerprint(aNil) == fingerprint(aLitNil) || fingerprint(aEmpty) == fingerprint(aLitNil) {
		t.Error("nil, empty, and literal '<nil>' attempt errors collided")
	}

	// Nil vs empty slices and maps compare equal, matching legacy fmt semantics.
	emptyEquivalents := []struct {
		name string
		a, b ProbeResult
	}{
		{"nil_vs_empty_ip", ProbeResult{SelectedIP: nil}, ProbeResult{SelectedIP: net.IP{}}},
		{"nil_vs_empty_addrs", ProbeResult{Addrs: nil}, ProbeResult{Addrs: []net.IP{}}},
		{"nil_vs_empty_resolvers", ProbeResult{ResolverTargets: nil}, ProbeResult{ResolverTargets: []string{}}},
		{"nil_vs_empty_routes", ProbeResult{Routes: nil}, ProbeResult{Routes: []RouteDecision{}}},
		{"nil_vs_empty_competing", ProbeResult{Routes: []RouteDecision{{Competing: nil}}}, ProbeResult{Routes: []RouteDecision{{Competing: []CompetingRoute{}}}}},
		{"nil_vs_empty_alternates", ProbeResult{alternateDefaults: nil}, ProbeResult{alternateDefaults: map[string][]defaultRouteState{}}},
		{"nil_vs_empty_alternates_slice",
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": nil}},
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": {}}},
		},
		{"invalid_prefix_variants",
			ProbeResult{Routes: []RouteDecision{{Prefix: netip.Prefix{}}}},
			ProbeResult{Routes: []RouteDecision{{Prefix: netip.PrefixFrom(netip.MustParseAddr("198.51.100.0"), -1)}}},
		},
		{"nil_vs_empty_attempts", ProbeResult{Attempts: nil}, ProbeResult{Attempts: []Attempt{}}},
		{"ipv4_4byte_vs_16byte_alt_gateway",
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": {{iface: "eth0", gateway: net.IP{192, 0, 2, 1}, metric: 100}}}},
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": {{iface: "eth0", gateway: net.ParseIP("192.0.2.1"), metric: 100}}}},
		},
	}
	for _, tc := range emptyEquivalents {
		if fingerprint(tc.a) != fingerprint(tc.b) {
			t.Errorf("%s: equivalent inputs produced different fingerprints", tc.name)
		}
	}

	// Prefix distinctions: invalid vs 0.0.0.0/0 vs ::/0 vs ::ffff:0.0.0.0/96.
	prefixes := []netip.Prefix{
		{},
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("::ffff:0.0.0.0/96"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("198.51.100.7/24"),
	}
	seen := make(map[string]int, len(prefixes))
	for i, p := range prefixes {
		fp := fingerprint(ProbeResult{Routes: []RouteDecision{{Prefix: p}}})
		if prev, dup := seen[fp]; dup {
			t.Errorf("prefix %v collided with prefix %v", p, prefixes[prev])
		}
		seen[fp] = i
	}

	// Framing and delimiter injection pairs must never collide.
	distinctPairs := []struct {
		name string
		a, b ProbeResult
	}{
		{"cause_split", ProbeResult{Cause: "a", causeFamily: "bc"}, ProbeResult{Cause: "ab", causeFamily: "c"}},
		{"embedded_nul", ProbeResult{Cause: "a\x00b"}, ProbeResult{Cause: "a", causeFamily: "b"}},
		{"invalid_utf8", ProbeResult{Network: "\xff\xfe"}, ProbeResult{Network: "\xfe\xff"}},
		{"resolver_split", ProbeResult{ResolverTargets: []string{"a", "b"}}, ProbeResult{ResolverTargets: []string{"ab"}}},
		{"resolver_space", ProbeResult{ResolverTargets: []string{"a", "b"}}, ProbeResult{ResolverTargets: []string{"a b"}}},
		{"resolver_empty_elem", ProbeResult{ResolverTargets: []string{""}}, ProbeResult{ResolverTargets: nil}},
		{"addrs_nil_elem", ProbeResult{Addrs: []net.IP{nil}}, ProbeResult{Addrs: nil}},
		{"attempt_cause_err_split",
			ProbeResult{Attempts: []Attempt{{Cause: "a", Err: errors.New("bc")}}},
			ProbeResult{Attempts: []Attempt{{Cause: "ab", Err: errors.New("c")}}},
		},
		{"competing_split",
			ProbeResult{Routes: []RouteDecision{{Competing: []CompetingRoute{{Iface: "a", Metric: 1}, {Iface: "b", Metric: 2}}}}},
			ProbeResult{Routes: []RouteDecision{{Competing: []CompetingRoute{{Iface: "ab", Metric: 12}}}}},
		},
		{"malformed_ip_distinct",
			ProbeResult{SelectedIP: net.IP{1, 2, 3}},
			ProbeResult{SelectedIP: net.IP{1, 2, 4}},
		},
		{"malformed_ip_vs_v4",
			ProbeResult{SelectedIP: net.IP{4, 1, 2, 3, 4}},
			ProbeResult{SelectedIP: net.IP{1, 2, 3, 4}},
		},
		{"int_extremes_metric",
			ProbeResult{Routes: []RouteDecision{{Metric: math.MinInt, MetricKnown: true}}},
			ProbeResult{Routes: []RouteDecision{{Metric: math.MaxInt, MetricKnown: true}}},
		},
		{"int_extremes_mtu",
			ProbeResult{Routes: []RouteDecision{{MTU: math.MinInt}}},
			ProbeResult{Routes: []RouteDecision{{MTU: math.MaxInt}}},
		},
		{"uint64_extremes_alt_metric",
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": {{metric: 0}}}},
			ProbeResult{alternateDefaults: map[string][]defaultRouteState{"ipv4": {{metric: math.MaxUint64}}}},
		},
	}
	for _, tc := range distinctPairs {
		if fingerprint(tc.a) == fingerprint(tc.b) {
			t.Errorf("framing collision in %s", tc.name)
		}
	}

	// Deterministic map ordering for 1, 2, and 3+ alternateDefaults keys.
	altA := ProbeResult{alternateDefaults: map[string][]defaultRouteState{
		"ipv6": {{iface: "eth0", gateway: net.ParseIP("fe80::1"), metric: 100}},
		"ipv4": {{iface: "eth0", gateway: net.ParseIP("192.0.2.1"), metric: 100}},
	}}
	altB := ProbeResult{alternateDefaults: map[string][]defaultRouteState{
		"ipv4": {{iface: "eth0", gateway: net.ParseIP("192.0.2.1"), metric: 100}},
		"ipv6": {{iface: "eth0", gateway: net.ParseIP("fe80::1"), metric: 100}},
	}}
	wantTwo := fingerprint(altA)
	for range 64 {
		if fingerprint(altB) != wantTwo {
			t.Fatal("2-key alternateDefaults fingerprint was non-deterministic")
		}
	}
	altThree := ProbeResult{alternateDefaults: map[string][]defaultRouteState{
		"c": {{iface: "eth2", metric: 3}},
		"a": {{iface: "eth0", metric: 1}},
		"b": {{iface: "eth1", metric: 2}},
	}}
	wantThree := fingerprint(altThree)
	for range 64 {
		if fingerprint(altThree) != wantThree {
			t.Fatal("3-key alternateDefaults fingerprint was non-deterministic")
		}
	}
}

// A row that is slow twice measured the same thing, however long each took.
func TestWatchFingerprintIgnoresTheSlowConnectTime(t *testing.T) {
	if fingerprint(ProbeResult{Status: StatusWarn, slowDial: 600 * time.Millisecond}) !=
		fingerprint(ProbeResult{Status: StatusWarn, slowDial: 900 * time.Millisecond}) {
		t.Error("connect time changed the fingerprint")
	}
}

// TestWatchFingerprintCoversAllStructFields fails if a field is added to
// ProbeResult or its fingerprinted nested structs without deciding whether
// fingerprint should encode or deliberately omit it.
func TestWatchFingerprintCoversAllStructFields(t *testing.T) {
	check := func(typ reflect.Type, want []string) {
		t.Helper()
		got := make([]string, typ.NumField())
		for i := range typ.NumField() {
			got[i] = typ.Field(i).Name
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s fields changed:\n got  %v\n want %v\nupdate fingerprint (and cloneProbeResult if mutable) and this test", typ.Name(), got, want)
		}
	}

	// Partition of ProbeResult: fingerprinted fields + deliberately omitted fields.
	fingerprintedProbeResult := []string{
		"Status", "Cause", "causeFamily", "Iface", "ifaceAmbiguous", "Network",
		"SelectedIP", "Source", "Addrs", "DNSNotFound",
		"ResolverTargets", "resolver", "Routes",
		"alternateDefaults", "downgraded", "timedOut", "ConnectCleartext",
		"Families", "Portal", "Attempts",
	}
	omittedProbeResult := []string{
		"ID", "answerComparison", "DNSNameScope", "testName",
		"acquisition", "Dur", "reusedFrom",
		"Detail", "DetailKey", "HTTPStatusCode", "Fix", "clockOffset", "Medium",
		// A connect time, like Dur: it moves on every pass, and no dependent
		// row or diagnosis rule reads it.
		"slowDial",
	}
	check(reflect.TypeOf(ProbeResult{}), append(slices.Clone(fingerprintedProbeResult), omittedProbeResult...))
	check(reflect.TypeOf(RouteDecision{}), []string{
		"Destination", "Family", "Iface", "Gateway", "Source", "Prefix",
		"Metric", "MetricKnown", "Table", "TableKnown", "MTU",
		"Tunnel", "TunnelKind", "Unreachable", "Reason", "Competing",
	})
	check(reflect.TypeOf(CompetingRoute{}), []string{"Iface", "Metric"})
	check(reflect.TypeOf(defaultRouteState{}), []string{"iface", "gateway", "metric"})
	check(reflect.TypeOf(FamilyConnectivity{}), []string{"IPv4", "IPv6"})
	check(reflect.TypeOf(Portal{}), []string{"RedirectURL"})
	check(reflect.TypeOf(Attempt{}), []string{"IP", "Dur", "Err", "Cause", "Aborted"})
}

// TestWatchObservationOwnershipIsolatesFreshAndReusedResults proves that
// mutating a ProbeResult returned by either a fresh pass or a reused pass
// cannot corrupt the observation retained in WatchSession.
func TestWatchObservationOwnershipIsolatesFreshAndReusedResults(t *testing.T) {
	clock := newWatchClock()
	s := NewWatchSession(clock.Now)
	orig := fullFingerprintBaseline()
	orig.ID = ProbeTLS

	makeGraph := func() []Probe {
		return []Probe{{
			ID: ProbeTLS,
			Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
				return cloneProbeResult(orig)
			},
		}}
	}

	mutateAll := func(r ProbeResult) {
		r.Families.IPv4 = "mutated"
		r.Portal.RedirectURL = "mutated"
		r.Addrs[0][0] ^= 0xff
		r.SelectedIP[0] ^= 0xff
		r.Source[0] ^= 0xff
		r.ResolverTargets[0] = "mutated"
		r.Routes[0].Destination[0] ^= 0xff
		r.Routes[0].Gateway[0] ^= 0xff
		r.Routes[0].Source[0] ^= 0xff
		r.Routes[0].Competing[0].Iface = "mutated"
		r.Attempts[0].IP[0] ^= 0xff
		r.Attempts[0].Cause = "mutated"
		r.alternateDefaults["ipv4"][0].gateway[0] ^= 0xff
		r.alternateDefaults["ipv4"][0].iface = "mutated"
		r.alternateDefaults["extra"] = nil
	}

	// Pass 1: fresh acquisition. Mutate the returned result after Publish.
	p1 := s.Begin(makeGraph(), time.Second)
	res1 := RunAll(context.Background(), p1.Probes(), time.Second)
	if !p1.Publish(res1) || !p1.Fresh() {
		t.Fatal("first pass was not published fresh")
	}
	wantFP := fingerprint(res1[ProbeTLS])
	mutateAll(res1[ProbeTLS])

	// Pass 2: reused observation must match the unmutated sample and report zero timing.
	clock.Advance(5 * time.Second)
	p2 := s.Begin(makeGraph(), time.Second)
	res2 := RunAll(context.Background(), p2.Probes(), time.Second)
	if !p2.Publish(res2) || p2.Fresh() {
		t.Fatal("second pass was not published as reused")
	}
	r2 := res2[ProbeTLS]
	if fingerprint(r2) != wantFP {
		t.Fatal("mutating pass 1 result corrupted cached observation")
	}
	if r2.Dur != 0 || r2.acquisition != 0 || r2.Attempts[0].Dur != 0 {
		t.Fatalf("reused pass kept timing/socket provenance: dur=%v acq=%d attemptDur=%v", r2.Dur, r2.acquisition, r2.Attempts[0].Dur)
	}
	mutateAll(r2)

	// Pass 3: mutating pass 2's reused result must not corrupt pass 3.
	clock.Advance(5 * time.Second)
	p3 := s.Begin(makeGraph(), time.Second)
	res3 := RunAll(context.Background(), p3.Probes(), time.Second)
	if !p3.Publish(res3) || p3.Fresh() {
		t.Fatal("third pass was not published as reused")
	}
	if fingerprint(res3[ProbeTLS]) != wantFP {
		t.Fatal("mutating pass 2 reused result corrupted cached observation")
	}
}

// TestWatchFingerprintIntentionalLegacyDifferences pins the three intentional
// cases where canonical binary encoding is strictly cleaner than legacy fmt:
//  1. Unexported defaultRouteState.gateway normalizes 4-byte and 16-byte IPv4
//     like every other net.IP field (legacy fmt printed raw bytes).
//  2. Attempt.Err == nil stays distinct from errors.New("<nil>") (legacy fmt
//     rendered both as "<nil>").
//  3. Struct string fields are length-prefixed instead of unquoted %+v, so
//     field-like text cannot collide across adjacent fields.
func TestWatchFingerprintIntentionalLegacyDifferences(t *testing.T) {
	t.Run("alternate_default_ipv4_gateway_normalization", func(t *testing.T) {
		a := ProbeResult{alternateDefaults: map[string][]defaultRouteState{
			"ipv4": {{iface: "eth0", gateway: net.IP{192, 0, 2, 1}, metric: 100}},
		}}
		b := ProbeResult{alternateDefaults: map[string][]defaultRouteState{
			"ipv4": {{iface: "eth0", gateway: net.ParseIP("192.0.2.1"), metric: 100}},
		}}
		if fingerprint(a) != fingerprint(b) {
			t.Fatal("4-byte and 16-byte IPv4 alternateDefaults gateways differed")
		}
		if legacyFingerprint(a) == legacyFingerprint(b) {
			t.Fatal("expected legacy fmt to disagree on unexported 4-byte vs 16-byte net.IP")
		}
	})

	t.Run("nil_error_vs_literal_nil_error", func(t *testing.T) {
		aNil := ProbeResult{Attempts: []Attempt{{Err: nil}}}
		aLit := ProbeResult{Attempts: []Attempt{{Err: errors.New("<nil>")}}}
		if fingerprint(aNil) == fingerprint(aLit) {
			t.Fatal("nil Attempt.Err collided with errors.New(\"<nil>\")")
		}
		if legacyFingerprint(aNil) != legacyFingerprint(aLit) {
			t.Fatal("expected legacy fmt to collide on nil vs errors.New(\"<nil>\")")
		}
	})

	t.Run("struct_string_field_boundary_framing", func(t *testing.T) {
		a := ProbeResult{Families: &FamilyConnectivity{IPv4: "a IPv6:b", IPv6: "c"}}
		b := ProbeResult{Families: &FamilyConnectivity{IPv4: "a", IPv6: "b IPv6:c"}}
		if fingerprint(a) == fingerprint(b) {
			t.Fatal("FamilyConnectivity string fields collided across boundary")
		}
		if legacyFingerprint(a) != legacyFingerprint(b) {
			t.Fatal("expected legacy fmt to collide on unquoted FamilyConnectivity fields")
		}
	})
}

// TestWatchCleanResultNormalizesAttemptErrorsBeforeFingerprint verifies that
// wrapRun -> cleanResult (applied by BuildProbesFromSources to every supported
// Watch probe) replaces non-nil Attempt.Err with a concrete *errors.errorString
// before WatchPass computes its fingerprint.
func TestWatchCleanResultNormalizesAttemptErrorsBeforeFingerprint(t *testing.T) {
	wrapped := wrapRun(func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
		return ProbeResult{
			Status: StatusFail,
			Attempts: []Attempt{{
				IP:  net.ParseIP("198.51.100.7"),
				Err: fmt.Errorf("wrapped: %w", errors.New("dial refused")),
			}},
		}
	})
	s := NewWatchSession(newWatchClock().Now)
	pass := s.Begin([]Probe{{ID: ProbeTargetTCP, Run: wrapped}}, time.Second)
	res := RunAll(context.Background(), pass.Probes(), time.Second)
	got := res[ProbeTargetTCP]
	if len(got.Attempts) != 1 || got.Attempts[0].Err == nil {
		t.Fatalf("unexpected attempts: %+v", got.Attempts)
	}
	if gotType := reflect.TypeOf(got.Attempts[0].Err).String(); gotType != "*errors.errorString" {
		t.Fatalf("Attempt.Err dynamic type = %s, want *errors.errorString after wrapRun/cleanResult", gotType)
	}
	if !pass.Publish(res) {
		t.Fatal("pass was not published")
	}
}
