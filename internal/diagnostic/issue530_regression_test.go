package diagnostic

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestIssue530LiveInterfaceEvidence(t *testing.T) {
	const up = net.FlagUp | net.FlagRunning
	addr := &net.IPAddr{IP: net.ParseIP("192.0.2.30")}
	source := &SourceAddresses{IPv4: addr.IP}
	denied := errors.New("test address inventory denied")
	for _, c := range []struct {
		name         string
		ifaces       []net.Interface
		inventoryErr error
		sources      *SourceAddresses
		address      func(*net.Interface) ([]net.Addr, error)
		row          Status
		cause        string
		uncertain    bool
	}{
		{"inventory_unavailable", nil, denied, nil, nil, StatusFail, "interface_inventory_unavailable", true},
		{"all_addresses_unavailable", []net.Interface{{Name: "a", Flags: up}}, nil, source, func(*net.Interface) ([]net.Addr, error) { return nil, denied }, StatusFail, "interface_addresses_unavailable", true},
		{"partial_no_match", []net.Interface{{Name: "a", Flags: up}, {Name: "b", Flags: up}}, nil, source,
			func(i *net.Interface) ([]net.Addr, error) {
				if i.Name == "a" {
					return nil, nil
				}
				return nil, denied
			}, StatusFail, "interface_addresses_unavailable", true},
		{"complete_no_matching_source", []net.Interface{{Name: "a", Flags: up}}, nil, source,
			func(*net.Interface) ([]net.Addr, error) { return nil, nil }, StatusFail, "interface_source_unassigned", true},
		{"complete_empty", nil, nil, nil, nil, StatusFail, "interface_no_non_loopback", true},
		{"complete_loopback_only", []net.Interface{{Name: "lo", Flags: up | net.FlagLoopback}}, nil, nil, nil, StatusFail, "interface_no_non_loopback", true},
		{"complete_unbound_link_observed_down", []net.Interface{{Name: "a"}}, nil, nil, nil, StatusFail, "interface_no_usable_link", false},
		{"complete_bound_link_observed_down", []net.Interface{{Name: "a"}}, nil, source,
			func(*net.Interface) ([]net.Addr, error) { return []net.Addr{addr}, nil }, StatusFail, "interface_bound_link_down", false},
		{"complete_bound_link_observed_up", []net.Interface{{Name: "a", Flags: up}}, nil, source,
			func(*net.Interface) ([]net.Addr, error) { return []net.Addr{addr}, nil }, StatusPass, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := &netops{interfaces: func() ([]net.Interface, error) { return c.ifaces, c.inventoryErr }, interfaceAddrs: c.address, sources: c.sources}
			var dependentRan bool
			probes := []Probe{
				{ID: ProbeIface, Name: "Interface", Run: ops.ifaceProbe},
				{ID: ProbeDNS, Name: "DNS", Deps: []ProbeID{ProbeIface}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult {
					dependentRan = true
					return ProbeResult{Status: StatusPass}
				}},
			}
			res := RunAll(context.Background(), probes, DefaultProbeTimeout)
			got := res[ProbeIface]
			if got.Status != c.row {
				t.Errorf("iface status=%v, want %v", got.Status, c.row)
			}
			if got.Cause != c.cause {
				t.Errorf("iface cause=%q, want %q; detail=%q", got.Cause, c.cause, got.Detail)
			}
			d := Interpret(nil, ProbeOrder(probes), res)
			if c.row == StatusFail {
				if dependentRan || res[ProbeDNS].Status != StatusSkip || d.Verdict != VerdictNetwork || d.Focus() != ProbeIface {
					t.Errorf("changed prerequisite/status contract: dependentRan=%t, DNS=%v, diagnosis=%+v", dependentRan, res[ProbeDNS], d)
				}
				assert530Claim(t, d, c.cause, c.uncertain)
				switch c.cause {
				case ifaceNoNonLoopback:
					if d.Summary != "No non-loopback interface was observed; the link state is unknown." {
						t.Errorf("empty inventory summary = %q", d.Summary)
					}
				case ifaceNoUsableLink:
					if d.Summary != "No usable network interface: the link is down." {
						t.Errorf("observed down summary changed: %q", d.Summary)
					}
				}
			} else if !dependentRan || d.Verdict != VerdictOK {
				t.Errorf("working control was blocked: %+v", d)
			}
		})
	}
}

func assert530Claim(t *testing.T, d Diagnosis, cause string, notLink bool) {
	t.Helper()
	if len(d.Findings) == 0 {
		t.Error("failed interface check needs a scoped finding")
		return
	}
	wantID, wantConfidence, wantRemedy := DiagnosisInterfaceStateUnknown, ConfidenceInsufficientEvidence, RemedyVerifyInterfaceState
	if !notLink {
		wantID, wantConfidence, wantRemedy = DiagnosisNoUsableInterface, ConfidenceHigh, RemedyBringUpLink
	} else if cause == ifaceSourceUnassigned {
		wantID, wantConfidence, wantRemedy = DiagnosisInterfaceSourceUnassigned, ConfidenceHigh, RemedyCheckInterfaceSource
	}
	if got := d.Findings[0]; len(d.Findings) != 1 || got.ID != wantID || got.Confidence != wantConfidence || got.Focus != ProbeIface {
		t.Errorf("findings = %+v, want one %s/%s focused on iface", d.Findings, wantID, wantConfidence)
	}
	remedy, ok := Remediate(d, nil, "linux")
	if !ok || remedy.ID != wantRemedy || remedy.Action == "" || (notLink && len(remedy.Command) != 0) {
		t.Errorf("remedy = %+v, want %s", remedy, wantRemedy)
	}
	if notLink {
		e := d.Explain(nil, []ProbeID{ProbeIface}, nil)
		for _, part := range []string{d.Summary, e.Headline, e.Meaning, e.TryFirst} {
			text := strings.ToLower(part)
			for _, forbidden := range []string{"the link is down", "no network connection is active", "connection is active", "turn wi-fi on", "turn on wi-fi", "nothing can reach", "not connected to a network"} {
				if strings.Contains(text, forbidden) {
					t.Errorf("unsupported inference/advice %q in %q", forbidden, part)
				}
			}
		}
		if remedy, ok := Remediate(d, nil, "linux"); ok && remedy.ID == RemedyBringUpLink {
			t.Errorf("cannot recommend link repair from missing interface evidence")
		}
	}
}

func TestIssue530ReplayNeedsTypedInterfaceEvidence(t *testing.T) {
	for _, c := range []struct {
		name, cause, prose string
		ran, notLink       bool
	}{
		{"legacy_false_link", "", "no interface up", true, true},
		{"legacy_permission_error", "", "cannot list interfaces: permission denied", true, true},
		{"legacy_pinned_down_text_only", "", "interface test0 is down", true, true},
		{"unknown_future_cause", "future_interface_cause", "no interface up", true, true},
		{"typed_inventory_unknown", "interface_inventory_unavailable", "interface test0 is down", true, true},
		{"typed_partial_addresses", "interface_addresses_unavailable", "no interface up", true, true},
		{"typed_unassigned_source", "interface_source_unassigned", "no interface up", true, true},
		{"typed_observed_down", "interface_bound_link_down", "incorrect historical prose", true, false},
		{"typed_observed_no_usable", "interface_no_usable_link", "incorrect historical prose", true, false},
		{"typed_no_non_loopback", "interface_no_non_loopback", "incorrect historical prose", true, true},
		{"unexecuted_with_positive_cause", "interface_bound_link_down", "interface test0 is down", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			duration := int64(0)
			if c.ran {
				duration = 1
			}
			d, err := ReplaySnapshot(snapshot.Snapshot{Schema: snapshot.Schema, Checks: []snapshot.Check{
				{ID: string(ProbeIface), Status: StatusFail.String(), Cause: c.cause, Detail: c.prose, Ran: c.ran, DurationMs: duration},
			}})
			if err != nil {
				// An unexecuted row carrying positive evidence may be rejected as inconsistent.
				if !c.ran {
					return
				}
				t.Fatal(err)
			}
			if d.Verdict != VerdictNetwork || d.Focus() != ProbeIface {
				t.Errorf("failure status or focus changed: %+v", d)
			}
			assert530Claim(t, d, c.cause, c.notLink)
		})
	}
}

func TestIssue530SnapshotProjectionControls(t *testing.T) {
	const cause = "interface_inventory_unavailable"
	probes := []Probe{{ID: ProbeIface, Name: "Interface"}}
	results := map[ProbeID]ProbeResult{ProbeIface: {
		Status: StatusFail, Cause: cause, Detail: "synthetic inventory unavailable",
		Dur: time.Millisecond,
	}}
	s := withSnapshotProvenance(BuildSnapshot(nil, probes, results))
	for _, arm := range []struct {
		name  string
		value snapshot.Snapshot
	}{
		{"ordinary", s}, {"support", snapshot.SanitizeForSupport(s)},
	} {
		t.Run(arm.name, func(t *testing.T) {
			data, err := snapshot.Encode(arm.value)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := snapshot.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(decoded.Checks) != 1 || decoded.Checks[0].Cause != cause || !decoded.Checks[0].Ran || decoded.OK {
				t.Fatalf("bad projection: %+v", decoded)
			}
			d, err := ReplaySnapshot(decoded)
			if err != nil {
				t.Fatal(err)
			}
			assert530Claim(t, d, cause, true)
			if !bytes.Equal(data, must530Encode(t, decoded)) {
				t.Fatal("replay modified historical snapshot bytes")
			}
		})
	}
	t.Run("incomplete_not_failure", func(t *testing.T) {
		d, err := ReplaySnapshot(snapshot.Snapshot{Schema: snapshot.Schema, Checks: []snapshot.Check{{ID: string(ProbeIface), Status: snapshot.StatusIncomplete}}})
		if err != nil || d.Verdict != VerdictIncomplete || len(d.Findings) != 0 {
			t.Fatalf("missing result promoted to a finding: %+v %v", d, err)
		}
	})
}

func TestIssue530BoundSourceEvidence(t *testing.T) {
	up := net.FlagUp | net.FlagRunning
	v4 := net.ParseIP("192.0.2.30")
	v6 := net.ParseIP("2001:db8::30")
	ll := net.ParseIP("fe80::30")
	denied := errors.New("test denial")
	arr := func(ips ...net.IP) []net.Addr {
		var a []net.Addr
		for _, ip := range ips {
			a = append(a, &net.IPAddr{IP: ip})
		}
		return a
	}
	for _, c := range []struct {
		name                   string
		source                 SourceAddresses
		addressesA, addressesB []net.Addr
		errB                   error
		flagsA                 net.Flags
		status                 Status
		cause, iface           string
		ambiguous              bool
	}{
		{"partial positive does not prove ownership", SourceAddresses{IPv4: v4}, arr(v4), nil, denied, up, StatusPass, "", "", false},
		{"partial known down does not disprove another match", SourceAddresses{IPv4: v4}, arr(v4), nil, denied, 0, StatusFail, ifaceAddressesUnavailable, "", false},
		{"two exact global holders", SourceAddresses{IPv4: v4}, arr(v4), arr(v4), nil, up, StatusWarn, "", "", true},
		{"named scope ignores duplicate", SourceAddresses{Iface: "a", Zone: "a", IPv4: v4}, arr(v4), arr(v4), nil, up, StatusPass, "", "a", false},
		{"named scope ignores unrelated read error", SourceAddresses{Iface: "a", Zone: "a", IPv4: v4}, arr(v4), nil, denied, up, StatusPass, "", "a", false},
		{"another interface does not satisfy named scope", SourceAddresses{Iface: "a", Zone: "a", IPv4: v4}, nil, arr(v4), nil, up, StatusFail, ifaceSourceUnassigned, "", false},
		{"named dual-family", SourceAddresses{Iface: "a", Zone: "a", IPv4: v4, IPv6: v6}, arr(v4, v6), arr(v4, v6), nil, up, StatusPass, "", "a", false},
		{"split addresses cannot establish a joint binding", SourceAddresses{IPv4: v4, IPv6: v6}, arr(v4), arr(v6), nil, up, StatusFail, ifaceSourceUnassigned, "", false},
		{"partial dual-family missing match stays unknown", SourceAddresses{IPv4: v4, IPv6: v6}, arr(v4), nil, denied, up, StatusFail, ifaceAddressesUnavailable, "", false},
		{"exact link-local must reverify zone", SourceAddresses{Zone: "a", IPv6: ll}, arr(ll), nil, denied, up, StatusFail, ifaceAddressesUnavailable, "", false},
		{"exact link-local duplicate cannot select zone", SourceAddresses{Zone: "a", IPv6: ll}, arr(ll), arr(ll), nil, up, StatusFail, ifaceSourceScopeUnknown, "", false},
		{"exact link-local unique in saved zone", SourceAddresses{Zone: "a", IPv6: ll}, arr(ll), nil, nil, up, StatusPass, "", "a", false},
		{"exact link-local moved to another zone", SourceAddresses{Zone: "a", IPv6: ll}, nil, arr(ll), nil, up, StatusFail, ifaceSourceScopeUnknown, "", false},
		{"named link-local keeps explicit scope", SourceAddresses{Iface: "a", Zone: "a", IPv6: ll}, arr(ll), arr(ll), nil, up, StatusPass, "", "a", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := &netops{
				interfaces: func() ([]net.Interface, error) {
					return []net.Interface{{Name: "a", Flags: c.flagsA}, {Name: "b", Flags: up}}, nil
				},
				interfaceAddrs: func(i *net.Interface) ([]net.Addr, error) {
					if i.Name == "a" {
						return c.addressesA, nil
					}
					if c.source.Iface != "" {
						t.Fatal("read outside explicit scope")
					}
					return c.addressesB, c.errB
				}, sources: &c.source,
			}
			r := ops.ifaceProbe(context.Background(), nil)
			if r.Status != c.status || r.Cause != c.cause || r.Iface != c.iface || r.ifaceAmbiguous != c.ambiguous {
				t.Errorf("got %+v, want status=%v cause=%q interface=%q ambiguous=%t", r, c.status, c.cause, c.iface, c.ambiguous)
			}
			if r.Status == StatusFail {
				assert530Claim(t, Interpret(nil, []ProbeID{ProbeIface}, map[ProbeID]ProbeResult{ProbeIface: r}), c.cause, true)
			}
			if c.name == "partial positive does not prove ownership" {
				if !r.Source.Equal(v4) {
					t.Error("positive source lost")
				}
				if iface, amb := ops.ifaceForIP(v4); iface != "" || amb {
					t.Errorf("partial positive localized to %q, ambiguous=%t", iface, amb)
				}
				ops.ssid = func(context.Context, string) string { t.Fatal("SSID would read an unverified interface"); return "" }
				if s := ops.ssidProbe(context.Background(), map[ProbeID]ProbeResult{ProbeIface: r}); s.Status != StatusNA {
					t.Errorf("SSID = %+v", s)
				}
			}
		})
	}
}

func TestIssue530ExactSourceSetup(t *testing.T) {
	denied := errors.New("test denial")
	for _, c := range []struct {
		name, want, a, b, zone, err string
		partial                     bool
	}{
		{"positive IPv4 after incomplete read", "192.0.2.13", "", "192.0.2.13", "", "", true},
		{"missing IPv4 with incomplete read", "192.0.2.13", "", "", "", "incomplete", true},
		{"missing IPv4 with complete read", "192.0.2.13", "", "", "", "not assigned", false},
		{"link-local partial match cannot give zone", "fe80::13", "", "fe80::13", "", "incomplete", true},
		{"unique complete link-local", "fe80::13", "", "fe80::13", "b", "", false},
		{"complete duplicate link-local", "fe80::13", "fe80::13", "fe80::13", "", "2 interfaces (a, b)", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveExactSource(net.ParseIP(c.want), func() ([]net.Interface, error) { return []net.Interface{{Name: "a"}, {Name: "b"}}, nil }, func(i *net.Interface) ([]net.Addr, error) {
				v := c.b
				if i.Name == "a" {
					if c.partial {
						return nil, denied
					}
					v = c.a
				}
				if v == "" {
					return nil, nil
				}
				return []net.Addr{&net.IPAddr{IP: net.ParseIP(v)}}, nil
			})
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || got != nil {
					t.Fatalf("setup = %+v, %v", got, err)
				}
				if c.partial && !errors.Is(err, denied) {
					t.Fatalf("read error provenance lost: %v", err)
				}
			} else if err != nil || got == nil || got.Zone != c.zone || got.Iface != "" || !got.primary().Equal(net.ParseIP(c.want)) {
				t.Fatalf("setup = %+v, %v", got, err)
			}
		})
	}
}

func TestIssue530WatchEvidenceTransitions(t *testing.T) {
	clock := newWatchClock()
	session := NewWatchSession(clock.Now)
	defer session.Close()
	up := net.FlagUp | net.FlagRunning
	for _, c := range []struct {
		cause       string
		flags       net.Flags
		unavailable bool
	}{
		{ifaceInventoryUnavailable, 0, true},
		{ifaceNoUsableLink, 0, false},
		{ifaceInventoryUnavailable, 0, true},
		{"", up, false},
	} {
		ops := &netops{
			interfaces: func() ([]net.Interface, error) {
				if c.unavailable {
					return nil, errors.New("inventory unavailable")
				}
				return []net.Interface{{Name: "a", Flags: c.flags}}, nil
			},
			sources: nil,
		}
		// Avoid host route/OS calls in the up case while keeping the same
		// real iface producer and dependency graph pattern.
		if c.flags == up {
			addr := &net.IPAddr{IP: net.ParseIP("192.0.2.9")}
			ops.sources = &SourceAddresses{Iface: "a", IPv4: addr.IP}
			ops.interfaceAddrs = func(*net.Interface) ([]net.Addr, error) { return []net.Addr{addr}, nil }
		}
		probes := []Probe{{ID: ProbeIface, fresh: true, Run: ops.ifaceProbe}, staticProbe(ProbeDNS, []ProbeID{ProbeIface}, StatusPass)}
		clock.Advance(5 * time.Second)
		pass := session.Begin(probes, time.Second)
		res := RunAll(context.Background(), pass.Probes(), time.Second)
		if !pass.Publish(res) {
			t.Fatal("fresh interface transition was not published")
		}
		if len(pass.reused) != 0 || res[ProbeIface].Cause != c.cause {
			t.Errorf("transition observed stale evidence: %+v, reused=%v", res[ProbeIface], pass.reused)
		}
		d := Interpret(nil, ProbeOrder(probes), res)
		if c.cause != "" {
			if res[ProbeDNS].Status != StatusSkip || d.Verdict != VerdictNetwork {
				t.Errorf("nonzero/skip semantics changed: %+v", d)
			}
			assert530Claim(t, d, c.cause, c.unavailable)
		} else if res[ProbeDNS].Status != StatusPass || d.Verdict != VerdictOK {
			t.Errorf("healthy transition did not recover: %+v", d)
		}
	}
}

func must530Encode(t *testing.T, s snapshot.Snapshot) []byte {
	t.Helper()
	data, err := snapshot.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestIssue530ReplayRejectsInterfaceCauseOutsideItsVocabulary(t *testing.T) {
	for _, check := range []snapshot.Check{
		{ID: string(ProbeDNS), Status: "FAIL", Cause: ifaceBoundLinkDown, Ran: true},
		{ID: string(ProbeIface), Status: "PASS", Cause: ifaceBoundLinkDown, Ran: true},
		{ID: string(ProbeIface), Status: "FAIL", Cause: ifaceBoundLinkDown, CauseFamily: "ipv4", Ran: true},
	} {
		if _, err := ReplaySnapshot(snapshot.Snapshot{Schema: snapshot.Schema, Checks: []snapshot.Check{check}}); err == nil {
			t.Errorf("accepted incompatible row %+v", check)
		}
	}
}
