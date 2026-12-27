package diagnostic

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestIssue530DownstreamOwnership(t *testing.T) {
	ip := net.ParseIP("192.0.2.7")
	conn := fakeConn{local: &net.TCPAddr{IP: ip, Port: 40000}}
	addr := &net.IPAddr{IP: ip}
	for _, c := range []struct {
		name, first, want                   string
		two, secondHasAddr, denied, repeats bool
		ambiguous                           bool
	}{
		{name: "one interface with duplicate address rows", first: "eth0", want: "eth0", repeats: true},
		{name: "two actual holders", first: "eth0", two: true, secondHasAddr: true, ambiguous: true},
		{name: "one observed holder and one unreadable", first: "eth0", two: true, denied: true},
		{name: "real interface can have a legacy display name", first: "(unknown iface)", want: "(unknown iface)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := &netops{
				interfaces: func() ([]net.Interface, error) {
					out := []net.Interface{{Name: c.first}}
					if c.two {
						out = append(out, net.Interface{Name: "eth1"})
					}
					return out, nil
				},
				interfaceAddrs: func(ifi *net.Interface) ([]net.Addr, error) {
					if ifi.Name == c.first {
						if c.repeats {
							return []net.Addr{addr, addr}, nil
						}
						return []net.Addr{addr}, nil
					}
					if c.denied {
						return nil, errors.New("test per-interface denial")
					}
					if c.secondHasAddr {
						return []net.Addr{addr}, nil
					}
					return nil, nil
				},
			}
			result := ops.proxyTunnelOK(context.Background(), conn, "proxy.example:8080", time.Millisecond)
			wantStatus := StatusPass
			if c.ambiguous {
				wantStatus = StatusWarn
			}
			if result.Status != wantStatus || result.Iface != c.want || result.ifaceAmbiguous != c.ambiguous || !result.Source.Equal(ip) ||
				strings.Contains(result.Detail, "ambiguous source interface") != c.ambiguous {
				t.Fatalf("got %+v, want status=%v iface=%q ambiguity=%t with the observed socket source", result, wantStatus, c.want, c.ambiguous)
			}
			result.Dur = time.Millisecond
			s := withSnapshotProvenance(BuildSnapshot(nil, []Probe{{ID: ProbeProxy, Name: "Proxy"}}, map[ProbeID]ProbeResult{ProbeProxy: result}))
			o := s.Checks[0].Observed
			if o == nil || o.Interface != c.want || o.InterfaceAmbiguous != c.ambiguous {
				t.Fatalf("ordinary snapshot = %+v", o)
			}
			support := snapshot.SanitizeForSupport(s)
			data, err := snapshot.Encode(support)
			if err != nil {
				t.Fatal(err)
			}
			support, err = snapshot.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			o = support.Checks[0].Observed
			if o == nil || (o.Interface == "") != (c.want == "") || o.InterfaceAmbiguous != c.ambiguous {
				t.Fatalf("support snapshot aliases missing evidence or lost typed ambiguity: %+v", o)
			}
		})
	}
}

func TestIssue530HistoricalAmbiguityRemainsTypedOnReplay(t *testing.T) {
	for _, c := range []struct {
		iface string
		amb   bool
		want  string
	}{
		{"(ambiguous)", true, "(ambiguous)"},
		{"if-7", true, "if-7"},                // historical support alias of the old placeholder
		{"(ambiguous)", false, "(ambiguous)"}, // actual name, no string guessing
	} {
		r, err := replayResult(ProbeTargetTCP, StatusWarn, snapshot.Check{Ran: true, Observed: &snapshot.Observed{Interface: c.iface, InterfaceAmbiguous: c.amb}})
		if err != nil || r.Iface != c.want || r.ifaceAmbiguous != c.amb {
			t.Errorf("%+v -> %+v, %v", c, r, err)
		}
	}
}
