package diagnostic

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestUbuntuAdvicePreservesLookupAndEgressRestrictions(t *testing.T) {
	target := mustTarget(t, "http://private.example.test:8080")
	for _, c := range []struct {
		name     string
		dnsFails bool
		cause    string
		finding  DiagnosisID
		fix      RemediationID
		want     string
	}{
		{"private_unknown_resolver", true, "", DiagnosisDNSFailure, RemedyCheckResolution, "resolver approved"},
		{"private_resolver_timeout", true, DNSCauseTimeout, DiagnosisDNSFailure, RemedyCheckResolution, "resolver approved"},
		{"target_without_egress_row", false, "", DiagnosisReachabilityUntested, RemedyRerunWithEgress, "current egress"},
	} {
		t.Run(c.name, func(t *testing.T) {
			order := []ProbeID{ProbeIface, ProbeDNS, ProbeTargetTCP}
			probes := []Probe{{ID: ProbeIface}, {ID: ProbeDNS}, {ID: ProbeTargetTCP}}
			res := map[ProbeID]ProbeResult{ProbeIface: {Status: StatusPass, Dur: time.Millisecond},
				ProbeDNS:       {Status: StatusPass, Addrs: []net.IP{net.ParseIP("192.168.1.30")}, Dur: time.Millisecond},
				ProbeTargetTCP: {Status: StatusFail, Dur: time.Millisecond}}
			if c.dnsFails {
				res[ProbeDNS] = ProbeResult{Status: StatusFail, Cause: c.cause, Dur: time.Millisecond}
				res[ProbeTargetTCP] = SkipPrereq(ProbeTargetTCP)
			}
			d := Interpret(target, order, res)
			for _, mode := range []string{"live", "replay"} {
				if mode == "replay" {
					var err error
					d, err = ReplaySnapshot(BuildSnapshot(target, probes, res))
					if err != nil {
						t.Fatal(err)
					}
				}
				if len(d.Findings) != 1 || d.Findings[0].ID != c.finding {
					t.Fatalf("%s finding changed: %+v", mode, d)
				}
				r, ok := Remediate(d, res, "linux")
				if !ok || r.ID != c.fix || !strings.Contains(strings.Join(r.Steps, " "), c.want) {
					t.Fatalf("%s advice: %+v", mode, r)
				}
				e := d.Explain(target, order, res)
				if c.finding == DiagnosisReachabilityUntested {
					if !strings.Contains(e.Meaning, "would not tell us where the connection to private.example.test failed") ||
						strings.Contains(e.Meaning, "what would show whether") {
						t.Errorf("%s uses a reference destination as proof about the target path: %q", mode, e.Meaning)
					}
				}

				text := strings.ToLower(r.Action + " " + r.Why + " " + strings.Join(r.Steps, " ") + " " + e.TryFirst)
				for _, forbidden := range []string{"public dns check enabled", "all checks enabled", "without the --check or --skip"} {
					if strings.Contains(text, forbidden) {
						t.Errorf("%s expanded scope: %q", mode, text)
					}
				}
			}
		})
	}
}
