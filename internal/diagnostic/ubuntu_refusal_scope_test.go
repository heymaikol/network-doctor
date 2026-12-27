package diagnostic

import (
	"net"
	"strings"
	"testing"
)

func TestRefusalEvidenceDoesNotIdentifyRejector(t *testing.T) {
	for _, c := range []struct {
		name, target string
		egress       bool
	}{
		{"local_without_reference", "127.0.0.1:8080", false},
		{"private_with_reference", "10.10.0.30:8080", true},
		{"public_with_reference", "93.184.216.34:443", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := mustTarget(t, c.target)
			order := []ProbeID{ProbeIface, ProbeDNS, ProbeTargetTCP}
			res := map[ProbeID]ProbeResult{
				ProbeIface:     {Status: StatusPass},
				ProbeDNS:       {Status: StatusPass, Addrs: []net.IP{tg.IP}},
				ProbeTargetTCP: {Status: StatusFail, Cause: ConnectionCauseRefused},
			}
			if c.egress {
				order = append(order, ProbeInternet)
				res[ProbeInternet] = ProbeResult{Status: StatusPass}
			}
			d := Interpret(tg, order, res)
			if d.Verdict != VerdictService || d.Focus() != ProbeTargetTCP || len(d.Findings) != 1 ||
				d.Findings[0].ID != DiagnosisTCPConnectionRefused || d.Findings[0].Confidence != ConfidenceHigh {
				t.Fatalf("refusal classification changed: %+v", d)
			}
			for _, item := range d.Findings[0].Evidence {
				if item.Kind == EvidenceRuledOut && (item.Candidate == DiagnosisLocalDeviceUnreachable || item.Candidate == DiagnosisTargetUnreachable) {
					t.Errorf("client-side refusal cannot rule out unreachable target behind a rejector: %+v", item)
				}
			}
			e := d.Explain(tg, order, res)
			fix, ok := Remediate(d, res, "linux")
			if !ok || fix.ID != RemedyStartTheService {
				t.Fatalf("compatibility lost: %+v", fix)
			}
			if !strings.Contains(e.Meaning, "can't tell which device refused") {
				t.Errorf("the plain meaning does not say that the rejector is unknown: %q", e.Meaning)
			}
			for name, text := range map[string]string{"summary": d.Summary, "plain": e.Headline + " " + e.Meaning + " " + e.TryFirst,
				"remediation": fix.Action + " " + fix.Why + " " + strings.Join(fix.Steps, " ")} {
				for _, no := range []string{"nothing is listening", "the path works", "not with your connection", "reached " + tg.Host, "device is on the network", "observed that the destination"} {
					if strings.Contains(strings.ToLower(text), no) {
						t.Errorf("%s falsely attributes refusal: %q", name, text)
					}
				}
				// The plain answer is one line. Its technical account names both.
				if name == "plain" {
					continue
				}
				if !strings.Contains(strings.ToLower(text), "reject") || !strings.Contains(strings.ToLower(text), "listen") {
					t.Errorf("%s failed to name both plausible mechanisms: %q", name, text)
				}
			}
		})
	}
}

func TestRefusalPreservesPublicReferenceContracts(t *testing.T) {
	const v4 = "203.0.113.10"
	const v6 = "2001:db8::10"
	for _, c := range []struct {
		name     string
		egress   *ProbeResult
		attempts []Attempt
		rowCause string
		finding  DiagnosisID
		verdict  string
	}{
		{"reference_disabled", nil, failedAttempts(ConnectionCauseRefused, v4), ConnectionCauseRefused, DiagnosisReachabilityUntested, VerdictNetwork},
		{"reference_unavailable", &ProbeResult{Status: StatusNA}, failedAttempts(ConnectionCauseRefused, v4), ConnectionCauseRefused, DiagnosisReachabilityUnlocalized, VerdictNetwork},
		{"reference_failed", &ProbeResult{Status: StatusFail}, failedAttempts(ConnectionCauseRefused, v4), ConnectionCauseRefused, DiagnosisReachabilityUnlocalized, VerdictNetwork},
		{"ipv6_reference_for_ipv4_refusal", &ProbeResult{Status: StatusPass, Families: &FamilyConnectivity{IPv6: FamilyReachable, IPv4: FamilyUnreachable}},
			failedAttempts(ConnectionCauseRefused, v4), ConnectionCauseRefused, DiagnosisTCPConnectionRefused, VerdictService},
		{"ipv4_reference_for_ipv6_refusal", &ProbeResult{Status: StatusPass, Families: &FamilyConnectivity{IPv4: FamilyReachable, IPv6: FamilyUnreachable}},
			failedAttempts(ConnectionCauseRefused, v6), ConnectionCauseRefused, DiagnosisTCPConnectionRefused, VerdictService},
		{"mixed_explicit_refusal_and_timeout", &ProbeResult{Status: StatusPass, Families: &FamilyConnectivity{IPv4: FamilyReachable}},
			append(failedAttempts(ConnectionCauseRefused, v4), failedAttempts(ConnectionCauseTimeout, "203.0.113.11")...), "", DiagnosisTargetUnreachable, VerdictService},
	} {
		t.Run(c.name, func(t *testing.T) {
			var ref ProbeResult
			if c.egress != nil {
				ref = *c.egress
			}
			target, order, res := referenceFamilyRun(c.attempts, ref)
			if c.egress == nil {
				delete(res, ProbeInternet)
				order = []ProbeID{ProbeIface, ProbeDNS, ProbeTargetTCP, ProbeTLS, ProbeHTTP, ProbeHTTPS}
			}
			// These are the typed probe results. The mixed row intentionally has only
			// per-attempt causes, not aggregate refusal.
			tcp := res[ProbeTargetTCP]
			tcp.Cause = c.rowCause
			res[ProbeTargetTCP] = tcp
			d := Interpret(target, order, res)
			if d.Verdict != c.verdict || len(d.Findings) == 0 || d.Findings[0].ID != c.finding {
				t.Fatalf("contract differs: %+v", d)
			}
			if c.finding == DiagnosisTCPConnectionRefused {
				for _, e := range d.Findings[0].Evidence {
					if e.Check == ProbeInternet || e.Kind == EvidenceRuledOut {
						t.Errorf("unrelated reference sample used as refusal evidence: %+v", e)
					}
				}
			}
			if c.finding == DiagnosisTCPConnectionRefused && d.Findings[0].Confidence != ConfidenceHigh {
				t.Fatalf("lost confidence in observed refusal: %+v", d.Findings[0])
			}
		})
	}
}
