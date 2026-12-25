package diagnostic

import (
	"context"
	"net"
	"testing"
)

// A service on this computer needs no network, so a computer without one still
// says whether it works.
func TestLocalServiceIsCheckedWithoutANetwork(t *testing.T) {
	left, down := ok(StatusSkip), ProbeResult{Status: StatusFail, Cause: ifaceNoUsableLink}
	refused := ProbeResult{Status: StatusFail, Cause: ConnectionCauseRefused}
	order := []ProbeID{ProbeIface, ProbeInternet, ProbeDNS, ProbeTargetTCP, ProbeHTTP}
	for _, c := range []struct {
		name, target      string
		dns, tcp, http    ProbeResult
		id                DiagnosisID
		verdict, headline string
	}{
		{"works", "http://localhost:8080", ok(StatusPass), ok(StatusPass), ok(StatusPass),
			DiagnosisNoUsableInterface, VerdictDegraded, "localhost works on this computer"},
		{"refused", "http://localhost:8080", ok(StatusPass), refused, left,
			DiagnosisTCPConnectionRefused, VerdictService, ""},
		{"silent", "http://localhost:8080", ok(StatusPass), ok(StatusFail), left,
			DiagnosisReachabilityUnlocalized, VerdictNetwork, ""},
		{"no name", "http://localhost:8080", ok(StatusFail), left, left,
			DiagnosisNoUsableInterface, VerdictNetwork, ""},
		{"elsewhere", "http://example.com", left, left, left,
			DiagnosisNoUsableInterface, VerdictNetwork, ""},
	} {
		target, err := ParseTarget(c.target)
		if err != nil {
			t.Fatal(err)
		}
		loopback := net.IPv4(127, 0, 0, 1)
		c.dns.Addrs, c.dns.SelectedIP = []net.IP{loopback}, loopback
		if c.dns.Status != StatusPass {
			c.dns.Addrs, c.dns.SelectedIP = nil, nil
		}
		res := map[ProbeID]ProbeResult{ProbeIface: down, ProbeInternet: left, ProbeDNS: c.dns, ProbeTargetTCP: c.tcp, ProbeHTTP: c.http}
		d := Interpret(target, order, res)
		if len(d.Findings) != 1 || d.Findings[0].ID != c.id || d.Verdict != c.verdict {
			t.Errorf("%s: %s %+v, want %s %s", c.name, d.Verdict, d.Findings, c.verdict, c.id)
		}
		if e := d.Explain(target, order, res); c.headline != "" && e.Headline != c.headline {
			t.Errorf("%s: headline %q, want %q", c.name, e.Headline, c.headline)
		}
	}
}

func TestOnlyThisComputerNeedsNoNetwork(t *testing.T) {
	for raw, local := range map[string]bool{
		"localhost": true, "LOCALHOST:80": true, "app.localhost": true, "127.0.0.1": true, "[::1]:80": true,
		"example.com": false, "notlocalhost": false, "192.168.1.10": false, "localhost.example.com": false,
	} {
		target, err := ParseTarget(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, bound := range []bool{false, true} {
			o := new(netops)
			if bound {
				o.sources = &SourceAddresses{}
			}
			for _, p := range o.buildProbes(target, "", false) {
				if p.ID == ProbeDNS && p.anyway != (local && !bound) {
					t.Errorf("%s, bound to an interface %v: the lookup runs without one: %v", raw, bound, p.anyway)
				}
			}
		}
	}
}

// Both executors take their skips from the scheduler. The row still waits, so
// Watch keeps measuring it again when the network changes.
func TestARowMarkedAnywayRunsAfterAFailedPrerequisite(t *testing.T) {
	probes := []Probe{
		{ID: ProbeIface, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ok(StatusFail) }},
		{ID: ProbeDNS, Deps: []ProbeID{ProbeIface}, anyway: true, Run: func(_ context.Context, deps map[ProbeID]ProbeResult) ProbeResult {
			if deps[ProbeIface].Status != StatusFail {
				t.Error("the row ran before its prerequisite finished")
			}
			return ok(StatusPass)
		}},
		{ID: ProbeInternet, Deps: []ProbeID{ProbeIface}, Run: func(context.Context, map[ProbeID]ProbeResult) ProbeResult { return ok(StatusPass) }},
	}
	res := RunAll(t.Context(), probes, 0)
	if res[ProbeDNS].Status != StatusPass || res[ProbeInternet].Status != StatusSkip {
		t.Errorf("marked row %s, unmarked row %s, want PASS and SKIP", res[ProbeDNS].Status, res[ProbeInternet].Status)
	}
}
