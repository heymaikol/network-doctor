package diagnostic

import (
	"net"
	"strings"
	"testing"
	"time"

	saved "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestMissingSeparateAddressDoesNotBecomeADifferentAddress(t *testing.T) {
	target := &Target{Host: "receipt-sibling.invalid.", Port: 443, Proto: ProtoTLSHTTP}
	base := map[ProbeID]ProbeResult{
		ProbeIface:     {Status: StatusPass},
		ProbeInternet:  {Status: StatusPass},
		ProbeDNS:       {Status: StatusPass, Dur: time.Millisecond, Addrs: []net.IP{net.ParseIP("192.0.2.30")}},
		ProbeDNSPublic: {Status: StatusPass, Dur: time.Millisecond, DNSNameScope: saved.DNSNameAbsolute, DNSNotFound: true},
		ProbeTargetTCP: {Status: StatusPass},
		ProbeTLS:       {Status: StatusPass},
		ProbeHTTPS:     {Status: StatusPass, Dur: time.Millisecond, HTTPStatusCode: 503, Detail: "synthetic HEAD response status 503"},
	}
	order := []ProbeID{ProbeIface, ProbeInternet, ProbeDNS, ProbeDNSPublic, ProbeTargetTCP, ProbeTLS, ProbeHTTPS}
	Finalize(base)
	if !dnsComparisonHasNoPublicAddress(base) {
		t.Fatal("typed warning missing")
	}
	d := Interpret(target, order, base)
	text := d.Explain(target, order, base)
	r, ok := Remediate(d, base, "linux")
	if len(d.Findings) != 1 || d.Findings[0].ID != DiagnosisDNSDisagreement || d.Verdict != VerdictDegraded || !ok || r.ID != RemedyConfirmSplitDNS {
		t.Fatalf("changed diagnosis or remediation identity: %+v %+v", d, r)
	}
	if !strings.Contains(text.Meaning, "found none") || strings.Contains(d.Summary, "The target works") ||
		!strings.Contains(r.Why, "does not establish that either lookup is wrong") || len(r.Command) != 0 || r.Action != "Keep required VPN and DNS settings" {
		t.Fatalf("wrong explanation or action: %+v %+v %+v", d, text, r)
	}
	web := base[ProbeHTTPS]
	if code, fresh := web.FreshHTTPResponseCode(); !fresh || code != 503 || web.Detail != "synthetic HEAD response status 503" {
		t.Fatalf("web response evidence changed: %+v", web)
	}
	for _, test := range []struct {
		n      string
		mutate func(*ProbeResult)
	}{
		{"earlier result", func(p *ProbeResult) { p.reusedFrom = time.Unix(10, 0) }},
		{"no measured duration", func(p *ProbeResult) { p.Dur = 0 }},
		{"two address results", func(p *ProbeResult) { p.DNSNotFound = false; p.Addrs = []net.IP{net.ParseIP("192.0.2.31")} }},
		{"skipped", func(p *ProbeResult) { p.Status = StatusSkip }},
		{"not exact name", func(p *ProbeResult) { p.DNSNameScope = "relative" }},
	} {
		t.Run(test.n, func(t *testing.T) {
			p := base[ProbeDNSPublic]
			test.mutate(&p)
			n := map[ProbeID]ProbeResult{ProbeDNS: base[ProbeDNS], ProbeDNSPublic: p}
			if dnsComparisonHasNoPublicAddress(n) {
				t.Fatal("admitted unrelated public result")
			}
		})
	}
}
