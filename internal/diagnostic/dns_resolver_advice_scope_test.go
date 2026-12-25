package diagnostic

import (
	"slices"
	"strings"
	"testing"
)

func TestComparativeDNSAdviceDoesNotPresumeAnAuthorizedResolverSwitch(t *testing.T) {
	for _, name := range []string{"generic system resolver failing", "targeted system resolver failing", "targeted without egress observation", "targeted with unsuccessful egress"} {
		t.Run(name, func(t *testing.T) {
			fixture := name
			if name == "targeted without egress observation" || name == "targeted with unsuccessful egress" {
				fixture = "targeted system resolver failing"
			}
			c := matrixCaseNamed(t, fixture)
			switch name {
			case "targeted without egress observation":
				delete(c.res, ProbeInternet)
				c.order = slices.DeleteFunc(c.order, func(id ProbeID) bool { return id == ProbeInternet })
			case "targeted with unsuccessful egress":
				c.res[ProbeInternet] = ProbeResult{Status: StatusFail}
			}
			d := Interpret(c.target, c.order, c.res)
			if d.Verdict != VerdictDNS || len(d.Findings) != 1 ||
				d.Findings[0].ID != DiagnosisSystemDNSFailure || d.Findings[0].Focus != ProbeDNS ||
				d.Findings[0].Confidence != ConfidenceMedium {
				t.Fatalf("comparative DNS contract changed: %+v", d)
			}
			e := d.Explain(c.target, c.order, c.res)
			advice, ok := Remediate(d, c.res, "linux")
			if !ok || advice.ID != RemedyFixSystemResolver || advice.CommandLine() != "cat /etc/resolv.conf" {
				t.Fatalf("read-only core remedy changed: %+v", advice)
			}
			if !strings.Contains(e.Meaning, "cannot tell why") || !strings.Contains(e.TryFirst, "Keep required VPN and DNS settings") ||
				!strings.Contains(advice.Why, "does not show why") || !strings.Contains(strings.Join(advice.Steps, " "), "approved resolver") {
				t.Errorf("comparison lost uncertainty or approved scope: %q, %+v, %+v", d.Summary, e, advice)
			}
			output := strings.ToLower(strings.Join([]string{d.Summary, e.Meaning, e.TryFirst, advice.Action, advice.Why, strings.Join(advice.Steps, " ")}, " "))
			for _, unsafe := range []string{"point at another resolver", "try disconnecting", "the path is fine", "configured resolver is failing or filtering", "internet connection itself works", "replace the configured resolver"} {
				if strings.Contains(output, unsafe) {
					t.Errorf("overstates cause or recommends an unapproved change: %q", unsafe)
				}
			}
		})
	}
}
