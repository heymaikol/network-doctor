package diagnostic

import (
	"strings"
	"testing"
)

func TestSelectedAdviceKeepsProbeRestrictions(t *testing.T) {
	target := mustTarget(t, "https://internal.example.test")
	for _, c := range []struct {
		id    DiagnosisID
		focus ProbeID
	}{
		{DiagnosisSelectedDNSCheckFailed, ProbeDNS},
		{DiagnosisSelectedServiceCheckFailed, ProbeHTTP},
		{DiagnosisSelectedNetworkCheckFailed, ProbeTargetTCP},
	} {
		t.Run(string(c.id), func(t *testing.T) {
			d := Diagnosis{Findings: []DiagnosisFinding{{ID: c.id, Focus: c.focus}}}
			res := map[ProbeID]ProbeResult{c.focus: {Status: StatusFail}}
			r, ok := Remediate(d, res, "linux")
			if !ok || r.ID != RemedyRerunFullChain || len(r.Command) != 0 {
				t.Fatalf("remediation contract changed: %+v", r)
			}
			p := d.Explain(target, []ProbeID{c.focus}, res)
			for lane, advice := range map[string]string{
				"structured": r.Action + " " + r.Why + " " + strings.Join(r.Steps, " ") + " " + r.Expect,
				"plain":      p.TryFirst,
			} {
				if !strings.Contains(advice, "only") || !strings.Contains(advice, "allowed") ||
					!strings.Contains(advice, "limits") || strings.Contains(advice, "without --check or --skip") {
					t.Errorf("%s advice does not keep authorized scope: %q", lane, advice)
				}
			}
		})
	}
}
