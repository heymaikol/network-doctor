package diagnostic

import (
	"strings"
	"testing"
	"time"
)

func TestPrivatePortalAdviceGatesTrustWithoutChangingEvidence(t *testing.T) {
	pr := ProbeResult{Status: StatusFail, Dur: time.Millisecond, Portal: &Portal{RedirectURL: "https://recorded-portal.example/fixture"}, Detail: "synthetic reference observation", Fix: portalTrustHint}
	r := map[ProbeID]ProbeResult{ProbeIface: {Status: StatusPass}, ProbeInternet: pr}
	order := []ProbeID{ProbeIface, ProbeInternet}
	for _, target := range []*Target{nil, {Host: "fixture.example", Proto: ProtoTLSHTTP, Port: 443}} {
		d := Interpret(target, order, r)
		if len(d.Findings) != 1 || d.Findings[0].ID != DiagnosisCaptivePortal || d.Focus() != ProbeInternet {
			t.Fatalf("typed scope changed: %+v", d)
		}
		e := d.Explain(target, order, r)
		h, ok := Remediate(d, r, "linux")
		if !ok || h.ID != RemedySignInToPortal || len(h.Command) != 0 {
			t.Fatalf("remedy or action authority changed: %+v", h)
		}
		if !strings.Contains(e.TryFirst, "trust this network") ||
			!strings.Contains(e.TryFirst, "network with its operator") ||
			!strings.Contains(strings.Join(h.Steps, " "), "network with its operator") {
			t.Fatalf("missing trust condition or safe alternative: %+v %+v", e, h)
		}
		all := e.Headline + " " + e.Meaning + " " + e.TryFirst + " " + h.Why + " " + strings.Join(h.Steps, " ") + pr.Fix
		for _, bad := range []string{"visit any website", "open a browser", "recorded-portal.example"} {
			if strings.Contains(all, bad) {
				t.Fatalf("unexpected advice: %q", all)
			}
		}
		if r[ProbeInternet].Portal.RedirectURL != pr.Portal.RedirectURL {
			t.Fatal("stored measurement changed")
		}
	}
}
