// The sentences are read by people who cannot check them against the rows, so
// one that says more than the run saw is believed. This holds
// every one of them to the rows, over all combinations of what the checks can
// find, not only over the cases somebody thought of.

package diagnostic

import (
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// claims are the statements of fact the sentences make about the run, each
// with the observation it needs. The patterns name what is claimed, in the
// words in use. Every one must occur, so rewording a sentence out from under
// its claim fails this test instead of quietly passing it.
var claims = []struct {
	says  string
	needs string
	holds func(claimRun) bool
}{
	{
		`Names could be looked up|Ordinary lookups worked|DNS resolve[sd]|though DNS|DNS and the general internet|resolves but`,
		"an ordinary name lookup that was answered",
		func(r claimRun) bool { return r.works(ProbeDNS) || r.works(ProbeDNSPublic) },
	},
	{
		`No address was found|lookup failed`,
		"a name lookup that failed",
		func(r claimRun) bool { return r.failed(ProbeDNS) },
	},
	{
		`Another lookup worked`,
		"an address from the public lookup",
		func(r claimRun) bool { return r.found(ProbeDNSPublic) },
	},
	{
		`Two separate lookups (say|could not find)`,
		"both lookups saying the name does not exist",
		func(r claimRun) bool { return r.res[ProbeDNS].DNSNotFound && r.res[ProbeDNSPublic].DNSNotFound },
	},
	{
		`[Ii]nternet works|[Nn]ormal connections(, which)? work|Direct connections work|Internet tests got through|(reference|[Dd]irect) egress works?|general internet (both )?works?`,
		"a direct connection to a public address",
		func(r claimRun) bool { return directEgressOK(r.res) || publicTargetReachedDirectly(r.res) },
	},
	{
		`Can't reach the internet|(Direct|Internet|Test)( internet)? connections (to the internet )?(failed|did not get through)`,
		"test connections that failed",
		func(r claimRun) bool {
			return r.failed(ProbeInternet) || r.res[ProbeInternet].downgraded || r.failed(ProbeTargetTCP)
		},
	},
	{
		`Nothing tried outside this network answered`,
		"silence from every test of the internet",
		func(r claimRun) bool {
			return r.failed(ProbeInternet) && !publicTargetReachedDirectly(r.res) &&
				!r.works(ProbeProxy) && !r.works(ProbeQUIC) &&
				!r.works(ProbeDNSEncrypted) && !r.works(ProbeDNSPublic)
		},
	},
	{
		`Neither the target nor the reference endpoints|[Nn]either \S+ nor the egress check's reference endpoints`,
		"connections to both that failed",
		func(r claimRun) bool { return r.failed(ProbeTargetTCP) && r.failed(ProbeInternet) },
	},
	{
		`Neither DNS nor a direct connection`,
		"a name lookup and test connections that failed",
		func(r claimRun) bool { return r.failed(ProbeDNS) && r.failed(ProbeInternet) },
	},
	{
		`[Tt]he proxy worked|proxy carried (a test connection|traffic)`,
		"a proxy that worked",
		func(r claimRun) bool { return r.works(ProbeProxy) },
	},
	{
		`The proxy is not working`,
		"a proxy that failed",
		func(r claimRun) bool { return r.failed(ProbeProxy) },
	},
	{
		`What you asked to test was reachable|was reached, but|The connection to \S+ worked|The target (works|answered)|endpoint under test answered`,
		"a connection to the target",
		func(r claimRun) bool { return r.works(ProbeTargetTCP) },
	},
}

type claimRun struct {
	target *Target
	order  []ProbeID
	res    map[ProbeID]ProbeResult
}

func (r claimRun) works(id ProbeID) bool {
	row, ran := r.res[id]
	return ran && functional(row.Status)
}

// failed includes a failure that a working proxy softened to a warning.
func (r claimRun) failed(id ProbeID) bool {
	row, ran := r.res[id]
	return ran && (row.Status == StatusFail || row.downgraded)
}

// found is a lookup that supplied an address. A server that answers that there is
// no such name works too, and supplies none.
func (r claimRun) found(id ProbeID) bool { return r.works(id) && !r.res[id].DNSNotFound }

func (r claimRun) String() string {
	var b strings.Builder
	if r.target != nil {
		b.WriteString(r.target.Raw)
	}
	for _, id := range r.order {
		b.WriteString(" " + string(id) + "=" + r.res[id].Status.String())
	}
	return b.String()
}

// everyClaimRun yields what a run can look like: with no target, a name, a public
// address and a device on this network, each check left out, working or failed.
func everyClaimRun(yield func(claimRun)) {
	public, other := net.ParseIP("93.184.216.34"), net.ParseIP("198.51.100.7")
	left := ProbeResult{Status: StatusSkip}
	notAsked := ProbeResult{Status: StatusNA}
	type state struct {
		id  ProbeID
		can []*ProbeResult // nil leaves the check out of the run
	}
	some := func(rs ...ProbeResult) []*ProbeResult {
		out := []*ProbeResult{nil}
		for _, r := range rs {
			out = append(out, &r)
		}
		return out
	}
	name := func(addr net.IP) ProbeResult {
		return ProbeResult{Status: StatusPass, Addrs: []net.IP{addr}, SelectedIP: addr, DNSNameScope: "absolute"}
	}
	reference := net.ParseIP("1.1.1.1")
	noRoute := ProbeResult{
		Status: StatusFail, Cause: RouteCauseNoDefaultRoute,
		Attempts: []Attempt{{IP: reference}}, Routes: []RouteDecision{{Destination: reference, Unreachable: true}},
	}
	missing := ProbeResult{Status: StatusFail, DNSNotFound: true, DNSNameScope: "absolute"}
	publicMissing := missing // the public row is about the server, which answered
	publicMissing.Status = StatusPass
	for _, target := range []*Target{
		nil,
		{Raw: "example.com", Host: "example.com", Port: 443, Proto: ProtoTLSHTTP},
		{Raw: "93.184.216.34", Host: "93.184.216.34", IP: public, Port: 80, Proto: ProtoHTTP},
		{Raw: "192.168.1.10", Host: "192.168.1.10", IP: net.ParseIP("192.168.1.10"), Port: 80, Proto: ProtoHTTP},
	} {
		states := []state{
			{ProbeInternet, some(ok(StatusPass), ok(StatusWarn), ok(StatusFail), noRoute, notAsked)},
			{ProbeQUIC, some(ok(StatusPass), ok(StatusFail))},
			{ProbeProxy, some(ok(StatusPass), ok(StatusFail))},
			{ProbeDNS, some(name(public), ok(StatusFail), missing)},
			{ProbeDNSPublic, some(name(public), name(other), publicMissing, notAsked)},
			{ProbeDNSEncrypted, some(ok(StatusPass), ok(StatusFail))},
		}
		answers := public
		if target != nil {
			if target.IP != nil {
				answers = target.IP
				states[3].can, states[4].can = some(notAsked), some(notAsked)
			}
			states[3].can = states[3].can[1:] // the target check brings the lookup with it
			states = append(states, state{ProbeTargetTCP, some(ProbeResult{Status: StatusPass, SelectedIP: answers}, ok(StatusFail))[1:]})
			for _, id := range []ProbeID{ProbeTLS, ProbeHTTP, ProbeHTTPS} {
				if target.Proto == ProtoHTTP && id != ProbeHTTP {
					continue
				}
				states = append(states, state{id, some(ok(StatusPass), ok(StatusFail))[1:]})
			}
		}
		var fill func(int, claimRun)
		fill = func(i int, r claimRun) {
			if i == len(states) {
				if len(r.order) > 1 {
					r.res = maps.Clone(r.res)
					Finalize(r.res)
					yield(r)
				}
				return
			}
			s := states[i]
			// What a check waits for decides whether it runs at all.
			after := map[ProbeID]ProbeID{ProbeTargetTCP: ProbeDNS, ProbeTLS: ProbeTargetTCP, ProbeHTTP: ProbeTargetTCP, ProbeHTTPS: ProbeTLS}[s.id]
			if row, ran := r.res[after]; ran && (row.Status == StatusFail || row.Status == StatusSkip) {
				s.can = []*ProbeResult{&left}
			}
			for _, can := range s.can {
				next := r
				if can != nil {
					next.order = append(slices.Clone(r.order), s.id)
					next.res = maps.Clone(r.res)
					next.res[s.id] = *can
				}
				fill(i+1, next)
			}
		}
		fill(0, claimRun{target, []ProbeID{ProbeIface}, map[ProbeID]ProbeResult{ProbeIface: ok(StatusPass)}})
	}
}

func TestSentencesClaimOnlyWhatTheRunSaw(t *testing.T) {
	patterns := make([]*regexp.Regexp, len(claims))
	for i, c := range claims {
		patterns[i] = regexp.MustCompile(c.says)
	}
	made := make([]int, len(claims))
	// Other checks can pass beside a working proxy, so no sentence may say that it alone did.
	alone := regexp.MustCompile(`[Oo]nly (a|the|the environment) proxy (worked|got through|carried)`)
	wrong := map[string]int{} // one report per sentence, not one per run
	runs := 0
	everyClaimRun(func(r claimRun) {
		runs++
		d := Interpret(r.target, r.order, r.res)
		e := d.Explain(r.target, r.order, r.res)
		remedy, _ := Remediate(d, r.res, "linux")
		if strings.Contains(e.TryFirst, "another site") && !strings.Contains(e.TryFirst, "Keep required VPN and DNS settings") {
			t.Fatalf("%q sends people away without their network's settings: %s", e.Headline, e.TryFirst)
		}
		sentences := []string{e.Headline, e.Meaning, e.TryFirst, d.Summary, remedy.Why}
		for _, sentence := range sentences {
			if said := alone.FindString(sentence); said != "" {
				if wrong[e.Headline+said]++; wrong[e.Headline+said] == 1 {
					t.Errorf("%q says %q:\n\t%s", e.Headline, said, r)
				}
			}
		}
		for i, c := range claims {
			for _, sentence := range sentences {
				said := patterns[i].FindString(sentence)
				if said == "" {
					continue
				}
				made[i]++
				if c.holds(r) {
					continue
				}
				if wrong[e.Headline+said]++; wrong[e.Headline+said] == 1 {
					t.Errorf("%q says %q without %s:\n\t%s", e.Headline, said, c.needs, r)
				}
			}
		}
	})
	t.Logf("%d runs, claims made %v, unsupported %v", runs, made, wrong)
	for i, n := range made {
		if n == 0 {
			t.Errorf("no sentence claims %q any more; move the pattern to the new words", claims[i].says)
		}
	}
}
