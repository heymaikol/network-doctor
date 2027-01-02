// Explain is the diagnosis retold for a reader with no networking vocabulary.
// These tests hold it to the diagnosis it retells: it may say less, and say it
// in plainer words, but it never claims more than the finding established,
// never reads an unfinished run as a verdict, and never advises something the
// evidence does not point at. The rendering of it is pinned in
// internal/ui/answer_test.go.

package diagnostic

import (
	"errors"
	"go/ast"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	healthyHeadline = "No obvious problem found"
	lowSentence     = "The cause is unclear."
	unknownSentence = "The cause is unknown."
)

// TestEveryDiagnosisIDHasAnExplanation keeps the table total, so a new
// identity cannot reach the screen as a blank headline.
func TestEveryDiagnosisIDHasAnExplanation(t *testing.T) {
	declared := map[DiagnosisID]bool{}
	for _, spec := range declaredConstants(t, "finding.go", "DiagnosisID") {
		for i, name := range spec.Names {
			value, err := strconv.Unquote(spec.Values[i].(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			id := DiagnosisID(value)
			declared[id] = true
			text, ok := plainTexts[id]
			if !ok {
				t.Errorf("%s (%q) has no entry in plainTexts", name.Name, value)
				continue
			}
			if text.headline == "" || text.meaning == "" {
				t.Errorf("%s has an empty headline or meaning: %+v", name.Name, text)
			}
			// Their meaning says that nothing has to change.
			fine := id == DiagnosisDirectEgressDegraded || id == DiagnosisReferenceEgressUnreachable
			if (text.try == "") != fine {
				t.Errorf("%s: first step %q, but the reader is told that nothing has to change: %v", name.Name, text.try, fine)
			}
		}
	}
	for id := range plainTexts {
		if !declared[id] {
			t.Errorf("plainTexts explains %q, which is not a declared diagnosis ID", id)
		}
	}
}

// TestExplanationFollowsTheDiagnosis runs every arm of the diagnosis matrix
// and holds the explanation to the invariants that make it safe to put above
// the technical answer.
func TestExplanationFollowsTheDiagnosis(t *testing.T) {
	for _, c := range diagnosisMatrix() {
		t.Run(c.name, func(t *testing.T) {
			d := Interpret(c.target, c.order, c.res)
			e := Explain(c.target, c.order, c.res)
			if again := Explain(c.target, c.order, maps.Clone(c.res)); again != e {
				t.Errorf("Explain is not deterministic:\n%+v\n%+v", e, again)
			}
			all := e.Headline + " " + e.Meaning + " " + e.TryFirst
			if e.Headline == "" {
				t.Fatal("empty headline")
			}
			// rune 0x2014 is the em dash, built at run time because a literal
			// one fails TestNoEmDashInTrackedTextFiles.
			for _, bad := range []string{"{host}", "{port}", string(rune(0x2014)), "Oops", "Don't worry", "perfect"} {
				if strings.Contains(all, bad) {
					t.Errorf("explanation contains %q: %+v", bad, e)
				}
			}
			failed := slices.ContainsFunc(c.order, func(id ProbeID) bool { r, ok := c.res[id]; return ok && r.Status == StatusFail })
			healthy := e.Headline == healthyHeadline
			// A healthy headline is only ever the ok verdict, and never over a
			// failed row, a warning, or a run that has not finished.
			if healthy != (d.Verdict == VerdictOK && len(c.order) > 0) {
				t.Errorf("verdict %q with headline %q", d.Verdict, e.Headline)
			}
			if healthy && failed {
				t.Errorf("a run with a failed row is explained as healthy: %+v", e)
			}
			if d.Verdict == VerdictIncomplete && (e.Headline != "The checks have not finished" || e.Meaning != "" || e.TryFirst != "") {
				t.Errorf("an unfinished run is explained as %+v", e)
			}
			if (d.Verdict == VerdictOK || d.Verdict == VerdictIncomplete) && e.TryFirst != "" {
				t.Errorf("verdict %q offers a first step: %q", d.Verdict, e.TryFirst)
			}
			// The strength of the plain sentence is the finding's confidence,
			// said once and only where the finding carries it.
			var conf Confidence
			if len(d.Findings) > 0 {
				conf = d.Findings[0].Confidence
			}
			if got, want := strings.Contains(e.Meaning, lowSentence), conf == ConfidenceLow; got != want {
				t.Errorf("confidence %q, low-confidence sentence present = %v: %q", conf, got, e.Meaning)
			}
			if got, want := strings.Contains(e.Meaning, unknownSentence), conf == ConfidenceInsufficientEvidence; got != want {
				t.Errorf("confidence %q, insufficient-evidence sentence present = %v: %q", conf, got, e.Meaning)
			}
			// "The internet works" is a claim about the egress
			// row, and only the diagnosis's own test for it may license it.
			if strings.Contains(e.Meaning, " The internet works.") && !directEgressOK(c.res) {
				t.Errorf("claims a working connection the egress row does not show: %q", e.Meaning)
			}
			// Restarting the router is advice about a dead connection, not a failed lookup alone.
			if strings.Contains(e.TryFirst, "router") {
				switch d.Findings[0].ID {
				case DiagnosisOffline, DiagnosisReachabilityUnlocalized, DiagnosisDNSFailure, DiagnosisDNSNameNotFound:
				default:
					t.Errorf("%s advises the router: %q", d.Findings[0].ID, e.TryFirst)
				}
			}
			if d.Verdict == VerdictDegraded && strings.Contains(e.Headline, "Can't reach") {
				t.Errorf("a degraded run is headlined as unreachable: %q", e.Headline)
			}
		})
	}
}

// TestNameLookupFailureDependsOnThePathUnderIt: a failed lookup on a working
// connection is its own problem, and one beside a dead connection is not
// presented as the root cause the reader should fix first.
func TestNameLookupFailureDependsOnThePathUnderIt(t *testing.T) {
	working := matrixCaseNamed(t, "targeted DNS failure with working egress")
	e := Explain(working.target, working.order, working.res)
	if !strings.Contains(e.Meaning, "The internet works.") {
		t.Errorf("a lookup failure over working egress does not say the connection works: %q", e.Meaning)
	}
	if !strings.HasPrefix(e.TryFirst, "Check the spelling") {
		t.Errorf("a lookup failure that may be a misspelled name does not start with the spelling: %q", e.TryFirst)
	}

	if strings.Contains(e.TryFirst, "router") || !strings.Contains(e.TryFirst, "another site") {
		t.Errorf("a failed lookup alone should suggest a comparison, not a restart: %q", e.TryFirst)
	}

	dead := matrixCaseNamed(t, "targeted name that does not exist without egress")
	e = Explain(dead.target, dead.order, dead.res)
	if strings.Contains(e.Meaning, "internet works") {
		t.Errorf("a lookup failure beside failed egress claims the connection works: %q", e.Meaning)
	}
	if !strings.Contains(e.Meaning, "may be down") || e.TryFirst != plainTryOffline {
		t.Errorf("a lookup failure beside failed egress does not point at the connection first: %+v", e)
	}

	generic := matrixCaseNamed(t, "generic egress works, DNS broken")
	e = Explain(generic.target, generic.order, generic.res)
	if strings.Contains(e.TryFirst, "spelling") || !strings.Contains(e.TryFirst, "another site") || !strings.Contains(e.TryFirst, "Keep required VPN and DNS settings") {
		t.Errorf("a run with no target should suggest a known site without changing network settings: %q", e.TryFirst)
	}
}

// TestUnexplainedFailuresAreCounted: rows the diagnosis already explains, as
// its evidence or as consequences of the blamed row, are not counted again,
// and a failure it does not explain is.
func TestUnexplainedFailuresAreCounted(t *testing.T) {
	tls := &Target{Raw: "example.com", Host: "example.com", Port: 443, Proto: ProtoTLSHTTP}
	order := []ProbeID{ProbeIface, ProbeInternet, ProbeProxy, ProbeDNS, ProbeTargetTCP, ProbeTLS, ProbeHTTPS}
	res := map[ProbeID]ProbeResult{
		ProbeIface: ok(StatusPass), ProbeInternet: ok(StatusFail), ProbeProxy: ok(StatusPass),
		ProbeDNS: ok(StatusFail), ProbeTargetTCP: ok(StatusFail), ProbeTLS: ok(StatusFail), ProbeHTTPS: ok(StatusFail),
	}
	if n := Explain(tls, order, res).Unexplained; n != 0 {
		t.Errorf("an offline run's knock-on failures count as %d unexplained", n)
	}
	res[ProbeProxy] = ok(StatusFail)
	if n := Explain(tls, order, res).Unexplained; n != 1 {
		t.Errorf("an independently failing proxy counts as %d unexplained, want 1", n)
	}
}

// TestUncertainRunsAreNotConfident: the arms whose own meaning is that netdoc
// could not tell say so in plain words too, and offer no confident remedy.
func TestUncertainRunsAreNotConfident(t *testing.T) {
	for _, name := range []string{
		"target unreachable with egress unchecked",
		"target and reference endpoints both unreachable",
		"target silent only at uncorroborated addresses",
		"selected DNS check failed",
		"TLS handshake failure",
		"target unreachable while the internet works",
	} {
		c := matrixCaseNamed(t, name)
		e := Explain(c.target, c.order, c.res)
		if !strings.Contains(e.Meaning, lowSentence) && !strings.Contains(e.Meaning, unknownSentence) {
			t.Errorf("%s: the meaning does not admit the uncertainty: %q", name, e.Meaning)
		}
	}
}

// TestSpecificExplanations pins the arms whose plain reading is easy to get
// wrong: each names the right part of the connection and the right first step.
func TestSpecificExplanations(t *testing.T) {
	cases := []struct {
		name, headline, try string
	}{
		{"link down", "Not connected to a network", "Turn on Wi-Fi"},
		{"unavailable interface inventory", "state unknown", "Interface check"},
		{"source absent from observed inventory", "address not found", "--iface"},
		{"generic offline", "Can't reach the internet", "other devices"},
		{"target unreachable and the routing table names the break", "Can't reach the internet", "reconnect"},
		{"generic captive portal", "may need sign-in", "If you trust this network"},
		{"generic proxy failed", "proxy", "Ask whoever"},
		// The check reads the proxy from the environment, not from the system's settings.
		{"generic proxy-only network", "Only the proxy worked", "the same proxy"},
		{"generic proxy-only network with broken DNS", "Name lookup failed", "ask IT"},
		{"target reachable over IPv4 only", "answers only one way", "change nothing"},
		{"target reachable over IPv6 only", "answers only one way", "change nothing"},
		{"TLS expiry explained by a fast clock", "clock is wrong", "date and time"},
		{"TLS expiry with the clock ruled out", "expired", "Don't click past"},
		{"TLS untrusted issuer", "not trusted", "Don't click past"},
		{"path MTU black hole", "Large transfers", "VPN"},
		{"no plain HTTP response beside working HTTPS", "not its http:// address", "https://"},
		{"plain HTTP connection closed beside working HTTPS", "not its http:// address", "https://"},
		{"invalid plain HTTP response beside working HTTPS", "not its http:// address", "https://"},
		{"HTTP connection closed before a response", "hung up", "port number (80)"},
		{"no HTTP response", "no reply", "Try again"},
		{"target refuses the connection", "Connection refused", "address and port number (443)"},
		{"targeted name has no records", "does not exist", "spelling"},
		{"generic QUIC blocked", "faster connection method failed", "change nothing"},
		{"target silent only at uncorroborated addresses", "did not answer", "another network"},
		{"generic QUIC failed only on uncorroborated addresses", "faster connection method", "change nothing"},
	}
	for _, tc := range cases {
		c := matrixCaseNamed(t, tc.name)
		e := Explain(c.target, c.order, c.res)
		if !strings.Contains(e.Headline, tc.headline) {
			t.Errorf("%s: headline %q, want it to mention %q", tc.name, e.Headline, tc.headline)
		}
		if tc.try == "" && e.TryFirst != "" || !strings.Contains(e.TryFirst, tc.try) {
			t.Errorf("%s: first step %q, want %q", tc.name, e.TryFirst, tc.try)
		}
	}
	// IPv6 and IPv4 are not interchangeable in the sentence that names them.
	v4 := matrixCaseNamed(t, "target reachable over IPv4 only")
	if e := Explain(v4.target, v4.order, v4.res); !strings.Contains(e.Meaning, "IPv4 worked and IPv6 did not") {
		t.Errorf("IPv4-only reachability explained as %q", e.Meaning)
	}
	v6 := matrixCaseNamed(t, "target reachable over IPv6 only")
	if e := Explain(v6.target, v6.order, v6.res); !strings.Contains(e.Meaning, "IPv6 worked and IPv4 did not") {
		t.Errorf("IPv6-only reachability explained as %q", e.Meaning)
	}
}

// TestAMissingRouteIsNotBlamedOnTheRouter: a computer without a way out of its
// network is told to renew its own connection. Any other route the kernel had,
// any address whose route is not known, and any other cause keep the router as
// the suspect.
func TestAMissingRouteIsNotBlamedOnTheRouter(t *testing.T) {
	reconnect := plainTexts[DiagnosisLocalEgressFailure].try
	v4, v6 := net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")
	tried := []Attempt{{IP: v4}, {IP: v6}}
	none4, none6 := RouteDecision{Destination: v4, Unreachable: true}, RouteDecision{Destination: v6, Unreachable: true}
	both := []RouteDecision{none4, none6}
	for _, name := range []string{"generic offline", "targeted without egress or DNS", "targeted name that does not exist without egress"} {
		for _, tc := range []struct {
			name, cause, want string
			tried             []Attempt
			routes            []RouteDecision
		}{
			{"no route to any address", RouteCauseNoDefaultRoute, reconnect, tried, both},
			{"two half routes instead of a default", RouteCauseNoDefaultRoute, plainTryOffline, tried, []RouteDecision{{Destination: v4, Iface: "tun0"}, none6}},
			{"one route not known", RouteCauseNoDefaultRoute, plainTryOffline, tried, []RouteDecision{none6}},
			{"no route known", RouteCauseNoDefaultRoute, plainTryOffline, tried, nil},
			{"nothing tried", RouteCauseNoDefaultRoute, plainTryOffline, nil, both},
			{"the router does not answer", RouteCauseGatewayUnreachable, plainTryOffline, tried, nil},
			{"another cause", RouteCauseSelectedPathFailed, plainTryOffline, tried, both},
			{"no cause seen", "", plainTryOffline, tried, both},
		} {
			c := matrixCaseNamed(t, name)
			r := c.res[ProbeInternet]
			r.Cause, r.Attempts, r.Routes = tc.cause, tc.tried, tc.routes
			c.res[ProbeInternet] = r
			if e := Explain(c.target, c.order, c.res); e.TryFirst != tc.want {
				t.Errorf("%s, %s: first step %q, want %q", name, tc.name, e.TryFirst, tc.want)
			}
		}
	}
}

// TestOnlyAFullInterfaceListSaysTheComputerIsDisconnected keeps a selected
// interface that is down from being told as the whole computer being offline.
func TestOnlyAFullInterfaceListSaysTheComputerIsDisconnected(t *testing.T) {
	for cause, whole := range map[string]bool{ifaceNoUsableLink: true, ifaceBoundLinkDown: false} {
		order, res := []ProbeID{ProbeIface}, map[ProbeID]ProbeResult{ProbeIface: {Status: StatusFail, Cause: cause}}
		e := Explain(nil, order, res)
		if got := e.Headline == "Not connected to a network"; got != whole {
			t.Errorf("%s: headline %q", cause, e.Headline)
		}
	}
}

// TestExpiredCertificateExplanationDefersToTheClock keeps the plain retelling
// of tls_certificate_expired as cautious as the finding: the rejection was
// judged by this computer's clock, so the reader is sent to check that clock
// before blaming the site.
func TestExpiredCertificateExplanationDefersToTheClock(t *testing.T) {
	c := matrixCaseNamed(t, "TLS expiry with the clock ruled out")
	res := maps.Clone(c.res)
	res[ProbeInternet] = ProbeResult{Status: StatusPass}
	if d := Interpret(c.target, c.order, res); len(d.Findings) == 0 || d.Findings[0].ID != DiagnosisTLSCertificateExpired {
		t.Fatalf("without a clock reading the findings are %+v, want %s", d.Findings, DiagnosisTLSCertificateExpired)
	}
	e := Explain(c.target, c.order, res)
	if !strings.Contains(e.Meaning, "By this computer's clock") {
		t.Errorf("meaning %q states the expiry as fact instead of as this computer's judgement", e.Meaning)
	}
	if !strings.Contains(e.TryFirst, "Check this computer's clock.") || strings.Contains(e.TryFirst, "example.com") {
		t.Errorf("first step %q does not check the clock before blaming the site", e.TryFirst)
	}
	if strings.Contains(e.Headline, "has expired") {
		t.Errorf("headline %q states the expiry as fact", e.Headline)
	}
}

// The general check compares two lookups of Network Doctor's own test name. The
// reader neither typed that name nor opened a site.
func TestComparedTestNameIsNotTheReadersName(t *testing.T) {
	v4 := func(s string) []net.IP { return []net.IP{net.ParseIP(s)} }
	order := planOrder(t, nil)
	for want, system := range map[DiagnosisID]ProbeResult{
		DiagnosisSystemDNSFailure: {Status: StatusFail, Cause: DNSCauseTimeout},
		DiagnosisDNSDisagreement:  {Status: StatusPass, Addrs: v4("198.51.100.7")},
	} {
		res := settle(t, nil, order, map[ProbeID]ProbeResult{
			ProbeInternet:  egress(FamilyReachable, FamilyReachable),
			ProbeDNS:       system,
			ProbeDNSPublic: {DNSNameScope: "absolute", Status: StatusPass, Addrs: v4("192.0.2.80")},
		})
		d := Interpret(nil, order, res)
		if len(d.Findings) != 1 || d.Findings[0].ID != want {
			t.Fatalf("findings = %+v, want %s", d.Findings, want)
		}
		if e := d.Explain(nil, order, res); strings.Contains(e.TryFirst, "Check the name") || strings.Contains(e.TryFirst, "same site") {
			t.Errorf("%s speaks of a name the reader never typed: %q", want, e.TryFirst)
		}
	}
}

// A silent port is not proof that the device is off.
func TestPlainSilentPortAllowsBlocking(t *testing.T) {
	e := Diagnosis{Findings: []DiagnosisFinding{{ID: DiagnosisLocalDeviceUnreachable}}}.Explain(&Target{Host: "example.test", Port: 443},
		[]ProbeID{ProbeTargetTCP}, map[ProbeID]ProbeResult{ProbeTargetTCP: {Status: StatusFail}})
	if !strings.Contains(e.Meaning, "blocking") || !strings.Contains(e.TryFirst, "(443)") {
		t.Errorf("silent port: %q / %q, want it to allow blocking and name the port", e.Meaning, e.TryFirst)
	}
}

// A silent or failing name server is not a spelling mistake.
func TestPlainSpellingAdviceNeedsAnAnswer(t *testing.T) {
	for cause, wantSpelling := range map[string]bool{"": true, DNSCauseTimeout: false, DNSCauseTemporaryFailure: false} {
		e := Diagnosis{Findings: []DiagnosisFinding{{ID: DiagnosisDNSFailure}}}.Explain(&Target{Host: "example.test", Port: 443},
			[]ProbeID{ProbeDNS}, map[ProbeID]ProbeResult{ProbeDNS: {Status: StatusFail, Cause: cause}})
		if got := strings.Contains(e.TryFirst, "spelling"); got != wantSpelling {
			t.Errorf("cause %q: next step %q, spelling advice = %v, want %v", cause, e.TryFirst, got, wantSpelling)
		}
	}
}

// Delay alone is named as slowness, from the warning list and not from Detail.
func TestPlainSlowLinkSaysSlow(t *testing.T) {
	for _, c := range []struct {
		name   string
		rtt    time.Duration
		extra  []string
		failed bool
		slow   bool
	}{
		{name: "below the threshold", rtt: warnRTT - time.Millisecond},
		{name: "at the threshold", rtt: warnRTT, slow: true},
		{name: "slow and another note", rtt: warnRTT, extra: []string{"no IPv4 egress"}},
		{name: "slow and a failed address", rtt: warnRTT, failed: true},
		{name: "another note alone", rtt: time.Millisecond, extra: []string{"warning: high latency (900ms)"}},
	} {
		r := ProbeResult{Status: StatusPass}
		if c.failed {
			r.Attempts = []Attempt{{IP: net.ParseIP("192.0.2.1"), Err: errors.New("refused")}}
		}
		applyDialWarnings(&r, c.rtt, c.extra...)
		e := Diagnosis{Findings: []DiagnosisFinding{{ID: DiagnosisDirectEgressDegraded}}}.Explain(nil,
			[]ProbeID{ProbeInternet}, map[ProbeID]ProbeResult{ProbeInternet: r})
		if got := strings.Contains(e.Headline, "slow"); got != c.slow {
			t.Errorf("%s: headline %q, says slow = %v, want %v", c.name, e.Headline, got, c.slow)
		}
		// Required VPN and router settings are not this advice's to change.
		if c.slow && (!strings.Contains(e.Meaning, "500 milliseconds") || strings.Contains(e.TryFirst, "VPN") || e.TryFirst == "") {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
}

// Slow connections are counted, never hide another warning, and name lost
// packets as one possibility whatever the wait was.
func TestPlainSlowConnections(t *testing.T) {
	slow := func(rtt time.Duration) ProbeResult {
		r := ProbeResult{Status: StatusPass}
		applyDialWarnings(&r, rtt)
		return r
	}
	other := ProbeResult{Status: StatusWarn}
	const general = "Working, with some warnings"
	for _, c := range []struct {
		name           string
		first, second  ProbeResult
		headline, wait string
	}{
		{"one", slow(600 * time.Millisecond), ProbeResult{Status: StatusPass},
			"Working, but one test connection was slow to open", "It took 600 milliseconds"},
		{"one long", slow(1040 * time.Millisecond), ProbeResult{Status: StatusPass},
			"Working, but one test connection was slow to open", "It took 1040 milliseconds"},
		{"two", slow(600 * time.Millisecond), slow(1040 * time.Millisecond),
			"Working, but several test connections were slow to open", "The slowest took 1040 milliseconds"},
		{"another warning after", slow(600 * time.Millisecond), other, general, ""},
		{"another warning before", other, slow(600 * time.Millisecond), general, ""},
	} {
		e := Diagnosis{Verdict: VerdictDegraded}.Explain(nil, []ProbeID{ProbeTargetTCP, ProbeProxy},
			map[ProbeID]ProbeResult{ProbeTargetTCP: c.first, ProbeProxy: c.second})
		if e.Headline != c.headline || !strings.Contains(e.Meaning, c.wait) {
			t.Errorf("%s: %+v", c.name, e)
		}
		if c.wait != "" && (!strings.Contains(e.Meaning, "lost packets are possible reasons") ||
			!strings.Contains(e.Meaning, "cannot tell which") || strings.Contains(e.TryFirst, "ping")) {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
	// The egress finding counts them the same way.
	e := Diagnosis{Findings: []DiagnosisFinding{{ID: DiagnosisDirectEgressDegraded}}}.Explain(nil,
		[]ProbeID{ProbeInternet, ProbeProxy}, map[ProbeID]ProbeResult{
			ProbeInternet: slow(600 * time.Millisecond), ProbeProxy: slow(1040 * time.Millisecond)})
	if e.Headline != "Internet works, but several test connections were slow" || !strings.Contains(e.Meaning, "The slowest took 1040") {
		t.Errorf("egress: %+v", e)
	}
}

// Losing IPv4 alone is named with a step to take; losing IPv6 alone is not raised.
func TestPlainBrokenIPv4IsNamed(t *testing.T) {
	for cause, named := range map[string]bool{FamilyCauseIPv4Unreachable: true, FamilyCauseIPv6Unreachable: false} {
		e := Diagnosis{Findings: []DiagnosisFinding{{ID: DiagnosisDirectEgressDegraded}}}.Explain(nil,
			[]ProbeID{ProbeInternet}, map[ProbeID]ProbeResult{ProbeInternet: {Status: StatusWarn, Cause: cause}})
		if got := strings.Contains(e.Headline, "IPv4 tests failed") && e.TryFirst != ""; got != named {
			t.Errorf("%s: %+v, named = %v, want %v", cause, e, got, named)
		}
	}
}

// Blocked private lookups say what may cause it, what this run cannot know and
// whom to ask. A managed user is not sent to another network.
func TestPlainPrivateLookupsGiveAWayForward(t *testing.T) {
	text := plainTexts[DiagnosisEncryptedDNSUnavailable]
	words := text.meaning + " " + text.try
	for _, want := range []string{"may block", "can't tell how your apps", "whether private lookups are allowed"} {
		if !strings.Contains(words, want) {
			t.Errorf("words lack %q: %+v", want, text)
		}
	}
	for _, claim := range []string{"can see", "another network"} {
		if strings.Contains(words, claim) {
			t.Errorf("words say %q: %+v", claim, text)
		}
	}
}
