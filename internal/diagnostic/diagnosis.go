package diagnostic

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// Interpret is the diagnostic interpretation pass, and the only one there is.
// Everything a caller can ask about what a run means comes from the Diagnosis
// it returns: the summary, the verdict, the stable diagnosis ID, the blamed
// row, and the rows that support the conclusion. They are produced together by
// one walk of the truth table below, which is what makes it impossible for two
// callers to reconstruct the diagnosis differently and end up contradicting
// each other.
func Interpret(t *Target, order []ProbeID, res map[ProbeID]ProbeResult) Diagnosis {
	d := interpret(t, order, res)
	var counterfactuals []DiagnosisFinding
	// Behind a portal the rows a counterfactual compares are answering for the
	// portal, which is why the truth table puts the portal ahead of every rung
	// below it. A comparison drawn from intercepted rows describes the
	// interception and publishes it under the name of the thing intercepted,
	// so the same rule holds here: the portal is what this run observed.
	// A failure without a specific finding must keep its broad verdict and
	// summary rather than being replaced by a sibling comparison.
	if (len(d.Findings) > 0 || d.Verdict == VerdictOK || d.Verdict == VerdictDegraded) && !intercepted(res) {
		counterfactuals = counterfactualFindings(t, res)
	}
	for _, finding := range counterfactuals {
		matched := false
		for i := range d.Findings {
			if d.Findings[i].ID != finding.ID {
				continue
			}
			d.Findings[i].Counterfactual = finding.Counterfactual
			for _, evidence := range finding.Evidence {
				if !slices.Contains(d.Findings[i].Evidence, evidence) {
					d.Findings[i].Evidence = append(d.Findings[i].Evidence, evidence)
				}
			}
			matched = true
			break
		}
		if matched {
			continue
		}
		if len(d.Findings) == 0 {
			d.Summary, d.Verdict = finding.Summary, finding.Verdict
		}
		d.Findings = append(d.Findings, finding)
	}
	// Route intelligence lands last, and only ever as evidence on a
	// conclusion the branches above already reached.
	attachRouteEvidence(&d, order, res)
	// Confidence after all of it, because it is a claim about the strength of
	// the evidence a finding carries and both stages above are still allowed to
	// change what that is. It reads the finished finding and writes one field;
	// nothing below it reads that field back.
	for i := range d.Findings {
		d.Findings[i].Confidence = confidenceFor(d.Findings[i])
	}
	// The row a caller should point at, which is the row the diagnosis names
	// when it names one and otherwise the first failure. A verdict about no
	// single row still leaves a reader wanting somewhere to look.
	d.Blamed = d.Focus()
	if d.Blamed == "" {
		for _, id := range order {
			if r, ok := res[id]; ok && r.Status == StatusFail {
				d.Blamed = id
				break
			}
		}
	}
	return d
}

// interpret walks the truth table. Every case whose sentence is about one rung
// returns a finding naming that rung (see blame below); the handful whose
// sentence is about the run as a whole return a verdict with no finding under
// it.
func interpret(t *Target, order []ProbeID, res map[ProbeID]ProbeResult) Diagnosis {
	// plain is a run-level answer with nothing specific to name: nothing was
	// selected, nothing has finished, everything works, or several unrelated
	// rungs are impaired at once. Deliberately not a finding, because there is
	// no single thing here that was proven wrong.
	plain := func(summary, verdict string) Diagnosis {
		return Diagnosis{Summary: summary, Verdict: verdict}
	}
	if len(order) == 0 {
		return plain("No checks selected.", VerdictOK)
	}
	degraded := false
	for _, id := range order {
		r, ok := res[id]
		if !ok {
			return plain("Running diagnostics…", VerdictIncomplete)
		}
		degraded = degraded || r.Status == StatusWarn
	}
	// Everything the caller asked for works; a Warn anywhere still counts.
	healthy := VerdictOK
	if degraded {
		healthy = VerdictDegraded
	}
	has := func(id ProbeID) bool { _, ok := res[id]; return ok }
	pass := func(id ProbeID) bool { r, ok := res[id]; return ok && r.Status == StatusPass }
	fail := func(id ProbeID) bool { r, ok := res[id]; return ok && r.Status == StatusFail }
	warn := func(id ProbeID) bool { r, ok := res[id]; return ok && r.Status == StatusWarn }
	tested := func(id ProbeID) bool { return pass(id) || fail(id) || warn(id) }
	directOK := func() bool { return directEgressOK(res) }
	// observed turns one probe result into the most specific typed fact it
	// carries. The result remains the observation store; this only identifies
	// which field the diagnosis used.
	observed := func(id ProbeID) (CausalEvidence, bool) {
		r, ok := res[id]
		if !ok {
			return CausalEvidence{}, false
		}
		e := CausalEvidence{Kind: EvidenceSupport, Check: id}
		switch {
		case r.Portal != nil:
			e.Observation = ObservationCaptivePortal
		case r.DNSNotFound:
			e.Observation = ObservationDNSNotFound
		case r.Cause != "":
			e.Observation = ObservationCause
			e.Value = r.causeFamily
		case r.timedOut:
			e.Observation = ObservationTimeout
		case r.downgraded:
			e.Observation = ObservationStatusDowngraded
		case len(r.Addrs) > 0:
			e.Observation = ObservationDNSAnswers
		case r.Status == StatusPass:
			e.Observation = ObservationStatusPass
		case r.Status == StatusWarn:
			e.Observation = ObservationStatusWarn
		case r.Status == StatusFail:
			e.Observation = ObservationStatusFail
		case r.Status == StatusSkip:
			e.Kind, e.Observation, e.Reason = EvidenceNotEvaluated, ObservationStatusSkip, NotEvaluatedPrerequisite
		case r.Status == StatusNA:
			e.Kind, e.Observation, e.Reason = EvidenceNotEvaluated, ObservationStatusNA, NotEvaluatedNotApplicable
		default:
			return CausalEvidence{}, false
		}
		return e, true
	}
	observationExists := func(id ProbeID, observation ObservationID) bool {
		r, ok := res[id]
		if !ok {
			return false
		}
		switch observation {
		case ObservationStatusPass:
			return r.Status == StatusPass
		case ObservationStatusWarn:
			return r.Status == StatusWarn && !r.downgraded
		case ObservationStatusFail:
			return r.Status == StatusFail
		case ObservationStatusSkip:
			return r.Status == StatusSkip
		case ObservationStatusNA:
			return r.Status == StatusNA
		case ObservationCause:
			return r.Cause != ""
		case ObservationDNSAnswers:
			return len(r.Addrs) > 0
		case ObservationDNSNotFound:
			return r.DNSNotFound
		case ObservationCaptivePortal:
			return r.Portal != nil
		case ObservationTimeout:
			return r.timedOut || r.Cause == TLSCauseTimeout
		case ObservationClockOffset:
			return r.clockOffset.Abs() >= clockSkewThreshold
		case ObservationStatusDowngraded:
			return r.downgraded
		}
		return false
	}
	supportRows := func(rows ...ProbeID) []CausalEvidence {
		out := make([]CausalEvidence, 0, len(rows))
		for _, id := range rows {
			if e, ok := observed(id); ok {
				out = append(out, e)
			}
		}
		return out
	}
	supportObservation := func(id ProbeID, observation ObservationID) CausalEvidence {
		if !observationExists(id, observation) {
			return CausalEvidence{}
		}
		return CausalEvidence{Kind: EvidenceSupport, Check: id, Observation: observation}
	}
	relation := func(kind EvidenceKind, candidate DiagnosisID, id ProbeID, observation ObservationID) CausalEvidence {
		if (kind != EvidenceContradiction && kind != EvidenceRuledOut) || candidate == "" ||
			observation == ObservationStatusSkip || observation == ObservationStatusNA ||
			!observationExists(id, observation) {
			return CausalEvidence{}
		}
		return CausalEvidence{Kind: kind, Check: id, Observation: observation, Candidate: candidate}
	}
	contradicts := func(candidate DiagnosisID, id ProbeID, observation ObservationID) CausalEvidence {
		return relation(EvidenceContradiction, candidate, id, observation)
	}
	rulesOut := func(candidate DiagnosisID, id ProbeID, observation ObservationID) CausalEvidence {
		return relation(EvidenceRuledOut, candidate, id, observation)
	}
	notEvaluated := func(id ProbeID, reason NotEvaluatedReason) CausalEvidence {
		e := CausalEvidence{Kind: EvidenceNotEvaluated, Check: id, Reason: reason}
		switch reason {
		case NotEvaluatedPrerequisite:
			if observationExists(id, ObservationStatusSkip) {
				e.Observation = ObservationStatusSkip
				return e
			}
		case NotEvaluatedNotApplicable:
			if observationExists(id, ObservationStatusNA) {
				e.Observation = ObservationStatusNA
				return e
			}
		case NotEvaluatedNotSelected:
			if _, exists := res[id]; !exists && !slices.Contains(order, id) {
				return e
			}
		case NotEvaluatedIncomplete:
			if _, exists := res[id]; !exists && slices.Contains(order, id) {
				return e
			}
		}
		return CausalEvidence{}
	}
	addEvidence := func(base []CausalEvidence, extra ...CausalEvidence) []CausalEvidence {
		for _, e := range extra {
			if e.Check != "" {
				base = append(base, e)
			}
		}
		return base
	}
	// blame records the finding the sentence being returned carries: its
	// stable identity, the row it is about, and the other rows it was drawn
	// from. The caller uses the row to put the cursor, the remediation and the
	// evidence where the prose points, instead of guessing at the first failed
	// row: those two are the same row far less often than they look, because
	// the sibling probes (QUIC, the proxy, encrypted DNS) fail early in probe
	// order in exactly the outages the prose blames on something else.
	//
	// A sentence with no single subject deliberately blames nothing and
	// carries no identity: a caller with no row to point at is honest, and one
	// pointed at an arbitrary row is not. Those cases return plain instead.
	withEvidence := func(id DiagnosisID, focus ProbeID, summary, verdict string, evidence []CausalEvidence) Diagnosis {
		seen := make(map[CausalEvidence]bool, len(evidence))
		clean := make([]CausalEvidence, 0, len(evidence))
		for _, e := range evidence {
			if e.Check == "" || seen[e] {
				continue
			}
			seen[e] = true
			clean = append(clean, e)
		}
		finding := DiagnosisFinding{
			ID:       id,
			Verdict:  verdict,
			Summary:  summary,
			Focus:    focus,
			Evidence: clean,
		}
		return Diagnosis{Summary: summary, Verdict: verdict, Findings: []DiagnosisFinding{finding}}
	}
	blame := func(id DiagnosisID, focus ProbeID, summary, verdict string, from ...ProbeID) Diagnosis {
		return withEvidence(id, focus, summary, verdict, supportRows(append([]ProbeID{focus}, from...)...))
	}
	// The QUIC row read against an egress row that did not work in the only
	// family QUIC was tried in. A finding on the QUIC row, at the degraded
	// verdict every QUIC conclusion carries, so a failed QUIC row can never
	// fall through to a run that reports nothing wrong.
	//
	// No other row stands in as the QUIC row's reference. The one candidate is
	// a target that answered over TCP in that family, and it is another host:
	// a machine that reaches the target by a specific route and nothing else
	// in the family fails QUIC for the route, not for UDP/443.
	quicFamilyUnreferenced := func() bool {
		_, _, unreferenced := familyWithoutReference(res, ProbeQUIC, "")
		return unreferenced
	}
	quicFamilyUnlocalized := func() Diagnosis {
		failed, worked, _ := familyWithoutReference(res, ProbeQUIC, "")
		evidence := addEvidence(supportRows(ProbeQUIC),
			CausalEvidence{Kind: EvidenceSupport, Check: ProbeInternet, Observation: ObservationFamilyFailed, Value: failed},
			CausalEvidence{Kind: EvidenceSupport, Check: ProbeInternet, Observation: ObservationFamilyReachable, Value: worked})
		return withEvidence(DiagnosisFamilyReachabilityUnlocalized, ProbeQUIC, "The QUIC handshake over UDP/443 was tried only over "+familyLabel(failed)+", and the egress check reached its reference endpoints over "+familyLabel(worked)+" but not over "+familyLabel(failed)+", so this run cannot say whether UDP/443 is affected or this machine's "+familyLabel(failed)+" path is.", VerdictDegraded, evidence)
	}
	fallback := func() Diagnosis {
		for _, id := range order {
			switch {
			case !fail(id):
				continue
			case id == ProbeDNS:
				return blame(DiagnosisSelectedDNSCheckFailed, id, "A selected DNS check failed.", VerdictDNS)
			case id == ProbeTLS || id == ProbeHTTP || id == ProbeHTTPS || id == ProbeSSH || id == ProbeSMTP:
				return blame(DiagnosisSelectedServiceCheckFailed, id, "A selected service check failed.", VerdictService)
			default:
				return blame(DiagnosisSelectedNetworkCheckFailed, id, "A selected network check failed.", VerdictNetwork)
			}
		}
		if degraded {
			return plain("Selected checks completed with warnings.", VerdictDegraded)
		}
		return plain("Selected checks passed.", VerdictOK)
	}

	if fail(ProbeIface) {
		evidence := addEvidence(supportRows(ProbeIface),
			notEvaluated(ProbeInternet, NotEvaluatedPrerequisite),
			notEvaluated(ProbeDNS, NotEvaluatedPrerequisite))
		id, summary := DiagnosisInterfaceStateUnknown, "The interface check failed, but the evidence does not establish the link state."
		switch res[ProbeIface].Cause {
		case ifaceInventoryUnavailable:
			summary = "The interface list could not be read; the link state is unknown."
		case ifaceAddressesUnavailable:
			summary = "The interface address list was incomplete; the selected source and its link could not be verified."
		case ifaceSourceScopeUnknown:
			summary = "The selected source's IPv6 link-local zone could not be verified."
		case ifaceSourceUnassigned:
			id, summary = DiagnosisInterfaceSourceUnassigned, "No matching interface was found for the selected source addresses in the inspected scope."
		case ifaceNoNonLoopback:
			summary = "No non-loopback interface was observed; the link state is unknown."
		case ifaceNoUsableLink:
			id, summary = DiagnosisNoUsableInterface, "No usable network interface: the link is down."
		case ifaceBoundLinkDown:
			id, summary = DiagnosisNoUsableInterface, "The selected interface was not reported both up and running."
		}
		return withEvidence(id, ProbeIface, summary, VerdictNetwork, evidence)
	}

	prx := proxyCarries(res)
	prxDown := has(ProbeProxy) && fail(ProbeProxy)
	publicResolves := dnsNamesComparable(res) && has(ProbeDNSPublic) && len(res[ProbeDNSPublic].Addrs) > 0
	bothNotFound := dnsNamesComparable(res) && has(ProbeDNS) && res[ProbeDNS].DNSNotFound && has(ProbeDNSPublic) && res[ProbeDNSPublic].DNSNotFound

	// Generic mode (no target): the verdict is a truth table over egress, DNS,
	// and proxy state. Cases are ordered most-specific first because several
	// overlap, and reordering them changes answers, so don't.
	if t == nil {
		ip, dn := pass(ProbeInternet), pass(ProbeDNS)
		hasInternet := has(ProbeInternet)
		// Generic mode has only two rungs to lose, and which one broke doesn't
		// partition the prose cases cleanly, so classify it once up front.
		// Without egress a DNS failure is a symptom of the outage, not a
		// separate one; a working proxy makes a dead direct route a degradation.
		gv := healthy
		switch {
		case hasInternet && !directOK() && fail(ProbeDNS):
			gv = VerdictNetwork
		case fail(ProbeDNS):
			gv = VerdictDNS
		case hasInternet && !directOK() && !prx:
			gv = VerdictNetwork
		case hasInternet && !directOK():
			gv = VerdictDegraded
		}
		switch {
		case intercepted(res):
			return blame(DiagnosisCaptivePortal, ProbeInternet, captivePortalObservationSummary, VerdictNetwork)
		case directOK() && fail(ProbeDNS) && publicResolves:
			evidence := addEvidence(supportRows(ProbeDNS, ProbeDNSPublic, ProbeInternet),
				contradicts(DiagnosisDNSFailure, ProbeDNSPublic, ObservationDNSAnswers),
				rulesOut(DiagnosisDNSNameNotFound, ProbeDNSPublic, ObservationDNSAnswers),
				rulesOut(DiagnosisOffline, ProbeInternet, ObservationStatusPass))
			return withEvidence(DiagnosisSystemDNSFailure, ProbeDNS, "System DNS could not resolve the test name, but a second lookup returned an address. Check the configured resolver, VPN, or DNS filter.", gv, evidence)
		case directOK() && fail(ProbeDNS) && bothNotFound:
			evidence := addEvidence(supportRows(ProbeDNS, ProbeDNSPublic, ProbeInternet),
				rulesOut(DiagnosisSystemDNSFailure, ProbeDNSPublic, ObservationDNSNotFound),
				rulesOut(DiagnosisOffline, ProbeInternet, ObservationStatusPass))
			return withEvidence(DiagnosisDNSNameNotFound, ProbeDNS, "Internet egress works, but the DNS test name has no A/AAAA records according to either resolver.", gv, evidence)
		case directOK() && fail(ProbeDNS):
			// A resolver failure with egress up and no second opinion to
			// narrow it. It stays above the sibling rungs below because those
			// sentences all describe a network that resolves names: a run
			// that cannot has lost something they would be reporting as
			// intact.
			summary, observation := "Internet egress works but DNS resolution is failing.", ObservationStatusPass
			if warn(ProbeInternet) {
				// directOK, so this is a Warn the egress probe raised itself:
				// one family down, packet loss, and so on. Direct egress
				// really does carry traffic here.
				summary, observation = "Internet egress works (degraded) but DNS resolution is failing.", ObservationStatusWarn
			}
			evidence := addEvidence(supportRows(ProbeDNS, ProbeInternet),
				rulesOut(DiagnosisOffline, ProbeInternet, observation))
			return withEvidence(DiagnosisDNSFailure, ProbeDNS, summary, gv, evidence)
		case directOK() && has(ProbeQUIC) && fail(ProbeQUIC) && quicUsedDisagreeingAnswer(res):
			// Above the QUIC rung and below the failed ones, for the same
			// reason the plain disagreement sits where it does: this is a
			// degradation of a network that carries traffic. What moves it
			// over QUIC is evidence rather than precedence, since the QUIC
			// row's failure was measured against an address the run has
			// already found reason to doubt.
			evidence := addEvidence(supportRows(ProbeDNSPublic, ProbeDNS, ProbeQUIC, ProbeInternet),
				contradicts(DiagnosisQUICUnavailable, ProbeDNSPublic, ObservationStatusWarn))
			return withEvidence(DiagnosisDNSDisagreement, ProbeDNSPublic, quicOnDisagreementSummary, gv, evidence)
		case directOK() && dn && prxDown:
			// Over QUIC and encrypted DNS: without those two, ordinary connections
			// and lookups still work. Programs that use this proxy may not. Under
			// the disagreement above, which can explain more than one failed row.
			online := "Online directly"
			if warn(ProbeInternet) {
				online += " (degraded)"
			}
			return blame(DiagnosisProxyFailure, ProbeProxy, online+", but the configured environment proxy check failed, so apps that use the proxy may fail (see the proxy row).", VerdictDegraded, ProbeInternet, ProbeDNS)
		case directOK() && has(ProbeQUIC) && fail(ProbeQUIC) && quicFamilyUnreferenced():
			// "TCP works and QUIC does not" compares two things, and the TCP
			// half is the egress row. With every QUIC attempt in a family
			// whose reference endpoints were silent too, that half was
			// measured in the other family and the comparison was never made.
			// Above the two scope arms below, which both read the egress row
			// as a working reference for the addresses QUIC tried, and under
			// the disagreement, which is a statement about the resolvers and
			// holds in any family.
			return quicFamilyUnlocalized()
		case directOK() && has(ProbeQUIC) && fail(ProbeQUIC) && uncorroboratedEndpointFailure(res, ProbeQUIC, resolvedByTheProbe):
			// Under the established disagreement above and over the plain QUIC
			// verdict below, which is the order of what the run knows: a
			// disagreement the resolvers were found to have is a stronger
			// statement than the scope of one check's attempts, and the scope
			// of those attempts is stronger than a claim about UDP/443 that
			// this run did not test. The blamed row stays the row that failed,
			// because nothing here says the DNS rows are wrong.
			evidence := addEvidence(supportRows(ProbeQUIC, ProbeDNS, ProbeDNSPublic, ProbeInternet),
				contradicts(DiagnosisQUICUnavailable, ProbeDNSPublic, ObservationDNSAnswers))
			return withEvidence(DiagnosisUncorroboratedEndpointFailure, ProbeQUIC, quicOnUncorroboratedAnswerSummary, VerdictDegraded, evidence)
		case directOK() && has(ProbeQUIC) && fail(ProbeQUIC):
			return blame(DiagnosisQUICUnavailable, ProbeQUIC, "Direct TCP/443 works, but the QUIC handshake over UDP/443 failed. Applications can fall back to TCP, which may feel slower.", VerdictDegraded, ProbeInternet)
		case encryptedDNSBlocked(res):
			return blame(DiagnosisEncryptedDNSUnavailable, ProbeDNSEncrypted, encryptedDNSSummary, VerdictDegraded, ProbeDNS, ProbeDNSPublic, ProbeInternet)
		case directOK() && dnsNamesComparable(res) && warn(ProbeDNSPublic) && has(ProbeDNS) && functional(res[ProbeDNS].Status):
			// The sentence says the machine is online, so it is only ever
			// reached where the direct path carried traffic. Without that the
			// egress cases below are the answer: a resolver difference is a
			// detail of a network that works, not a description of one that
			// does not. It also sits under the failed rungs above rather than
			// over them, because a difference between two answers is a
			// degradation and they are outages.
			return blame(DiagnosisDNSDisagreement, ProbeDNSPublic, "Online, but system DNS and public DNS disagree; split DNS or filtering may be intentional (see the DNS rows).", gv, ProbeDNS)
		case ip && dn:
			return plain("Online: direct TCP egress and DNS both work.", gv)
		case warn(ProbeInternet) && res[ProbeInternet].downgraded && dn && prx:
			return blame(DiagnosisProxyOnlyNetwork, ProbeInternet, "Online via the environment proxy: direct egress failed during this run. That could be a lasting block or a temporary problem: run the check again to see whether it persists.", gv, ProbeProxy, ProbeDNS)
		case warn(ProbeInternet) && res[ProbeInternet].downgraded && fail(ProbeDNS) && prx:
			// The same proxy-only network as the case above, with its resolver
			// gone too. The Warn here is downgradeEgress's, not the probe's, so
			// the direct route is dead rather than impaired and the prose must
			// not promise egress the machine does not have.
			//
			// The resolver is the row blamed rather than the dead direct one:
			// a proxy-only network with no default route is working as
			// designed, which is why downgradeEgress already took the routing
			// repair off the egress row. The resolver is the half of this
			// sentence there is still something to do about.
			return blame(DiagnosisDNSFailure, ProbeDNS, "Direct egress failed during this run and DNS resolution failed too, so only the environment proxy carried traffic. That could be a lasting block or a temporary problem: run the check again to see whether it persists.", gv, ProbeInternet, ProbeProxy)
		case directOK() && warn(ProbeInternet) && dn:
			// One conclusion, two sentences, because the row warns for two
			// materially different reasons. The cause is recorded only where a
			// single connectivity endpoint's answer was the whole warning and
			// every dial succeeded, so the impaired-path sentence would be
			// describing a path this run measured as healthy.
			summary := "Online but degraded: direct egress was impaired during this run (see the ! row for details)."
			if res[ProbeInternet].Cause == ConnectivityCauseUnexpectedResponse {
				summary = "Online but degraded: one connectivity check returned an unexpected response (see the ! row for details)."
			}
			return blame(DiagnosisDirectEgressDegraded, ProbeInternet, summary, gv, ProbeDNS)
		case fail(ProbeInternet) && dn && localPathObserved(res[ProbeInternet].Cause) && !answeredFromOutside(res):
			// A name server on this network, or a local cache, can answer
			// while nothing leaves it. A row that did get out keeps the
			// filtered-network answer below.
			return blame(DiagnosisLocalEgressFailure, ProbeInternet, "DNS resolves, but the egress check's reference endpoints are not reachable, and this machine's own routing state says why: local egress problem.", VerdictNetwork, ProbeDNS)
		case hasInternet && !directOK() && dn:
			return blame(DiagnosisDirectEgressBlocked, ProbeInternet, "DNS resolves, but direct TCP connections to the egress check's reference endpoints failed during this run (proxy-only or filtered network?). That could be a lasting block or a temporary problem: run the check again to see whether it persists.", gv, ProbeDNS)
		case fail(ProbeInternet) && fail(ProbeDNS):
			// Egress, not the resolver: nothing this machine sends is
			// arriving, so the resolver has not been given a fair test yet.
			//
			// The sentence names the row that failed rather than DNS as a
			// whole. The second-opinion resolver is a separate row and can
			// still have answered here, from off the network or from a
			// middlebox standing in for it, and a sentence generalizing over
			// both would be contradicted by the run's own evidence.
			return blame(DiagnosisOffline, ProbeInternet, offlineSummary, gv, ProbeDNS)
		default:
			return fallback()
		}
	}

	host := t.Host
	hp := net.JoinHostPort(host, strconv.Itoa(t.Port)) // brackets IPv6 literals
	neither, works := host+" resolves but neither it nor", "DNS and reference egress work"
	if t.IP != nil { // nothing was looked up
		neither, works = "Neither "+host+" nor", "reference egress works"
	}
	for _, id := range order {
		if fail(id) && res[id].Cause == ConnectionCauseLANBinding {
			return blame(DiagnosisReachabilityUntested, id, "Could not verify the selected LAN binding for "+hp+". Rescan the LAN and select the service again.", VerdictNetwork)
		}
	}

	// Targeted mode: walk up the protocol stack (DNS → TCP → TLS → HTTP →
	// banner) and report the first rung that broke. Everything above it
	// failing is implied, everything below it passing is context.
	//
	// The rows that decide whether the target works are also the rows a
	// verdict about the target rests on, so they are named once and used for
	// both.
	endpoint := targetRows(t)
	targetOK := true
	for _, id := range endpoint {
		targetOK = targetOK && has(id) && functional(res[id].Status)
	}
	// A sentence about the whole run passing has to be true of the whole run,
	// and a working target is not that: the rows beside it are selected
	// checks too. A failure none of the cases below is about is exactly what
	// fallback names, and it says so without inventing a cause for it.
	anyFailed := slices.ContainsFunc(order, fail)
	// Protocol rungs that spent their whole budget rather than answering,
	// which is half of the path-MTU correlation below and the evidence a
	// path-MTU verdict cites. Immediate failures such as a bad certificate are
	// deliberately absent: they must continue down to their service-specific
	// verdict.
	tlsRow, tlsFailedRow := tlsFailureRow(res)
	var stalled []ProbeID
	for _, id := range []ProbeID{tlsRow, ProbeHTTP, ProbeHTTPS} {
		if fail(id) && res[id].timedOut {
			stalled = append(stalled, id)
		}
	}
	// The other half of the same rule, for the rung a stall on one row cannot
	// speak for. A certificate this machine read and rejected arrived from the
	// far end over this path, so the path carried the handshake and the
	// service answered on it: the correlation below denies both in the same
	// sentence, and one immediate rejection beside one stalled sibling is not
	// evidence that it should.
	certRejected := tlsFailedRow && certificateRejected(res[tlsRow].Cause)

	switch {
	case intercepted(res):
		// Ahead of the DNS rung: behind a portal every rung below is answering
		// for the portal, so nothing further down the stack means what it says.
		return blame(DiagnosisCaptivePortal, ProbeInternet, captivePortalObservationSummary, VerdictNetwork)
	case fail(ProbeInternet) && fail(ProbeDNS) && !res[ProbeDNS].DNSNotFound && !answeredFromOutside(res) && !outsideResolverMayHaveReplied(res):
		// As without a target: with no way out, a resolver that does not answer
		// is a symptom of the outage. "There is no such name" is an answer, from
		// either lookup, and so is anything that came from outside. Those stay
		// below.
		evidence := addEvidence(supportRows(ProbeInternet, ProbeDNS), notEvaluated(ProbeTargetTCP, NotEvaluatedPrerequisite))
		return withEvidence(DiagnosisOffline, ProbeInternet, offlineSummary, VerdictNetwork, evidence)
	case fail(ProbeDNS):
		id := DiagnosisDNSFailure
		v := "Cannot resolve " + host + ": DNS failure."
		if publicResolves {
			id = DiagnosisSystemDNSFailure
			v = "System DNS could not resolve " + host + ", but a second lookup returned an address. The comparison does not show why the system lookup failed."
		} else if bothNotFound {
			id = DiagnosisDNSNameNotFound
			v = host + " has no A/AAAA records according to either system or public DNS."
		}
		if directOK() {
			if id == DiagnosisSystemDNSFailure {
				v += " (Separate internet test destinations responded.)"
			} else {
				v += " (The general internet is reachable.)"
			}
		}
		evidence := supportRows(ProbeDNS, ProbeDNSPublic, ProbeInternet)
		switch id {
		case DiagnosisSystemDNSFailure:
			evidence = addEvidence(evidence,
				contradicts(DiagnosisDNSFailure, ProbeDNSPublic, ObservationDNSAnswers),
				rulesOut(DiagnosisDNSNameNotFound, ProbeDNSPublic, ObservationDNSAnswers))
		case DiagnosisDNSNameNotFound:
			evidence = addEvidence(evidence,
				rulesOut(DiagnosisSystemDNSFailure, ProbeDNSPublic, ObservationDNSNotFound))
		}
		if directOK() {
			observation := ObservationStatusPass
			if warn(ProbeInternet) {
				observation = ObservationStatusWarn
			}
			evidence = addEvidence(evidence, rulesOut(DiagnosisOffline, ProbeInternet, observation))
		}
		evidence = addEvidence(evidence, notEvaluated(ProbeTargetTCP, NotEvaluatedPrerequisite))
		return withEvidence(id, ProbeDNS, v, VerdictDNS, evidence)
	case fail(ProbeTargetTCP):
		// A device on the same network is not reached through the internet, so
		// the egress rung is not evidence about it either way and none of the
		// sentences below fit: they explain a failure by a route this target
		// never takes. What is left is what the connect itself said.
		if LocalTarget(t, res) {
			switch {
			case res[ProbeTargetTCP].Cause == ConnectionCauseRefused:
				// A refusal proves the client received a rejection, not who sent it.
				evidence := supportRows(ProbeTargetTCP)
				return withEvidence(DiagnosisTCPConnectionRefused, ProbeTargetTCP, "Every TCP connection attempt to "+hp+" was explicitly refused: the service may not be listening, or a firewall or other device on the path may be rejecting the connection.", VerdictService, evidence)
			case directOK():
				// Reference success does not locate silence on the local
				// device or distinguish forward-path loss from lost replies.
				return blame(DiagnosisLocalDeviceUnreachable, ProbeTargetTCP, hp+" did not answer, though reference egress works: the device may be off or moved, or traffic to it or its replies may be lost or filtered.", VerdictService, ProbeInternet)
			case !tested(ProbeInternet):
				evidence := addEvidence(supportRows(ProbeTargetTCP),
					notEvaluated(ProbeInternet, NotEvaluatedNotSelected),
					notEvaluated(ProbeInternet, NotEvaluatedNotApplicable),
					notEvaluated(ProbeInternet, NotEvaluatedPrerequisite))
				return withEvidence(egressNotTested(res), ProbeTargetTCP, hp+" did not answer, and this machine's own network was not checked, so a problem here cannot be told apart from one on the device.", VerdictNetwork, evidence)
			case localPathObserved(res[ProbeInternet].Cause):
				// The routing tables observed the break, so nothing this
				// machine sends is arriving anywhere and the device has not
				// been given a fair test yet.
				return blame(DiagnosisLocalEgressFailure, ProbeInternet, hp+" did not answer, and neither did the egress check's reference endpoints; this machine's own routing state says why: fix this machine's own connection first.", VerdictNetwork, ProbeTargetTCP)
			default:
				// Everything tried was silent and nothing looked at where. A
				// device that is switched off and a machine whose traffic
				// never leaves are the same picture from here.
				return blame(DiagnosisReachabilityUnlocalized, ProbeInternet, hp+" did not answer, and neither did the egress check's reference endpoints; nothing this run observed says whether the break is on this machine, on the device, or between them.", VerdictNetwork, ProbeTargetTCP)
			}
		}
		// Without working direct egress we can't tell a closed port from a dead
		// path, so we don't guess: that's a network answer, not a service one.
		// A working proxy proves the box is online but says nothing about the
		// direct route this target needs.
		if directOK() {
			if res[ProbeTargetTCP].Cause == ConnectionCauseRefused {
				// Reference egress selects the existing verdict branch, but
				// does not rule out a failure along this target's path.
				evidence := supportRows(ProbeTargetTCP)
				return withEvidence(DiagnosisTCPConnectionRefused, ProbeTargetTCP, "Every TCP connection attempt to "+hp+" was explicitly refused: the service may not be listening, or a firewall or other device on the path may be rejecting the connection.", VerdictService, evidence)
			}
			// The egress row is the control that lets a silent target be read
			// as the target's own silence, and a control speaks only for the
			// address family it was measured in. With every attempt made in a
			// family whose reference endpoints were silent too, egress in the
			// other family says this machine is online and nothing about the
			// path this target needs: the unlocalized picture below, confined
			// to one family. Keep the finding on the target row rather than
			// pointing at a sibling check because it failed first.
			if failed, worked, ok := familyWithoutReference(res, ProbeTargetTCP, ProbeHTTP); ok {
				evidence := addEvidence(supportRows(ProbeTargetTCP, ProbeDNS),
					CausalEvidence{Kind: EvidenceSupport, Check: ProbeInternet, Observation: ObservationFamilyFailed, Value: failed},
					CausalEvidence{Kind: EvidenceSupport, Check: ProbeInternet, Observation: ObservationFamilyReachable, Value: worked})
				return withEvidence(DiagnosisFamilyReachabilityUnlocalized, ProbeTargetTCP, hp+" was tried only over "+familyLabel(failed)+", and the egress check reached its reference endpoints over "+familyLabel(worked)+" but not over "+familyLabel(failed)+", so a problem with this machine's "+familyLabel(failed)+" path cannot be told apart from one at the target.", VerdictNetwork, evidence)
			}
			// The same scope question as the generic QUIC arm, on the rung
			// where the DNS rows are the target's own answers. Below the
			// refusal above it, because a refusal is a peer answering for the
			// address that was tried and its sentence already says only that.
			//
			// VerdictNetwork rather than the service verdict the rung below
			// uses. The service verdict means the path works and the far end
			// does not, and neither half of that was established: nothing
			// completed a connection, so the service was never asked, which is
			// what the network verdict says. It is the same rule the
			// unlocalized and untested reachability sentences already follow,
			// where a run that cannot tell whose fault it is declines to
			// accuse a host it never reached.
			if uncorroboratedEndpointFailure(res, ProbeTargetTCP, resolvedByTheSystemDNSRow) {
				evidence := addEvidence(supportRows(ProbeTargetTCP, ProbeDNS, ProbeDNSPublic, ProbeInternet),
					contradicts(DiagnosisTargetUnreachable, ProbeDNSPublic, ObservationDNSAnswers),
					rulesOut(DiagnosisLocalEgressFailure, ProbeInternet, ObservationStatusPass))
				return withEvidence(DiagnosisUncorroboratedEndpointFailure, ProbeTargetTCP, targetOnUncorroboratedAnswerSummary(hp), VerdictNetwork, evidence)
			}
			// Finalize can remove an all-unknown Families record. Use the same
			// coverage rule as the probe, across all resolved target addresses.
			if resolved := res[ProbeDNS].Addrs; len(resolved) > 0 && targetFamilyState(resolved, nil, res[ProbeTargetTCP].Attempts) != FamilyUnreachable {
				return plain("TCP did not connect to "+hp+", but some resolved addresses were not tested, so target reachability remains unknown.", VerdictNetwork)
			}
			evidence := addEvidence(supportRows(ProbeTargetTCP, ProbeInternet, ProbeDNS),
				rulesOut(DiagnosisLocalEgressFailure, ProbeInternet, ObservationStatusPass),
				rulesOut(DiagnosisDNSFailure, ProbeDNS, ObservationDNSAnswers))
			return withEvidence(DiagnosisTargetUnreachable, ProbeTargetTCP, hp+" is unreachable though "+works+": filtering, target-specific routing, a broken return path, or server silence remain possible.", VerdictService, evidence)
		}
		if prx {
			return blame(DiagnosisProxyOnlyNetwork, ProbeTargetTCP, hp+" was unreachable directly during this run. The environment proxy carried a test connection for "+ConnectivityProbeHost+":443, which does not show that it reaches "+hp+". This may be a proxy-only network, or a temporary problem: run the check again to see whether direct connections still fail. Routing "+hp+" through the proxy is worth trying.", VerdictNetwork, ProbeProxy, ProbeInternet)
		}
		if !tested(ProbeInternet) {
			evidence := addEvidence(supportRows(ProbeTargetTCP),
				notEvaluated(ProbeInternet, NotEvaluatedNotSelected),
				notEvaluated(ProbeInternet, NotEvaluatedNotApplicable),
				notEvaluated(ProbeInternet, NotEvaluatedPrerequisite))
			return withEvidence(egressNotTested(res), ProbeTargetTCP, hp+" is unreachable, but general internet reachability was not checked, so a local path problem cannot be told apart from a remote service failure.", VerdictNetwork, evidence)
		}
		// The egress row, not the target row: both sentences below are about
		// this machine's path off the network, and the target connect is what
		// that path looks like from one rung further up. Which of the two the
		// run has earned is decided by whether anything observed where the
		// break is; two destinations going silent together does not.
		if localPathObserved(res[ProbeInternet].Cause) {
			return blame(DiagnosisLocalEgressFailure, ProbeInternet, neither+" the egress check's reference endpoints are reachable, and this machine's own routing state says why: local egress problem.", VerdictNetwork, ProbeTargetTCP, ProbeDNS)
		}
		return blame(DiagnosisReachabilityUnlocalized, ProbeInternet, neither+" the egress check's reference endpoints answered, and nothing this run observed says where the path breaks.", VerdictNetwork, ProbeTargetTCP, ProbeDNS)
	case warn(ProbePMTU) && len(stalled) > 0 && !certRejected:
		// A protocol timeout and a separate bulk-write stall are correlated
		// evidence for a path problem. Immediate failures such as a bad
		// certificate must continue down to their service-specific verdict.
		return blame(DiagnosisProbablePathMTU, ProbePMTU, "TCP reaches "+hp+" but the protocol and bulk-transfer checks both stall, which is evidence of a path MTU black hole rather than a broken service (see the Path MTU row).", VerdictNetwork, append([]ProbeID{ProbeTargetTCP}, stalled...)...)
	case tlsFailedRow:
		// The SMTP row's handshake is a second connection after a passing TLS
		// row, so the sentence says which connection failed.
		tlsSummary := func(summary string) string {
			if tlsRow != ProbeTLS {
				summary += " This was the SMTP check's own TLS connection; the TLS row's handshake passed."
			}
			return summary
		}
		// With a measured offset that points the same way as the certificate
		// error there is nothing left to hedge about, so name it instead.
		// An offset pointing the other way settles the hedge just as well, in
		// the opposite direction: it cannot have caused this, so it comes off
		// the list of maybes instead of onto it.
		if d, ok := clockSkew(res); ok {
			switch {
			case skewExplainsTLS(res[tlsRow].Cause, d):
				evidence := addEvidence(supportRows(tlsRow, ProbeInternet, ProbeTargetTCP),
					supportObservation(ProbeInternet, ObservationClockOffset),
					rulesOut(DiagnosisTLSTCPUnreachable, ProbeTargetTCP, ObservationStatusPass))
				return withEvidence(DiagnosisTLSClockSkew, tlsRow, tlsSummary("TCP reaches "+hp+" but the TLS handshake fails because "+clockSkewPhrase(d)+", so "+clockSkewEffect(d)+"."), VerdictService, evidence)
			case skewDisprovesTLS(res[tlsRow].Cause, d):
				id := tlsDiagnosisID(res[tlsRow].Cause)
				evidence := addEvidence(supportRows(tlsRow, ProbeInternet, ProbeTargetTCP),
					rulesOut(DiagnosisTLSClockSkew, ProbeInternet, ObservationClockOffset),
					rulesOut(DiagnosisTLSTCPUnreachable, ProbeTargetTCP, ObservationStatusPass))
				return withEvidence(id, tlsRow, tlsSummary(tlsFailureSummary(res[tlsRow].Cause, hp, true)), VerdictService, evidence)
			}
		}
		id := tlsDiagnosisID(res[tlsRow].Cause)
		evidence := supportRows(tlsRow, ProbeTargetTCP)
		if id != DiagnosisTLSTCPUnreachable {
			evidence = addEvidence(evidence,
				rulesOut(DiagnosisTLSTCPUnreachable, ProbeTargetTCP, ObservationStatusPass))
		}
		return withEvidence(id, tlsRow, tlsSummary(tlsFailureSummary(res[tlsRow].Cause, hp, false)), VerdictService, evidence)
	case has(ProbeHTTPS) && fail(ProbeHTTPS):
		// The separate TLS result does not establish how the HTTPS attempt ended.
		evidence := supportRows(ProbeHTTPS, ProbeTLS)
		switch res[ProbeHTTPS].Cause {
		case HTTPCauseInvalidResponse:
			return withEvidence(DiagnosisInvalidHTTPResponse, ProbeHTTPS, "The HTTPS check for "+hp+" received a reply that could not be read as HTTP.", VerdictService, evidence)
		case ConnectionCauseClosed, ConnectionCauseReset:
			return withEvidence(DiagnosisHTTPConnectionClosed, ProbeHTTPS, "The HTTPS connection to "+hp+" was "+endedHow(res[ProbeHTTPS].Cause)+" before an HTTP response arrived.", VerdictService, evidence)
		}
		return withEvidence(DiagnosisHTTPSNoResponse, ProbeHTTPS, "There was no HTTPS response from "+hp+".", VerdictService, evidence)
	case has(ProbeHTTP) && fail(ProbeHTTP):
		// A secure target's HTTP row depends only on DNS. A full chain gets
		// here only past a working HTTPS row, which is what lets the summaries
		// below say "HTTPS works"; a selection that left HTTPS out has no such
		// row, so it gets the selected-check answer instead of that claim.
		if t.Proto == ProtoTLSHTTP && (!has(ProbeHTTPS) || !functional(res[ProbeHTTPS].Status)) {
			evidence := addEvidence(supportRows(ProbeHTTP), notEvaluated(ProbeHTTPS, NotEvaluatedNotSelected))
			return withEvidence(DiagnosisSelectedServiceCheckFailed, ProbeHTTP, "A selected service check failed.", VerdictService, evidence)
		}
		switch cause := res[ProbeHTTP].Cause; cause {
		case HTTPCauseInvalidResponse:
			if t.Proto == ProtoTLSHTTP {
				return blame(DiagnosisInvalidHTTPResponse, ProbeHTTP, "HTTPS works, and "+net.JoinHostPort(host, "80")+" answered, but the response could not be read as HTTP.", VerdictService, ProbeHTTPS)
			}
			return blame(DiagnosisInvalidHTTPResponse, ProbeHTTP, hp+" answered, but the response could not be read as HTTP.", VerdictService, ProbeTargetTCP)
		case ConnectionCauseClosed, ConnectionCauseReset:
			if t.Proto == ProtoTLSHTTP {
				return blame(DiagnosisHTTPConnectionClosed, ProbeHTTP, "HTTPS works, but "+net.JoinHostPort(host, "80")+" "+endedHow(cause)+" the connection before sending an HTTP response.", VerdictService, ProbeHTTPS)
			}
			return blame(DiagnosisHTTPConnectionClosed, ProbeHTTP, hp+" accepted the connection, then "+endedHow(cause)+" it before sending an HTTP response.", VerdictService, ProbeTargetTCP)
		}
		if t.Proto == ProtoTLSHTTP {
			return blame(DiagnosisHTTPNoResponse, ProbeHTTP, "HTTPS works but no HTTP response from "+net.JoinHostPort(host, "80")+": the redirect/plain-HTTP endpoint may be blocked.", VerdictService, ProbeHTTPS)
		}
		return blame(DiagnosisHTTPNoResponse, ProbeHTTP, "No HTTP response from "+hp+": application-layer or proxy block.", VerdictService, ProbeTargetTCP)
	case (has(ProbeSSH) && fail(ProbeSSH)) || (has(ProbeSMTP) && fail(ProbeSMTP)):
		return blame(DiagnosisServiceBannerFailure, bannerRow(res, fail), hp+" accepts TCP but the service banner check failed.", VerdictService, ProbeTargetTCP)
	case (has(ProbeSSH) && warn(ProbeSSH)) || (has(ProbeSMTP) && warn(ProbeSMTP)):
		return blame(DiagnosisServiceBannerMissing, bannerRow(res, warn), hp+" accepts TCP but sent no service banner.", VerdictDegraded, ProbeTargetTCP)
	case targetOK && prxDown && directOK():
		// Over QUIC and encrypted DNS, for the same reason as the generic arm.
		works := "The target and direct egress work"
		if warn(ProbeInternet) {
			works = "The target works and direct egress works (degraded)"
		}
		return blame(DiagnosisProxyFailure, ProbeProxy, works+", but the configured environment proxy check failed, so apps that use the proxy may fail (see the proxy row).", VerdictDegraded, ProbeInternet)
	case targetOK && has(ProbeQUIC) && fail(ProbeQUIC) && directOK() && quicFamilyUnreferenced():
		// The same comparison as the generic arm, and the working target does
		// not change it: the QUIC row dials its own endpoint.
		return quicFamilyUnlocalized()
	case targetOK && has(ProbeQUIC) && fail(ProbeQUIC) && directOK():
		return blame(DiagnosisQUICUnavailable, ProbeQUIC, "The target and direct TCP/443 work, but the QUIC handshake over UDP/443 failed. Applications can fall back to TCP, which may feel slower.", VerdictDegraded, ProbeInternet)
	case encryptedDNSBlocked(res):
		return blame(DiagnosisEncryptedDNSUnavailable, ProbeDNSEncrypted, encryptedDNSSummary, VerdictDegraded, ProbeDNS, ProbeDNSPublic, ProbeInternet)
	case targetOK && (fail(ProbeInternet) || (warn(ProbeInternet) && res[ProbeInternet].downgraded)):
		if res[ProbeInternet].Cause == RouteCausePreferredPathAlternateReachable {
			return blame(DiagnosisReferenceEgressUnreachable, ProbeInternet, preferredPathSummary,
				VerdictDegraded, ProbeInternet, ProbeTargetTCP)
		}
		if publicTargetReachedDirectly(res) {
			// A public destination answered a direct connection on this run,
			// which refutes "direct egress is blocked" rather than softening
			// it: traffic did leave this machine without a proxy. What the run
			// observed is narrower and still worth saying, so it says that.
			// The row that observed the connection, in whichever state it
			// reported it: a target that answered slowly still answered, and
			// citing only a clean Pass would drop the refutation on exactly
			// the runs where the path is impaired.
			reached := ObservationStatusPass
			if warn(ProbeTargetTCP) {
				reached = ObservationStatusWarn
			}
			evidence := addEvidence(supportRows(append([]ProbeID{ProbeInternet, ProbeTargetTCP}, endpoint...)...),
				rulesOut(DiagnosisDirectEgressBlocked, ProbeTargetTCP, reached))
			return withEvidence(DiagnosisReferenceEgressUnreachable, ProbeInternet,
				"The target answered a direct connection, so direct egress works; the egress check's own fixed reference endpoints are what did not answer.",
				VerdictDegraded, evidence)
		}
		return blame(DiagnosisDirectEgressBlocked, ProbeInternet, "The target works, but direct TCP connections to the egress check's reference endpoints failed during this run. That could be a lasting block (proxy-only or filtered network?) or a temporary problem: run the check again to see whether it persists.", VerdictDegraded, endpoint...)
	case targetOK && warn(ProbeInternet):
		// The same split as the generic arm, for the same reason: the recorded
		// cause is the run saying the reference dials all worked and one
		// connectivity endpoint's answer did not.
		summary := "The target works but direct egress to the egress check's reference endpoints was degraded during this run (see the ! row for details)."
		if res[ProbeInternet].Cause == ConnectivityCauseUnexpectedResponse {
			summary = "The target works but one of the egress check's connectivity endpoints returned an unexpected response (see the ! row for details)."
		}
		return blame(DiagnosisDirectEgressDegraded, ProbeInternet, summary, VerdictDegraded, endpoint...)
	case targetOK && dnsNamesComparable(res) && warn(ProbeDNSPublic) && has(ProbeDNS) && functional(res[ProbeDNS].Status):
		if dnsComparisonHasNoPublicAddress(res) {
			return blame(DiagnosisDNSDisagreement, ProbeDNSPublic, "System DNS supplied an address; the separate lookup supplied none for the same name. That comparison does not show whether the service works.", VerdictDegraded, ProbeDNS)
		}
		return blame(DiagnosisDNSDisagreement, ProbeDNSPublic, "The target works, but system DNS and public DNS disagree; split DNS or filtering may be intentional (see the DNS rows).", VerdictDegraded, ProbeDNS)
	case targetOK && !anyFailed && degraded:
		return plain("The target works, but some checks are degraded (see the ! rows for details).", VerdictDegraded)
	case targetOK && !anyFailed:
		return plain("All checks passed. "+hp+" looks healthy.", VerdictOK)
	default:
		return fallback()
	}
}

// targetRows names the probe rows that decide whether the endpoint under test
// works, which the target's protocol chooses. Every row named has to be
// functional for the target to count as working, so the same list is both the
// test and the evidence a verdict about the target rests on.
func targetRows(t *Target) []ProbeID {
	switch t.Proto {
	case ProtoTLSHTTP:
		return []ProbeID{ProbeHTTP, ProbeHTTPS}
	case ProtoHTTP:
		return []ProbeID{ProbeHTTP}
	case ProtoSSH:
		return []ProbeID{ProbeSSH}
	case ProtoSMTP:
		return []ProbeID{ProbeSMTP}
	}
	return []ProbeID{ProbeTargetTCP}
}

// Verdict classifications: the Diagnosis.Verdict vocabulary, for scripts
// that need the shape of the failure without parsing English. It answers the
// question the prose answers, in one word: is this a broken path or a broken
// service? Stable vocabulary.
const (
	VerdictOK         = "ok"         // nothing failed, nothing degraded
	VerdictDegraded   = "degraded"   // everything asked for works, some rung is impaired
	VerdictDNS        = "dns"        // the name did not resolve
	VerdictNetwork    = "network"    // the path is unavailable, so we never got to ask the service
	VerdictService    = "service"    // the path works, the service on the far end does not
	VerdictIncomplete = "incomplete" // a probe has no result yet
)

func functional(s Status) bool {
	return s == StatusPass || s == StatusWarn
}

// bannerRow picks which of the two service-banner rungs a banner verdict is
// about. A run carries at most one of them (the target's protocol chooses it),
// so match is asked which one is in the state the verdict describes, and SMTP
// is the answer when SSH is not.
func bannerRow(res map[ProbeID]ProbeResult, match func(ProbeID) bool) ProbeID {
	if _, ok := res[ProbeSSH]; ok && match(ProbeSSH) {
		return ProbeSSH
	}
	return ProbeSMTP
}

// endedHow words an HTTP row's connection cause for a summary.
func endedHow(cause string) string {
	if cause == ConnectionCauseReset {
		return "reset"
	}
	return "closed"
}

// encryptedDNSSummary is what the probes can actually support: during this run
// the encrypted exchange failed and plaintext resolution succeeded. The two rows
// run concurrently, not as one sample, so a slow or briefly interrupted path can
// fail the longer encrypted exchange while the shorter plain lookup gets through.
// The summary names that beside the lasting causes and asserts none of them.
// Nothing here proves the network *forced* anything: an operator's intent is not
// observable from a client, and neither is whatever a browser did next about it.
const encryptedDNSSummary = "Encrypted DNS could not complete a verified exchange during this run, though plain DNS resolved in the same run. The resolver may be unavailable, the network may block or interfere with DoH/DoT, or the path may have been slow or briefly interrupted while that check ran: run the check again to see whether it persists."

// LocalTarget reports whether the endpoint under test sits on a local network
// rather than out on the internet. That distinction is what decides whether
// the direct-egress rung is evidence about reaching it at all: a printer down
// the hall is reached over the same link whether or not anything past the
// router is answering.
//
// A literal settles it on its own. A name settles it only when every address
// it resolved to is local, so a name that also has a public address keeps the
// ordinary internet-facing reading.
func LocalTarget(t *Target, res map[ProbeID]ProbeResult) bool {
	if t == nil {
		return false
	}
	if t.IP != nil {
		return localIP(t.IP)
	}
	addrs := res[ProbeDNS].Addrs
	if len(addrs) == 0 {
		return false
	}
	for _, ip := range addrs {
		if !localIP(ip) {
			return false
		}
	}
	return true
}

// sharedIPv4Space is RFC 6598 shared address space, the range carriers hand
// out behind CGNAT and the one Tailscale allocates tailnet addresses from.
// siteLocalIPv6 is the deprecated RFC 3879 site-local range. Neither is
// globally routable, so neither is a destination this machine can only have
// reached by way of the public internet.
var (
	sharedIPv4Space = netip.MustParsePrefix("100.64.0.0/10")
	siteLocalIPv6   = netip.MustParsePrefix("fec0::/10")
)

// localIP is the addresses whose reachability is not evidence that traffic
// left this network for the public internet: RFC1918 and its IPv6 equivalent,
// link-local, this machine, and the two ranges above.
//
// It is deliberately narrower than internal/snapshot's sensitiveAddress, which
// answers a different question. That one decides what a shared artifact must
// pseudonymize, so it also covers multicast and the unspecified address, which
// no TCP target ever is. This one decides what a successful connection proves,
// and it stops at ranges that appear in real deployments as destinations off
// no public path: the documentation and benchmarking ranges stay public here
// because that is what they stand in for, in this repository's own fixtures
// and in the pseudonyms a --support artifact carries.
func localIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return sharedIPv4Space.Contains(addr) || siteLocalIPv6.Contains(addr)
}

// intercepted reports whether the egress probe caught a captive portal
// answering for the network. Every rung below it is then answering for the
// portal too, so this is what the interpretation pass asks before reading one.
func intercepted(res map[ProbeID]ProbeResult) bool {
	r, ok := res[ProbeInternet]
	return ok && r.Portal != nil
}

// tlsFailureSummary says what the TLS row classified and no more. A
// certificate-date rejection is only as good as this machine's clock, so it
// says so until clockRuledOut records a measured offset that cannot explain it.
func tlsFailureSummary(cause, hp string, clockRuledOut bool) string {
	reached := "TCP reaches " + hp + " but "
	switch cause {
	case TLSCauseCertificateExpired, TLSCauseCertificateNotYet:
		window := "expired"
		if cause == TLSCauseCertificateNotYet {
			window = "not yet valid"
		}
		if clockRuledOut {
			return reached + "TLS rejects the certificate as " + window + "."
		}
		return reached + "TLS rejects the certificate as " + window + " according to this machine's clock."
	case TLSCauseHostnameMismatch:
		return reached + "TLS rejects the certificate because it does not match the requested host."
	case TLSCauseUntrustedIssuer:
		return reached + "TLS rejects the certificate because this machine does not trust its issuer."
	case TLSCauseTimeout:
		return "The endpoint check reaches " + hp + ", but the TLS check times out before it completes."
	case TLSCauseConnectionClosed:
		return reached + "the peer closes or resets the connection during the TLS handshake."
	case TLSCauseTCPUnreachable:
		// The handshake never started. What this run observed is two
		// connections to the same endpoint disagreeing: the endpoint check
		// reached it and the TLS check's own dial was refused or had no route.
		return "The endpoint check reached " + hp + ", but the TLS check's own connection to it did not: the port may have stopped listening, or a filter may be rejecting some connections to it."
	}
	return reached + "the TLS handshake fails in a way this run could not classify more specifically."
}

// tlsFailureRow names the row holding the run's failed TLS handshake: the TLS
// row, or, when that passed, an implicit-TLS SMTP row whose own second
// handshake failed before any greeting was read. ok is false when neither did.
func tlsFailureRow(res map[ProbeID]ProbeResult) (row ProbeID, ok bool) {
	tlsRow, has := res[ProbeTLS]
	switch {
	case !has:
		return ProbeTLS, false
	case tlsRow.Status == StatusFail:
		return ProbeTLS, true
	}
	if smtp := res[ProbeSMTP]; smtp.Status == StatusFail && tlsCause(smtp.Cause) {
		return ProbeSMTP, true
	}
	return ProbeTLS, false
}

// tlsCause reports whether cause is one tlsFailureCause assigns.
func tlsCause(cause string) bool {
	switch cause {
	case TLSCauseCertificateExpired, TLSCauseCertificateNotYet, TLSCauseHostnameMismatch,
		TLSCauseUntrustedIssuer, TLSCauseHandshake, TLSCauseTCPUnreachable,
		TLSCauseTimeout, TLSCauseConnectionClosed:
		return true
	}
	return false
}

// certificateRejected reports whether the TLS row failed on the certificate
// the far end presented, rather than on reaching it. These are the handshake
// outcomes that prove the server answered and its certificate crossed the
// path: a verdict about the path not carrying traffic cannot be drawn over
// one of them.
func certificateRejected(cause string) bool {
	switch cause {
	case TLSCauseCertificateExpired, TLSCauseCertificateNotYet,
		TLSCauseHostnameMismatch, TLSCauseUntrustedIssuer:
		return true
	}
	return false
}

// directEgressOK means direct egress genuinely worked: a Pass, or a Warn the
// probe produced itself. A Warn planted by downgradeEgress doesn't count:
// that's a Fail wearing a nicer hat.
func directEgressOK(res map[ProbeID]ProbeResult) bool {
	r, ok := res[ProbeInternet]
	return ok && functional(r.Status) && !r.downgraded
}

// answeredFromOutside reports whether something beyond this network answered
// although the egress check got nowhere. WARN counts as well: reconcileDNS puts
// it on a public answer that differs from the system's. A public reply that
// resolved nothing leaves its row N/A and is still a reply.
func answeredFromOutside(res map[ProbeID]ProbeResult) bool {
	return res[ProbeDNSPublic].Cause == DNSCauseReplyUnresolved || slices.ContainsFunc([]ProbeID{ProbeQUIC, ProbeDNSPublic, ProbeDNSEncrypted}, func(id ProbeID) bool {
		r, ok := res[id]
		return ok && functional(r.Status)
	})
}

// outsideResolverMayHaveReplied reports whether the system lookup may have heard
// from beyond this network. Its row records no reply, so this is a failure other
// than a timeout, from resolvers that are all outside it, with no fault seen in
// this machine's own way out.
func outsideResolverMayHaveReplied(res map[ProbeID]ProbeResult) bool {
	system := res[ProbeDNS]
	ips := resolverTargetIPs(system.ResolverTargets)
	return system.Cause == DNSCauseTemporaryFailure && !localPathObserved(res[ProbeInternet].Cause) &&
		len(ips) > 0 && len(ips) == len(system.ResolverTargets) && !slices.ContainsFunc(ips, localIP)
}

// The egress row is a sample, not an oracle. It dials a fixed pair of anycast
// reference addresses, so what a failure there observes is that those
// addresses did not answer. Two other things in a run bear on how far that
// observation may be carried, and these are the only two questions the
// interpretation pass asks about it.

// publicTargetReachedDirectly reports whether some destination other than the
// reference addresses answered a direct connection on this run. The endpoint
// check dials the target itself, with no proxy in the path, so a public target
// answering is a direct counterexample to "direct egress is blocked": one
// destination refusing a run's traffic while another accepts it is a fact
// about those destinations.
//
// The address that answered decides it, not the name that was asked for. A
// device on the local network proves nothing here, because it is reached
// without leaving the network at all, and neither does a tailnet or CGNAT peer
// in shared address space; a name that resolves to both a local address and a
// public one was reached at whichever of them accepted the connection, so
// reading the name rather than the socket would credit a LAN answer to the
// public internet. A connection whose two ends are the same address never left
// this machine, which is what a server sees when it checks its own public
// address. An endpoint row that carries no address is no evidence either:
// production sets it on every connect that succeeded, so its absence means the
// run cannot say where the traffic went.
func publicTargetReachedDirectly(res map[ProbeID]ProbeResult) bool {
	r, ok := res[ProbeTargetTCP]
	return ok && functional(r.Status) && r.SelectedIP != nil && !localIP(r.SelectedIP) &&
		!r.SelectedIP.Equal(r.Source) && leavesNetwork(res, r)
}

// leavesNetwork reports whether the recorded route to the address that answered
// leads off the attached network: through a next hop, or without one through a
// tunnel that carries general traffic as well. A server next door is reached with
// neither, public address or not, and an Ethernet link can have a route for all
// addresses and no next hop.
//
// An answer is only that answer, and shows nothing about the internet, where the
// evidence has a gap or does not agree: no route or an unreachable one, no name
// for the interface, no address the connection came from, or another one than the
// route has. The next hop is read rather than Reason, which can name a host route
// instead and which a replay drops.
func leavesNetwork(res map[ProbeID]ProbeResult, r ProbeResult) bool {
	path, ok := routeFor(r.Routes, r.SelectedIP)
	if !ok || path.Unreachable || path.Iface == "" || r.Source == nil || path.Source != nil && !path.Source.Equal(r.Source) {
		return false
	}
	return path.Gateway != nil || path.Tunnel == TunnelKnown && slices.ContainsFunc(res[ProbeIface].Routes, func(general RouteDecision) bool {
		return general.Family == path.Family && general.Iface == path.Iface && general.Gateway == nil && !general.Unreachable
	})
}

// familyWithoutReference names the one address family every attempt on a
// failed row was made in, and the other one, when the egress row dialed its
// reference endpoints in both and reached them only in the other. A family the
// egress row did not test, and a result that recorded no family states, say
// nothing either way.
//
// An attempt that ended at the probe deadline was tried: neither dialer has a
// timeout of its own, so that is how every silent address is recorded, and
// leaving those out would leave out exactly the rows this is for. Only an
// attempt that was explicitly canceled says nothing about its family.
//
// A refused attempt ends the question the other way. A refusal is a peer
// answering in the family that was tried, so one refused address beside
// silent ones is the reference the egress row could not supply, and the
// reading stays what it was before this guard existed.
//
// So does reached, a row that dials the same host as the failed one and
// connected to a public address in that family. For the target row it is the
// plain HTTP row, on another port: the host was reached over the family, so
// its silence on this port is not this machine's path. The QUIC row has no
// such row and passes none.
func familyWithoutReference(res map[ProbeID]ProbeResult, row, reached ProbeID) (failed, worked string, ok bool) {
	reference := res[ProbeInternet].Families
	if reference == nil {
		return "", "", false
	}
	var v4, v6 bool
	for _, attempt := range res[row].Attempts {
		switch attemptCause(attempt) {
		case ConnectionCauseCanceled:
			continue
		case ConnectionCauseRefused:
			return "", "", false
		}
		// Every attempt on a failed row carries the cause its dialer gave it.
		// One without a cause was written before the QUIC dialer typed its
		// attempts, by a dialer that also dropped every attempt a deadline
		// ended, so the row is not a record of which families were tried. It
		// reaches here from a stored artifact or a --via host on an earlier
		// netdoc, and it keeps the reading it was given.
		if attempt.Cause == "" {
			return "", "", false
		}
		if attempt.IP.To4() != nil {
			v4 = true
		} else {
			v6 = true
		}
	}
	if answered := res[reached]; functional(answered.Status) && answered.SelectedIP != nil && !localIP(answered.SelectedIP) &&
		(answered.SelectedIP.To4() != nil) == v4 {
		return "", "", false
	}
	switch {
	case v4 && !v6 && reference.IPv4 == FamilyUnreachable && reference.IPv6 == FamilyReachable:
		return counterfactualIPv4, counterfactualIPv6, true
	case v6 && !v4 && reference.IPv6 == FamilyUnreachable && reference.IPv4 == FamilyReachable:
		return counterfactualIPv6, counterfactualIPv4, true
	}
	return "", "", false
}

// localPathObserved requires a missing usable default or an independently
// unresolved gateway. The legacy selected/preferred cause IDs describe routing
// metadata after failed connectivity, not an observed local break.
func localPathObserved(cause string) bool {
	switch cause {
	case RouteCauseNoDefaultRoute, RouteCauseGatewayUnreachable:
		return true
	}
	return false
}

// proxyCarries reports whether the configured environment proxy is carrying
// traffic, which is the other way this machine can be online.
func proxyCarries(res map[ProbeID]ProbeResult) bool {
	r, ok := res[ProbeProxy]
	return ok && functional(r.Status)
}

// encryptedDNSBlocked reports the one state that is specific to encrypted DNS:
// the encrypted row failed while the network is otherwise carrying traffic and
// plaintext resolution still works. When DNS is failing outright, or when there
// is no working egress to reach any resolver, the encrypted row is a symptom
// and not a diagnosis, so this deliberately says no.
func encryptedDNSBlocked(res map[ProbeID]ProbeResult) bool {
	encrypted, ok := res[ProbeDNSEncrypted]
	if !ok || encrypted.Status != StatusFail {
		return false
	}
	// Without working direct egress the encrypted resolver is simply one more
	// address this machine cannot reach, and the path is the story. Naming
	// encrypted DNS there would blame the transport for a broken route.
	if !directEgressOK(res) {
		return false
	}
	// Presence is checked per row rather than read off the map: an absent probe
	// yields the zero ProbeResult, whose Status is StatusPass.
	for _, id := range []ProbeID{ProbeDNS, ProbeDNSPublic} {
		if plain, ok := res[id]; ok && functional(plain.Status) {
			return true
		}
	}
	return false
}

// quicUsedDisagreeingAnswer reports whether the QUIC check failed against an
// address that came from the system resolver and that the independent resolver
// did not return, on a run where the two resolvers were already found to
// disagree. That is the whole claim, and it is checked rather than assumed: the
// QUIC row resolves its endpoint through the system resolver like everything
// else, so a failure there can be the resolver's answer being wrong instead of
// UDP/443 being unavailable, and the two are not separable from the QUIC row
// alone.
//
// Exact set membership is the test for the independent resolver's answers
// because it is the one comparison that survives a sanitized artifact: one
// address keeps one pseudonym across the whole file, so a row that tried an
// answer still reads as having tried it. The prefix comparison behind the
// disagreement does not survive that, which is why the outcome of it is
// recorded on the row and read back here instead of remade. System provenance
// is not a membership question at all here, because the QUIC probe resolves
// the name itself; see addressOrigin.
//
// Sound only where the DNS rows and the QUIC row describe one hostname, which
// is the generic plan: there all three are ConnectivityProbeHost. With a target
// the DNS rows are about the target while the QUIC row keeps its own fixed
// endpoint, so a shared address is a coincidence between two names rather than
// evidence that this check used the disputed answer.
//
// Not a QUIC rule. The disagreement is what this is about, and the QUIC row is
// the downstream consumer that happens to exist today; the linkage is the
// evidence that the consumer used the disputed answer, which is what a run has
// to have before it may reorder the two.
func quicUsedDisagreeingAnswer(res map[ProbeID]ProbeResult) bool {
	public, ok := res[ProbeDNSPublic]
	if !dnsNamesComparable(res) || !ok || public.answerComparison != comparisonDisagree {
		return false
	}
	system, ok := res[ProbeDNS]
	if !ok || !functional(system.Status) || len(system.Addrs) == 0 {
		return false
	}
	for _, attempt := range res[ProbeQUIC].Attempts {
		// The generic QUIC probe resolves ConnectivityProbeHost itself, so
		// every address it tried is a system answer for the disputed name
		// whether or not the earlier DNS row recorded that address. Asking for
		// membership in the row instead made a name that rotated between the
		// two lookups read as an address of unknown origin, which it is not.
		if systemDerived(resolvedByTheProbe, system, attempt.IP) && !containsResolvedIP(public.Addrs, attempt.IP) {
			return true
		}
	}
	return false
}

// systemDerived reports whether an attempted address may be read as one the
// system resolver handed out. That is a question about the probe that tried it
// rather than about the address, which is what origin carries.
func systemDerived(origin addressOrigin, system ProbeResult, ip net.IP) bool {
	return origin == resolvedByTheProbe || containsResolvedIP(system.Addrs, ip)
}

// addressOrigin says how a failed row's attempted addresses are known to have
// come from the system resolver, which differs by probe and is not something
// an address carries with it.
type addressOrigin int

const (
	// resolvedByTheProbe: the probe looked the hostname up itself and dialed
	// what it got back, so system provenance is a property of the probe rather
	// than of any row. The generic QUIC probe is this: it resolves
	// ConnectivityProbeHost through the system resolver on every run, so an
	// attempt of its own is system-derived even when the separate DNS row's
	// lookup of the same name returned different addresses. Names rotate
	// between two lookups a moment apart, and an answer that rotated is still
	// the system resolver's answer.
	resolvedByTheProbe addressOrigin = iota
	// resolvedByTheSystemDNSRow: the probe dialed the addresses the system DNS
	// row resolved, which is what ProbeTargetTCP does with deps[ProbeDNS].
	// Membership in that row is inherent there, so asking for it costs nothing
	// and keeps an address of unknown origin from being read as an answer the
	// system resolver gave.
	resolvedByTheSystemDNSRow
)

// uncorroboratedEndpointFailure reports whether a failed probe's whole
// observation is "the addresses the system resolver supplied did not answer",
// with the independent resolver naming addresses in the same family that this
// run never tried. That is narrower than the unavailability the truth table
// would otherwise conclude, and the difference is what issue #109 is about: a
// check that resolves through the system resolver tests the answers it got,
// not the protocol or the endpoint in general.
//
// The conditions are all of: a second opinion that answered, a system resolver
// that answered, at least one attempt that was not abandoned, every such
// attempt against an address the independent resolver did not return, system
// provenance for every such attempt, and an independent answer in each family
// those attempts were made in. Any of them missing leaves the ordinary
// conclusion, because each is an observation the run either made or did not:
//
//   - One failed attempt against an address both resolvers returned is
//     evidence about the thing being reached, and no number of uncorroborated
//     attempts beside it takes that away.
//   - Without an independent answer in the family that failed there is no
//     untried alternative to point at, and a run with nothing to compare must
//     not manufacture a comparison.
//
// How system provenance is established differs by row, which is what origin
// says. A row that resolved the name itself has it from the probe: every
// address it tried is what the system resolver handed that probe for that
// hostname, whatever a separate lookup of the same name returned a moment
// earlier or later. A row that dialed the addresses another row resolved has
// it from that row, so membership in the system answers is the test, and an
// attempted address in neither resolver's answers is of unknown origin and
// concludes nothing either way.
//
// It deliberately never reads answerComparison and never touches the DNS rows.
// Ordinary CDN, anycast, and geo-DNS divergence is exactly this shape, and
// #108 established that nothing a run records separates it from a rewritten
// record; treating either as a resolver fault would report a healthy network
// as broken. So the only claim made here is about how far the downstream
// failure may be carried.
//
// Set membership is the test for the same reason the #105 linkage uses it: one
// address keeps one pseudonym across a sanitized artifact, so a row that tried
// an answer still reads as having tried it, while the prefix comparison behind
// the resolver verdict does not survive that at all.
//
// Sound only where the DNS rows and the failed row are about one hostname. The
// two callers are the generic QUIC row, where every row resolves
// ConnectivityProbeHost, and the endpoint row in targeted mode, where the DNS
// rows are the target's own. The QUIC row in targeted mode keeps its own fixed
// endpoint and is deliberately not passed here.
func uncorroboratedEndpointFailure(res map[ProbeID]ProbeResult, id ProbeID, origin addressOrigin) bool {
	public, ok := res[ProbeDNSPublic]
	if !dnsNamesComparable(res) || !ok || !functional(public.Status) || len(public.Addrs) == 0 {
		return false
	}
	system, ok := res[ProbeDNS]
	if !ok || !functional(system.Status) || len(system.Addrs) == 0 {
		return false
	}
	// Keyed by "this attempt was IPv4", which is the granularity the
	// independent answer has to match: an alternative in the other family is
	// not an alternative to the connection that failed.
	families := map[bool]bool{}
	for _, attempt := range res[id].Attempts {
		if isCanceledAttempt(attempt) {
			continue
		}
		if containsResolvedIP(public.Addrs, attempt.IP) {
			return false
		}
		if !systemDerived(origin, system, attempt.IP) {
			return false
		}
		families[attempt.IP.To4() != nil] = true
	}
	if len(families) == 0 {
		return false
	}
	for ipv4 := range families {
		if !slices.ContainsFunc(public.Addrs, func(ip net.IP) bool { return (ip.To4() != nil) == ipv4 }) {
			return false
		}
	}
	return true
}

// quicOnUncorroboratedAnswerSummary and targetOnUncorroboratedAnswerSummary are
// what a run may say once the rule above holds. Each states the failure it
// measured, names the addresses it used and where they came from, and stops.
// Neither says that a resolver is wrong, that the second opinion is the right
// one, that the protocol is filtered, or that the endpoint is down: the run has
// evidence for none of those, and the sentence must not borrow any of it.
const quicOnUncorroboratedAnswerSummary = "The QUIC handshake over UDP/443 failed against every address it tried, and those came only from the system resolver while public DNS returned others for the same name that this run never tried, so this run cannot say whether UDP/443 itself is affected (see the DNS rows)."

// targetOnUncorroboratedAnswerSummary is the same sentence for the endpoint
// under test, where the DNS rows are about the target's own name.
func targetOnUncorroboratedAnswerSummary(hp string) string {
	return "Nothing answered at " + hp + ", and every address tried came only from the system resolver while public DNS returned others for the same name that this run never tried, so the endpoint itself has not been shown to be at fault (see the DNS rows)."
}

// quicOnDisagreementSummary is what the run may say once the linkage above
// holds. It names the disagreement first because that is the thing to settle,
// and it stops at what was observed: the address this check used is not the one
// the second opinion gave, so this run has not tested UDP/443 against an
// endpoint both resolvers agree on. Whether UDP/443 also happens to be filtered
// is not something these observations separate, and the sentence does not
// pretend otherwise in either direction.
const quicOnDisagreementSummary = "System DNS and public DNS disagree, and the QUIC check failed against an address only the system resolver returned, so this run cannot call UDP/443 unavailable (see the DNS rows)."

// Collateral names the failed probes a finished diagnosis already explains as
// downstream evidence of the failure it blames, rather than as something to go
// and act on. An offline machine fails egress, QUIC, plain DNS and encrypted
// DNS at once, and only the first of those is a thing to fix: the other three
// are what one dead path looks like from three more probes.
//
// It is a presentation answer and nothing else. Raw statuses, the report and
// the JSON output all keep saying Fail, because a failed probe really did
// fail; this only says which of those failures the diagnosis has already
// accounted for elsewhere.
//
// nil while a run is unfinished, and nil in the ordinary case where every
// failed probe had a working rung under it: a failure with its prerequisite
// met is evidence about that probe alone.
func Collateral(t *Target, order []ProbeID, res map[ProbeID]ProbeResult) map[ProbeID]bool {
	return Interpret(t, order, res).Collateral(order, res)
}

// Collateral derives downstream failures from this diagnosis of the same inputs.
func (d Diagnosis) Collateral(order []ProbeID, res map[ProbeID]ProbeResult) map[ProbeID]bool {
	if d.Verdict == VerdictIncomplete {
		return nil
	}
	// The blamed row the interpretation already worked out, which is what the
	// banner reads too. It is never collateral to itself.
	blamed, verdict := d.Blamed, d.Verdict
	var out map[ProbeID]bool
	for _, id := range order {
		r, ok := res[id]
		if !ok || r.Status != StatusFail || id == blamed || causeSatisfied(id, res) {
			continue
		}
		// A DNS verdict is the summary sentence naming the resolver, so the
		// plaintext rows that sentence is about stay prominent even when the
		// path under them is down: dimming the row the prose blames would
		// contradict the prose. The encrypted row is deliberately not here,
		// because encryptedDNSBlocked has already said that a plaintext
		// failure makes the encrypted one a symptom.
		if verdict == VerdictDNS && (id == ProbeDNS || id == ProbeDNSPublic) {
			continue
		}
		if out == nil {
			out = make(map[ProbeID]bool, len(order))
		}
		out[id] = true
	}
	return out
}

// causeSatisfied reports whether the rung a probe sits on was demonstrably
// carrying traffic when that probe ran. A failure with its rung up is evidence
// about the probe itself; a failure without one is evidence about the rung
// below it, which another row is already reporting.
//
// The probe DAG deliberately keeps these rows as siblings so that one failure
// never stops another from collecting evidence. This is the causal reading of
// the same network, kept apart from the graph the scheduler walks and read
// only to decide how loudly a failed row speaks.
//
// A rung that was not part of the run counts as up. It measured nothing, so it
// is no evidence that anything above it was doomed, and calling a failure a
// consequence of a check nobody made would be a guess.
func causeSatisfied(id ProbeID, res map[ProbeID]ProbeResult) bool {
	ran := func(dep ProbeID) bool { _, ok := res[dep]; return ok }
	switch id {
	case ProbeInternet, ProbeProxy:
		return !ran(ProbeIface) || functional(res[ProbeIface].Status)
	case ProbeQUIC, ProbeDNSPublic, ProbeTargetTCP:
		return !ran(ProbeInternet) || directEgressOK(res)
	case ProbeDNS:
		// The system resolver is the one row here the environment proxy can
		// stand in for: a proxy-only network is carrying traffic, so a
		// resolver failing on one is its own problem rather than the outage
		// restated. The rows above go direct by construction, so a working
		// proxy says nothing about them.
		return !ran(ProbeInternet) || directEgressOK(res) || proxyCarries(res)
	case ProbeDNSEncrypted:
		// encryptedDNSBlocked is this package's existing answer to exactly
		// this question: it says yes only when the path carries traffic and
		// plaintext resolution works during the same run, and no when the
		// encrypted row is a symptom of one of those two instead.
		return !ran(ProbeInternet) || encryptedDNSBlocked(res)
	case ProbeTLS, ProbeHTTP, ProbeHTTPS, ProbeSSH, ProbeSMTP, ProbePMTU:
		return !ran(ProbeTargetTCP) || functional(res[ProbeTargetTCP].Status)
	}
	return true
}

// Finalize applies the cross-probe passes that only make sense once every probe
// has a result: results that read each other, rather than the network. Both
// runners call it (RunAll on its way out, the ui scheduler when the last
// result lands), so a new pass added here reaches --json and the TUI at once,
// in the same order. Idempotent, but there's no reason to call it twice.
func Finalize(res map[ProbeID]ProbeResult) {
	reconcileDNS(res)
	reconcilePreferredPath(res)
	downgradeEgress(res)
	// After the downgrade, so "direct egress worked" means what the finished
	// report says it means rather than what it said mid-pass.
	reconcileEncryptedDNS(res)
	reconcileClockSkew(res)
	reconcileCounterfactuals(res)
}

// clockSkewThreshold is how far this machine's clock has to be off the
// network's before netdoc will name it rather than list it as a maybe. HTTP
// Date has one-second granularity and the reading carries a round trip of
// latency and scheduler jitter, so the floor sits far above all three; it is
// also roughly where a wrong clock stops being cosmetic and starts rejecting
// certificates that everyone else accepts.
const clockSkewThreshold = 5 * time.Minute

// clockSkew returns the signed local-minus-remote offset the egress probe
// measured, and whether it is large enough to act on. The reading only exists
// when a fixed connectivity endpoint answered exactly what it documents, so an
// interception those checks can see never supplies it. That is a
// heuristic over plain HTTP, not authentication, which is why this is usable
// evidence rather than proof: the causal claim is only made when a
// certificate-date rejection independently points the same way. An offset
// exactly at the threshold counts.
func clockSkew(res map[ProbeID]ProbeResult) (time.Duration, bool) {
	d := res[ProbeInternet].clockOffset
	return d, d.Abs() >= clockSkewThreshold
}

// skewExplainsTLS reports whether the offset points the same way as the
// certificate error. A slow clock is what makes a valid certificate look not
// yet valid, and a fast one is what makes it look expired. The other two
// pairings are a genuinely bad certificate standing next to an unrelated bad
// clock, and saying otherwise would send the user to fix the wrong thing.
func skewExplainsTLS(cause string, d time.Duration) bool {
	switch cause {
	case TLSCauseCertificateNotYet:
		return d < 0
	case TLSCauseCertificateExpired:
		return d > 0
	}
	return false
}

// skewDisprovesTLS reports whether the offset rules the clock out. A
// certificate-date rejection can only be explained by an offset pointing the
// same way, so a material offset pointing the other way is evidence against
// the clock rather than an absence of evidence for it, and the hint should
// stop offering it.
func skewDisprovesTLS(cause string, d time.Duration) bool {
	switch cause {
	case TLSCauseCertificateNotYet, TLSCauseCertificateExpired:
		return !skewExplainsTLS(cause, d)
	}
	return false
}

// reconcileClockSkew replaces the TLS row's guess about the clock with the
// reading the egress probe already took, which settles the guess either way:
// an offset pointing at the certificate-date rejection becomes the answer, one
// pointing away from it takes the clock off the list, and the unclassified
// handshake failure gets the measurement alongside its maybes. Anything else
// has a specific cause of its own, and a bad clock beside it is a coincidence.
func reconcileClockSkew(res map[ProbeID]ProbeResult) {
	d, ok := clockSkew(res)
	if !ok {
		return
	}
	row, failed := tlsFailureRow(res)
	if !failed {
		return
	}
	r := res[row]
	switch {
	case skewExplainsTLS(r.Cause, d):
		r.Fix = clockSkewPhrase(d) + ", so " + clockSkewEffect(d) + ": set the clock (enable network time) and retry"
	case skewDisprovesTLS(r.Cause, d):
		// The certificate remedy stands; only the clock maybe goes, since the
		// offset runs the wrong way to have produced this rejection.
		r.Fix = strings.TrimSuffix(r.Fix, clockHedgeSuffix)
	case r.Cause == TLSCauseHandshake:
		r.Fix = "TLS broken: bad/expired cert or MITM proxy, and separately " + clockSkewPhrase(d) + ", which can break certificate validation on its own"
	default:
		return
	}
	res[row] = r
}

// clockSkewPhrase states the measurement. Direction is the half that decides
// what the user changes, so it is never dropped.
func clockSkewPhrase(d time.Duration) string {
	direction := " fast"
	if d < 0 {
		direction = " slow"
	}
	return "this machine's clock is about " + humanSkew(d) + direction
}

// clockSkewEffect names what that offset does to certificate validation.
func clockSkewEffect(d time.Duration) string {
	if d < 0 {
		return "certificates that are already valid look not yet valid"
	}
	return "certificates that are still valid look expired"
}

// humanSkew renders the magnitude of an offset at one sensible unit. Nothing
// below clockSkewThreshold reaches here, and the cutoffs are placed so the
// rounded count is never 1, which keeps the plural honest without a special
// case for it.
func humanSkew(d time.Duration) string {
	d = d.Abs()
	switch {
	case d >= 48*time.Hour:
		return strconv.Itoa(int(d.Round(24*time.Hour)/(24*time.Hour))) + " days"
	case d >= 90*time.Minute:
		return strconv.Itoa(int(d.Round(time.Hour)/time.Hour)) + " hours"
	default:
		return strconv.Itoa(int(d.Round(time.Minute)/time.Minute)) + " minutes"
	}
}

// reconcileEncryptedDNS adds the one thing the encrypted row cannot know on its
// own: whether plaintext resolution worked during the same run. That
// comparison is the difference between "encrypted DNS specifically is not
// getting through" and "DNS is broken", and it is as far as the evidence goes:
// the row states what both probes observed and never what the network intended.
func reconcileEncryptedDNS(res map[ProbeID]ProbeResult) {
	if !encryptedDNSBlocked(res) {
		return
	}
	encrypted := res[ProbeDNSEncrypted]
	encrypted.Detail += "; plain DNS resolved during this run"
	encrypted.Fix = "encrypted DNS could not complete a verified exchange during this run, though plain DNS resolved; the resolver may be unavailable, a filter or middlebox may block or intercept DoH/DoT, or the path may have been slow or briefly interrupted; run the check again to see whether it persists"
	res[ProbeDNSEncrypted] = encrypted
}

// dnsNamesComparable permits name-level reasoning only for matching absolute
// input scope; the probe graph supplies the original host to both lookups.
// It does not establish wire-question or resolver provenance.
func dnsNamesComparable(res map[ProbeID]ProbeResult) bool {
	_, system := res[ProbeDNS]
	public, ok := res[ProbeDNSPublic]
	return system && ok && public.DNSNameScope == snapshot.DNSNameAbsolute
}

// reconcileDNS compares the independently collected system and public answers.
// Public DNS can add context or a warning, but never fails a run on its own.
func reconcileDNS(res map[ProbeID]ProbeResult) {
	system, systemOK := res[ProbeDNS]
	public, publicOK := res[ProbeDNSPublic]
	if !dnsNamesComparable(res) || !systemOK || !publicOK || public.Status != StatusPass {
		return
	}
	// The comparison is made once, here, and recorded on the row so nothing
	// downstream has to make it again from addresses a support artifact will
	// have pseudonymized. Both outcomes are recorded: agreement is a
	// conclusion this run reached from what the resolvers actually returned,
	// and re-deriving it later from redacted addresses is exactly what this
	// exists to avoid. Nothing to compare stays unrecorded rather than
	// becoming a disagreement.
	if system.Status == StatusPass && len(system.Addrs) > 0 && len(public.Addrs) > 0 {
		public.answerComparison = comparisonAgree
		if !answersAgree(system.Addrs, public.Addrs) {
			public.answerComparison = comparisonDisagree
		}
	}
	switch {
	case system.DNSNotFound && public.DNSNotFound:
		system.Detail += "; public DNS agrees there are no A/AAAA records"
		if !system.testName {
			system.Fix = "check the hostname or publish the missing DNS record"
		}
	case system.Status == StatusPass && public.DNSNotFound:
		public.Status = StatusWarn
		public.Detail = "system DNS resolves the name, but " + public.resolver + " reports no records; split DNS or filtering may be intentional"
	case system.DNSNotFound && len(public.Addrs) > 0:
		public.Status = StatusWarn
		public.Detail += " (system DNS reports no records, so split DNS or filtering may be intentional)"
		system.Detail += ", but public DNS resolves it"
		system.Fix = "check the configured resolver, VPN, or DNS filter"
	case public.answerComparison == comparisonDisagree:
		public.Status = StatusWarn
		public.Detail = "answers point elsewhere; system: " + joinIPs(system.Addrs) + " (" + comparisonPrefixes(system.Addrs) + "); public " + public.resolver + ": " + joinIPs(public.Addrs) + " (" + comparisonPrefixes(public.Addrs) + ") (split DNS may be intentional)"
	case system.Status == StatusFail && len(public.Addrs) > 0:
		system.Detail += ", but public DNS resolves it"
		system.Fix = "check the configured resolver, VPN, or DNS filter"
	}
	res[ProbeDNS], res[ProbeDNSPublic] = system, public
}

// answersAgree reports whether two answer sets point at the same place.
// Round-robin and GeoDNS make byte-identical sets the exception rather than
// the rule (anycast hosts answer differently per resolver by design), so
// agreement means one shared routing prefix, not set equality. Disjoint
// prefixes are the case worth a warning: a different operator, or one side
// private and the other public.
func answersAgree(a, b []net.IP) bool {
	seen := make(map[netip.Prefix]struct{}, len(a))
	for _, ip := range a {
		if p, ok := routePrefix(ip); ok {
			seen[p] = struct{}{}
		}
	}
	for _, ip := range b {
		p, ok := routePrefix(ip)
		if !ok {
			continue
		}
		if _, dup := seen[p]; dup {
			return true
		}
	}
	return false
}

// routePrefix reduces an address to the block its operator was allocated:
// /16 for v4, /32 for v6: the RIR allocation size, deliberately coarser than
// the announced route. One anycast host answers from many /24s within a single
// allocation (142.250.9.94 and 142.250.189.99 are both Google), and treating
// those as different networks is exactly the false positive worth avoiding.
// Erring coarse costs us a warning when two operators share a block; erring
// fine costs a wrong headline verdict on every healthy run.
// Prefix length stands in for an ASN lookup: only an RIR/BGP source gets this
// exactly right, and it would cost either a network call or a bundled dataset
// in a probe that must stay time-bounded and offline.
func routePrefix(ip net.IP) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	bits := 32
	if addr.Is4() {
		bits = 16
	}
	p, err := addr.Prefix(bits)
	return p, err == nil
}

// comparisonPrefixes reports the distinct prefixes an answer set masks down
// to under routePrefix, sorted: e.g. "142.250.0.0/16, 2607:f8b0::/32". These
// are the values answersAgree compares, nothing more: they name no RIR
// allocation, ASN, or operator, and say nothing about public routability. The
// function exists only to show the reader what the comparison saw, never to
// decide it. The verdict still rests on answersAgree, and because the text is
// derived from the same deterministic masking, a support artifact replays with
// identical text.
func comparisonPrefixes(ips []net.IP) string {
	seen := map[netip.Prefix]struct{}{}
	for _, ip := range ips {
		if p, ok := routePrefix(ip); ok {
			seen[p] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return "no comparison prefix"
	}
	prefixes := make([]string, 0, len(seen))
	for p := range seen {
		prefixes = append(prefixes, p.String())
	}
	slices.Sort(prefixes)
	return strings.Join(prefixes, ", ")
}

// downgradeEgress rewrites a direct-egress failure to Warn once another path
// has carried traffic off this network: the endpoint check reached a public
// address directly, or the environment proxy tunnels traffic. Call it once,
// after every probe has a result; degraded-but-functional must not read as an
// outage.
//
// The Warn is what removes the failure from ok, failed_stage and the exit
// code, so the evidence for it has to be egress and not merely activity. A
// device on the local network answering is not, which is what
// publicTargetReachedDirectly is for. Neither is the resolver answering: a
// lookup satisfied on-link, from a cache or a local zone, leaves this machine
// exactly as cut off as it was, and the generic truth table already reads that
// state as VerdictNetwork rather than a degradation, so a Warn there would
// have contradicted the verdict the same run publishes.
func downgradeEgress(res map[ProbeID]ProbeResult) {
	r, ok := res[ProbeInternet]
	// An intercepted path is exempt: behind a portal DNS and the target
	// connect both "work" because the portal answers them, so the usual
	// evidence that the network is usable is exactly the thing being faked.
	if !ok || r.Status != StatusFail || r.Portal != nil {
		return
	}
	// The measured route comparison is egress evidence in its own right, and
	// the only one here that does not turn on where the destination was:
	// reconcilePreferredPath sets that cause only when the target's own socket
	// left by a default path the reference dials ranked below the one they
	// used, so this machine has a second working way off its network whatever
	// address answered on it. The legacy selected/preferred causes are not
	// that: they record routing metadata after a failure and establish no
	// working alternate.
	otherOK := r.Cause == RouteCausePreferredPathAlternateReachable || publicTargetReachedDirectly(res)
	proxyOK := proxyCarries(res)
	if !otherOK && !proxyOK {
		return
	}
	r.Status = StatusWarn
	r.downgraded = true
	// Another path carries traffic, so whatever the routing table said about
	// the dead direct path is no longer a repair to hand the user: a proxy-only
	// network with no default route is working as designed. The cause stays in
	// the JSON as evidence; only the advice reverts.
	r.Fix = egressFix
	if r.Cause == RouteCausePreferredPathAlternateReachable {
		// The measured comparison already names the working path.
		r.Fix = routeFix(r.Cause)
	} else if otherOK {
		r.Detail += ", but another path works"
	} else {
		r.Detail += ", but the environment proxy works"
	}
	res[ProbeInternet] = r
}

// dnsComparisonHasNoPublicAddress is a typed comparison outcome, not an
// inference from a failed lookup or from prose in a recorded result.
func dnsComparisonHasNoPublicAddress(res map[ProbeID]ProbeResult) bool {
	local, pub := res[ProbeDNS], res[ProbeDNSPublic]
	_, localReused := local.ReusedFrom()
	_, publicReused := pub.ReusedFrom()
	// answerComparison only records comparisons between two address sets.
	// Timings are not part of this fact: snapshot replay retains the typed
	// observations, but may not reconstruct a ProbeResult duration.
	return dnsNamesComparable(res) && !localReused && !publicReused &&
		local.Status == StatusPass && len(local.Addrs) > 0 &&
		pub.Status == StatusWarn && pub.DNSNotFound && len(pub.Addrs) == 0
}

// Summary is reused in reports and recorded snapshots. Advice belongs in Remediate.
const captivePortalObservationSummary = "A reference check received a sign-in-style response."

const offlineSummary = "Offline: neither the system resolver nor direct TCP to the egress check's reference endpoints is working."
