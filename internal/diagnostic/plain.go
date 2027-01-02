package diagnostic

import (
	"slices"
	"strconv"
	"strings"
)

// Explanation is the diagnosis retold for a reader with no networking
// vocabulary: what is wrong, what that means, and the one low-risk thing worth
// trying first. It is a view of Interpret's answer, never a second opinion, so
// the plain sentence and the technical one below it are always about the same
// finding.
//
// It is presentation text for the interactive answer block. Nothing
// machine-readable carries it, and nothing should branch on it: scripts keep
// reading the verdict and the finding IDs.
type Explanation struct {
	// Headline says whether something is wrong and which part, in words a
	// reader without networking vocabulary already has.
	Headline string
	// Meaning is what the headline means for the reader, one or two
	// sentences. It says so when the run could not establish a cause.
	Meaning string
	// TryFirst is the lowest-risk first step the evidence supports. Where the
	// connection works it says that nothing has to change, because the
	// technical remedy below it would otherwise be the only instruction. It is
	// empty where Meaning already says so, or where no step is warranted.
	TryFirst string
	// Unexplained counts failed checks this conclusion does not account for,
	// so a reader is not told about one problem when the run saw several.
	Unexplained int
}

// plainText is one row of the table below. {host} and {port} are replaced with
// the target's.
//
// A row is read at a glance, so each part is one short line: what happened, what
// it means or what the run cannot tell, and one step. The words for the places on
// the way are the ones the path picture uses.
type plainText struct{ headline, meaning, try string }

// Shared rows, for identities that differ only in the technical detail a
// beginner cannot act on.
var (
	plainOffline = plainText{
		"Can't reach the internet",
		"Nothing tried outside this network answered.",
		plainTryOffline,
	}
	plainTLS = plainText{
		"Secure connection failed",
		"{host} was reached, but setting up encryption did not finish.",
		"Try {host} on another network, such as a phone hotspot.",
	}
	plainCertDistrust = "Don't click past security warnings. Try another network."
	plainNoReply      = plainText{
		"Connected, but no reply",
		"The connection to {host} worked, but the service did not answer.",
		"Try again in a few minutes. Ask if it is down for others too.",
	}
	plainSelected = plainText{
		"A check you selected failed",
		"The checks that ran don't show why.",
		"Keep your DNS and network limits. Add only checks that are allowed.",
	}
)

const (
	plainTryOffline = "Are other devices offline too? If so, restart the router or modem."
	plainTryDNSName = "Check the spelling, then try another site. Keep required VPN and DNS settings."
	plainTryWorks   = "If {host} works for you, change nothing."
	plainTryFine    = "If websites and apps work for you, change nothing."
	plainTryDNS     = "Try another site. Keep required VPN and DNS settings."
)

// plainTexts is the whole table, one entry per diagnosis identity.
// TestEveryDiagnosisIDHasAnExplanation keeps it total.
var plainTexts = map[DiagnosisID]plainText{
	DiagnosisNoUsableInterface: {
		"Network connection not ready",
		"The checked connection was not reported up and running.",
		"Check it in this computer's network settings.",
	},
	DiagnosisInterfaceStateUnknown: {
		"Network connection state unknown",
		"This test can't tell whether the connection was up.",
		"Read the Interface check's details before you change anything.",
	},
	DiagnosisInterfaceSourceUnassigned: {
		"Selected address not found",
		"No checked connection uses that address. That does not mean one is down.",
		"Check this computer's addresses and the --iface value.",
	},
	DiagnosisCaptivePortal: {
		"This network may need sign-in",
		"This test can't tell who sent the reply or whether websites work.",
		"If you trust this network, look for its sign-in prompt. If unsure, ask who runs it.",
	},
	DiagnosisOffline:                 plainOffline,
	DiagnosisReachabilityUnlocalized: plainOffline,
	DiagnosisLocalEgressFailure: {
		"Can't reach the internet",
		"This computer's network settings show a problem with its way out.",
		"Reconnect the Wi-Fi or cable. If a VPN is on, reconnect it too.",
	},
	DiagnosisDirectEgressBlocked: {
		"Direct internet connections failed",
		"Test connections to the internet did not get through.",
		"At work or school, ask IT whether internet access needs a proxy.",
	},
	DiagnosisDirectEgressDegraded: {
		"Internet works, with a warning",
		"One internet test reported a problem. It matters only if you notice one too.",
		"",
	},
	DiagnosisReferenceEgressUnreachable: {
		"Internet works, but the test sites did not answer",
		"What you asked to test was reachable. A filter here may block the test sites.",
		"",
	},
	DiagnosisProxyOnlyNetwork: {
		"The proxy worked during this run",
		"Direct connections failed during this run. Apps that use the proxy may work.",
		"Set failing apps to use the same proxy, then run the check again.",
	},
	DiagnosisProbablePathMTU: {
		"Large transfers to {host} get stuck",
		"Small messages get through. A VPN or router setting often causes this.",
		"If a VPN is on, disconnect it briefly and test again.",
	},

	DiagnosisSystemDNSFailure: {
		"Name lookup failed",
		"Another lookup worked. This test can't tell why.",
		"Check the name and the network. Keep required VPN and DNS settings.",
	},
	DiagnosisDNSFailure:             {"Name lookup failed", "No address was found.", plainTryDNSName},
	DiagnosisSelectedDNSCheckFailed: plainSelected,
	DiagnosisDNSNameNotFound: {
		"That name does not exist",
		"Two separate lookups say there is no such name.",
		"Check the spelling.",
	},
	DiagnosisDNSDisagreement: {
		"Name lookups disagree",
		"Two lookups gave different addresses. Work networks and VPNs can do that.",
		"If you are not on a VPN or work network, try a phone hotspot.",
	},
	DiagnosisEncryptedDNSUnavailable: {
		"Private name lookups failed during this check",
		"The regular lookup worked during this check. The network may block private ones, or the connection was slow or briefly interrupted. This test can't tell how your apps look up names.",
		"Run the check again. If it keeps failing, ask who runs this network whether private lookups are allowed.",
	},
	DiagnosisQUICUnavailable: {
		"A faster connection method failed",
		"Apps fall back to normal connections, which work but may be a little slower.",
		plainTryFine,
	},
	DiagnosisProxyFailure: {
		"The proxy is not working",
		"Direct connections work, but apps that use the proxy may not connect.",
		"Ask whoever set up this computer, or IT at work or school.",
	},

	DiagnosisTCPConnectionRefused: {
		"Connection refused",
		"This test can't tell which device refused the connection.",
		"Check the address and port number ({port}).",
	},
	DiagnosisTargetUnreachable: {
		"{host} did not answer",
		"{host} or the way to it may be down.",
		"Try again in a few minutes. Ask if it is down for others too.",
	},
	DiagnosisLocalDeviceUnreachable: {
		"{host} did not answer",
		"The device may be off or moved, or it may be blocking this connection.",
		"Check that it is on and that nothing blocks the port ({port}).",
	},
	DiagnosisReachabilityUntested: {
		"{host} did not answer",
		"This run can't tell where the connection failed.",
		"Check the network or VPN it needs before you test again.",
	},
	DiagnosisIPv4TargetUnreachable: {
		"{host} answers only one way",
		"IPv6 worked and IPv4 did not. Most apps switch on their own.",
		plainTryWorks,
	},
	DiagnosisIPv6TargetUnreachable: {
		"{host} answers only one way",
		"IPv4 worked and IPv6 did not. Most apps switch on their own.",
		plainTryWorks,
	},
	DiagnosisPartialReachability: {
		"{host} only partly answered",
		"Some addresses did not answer. Connections may be slow or fail at times.",
		"If it keeps failing, tell whoever runs {host}.",
	},
	DiagnosisFamilyReachabilityUnlocalized: {
		"{host} did not answer",
		"This network may have a problem with one kind of address.",
		"Try {host} on another network, such as a phone's mobile data.",
	},
	DiagnosisUncorroboratedEndpointFailure: {
		"The addresses found for {host} did not answer",
		"A public lookup found other addresses, not tried here.",
		"Try {host} on another network, such as a phone hotspot.",
	},

	DiagnosisTLSCertificateExpired: {
		"Security certificate looks expired",
		"By this computer's clock, the site's proof of identity is out of date.",
		"Don't click past security warnings. Check this computer's clock.",
	},
	DiagnosisTLSCertificateNotYetValid: {
		"Security certificate not valid yet",
		"It starts in the future. The site or this computer's clock may be wrong.",
		"Check this computer's date and time.",
	},
	DiagnosisTLSHostnameMismatch: {
		"Security certificate is for another name",
		"This computer can't confirm that it reached the real {host}.",
		plainCertDistrust,
	},
	DiagnosisTLSUntrustedIssuer: {
		"Security certificate not trusted",
		"Its issuer is not trusted. The connection may be inspected or intercepted.",
		plainCertDistrust,
	},
	DiagnosisTLSClockSkew: {
		"This computer's clock is wrong",
		"Secure connections check the date, so the one to {host} fails.",
		"Set the date and time to update automatically, then test again.",
	},
	DiagnosisTLSTimeout:          plainTLS,
	DiagnosisTLSConnectionClosed: plainTLS,
	DiagnosisTLSTCPUnreachable:   plainTLS,
	DiagnosisTLSHandshakeFailure: plainTLS,

	DiagnosisHTTPSNoResponse: {
		"No reply to the secure web check",
		"This run can't tell where the attempt stopped.",
		"Check the exact address, then read the HTTPS check's details.",
	},
	DiagnosisHTTPNoResponse: plainNoReply,
	DiagnosisHTTPConnectionClosed: {
		"{host} hung up without replying",
		"The connection worked, but ended before a web response came.",
		"Check the address and port number ({port}).",
	},
	DiagnosisInvalidHTTPResponse: {
		"{host} sent an unreadable reply",
		"The connection worked, but the reply could not be read as a web response.",
		"Check the address and port number ({port}).",
	},
	DiagnosisServiceBannerFailure:       plainNoReply,
	DiagnosisServiceBannerMissing:       plainNoReply,
	DiagnosisSelectedServiceCheckFailed: plainSelected,
	DiagnosisSelectedNetworkCheckFailed: plainSelected,
}

// Explain retells the run's diagnosis in plain language. It reads Interpret's
// answer and adds only what that answer already establishes: whether the
// internet was reachable beside a name lookup failure, how certain the finding
// is, and how many failures it leaves unexplained.
func Explain(t *Target, order []ProbeID, res map[ProbeID]ProbeResult) Explanation {
	if len(order) == 0 {
		return Explanation{Headline: "No checks were run"}
	}
	return Interpret(t, order, res).Explain(t, order, res)
}

// noWayOut reports whether nothing led off this network: the kernel said of every
// address the internet check tried that it had no route. A missing default alone
// does not show that, since a VPN can cover the same addresses with two halves,
// and neither does an address whose route is not known.
func noWayOut(r ProbeResult) bool {
	return r.Cause == RouteCauseNoDefaultRoute && len(r.Attempts) > 0 &&
		!slices.ContainsFunc(r.Attempts, func(a Attempt) bool {
			d, known := routeFor(r.Routes, a.IP)
			return !known || !d.Unreachable
		})
}

// saysNothingAnswered reports whether the sentence for a finding says that
// nothing outside this network answered. The finding itself rests on the test
// connections alone.
func saysNothingAnswered(id DiagnosisID) bool {
	return id == DiagnosisOffline || id == DiagnosisLocalEgressFailure || id == DiagnosisReachabilityUnlocalized
}

// egressNotTested names a silent target beside an internet check without a
// result. Scripts already tell a check that was left out from one that could not
// run, so each keeps its name. The words for both are those of the first.
func egressNotTested(res map[ProbeID]ProbeResult) DiagnosisID {
	if _, ran := res[ProbeInternet]; ran {
		return DiagnosisReachabilityUnlocalized
	}
	return DiagnosisReachabilityUntested
}

// wordsFor is the finding whose sentences describe f.
func wordsFor(f DiagnosisFinding) DiagnosisID {
	if f.ID == DiagnosisReachabilityUnlocalized && f.Focus == ProbeTargetTCP {
		return DiagnosisReachabilityUntested
	}
	return f.ID
}

// otherInternetTestAnswered reports whether a test that runs beside the test
// connections got an answer.
func otherInternetTestAnswered(res map[ProbeID]ProbeResult) bool {
	return slices.ContainsFunc([]ProbeID{ProbeDNSPublic, ProbeDNSEncrypted, ProbeQUIC, ProbeProxy}, func(id ProbeID) bool {
		r, ran := res[id]
		return ran && functional(r.Status)
	})
}

// slowRows counts the connections whose only complaint is delay, reports the
// longest wait among them, and says whether nothing else is wrong.
func slowRows(order []ProbeID, res map[ProbeID]ProbeResult) (n int, ms int64, only bool) {
	only = true
	for _, id := range order {
		switch r := res[id]; {
		case r.slowDial > 0:
			n++
			ms = max(ms, r.slowDial.Milliseconds())
		case r.Status == StatusWarn || r.Status == StatusFail:
			only = false
		}
	}
	return n, ms, only
}

// plainSlow words n slow connections. Elapsed time alone does not show why, so
// lost packets are one possibility among others. Nothing here counts them.
func plainSlow(n int, ms int64) (connections, meaning string) {
	connections, meaning = "one test connection was slow", "It"
	if n > 1 {
		connections, meaning = "several test connections were slow", "The slowest"
	}
	return connections, meaning + " took " + strconv.FormatInt(ms, 10) + " milliseconds to open. Distance, a busy network or server, or lost packets are possible reasons. This check cannot tell which."
}

// Explain retells this diagnosis without interpreting the same inputs again.
func (d Diagnosis) Explain(t *Target, order []ProbeID, res map[ProbeID]ProbeResult) Explanation {
	if len(order) == 0 {
		return Explanation{Headline: "No checks were run"}
	}
	if len(d.Findings) == 0 {
		switch d.Verdict {
		case VerdictIncomplete:
			return Explanation{Headline: "The checks have not finished"}
		case VerdictDegraded:
			// Only when delay is all there is, so no other warning is hidden.
			if n, ms, only := slowRows(order, res); n > 0 && only {
				connections, meaning := plainSlow(n, ms)
				return Explanation{
					Headline: "Working, but " + connections + " to open",
					Meaning:  meaning,
					TryFirst: "Try again. If the delay repeats, check whether another site is slow too.",
				}
			}
			return Explanation{
				Headline: "Working, with some warnings",
				Meaning:  "Nothing failed. The warnings matter only if you notice a problem.",
			}
		case VerdictNetwork:
			return Explanation{
				Headline: "Result unclear",
				Meaning:  "The connection check failed, but some of the target's addresses were not tested.",
			}
		}
		// No failure, warning or unfinished check remains.
		return Explanation{
			Headline: "No obvious problem found",
			Meaning:  "That does not guarantee that every app or website works.",
		}
	}
	f := d.Findings[0]
	text := plainTexts[wordsFor(f)]
	// Without a way out of this network the router is not the first suspect.
	noRoute := noWayOut(res[ProbeInternet])
	if noRoute && f.ID == DiagnosisOffline {
		text = plainTexts[DiagnosisLocalEgressFailure]
	}
	e := Explanation{Headline: text.headline, Meaning: text.meaning, TryFirst: text.try}
	if f.Focus == ProbeInternet {
		switch {
		case res[ProbeInternet].Status == StatusNA:
			e = Explanation{
				Headline: "The internet could not be tested",
				Meaning:  "The selected interface has no address to test from.",
				TryFirst: plainTexts[DiagnosisInterfaceSourceUnassigned].try,
			}
		case saysNothingAnswered(f.ID) && otherInternetTestAnswered(res):
			e.Headline = "Internet connections failed"
			e.Meaning = "Test connections failed, but another internet test got an answer. Part of the traffic may be blocked."
		}
	}
	if f.ID == DiagnosisDNSDisagreement && dnsComparisonHasNoPublicAddress(res) {
		e = Explanation{
			Headline: "The separate name lookup found no address",
			Meaning:  "This computer's own lookup did. That can be intentional on work networks or VPNs.",
			TryFirst: "Keep required VPN and DNS settings. For a work site, ask IT which lookup to expect.",
		}
	}
	// Every link was listed and none was up. The same finding about a selected
	// interface says nothing about the others.
	if f.ID == DiagnosisNoUsableInterface && res[ProbeIface].Cause == ifaceNoUsableLink {
		e = Explanation{
			Headline: "Not connected to a network",
			Meaning:  "No Wi-Fi, cable or other connection is active.",
			TryFirst: "Turn on Wi-Fi and join your network, or check the cable.",
		}
	}
	// Uncorroborated findings about the QUIC row are about a sibling path,
	// not the target, and the connection itself works.
	if f.ID == DiagnosisUncorroboratedEndpointFailure && f.Focus == ProbeQUIC {
		e = Explanation{
			Headline: "A faster connection method may be blocked",
			Meaning:  "Normal connections work. Not every address was tried.",
			TryFirst: plainTryFine,
		}
	}
	// The same finding on the QUIC row is about a sibling path, not the target,
	// and the connection itself works.
	if f.ID == DiagnosisFamilyReachabilityUnlocalized && f.Focus == ProbeQUIC {
		e = Explanation{
			Headline: "A faster connection method could not be tested fairly",
			Meaning:  "Normal connections work. This network may have a problem with one kind of address.",
			TryFirst: plainTryFine,
		}
	}
	// These findings share an ID with plain HTTP, but HTTPS can fail on
	// its own connection, independently of the separate TLS check.
	if f.Focus == ProbeHTTPS {
		switch f.ID {
		case DiagnosisHTTPConnectionClosed:
			e.Headline = "The secure web connection to {host} ended"
			e.Meaning = "The connection closed or was reset before a web response came."
		case DiagnosisInvalidHTTPResponse:
			e.Headline = "Unreadable reply to the secure web check"
			e.Meaning = "Something answered, but the reply could not be read as a web response. The sender is unknown."
		}
	}
	// Plain HTTP failing beside working HTTPS is the old address alone.
	// That check always asks port 80, whatever port the reader named.
	if https, ran := res[ProbeHTTPS]; f.Focus == ProbeHTTP && ran && https.Status == StatusPass {
		switch f.ID {
		case DiagnosisHTTPNoResponse, DiagnosisHTTPConnectionClosed, DiagnosisInvalidHTTPResponse:
			e = Explanation{
				Headline: "{host} works, but not its http:// address",
				Meaning:  "Secure connections work. Only the older, unencrypted address gave no web response.",
				TryFirst: "Use the https:// address.",
			}
		}
	}
	// Without a target the name is Network Doctor's own test name, which the
	// reader neither typed nor can respell.
	if f.ID == DiagnosisDNSNameNotFound && t == nil {
		e = Explanation{
			Headline: "Name lookups miss a name that should exist",
			Meaning:  "Two separate lookups could not find it. This network may filter lookups.",
		}
	}
	if f.ID == DiagnosisSystemDNSFailure && t == nil {
		e.TryFirst = "Try opening a site that normally works on this network. Keep required VPN and DNS settings."
	}
	if f.ID == DiagnosisDNSDisagreement && t == nil && !dnsComparisonHasNoPublicAddress(res) {
		e.TryFirst = "If you are not on a VPN or a work network, run this check again on a different network, such as a phone hotspot."
	}
	// The name lookup identities say nothing about the path under them, and
	// what to try first depends on it: a resolver on a working connection is
	// its own problem, one on a dead connection is probably a symptom.
	if f.ID == DiagnosisDNSFailure || f.ID == DiagnosisSystemDNSFailure || f.ID == DiagnosisDNSNameNotFound {
		switch r, ok := res[ProbeInternet]; {
		case directEgressOK(res):
			if f.ID == DiagnosisSystemDNSFailure {
				e.Meaning += " Internet tests got through."
			} else if f.ID != DiagnosisDNSNameNotFound {
				e.Meaning += " The internet works."
			}
		case ok && r.Status == StatusFail:
			e.Meaning += " The connection may be down."
			if f.ID != DiagnosisSystemDNSFailure {
				e.TryFirst = plainTryOffline
				if noRoute {
					e.TryFirst = plainTexts[DiagnosisLocalEgressFailure].try
				}
			}
		case ok && r.downgraded:
			// A proxy-only network: the direct path is closed by design and
			// the proxy carries traffic, so the router is not the suspect.
			e.Meaning += " Direct connections failed, but the proxy worked."
			e.TryFirst = "At work or school, ask IT. Otherwise, run the check again."
		}
	}
	// A lookup that got no usable answer says nothing about the spelling.
	cause := res[ProbeDNS].Cause
	unanswered := cause == DNSCauseTimeout || cause == DNSCauseTemporaryFailure
	if f.ID == DiagnosisDNSFailure && e.TryFirst == plainTryDNSName && unanswered {
		e.TryFirst = "Try again in a minute. If it still fails, check your VPN and DNS settings."
		if cause == DNSCauseTimeout {
			e.Meaning = strings.Replace(e.Meaning, "No address was found.", "The name server did not answer.", 1)
		}
	}
	// Delay alone is named as slowness, and no more than the timed connections
	// show. A mixed warning on the egress row keeps the general sentence.
	if res[ProbeInternet].slowDial > 0 && f.ID == DiagnosisDirectEgressDegraded {
		n, ms, _ := slowRows(order, res)
		connections, meaning := plainSlow(n, ms)
		e.Headline = "Internet works, but " + connections
		e.Meaning = meaning
		e.TryFirst = "Wait for any large download to finish, then test again."
	}
	// Much of the web is still IPv4 only, so losing it matters before anyone
	// notices. The reverse, IPv6 alone failing, keeps the general words.
	if f.ID == DiagnosisDirectEgressDegraded && res[ProbeInternet].Cause == FamilyCauseIPv4Unreachable {
		e.Headline = "IPv6 tests worked, but IPv4 tests failed"
		e.Meaning = "Sites and apps that only use IPv4 may not load."
		e.TryFirst = "Try again. If it keeps happening, tell IT or your provider that IPv4 checks failed."
	}
	switch f.Confidence {
	case ConfidenceLow:
		e.Meaning += " The cause is unclear."
	case ConfidenceInsufficientEvidence:
		e.Meaning += " The cause is unknown."
	}
	// Without a target the only name looked up is Network Doctor's own test
	// name, so there is nothing for the reader to respell either.
	host, port := "the test name", " ({port})"
	if t != nil {
		host = t.Host
		e.TryFirst = strings.ReplaceAll(e.TryFirst, "{port}", strconv.Itoa(t.Port))
	} else if e.TryFirst == plainTryDNSName {
		e.TryFirst = plainTryDNS
	}
	for _, s := range []*string{&e.Headline, &e.Meaning, &e.TryFirst} {
		*s = strings.ReplaceAll(strings.ReplaceAll(*s, port, ""), "{host}", host)
	}
	collateral := d.Collateral(order, res)
	explained := f.EvidenceRows()
	for _, id := range order {
		if r, ok := res[id]; ok && r.Status == StatusFail && id != d.Blamed && !collateral[id] && !slices.Contains(explained, id) {
			e.Unexplained++
		}
	}
	return e
}
