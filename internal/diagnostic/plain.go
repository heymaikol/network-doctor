package diagnostic

import (
	"slices"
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

// plainText is one row of the table below. {host} is replaced with the target
// host, which is only ever used by identities a targeted run can produce.
type plainText struct{ headline, meaning, try string }

// Shared rows, for identities that differ only in the technical detail a
// beginner cannot act on.
var (
	plainOffline = plainText{
		"This computer cannot reach the internet",
		"It is on a network, but nothing Network Doctor tried outside that network answered.",
		plainTryOffline,
	}
	plainTLS = plainText{
		"The secure connection to {host} failed",
		"Network Doctor reached {host}, but setting up the encrypted connection that websites and apps use did not complete. The site, a filter on this network, or security software on this computer could each cause this.",
		"Try {host} from a different network, such as a phone hotspot, to see whether the problem follows the site or this network.",
	}
	plainCertDistrust = "Do not click past security warnings for {host}. Try it from a different network, such as a phone hotspot, to see whether the problem follows the site or this network."
	plainNoReply      = plainText{
		"{host} connected but did not reply",
		"The connection worked, but the service at {host} did not send back an answer. That points to the service itself, or to a filter between you and it, rather than to your internet connection.",
		"Try again in a few minutes, and check whether {host} is down for other people too.",
	}
	plainSelected = plainText{
		"A check you selected failed",
		"The checks that ran did not show why it failed.",
		"Keep your DNS and network limits. Add only checks relevant to the problem that are allowed on this network.",
	}
)

const (
	plainTryOffline = "Check whether other devices on this network can get online. If they cannot either, restarting the router or modem is a reasonable first step."
	plainDNSMeaning = "This computer's name lookup service (DNS), which turns names like example.com into the addresses computers connect to, could not find an address for {host}."
	plainTryDNSName = "Check that the name is spelled correctly. Try opening another site that normally works on this network. Keep any required VPN and DNS settings in place."
	plainTryWorks   = "If {host} works well for you, you do not need to change anything."
	plainTryFine    = "If websites and apps work well for you, you do not need to change anything."
	plainTryDNS     = "Try opening a site that normally works on this network. Keep any required VPN and DNS settings in place."
)

// plainTexts is the whole table, one entry per diagnosis identity.
// TestEveryDiagnosisIDHasAnExplanation keeps it total.
var plainTexts = map[DiagnosisID]plainText{
	DiagnosisNoUsableInterface: {
		"No usable interface was observed",
		"The checked interface or interfaces were not reported up and running. The checks that depend on them did not run.",
		"Check the interface state shown by the operating system.",
	},
	DiagnosisInterfaceStateUnknown: {
		"The interface state could not be verified",
		"The interface check did not establish whether the link was up or down.",
		"Read the Interface check's detail before changing the connection.",
	},
	DiagnosisInterfaceSourceUnassigned: {
		"The selected source addresses did not match",
		"No interface in the inspected scope matched the selected addresses. That does not establish whether a link is down.",
		"Check the addresses assigned to the intended interface and the --iface selection.",
	},
	DiagnosisCaptivePortal: {
		"This network may require sign-in",
		"That reference reply does not identify who sent it or show whether a website works.",
		"If you recognize and trust this network, look for your device's network sign-in prompt. If unsure, confirm the network with its operator first.",
	},
	DiagnosisOffline:                 plainOffline,
	DiagnosisReachabilityUnlocalized: plainOffline,
	DiagnosisLocalEgressFailure: {
		"This computer cannot reach the internet",
		"Nothing outside this network answered, and this computer's own network settings show a problem with its route out.",
		"Disconnect and reconnect this computer's Wi-Fi or cable. If a VPN is on, reconnect it or turn it off briefly.",
	},
	DiagnosisDirectEgressBlocked: {
		"Direct internet connections failed during this check",
		"Network Doctor's test connections to the internet did not get through during this check. Some work and school networks restrict direct internet access, using a proxy (a go-between server) or a filter.",
		"If this is a work or school network, ask its IT staff whether internet access needs a proxy.",
	},
	DiagnosisDirectEgressDegraded: {
		"The internet connection works, with a warning",
		"Connections get through, but one of Network Doctor's internet tests reported a problem, such as slowness or one of the two kinds of internet address (IPv4 and IPv6) not working. It matters only if it matches what you are experiencing.",
		"",
	},
	DiagnosisReferenceEgressUnreachable: {
		"The internet works, but Network Doctor's own test sites did not answer",
		"What you asked Network Doctor to test was reachable, so your connection works. Only the fixed test sites it uses for its general internet check did not answer, which may be a filter on this network.",
		"",
	},
	DiagnosisProxyOnlyNetwork: {
		"Direct connections failed during this run, but the proxy carried traffic",
		"A proxy is a go-between server that some work and school networks use. Direct connections failed during this run, but the proxy this computer is set to use carried traffic, so apps that use it may work.",
		"If an app cannot connect, check that it is set to use the system's proxy settings. Run the check again to see whether direct connections still fail.",
	},
	DiagnosisProbablePathMTU: {
		"Larger transfers are getting stuck on the way to {host}",
		"Network Doctor can connect, but bigger pieces of data stall, which makes pages and downloads hang. A VPN or a router setting (the packet size, called MTU) is a common cause.",
		"If a VPN is on, disconnect it briefly and see whether the problem goes away.",
	},

	DiagnosisSystemDNSFailure: {
		"Website names are not being found",
		"This computer could not look up the tested name. A separate lookup found an address, but the comparison cannot tell why the first one failed.",
		"Check the name and the network you expect to use. Keep required VPN and DNS settings.",
	},
	DiagnosisDNSFailure:             {"Website names are not being found", plainDNSMeaning, plainTryDNSName},
	DiagnosisSelectedDNSCheckFailed: plainSelected,
	DiagnosisDNSNameNotFound: {
		"That name does not exist",
		"Both this computer's name lookup service and a public one say there is no such name, so the name itself is the problem, not your connection.",
		"Check the spelling of the name.",
	},
	DiagnosisDNSDisagreement: {
		"Name lookups give different answers",
		"This computer's name lookup service and a public one returned different addresses for the same name. That is normal on some work networks and VPNs, but lookups can also be filtered or redirected.",
		"If you are not on a VPN or a work network, try the same site from a different network, such as a phone hotspot.",
	},
	DiagnosisEncryptedDNSUnavailable: {
		"Private name lookups did not work during this check",
		"Ordinary name lookups worked during this check. The encrypted kind, which some browsers and apps prefer for privacy, could not be completed, and those apps normally fall back to the ordinary kind on their own. A slow or briefly interrupted connection can cause this too.",
		"Run the check again to see whether it keeps happening.",
	},
	DiagnosisQUICUnavailable: {
		"A faster connection method did not work",
		"Normal connections work. A newer method that some browsers and apps prefer (QUIC) did not work during this check. They fall back to the older one, which may feel a little slower.",
		plainTryFine,
	},
	DiagnosisProxyFailure: {
		"The proxy this computer is set to use is not working",
		"Direct connections work, but the proxy (a go-between server) configured on this computer failed, so apps that send their traffic through it will not connect.",
		"If you do not know why a proxy is set, ask whoever set up this computer. At work or school, ask IT.",
	},

	DiagnosisTCPConnectionRefused: {
		"A connection to {host} was refused",
		"The service may not be listening on that port, or a firewall or another device may be rejecting the connection. This check cannot tell which sent the refusal.",
		"Check the port and, if you manage the service, check its listener and any firewalls that may be rejecting connections.",
	},
	DiagnosisTargetUnreachable: {
		"{host} did not answer",
		"Your internet connection works, but {host} did not respond. The problem may be on its side or somewhere along the way.",
		"Try again in a few minutes, and check whether {host} is down for other people too.",
	},
	DiagnosisLocalDeviceUnreachable: {
		"The device at {host} did not answer",
		"Your internet connection works, but this device on your local network did not respond. It may be off, asleep, disconnected, or now using a different address.",
		"Check that the device is turned on and connected to the same network as this computer.",
	},
	DiagnosisReachabilityUntested: {
		"{host} did not answer",
		"This run did not check general internet reachability. Even a successful check to a reference address would not tell us where the connection to {host} failed.",
		"Check the route and the network or VPN this target needs. If you retry, keep your current lookup and connection restrictions.",
	},
	DiagnosisIPv4TargetUnreachable: {
		"{host} can be reached, but one kind of connection to it fails",
		"Computers connect using two kinds of internet address, the older IPv4 and the newer IPv6. {host} answered over IPv6 but not over IPv4. Most apps switch to the working kind on their own, though some may connect slowly.",
		plainTryWorks,
	},
	DiagnosisIPv6TargetUnreachable: {
		"{host} can be reached, but one kind of connection to it fails",
		"Computers connect using two kinds of internet address, the older IPv4 and the newer IPv6. {host} answered over IPv4 but not over IPv6. Most apps switch to the working kind on their own, though some may connect slowly.",
		plainTryWorks,
	},
	DiagnosisPartialReachability: {
		"{host} only partly answered",
		"Some of the addresses behind this name answered and others did not. Apps usually try another address, but connections may be slow or fail now and then.",
		"If {host} keeps failing now and then, tell whoever runs it that some of its addresses did not answer.",
	},
	DiagnosisFamilyReachabilityUnlocalized: {
		"{host} did not answer",
		"Computers connect using two kinds of internet address, the older IPv4 and the newer IPv6. Network Doctor could try {host} over only one kind, and its own test connections of that kind did not get through from this network either. The problem may be on this side or on {host}'s side.",
		"Try {host} from a different network, such as a phone's mobile data.",
	},
	DiagnosisUncorroboratedEndpointFailure: {
		"The addresses this computer was given did not answer",
		"This computer's name lookup service gave addresses that did not answer, while a public lookup service gave different ones that this run did not try.",
		"Try {host} from a different network, such as a phone hotspot, to see whether the problem follows the site or this network.",
	},

	DiagnosisTLSCertificateExpired: {
		"{host}'s security certificate looks expired",
		"A certificate is how a site proves it is genuine. This computer judged this one to be expired according to its current date and time. If this computer's clock is correct, the certificate needs to be renewed by whoever runs {host}.",
		"Check that this computer's date and time are correct. If they are, do not click past security warnings for {host}, and let whoever runs it know its certificate has expired.",
	},
	DiagnosisTLSCertificateNotYetValid: {
		"{host}'s security certificate is not valid yet",
		"A certificate is how a site proves it is genuine. This one is dated in the future, which usually means a setup mistake on {host}, or a wrong clock on this computer.",
		"Check that this computer's date and time are correct.",
	},
	DiagnosisTLSHostnameMismatch: {
		"{host}'s security certificate is for a different name",
		"A certificate is how a site proves it is genuine. This one belongs to a different name, so this computer cannot confirm it is talking to the real {host}. That can be a setup mistake on the site, or something on this network intercepting the connection.",
		plainCertDistrust,
	},
	DiagnosisTLSUntrustedIssuer: {
		"This computer does not trust {host}'s security certificate",
		"A certificate is how a site proves it is genuine. This one was not issued by anyone this computer trusts. Some work networks inspect secure traffic this way, but it can also mean the connection is being intercepted.",
		plainCertDistrust,
	},
	DiagnosisTLSClockSkew: {
		"This computer's clock is wrong",
		"Secure connections check the date, and this computer's clock is far enough off that the secure connection to {host} fails.",
		"Set this computer's date and time to update automatically, then try again.",
	},
	DiagnosisTLSTimeout:          plainTLS,
	DiagnosisTLSConnectionClosed: plainTLS,
	DiagnosisTLSTCPUnreachable:   plainTLS,
	DiagnosisTLSHandshakeFailure: plainTLS,

	DiagnosisHTTPSNoResponse: {
		"The secure web check for {host} got no reply",
		"The separate TLS check does not tell you where the secure web attempt stopped.",
		"Check the exact address and read the HTTPS check's details before changing settings.",
	},
	DiagnosisHTTPNoResponse: plainNoReply,
	DiagnosisHTTPConnectionClosed: {
		"{host} hung up without replying",
		"The connection worked, but the service at {host} ended it before sending a web response. That points to the service itself, or to something in front of it, rather than to your internet connection.",
		"Check that the address and port are the right ones for this website.",
	},
	DiagnosisInvalidHTTPResponse: {
		"{host} replied, but not in a form this computer understands",
		"The connection worked and the service at {host} sent something back, but it was not a proper web response. That points to the service itself, or to something in front of it, rather than to your internet connection.",
		"Check that the address and port are the right ones for this website.",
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

// otherInternetTestAnswered reports whether a test that runs beside the test
// connections got an answer.
func otherInternetTestAnswered(res map[ProbeID]ProbeResult) bool {
	return slices.ContainsFunc([]ProbeID{ProbeDNSPublic, ProbeDNSEncrypted, ProbeQUIC, ProbeProxy}, func(id ProbeID) bool {
		r, ran := res[id]
		return ran && functional(r.Status)
	})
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
			return Explanation{
				Headline: "Working, with some warnings",
				Meaning:  "Nothing failed, but some checks reported a problem. It matters only if it matches what you are experiencing.",
			}
		case VerdictNetwork:
			return Explanation{
				Headline: "Target reachability is unknown",
				Meaning:  "The connection check failed, but some addresses for this target were not tested. This run cannot tell whether the target can be reached.",
			}
		}
		// No failure, warning or unfinished check remains.
		return Explanation{
			Headline: "No obvious problem found",
			Meaning:  "Network Doctor did not find a problem with this connection. That does not guarantee every app or website will work.",
		}
	}
	f := d.Findings[0]
	text := plainTexts[f.ID]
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
				Headline: "The internet connection could not be tested",
				Meaning:  "The selected interface has no address to test it from.",
				TryFirst: plainTexts[DiagnosisInterfaceSourceUnassigned].try,
			}
		case saysNothingAnswered(f.ID) && otherInternetTestAnswered(res):
			e.Headline = "Internet connections failed during this check"
			e.Meaning = "Network Doctor's test connections to the internet did not get through, but another internet test got an answer. Part of the traffic may be blocked, or the connection may be unstable."
		}
	}
	if f.ID == DiagnosisDNSDisagreement && dnsComparisonHasNoPublicAddress(res) {
		e = Explanation{
			Headline: "The separate name lookup found no address",
			Meaning:  "This computer's usual lookup found an address. The separate lookup for the same name found none. That can be intentional on work networks or VPNs.",
			TryFirst: "Keep required VPN and DNS settings. For a work site, check which lookup your IT team expects.",
		}
	}
	// Every link was listed and none was up. The same finding about a selected
	// interface says nothing about the others.
	if f.ID == DiagnosisNoUsableInterface && res[ProbeIface].Cause == ifaceNoUsableLink {
		e = Explanation{
			Headline: "This computer is not connected to a network",
			Meaning:  "No Wi-Fi, cable, or other network connection is active, so this computer cannot reach the internet or other devices.",
			TryFirst: "Turn Wi-Fi on and join your network, or check that the network cable is plugged in at both ends.",
		}
	}
	// Uncorroborated findings about the QUIC row are about a sibling path,
	// not the target, and the connection itself works.
	if f.ID == DiagnosisUncorroboratedEndpointFailure && f.Focus == ProbeQUIC {
		e = Explanation{
			Headline: "A faster connection method may be blocked",
			Meaning:  "Normal connections work. A newer method some apps prefer (QUIC) failed, but only against addresses this computer's name lookup service gave, not the different ones a public lookup service gave.",
			TryFirst: plainTryFine,
		}
	}
	// The same finding on the QUIC row is about a sibling path, not the target,
	// and the connection itself works.
	if f.ID == DiagnosisFamilyReachabilityUnlocalized && f.Focus == ProbeQUIC {
		e = Explanation{
			Headline: "A faster connection method could not be tested fairly",
			Meaning:  "Normal connections work. A newer method some apps prefer (QUIC) failed, but Network Doctor could try it over only one of the two kinds of internet address (IPv4 and IPv6), and its own test connections of that kind did not get through from this network either. The problem may be that kind of address here and not QUIC.",
			TryFirst: plainTryFine,
		}
	}
	// These findings share an ID with plain HTTP, but HTTPS can fail on
	// its own connection, independently of the separate TLS check.
	if f.Focus == ProbeHTTPS {
		switch f.ID {
		case DiagnosisHTTPConnectionClosed:
			e.Headline = "The secure web connection to {host} ended"
			e.Meaning = "The connection closed or was reset before a web response arrived."
		case DiagnosisInvalidHTTPResponse:
			e.Headline = "The secure web check for {host} got an unreadable reply"
			e.Meaning = "Something answered the secure web check, but the reply could not be read as a web response. This run does not identify the responder or the cause."
		}
	}
	// Plain HTTP failing beside working HTTPS is the old address alone. A run
	// for an http:// address has no HTTPS check and knows nothing about HTTPS.
	if https, ran := res[ProbeHTTPS]; f.ID == DiagnosisHTTPNoResponse && ran && https.Status == StatusPass {
		e = Explanation{
			Headline: "{host} works, but its unencrypted web address does not reply",
			Meaning:  "Secure (https://) connections to {host} work. Only the older, unencrypted http:// address did not reply, which matters only for links or apps that still use it.",
			TryFirst: "Use the https:// address.",
		}
	}
	// Without a target the name is Network Doctor's own test name, which the
	// reader neither typed nor can respell.
	if f.ID == DiagnosisDNSNameNotFound && t == nil {
		e = Explanation{
			Headline: "Name lookups are not finding a name that should exist",
			Meaning:  "Both this computer's name lookup service and a public one say Network Doctor's test name does not exist. Lookups may be filtered on this network.",
		}
	}
	// The name lookup identities say nothing about the path under them, and
	// what to try first depends on it: a resolver on a working connection is
	// its own problem, one on a dead connection is probably a symptom.
	if f.ID == DiagnosisDNSFailure || f.ID == DiagnosisSystemDNSFailure || f.ID == DiagnosisDNSNameNotFound {
		switch r, ok := res[ProbeInternet]; {
		case directEgressOK(res):
			if f.ID == DiagnosisSystemDNSFailure {
				e.Meaning += " Separate internet test destinations responded."
			} else if f.ID != DiagnosisDNSNameNotFound {
				e.Meaning += " Your internet connection itself works."
			}
		case ok && r.Status == StatusFail:
			e.Meaning += " Network Doctor's test connections to the internet failed too, so the connection itself may be down."
			if f.ID != DiagnosisSystemDNSFailure {
				e.TryFirst = plainTryOffline
				if noRoute {
					e.TryFirst = plainTexts[DiagnosisLocalEgressFailure].try
				}
			}
		case ok && r.downgraded:
			// A proxy-only network: the direct path is closed by design and
			// the proxy carries traffic, so the router is not the suspect.
			e.Meaning += " Direct connections failed during this run, and only a proxy (a go-between server) carried traffic."
			e.TryFirst = "If this is a work or school network, ask its IT staff. Run the check again to see whether direct connections still fail."
		}
	}
	switch f.Confidence {
	case ConfidenceLow:
		e.Meaning += " Network Doctor could not pin down the exact cause."
	case ConfidenceInsufficientEvidence:
		e.Meaning += " Network Doctor does not have enough evidence to say why."
	}
	// Without a target the only name looked up is Network Doctor's own test
	// name, so there is nothing for the reader to respell either.
	host := "the name it tested"
	if t != nil {
		host = t.Host
	} else if e.TryFirst == plainTryDNSName {
		e.TryFirst = plainTryDNS
	}
	for _, s := range []*string{&e.Headline, &e.Meaning, &e.TryFirst} {
		*s = strings.ReplaceAll(*s, "{host}", host)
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
