package simulation

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// Timeline-aware suggestion codes. Stable identifiers, like the rest.
const (
	// SuggestTransientNotResampled: the resolver recovered while the run was
	// still going and netdoc never asked it again.
	SuggestTransientNotResampled = "transient_fault_not_resampled"
	// SuggestTransientReportedPermanent: a failure that had already healed
	// before the run ended is described without any hint that it was temporary.
	SuggestTransientReportedPermanent = "transient_fault_reported_permanent"
	// SuggestTransientMissed: an impairment opened and closed entirely inside
	// one run and nothing was flagged.
	SuggestTransientMissed = "transient_fault_missed"
	// SuggestTimelineInconsistent: a probe succeeded while a probe it depends on
	// failed, and no fault transition happened during that run to explain it.
	SuggestTimelineInconsistent = "timeline_inconsistent"
)

// probeDeps are the diagnostic DAG edges that hold in every graph netdoc
// builds, whatever the target's scheme. They reference the ProbeID constants so
// a rename breaks the build rather than silently disabling this check.
//
// Only edges that are unconditional belong here. ProbeHTTP, for instance,
// depends on ProbeTargetTCP for a plain http:// target but on ProbeDNS for an
// https:// one, so only the DNS edge, which holds transitively either way, is
// listed.
var probeDeps = map[diagnostic.ProbeID][]diagnostic.ProbeID{
	diagnostic.ProbeTargetTCP: {diagnostic.ProbeDNS},
	diagnostic.ProbeHTTP:      {diagnostic.ProbeDNS},
	diagnostic.ProbeTLS:       {diagnostic.ProbeTargetTCP},
	diagnostic.ProbeHTTPS:     {diagnostic.ProbeTLS},
	diagnostic.ProbePMTU:      {diagnostic.ProbeTargetTCP},
	diagnostic.ProbeSSH:       {diagnostic.ProbeTargetTCP},
	diagnostic.ProbeSMTP:      {diagnostic.ProbeTargetTCP},
}

// temporalWords are the ways a diagnosis can admit that what it saw may not
// still be true. A failure that healed mid-run and says none of these is
// describing a moment as if it were a state.
var temporalWords = []string{"transient", "intermittent", "temporar", "flapp", "retry", "retried", "again", "at the time", "moment"}

// healthy reports whether an event leaves its target unimpaired. baseline is
// the least-impaired netem latency this fault's own timeline asks for, so the
// judgement is relative to the scenario rather than to a magic threshold.
func (e TimedEvent) healthy(baseline time.Duration) bool {
	switch e.Type {
	case FaultScheduledDNS:
		return e.Outcome == DNSOutcomeAnswer
	case FaultScheduledNetem:
		return e.LossPercent == 0 && time.Duration(e.Latency) <= baseline
	case FaultScheduledLink:
		return e.State == LinkStateUp
	}
	return false
}

// explains reports whether a recovery of this fault could be the reason the
// check failed earlier in the run. A resolver outage explains a DNS failure and
// nothing else; without that, a healed DNS outage gets pinned to whatever
// unrelated check happens to fail first. A link or netem fault only drops and
// delays packets, so it explains a check that heard nothing back, never one a
// peer answered, and only when no lasting fault could have failed it alone.
func (e TimedEvent) explains(check DiagnosisCheck, lasting bool) bool {
	if e.Type == FaultScheduledDNS {
		return check.ID == string(diagnostic.ProbeDNS)
	}
	return !lasting && !answered(check)
}

// peerCauses are the causes only a peer that received the packets can produce.
var peerCauses = []string{diagnostic.ConnectionCauseRefused, diagnostic.ConnectionCauseReset, diagnostic.ConnectionCauseClosed,
	diagnostic.HTTPCauseInvalidResponse, diagnostic.TLSCauseCertificateExpired, diagnostic.TLSCauseCertificateNotYet,
	diagnostic.TLSCauseHostnameMismatch, diagnostic.TLSCauseUntrustedIssuer}

// answered reports whether a peer replied to the check: its own cause says so,
// or every address it tried did.
func answered(check DiagnosisCheck) bool {
	if slices.Contains(peerCauses, check.Cause) {
		return true
	}
	for _, attempt := range check.Attempts {
		if !slices.Contains(peerCauses, attempt.Cause) {
			return false
		}
	}
	return len(check.Attempts) > 0
}

// netemBaselines is the smallest latency each netem target is ever asked for.
func netemBaselines(timeline []FaultEventEvidence) map[string]time.Duration {
	out := make(map[string]time.Duration)
	for _, item := range timeline {
		if item.Event.Type != FaultScheduledNetem {
			continue
		}
		key := item.Event.Node + "\x00" + item.Event.Segment
		if current, seen := out[key]; !seen || time.Duration(item.Event.Latency) < current {
			out[key] = time.Duration(item.Event.Latency)
		}
	}
	return out
}

// target names what an event drives, so one target's events are read in order.
func (e TimedEvent) target() string {
	return e.Type + "\x00" + e.Node + "\x00" + e.Segment + "\x00" + e.Service
}

// recoveries are the applied events that put a target back into a healthy
// state after it was impaired, in the order they were applied.
func (r *Report) recoveries() []FaultEventEvidence {
	baselines := netemBaselines(r.Timeline)
	impaired := make(map[string]bool)
	var out []FaultEventEvidence
	for _, item := range r.Timeline {
		if item.Result != EventApplied {
			continue
		}
		key := item.Event.target()
		if item.Event.healthy(baselines[item.Event.Node+"\x00"+item.Event.Segment]) {
			// A before_test change is applied before the test it names starts, so it
			// is never a recovery inside a run, even when its stamp ties that start.
			if impaired[key] && item.Event.BeforeTest == "" {
				out = append(out, item)
			}
			impaired[key] = false
			continue
		}
		impaired[key] = true
	}
	return out
}

// timelineSuggestions reads the diagnosis against what the network actually did
// while it was being diagnosed. Every rule is a plain function of the recorded
// timeline and the recorded diagnosis; none fires without offsets to point at.
func (r *Report) timelineSuggestions() []Suggestion {
	if len(r.Timeline) == 0 {
		return nil
	}
	var out []Suggestion
	recoveries := r.recoveries()
	for i := range r.Tests {
		test := &r.Tests[i]
		if test.Diagnosis == nil {
			continue
		}
		resampled := false
		for _, recovery := range recoveries {
			if recovery.AppliedOffset < test.StartOffset || recovery.AppliedOffset >= test.EndOffset {
				continue
			}
			if s, ok := r.resamplingGap(test, recovery); ok {
				out, resampled = append(out, s), true
			}
		}
		if !resampled {
			out = append(out, r.permanentWording(test, recoveries)...)
		}
		out = append(out, r.missedWindow(test)...)
		out = append(out, r.dependencyContradictions(test)...)
	}
	return out
}

// carriedQueries reports whether netdoc's queries were actually arriving at
// this resolver in [start, end). It is the proof that the client had a working
// path to the service at all: when the queries are being discarded somewhere in
// between, the resolver's own schedule is not what netdoc is failing on, and
// the absence of a query at the resolver says nothing about what netdoc asked.
func (r *Report) carriedQueries(service string, start, end time.Duration) bool {
	return slices.ContainsFunc(r.Evidence.DNSQueries, func(q DNSQueryEvidence) bool {
		return q.Service == service && q.placedWithin(start, end)
	})
}

// resamplingGap fires when the resolver came back while netdoc was still
// running and netdoc concluded without asking it again. It is deliberately
// limited to DNS: the per-query evidence is what proves no second sample was
// taken, and no other probe leaves that trace.
//
// That proof only holds while the path to the resolver carries queries. If none
// of netdoc's queries reached the service before it recovered, none would have
// reached it afterwards either, and the silence after the recovery is the path,
// not a sample netdoc failed to take.
func (r *Report) resamplingGap(test *TestOutcome, recovery FaultEventEvidence) (Suggestion, bool) {
	if recovery.Event.Type != FaultScheduledDNS {
		return Suggestion{}, false
	}
	dns := checkByID(test.Diagnosis, string(diagnostic.ProbeDNS))
	if dns == nil || dns.Status != "FAIL" {
		return Suggestion{}, false
	}
	if !r.carriedQueries(recovery.Event.Service, time.Duration(test.StartOffset), time.Duration(recovery.AppliedOffset)) {
		return Suggestion{}, false
	}
	for _, q := range r.Evidence.DNSQueries {
		if q.Service == recovery.Event.Service && q.placedWithin(time.Duration(recovery.AppliedOffset), time.Duration(test.EndOffset)) &&
			q.ActualOutcome != "DROPPED" {
			return Suggestion{}, false
		}
	}
	return Suggestion{Code: SuggestTransientNotResampled, Test: test.Name, Probe: string(diagnostic.ProbeDNS),
		Cause: dns.Cause,
		Message: "DNS failed during the run and recovered before it ended, but netdoc did not resample the resolver. " +
			"Consider a bounded retry before concluding that DNS is persistently unavailable.",
		Evidence: fmt.Sprintf("%s ran +%s..+%s; %s recovered at +%s; no further query reached it",
			test.Name, offsetLabel(time.Duration(test.StartOffset))[1:], offsetLabel(time.Duration(test.EndOffset))[1:],
			recovery.Event.Service, offsetLabel(time.Duration(recovery.AppliedOffset))[1:])}, true
}

// permanentWording fires when a failure had already healed before the run
// ended and the report describes it with no hint that what it saw was a moment
// rather than a state. The wording is inspected on purpose: a diagnosis that
// says "at the time of this check" is making a point-in-time claim and is not
// wrong just because the network later recovered.
func (r *Report) permanentWording(test *TestOutcome, recoveries []FaultEventEvidence) []Suggestion {
	var healed []FaultEventEvidence
	for _, recovery := range recoveries {
		if recovery.AppliedOffset < test.StartOffset || recovery.AppliedOffset >= test.EndOffset {
			continue
		}
		// A resolver none of netdoc's queries reached is not what this run
		// described as lasting: netdoc never saw its schedule, only the path in
		// front of it, and that did not recover. The window is the whole test,
		// not resamplingGap's prefix, because the question here is whether
		// netdoc experienced this resolver at all, and the run that resampled
		// after the recovery is exactly the one whose wording is at issue.
		if recovery.Event.Type == FaultScheduledDNS &&
			!r.carriedQueries(recovery.Event.Service, time.Duration(test.StartOffset), time.Duration(test.EndOffset)) {
			continue
		}
		healed = append(healed, recovery)
	}
	if len(healed) == 0 {
		return nil
	}
	// dialed is the protocol and port a check sends to, as far as the report
	// says: UDP/443 for QUIC, TCP/443 for egress, the target's TCP port for
	// every row that dials the target, except 80 for the plain-HTTP row of an
	// https target, either protocol for a check that may have needed a resolver,
	// and TCP to a port not known here for the rest (proxy and encrypted DNS).
	target, targetErr := diagnostic.ParseTarget(test.Target)
	// resolves reports whether a check may have failed on a resolver: DNS, or a
	// proxy row that reached the proxy. The simulator hands netdoc every proxy
	// by address, so reaching it needs no resolver, but a socks5 row resolves
	// the probe host through the client's, and the proxy may resolve through
	// that same one.
	// ponytail: which resolver a proxy uses is not read, and only a failed dial
	// to the proxy reads as proxy_unreachable, so a row that failed past a proxy
	// with a resolver of its own, or whose session to the proxy broke after the
	// handshake, is held too, and a recovery that failed it stays unpaired.
	// Matching the proxy node's resolver, and a cause for a broken session, lift
	// that.
	resolves := func(check DiagnosisCheck) bool {
		return check.ID == string(diagnostic.ProbeDNS) ||
			check.ID == string(diagnostic.ProbeProxy) && check.Cause != diagnostic.ProxyCauseUnreachable
	}
	dialed := func(check DiagnosisCheck) (string, int) {
		switch {
		case check.ID == string(diagnostic.ProbeQUIC):
			return "udp", internetProbePort
		case check.ID == string(diagnostic.ProbeInternet):
			return "tcp", internetProbePort
		case resolves(check):
			return "", 0
		case targetErr != nil:
		case check.ID == string(diagnostic.ProbeHTTP) && target.Proto == diagnostic.ProtoTLSHTTP:
			return "tcp", 80
		case slices.Contains([]diagnostic.ProbeID{diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS,
			diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS, diagnostic.ProbeSSH, diagnostic.ProbeSMTP}, diagnostic.ProbeID(check.ID)):
			return "tcp", target.Port
		}
		return "tcp", 0
	}
	// A fault the scenario applied for the whole run outlasts every recovery in
	// it, so it could have failed the check alone. One scoped to a protocol or a
	// port counts only against a check that may send to them, so a UDP drop never
	// holds a TCP row. Delay and jitter without loss do not count: across 124
	// live Hunt cases whose only static fault was a delay of up to 800 ms, with no
	// timed event, it failed no DNS, TLS or egress check, because netdoc's budget
	// still fits DoT's exchanges. A scheduled event replaces the static fault of
	// its kind on its link: a netem event the qdisc a static one set up, a link
	// event the state a static link-down left, which the next link-up restores.
	// FaultInfo names no segment, so only on a node with one link is a change
	// known to have reached the static fault's link. So a static netem or link
	// fault on such a node the timeline changed before this test ended no longer
	// lasts, and a change that left it impaired is held below as still in force.
	// A change that was skipped, failed or came later replaced nothing this test
	// saw.
	// ponytail: the delay was measured at the default probe budget, so a much
	// shorter -timeout, or a campaign latency sweep past that budget, lets a
	// delay alone fail a check.
	// ponytail: a family drop counts though netdoc falls back to the other family.
	// Alone it failed nothing in 37 Hunt cases, but in 33 native runs beside a
	// recovery it hid no finding, and only v3 to v5 pair the two.
	// ponytail: on a node with several links, a change on the static fault's own
	// link replaces it, yet the fault is still held. Naming the segment in
	// FaultInfo lifts that.
	// ponytail: a fault is held against every check its protocol and port allow,
	// even one off its path, so a preferred-path failure that in 55 Hunt cases
	// never failed the target's own rows leaves a recovery's tls or http failure
	// unpaired.
	// ponytail: a port drop is held against DNS, DoT and the proxy row, whose
	// ports are not known here, so a recovery that failed one of those beside a
	// drop on the target's port stays unpaired. Naming their ports lifts that.
	replacedBy := map[string]string{FaultNetem: FaultScheduledNetem, FaultLinkDown: FaultScheduledLink}
	links := map[string]int{}
	for _, node := range r.Topology {
		links[node.Name] = len(node.Interfaces)
	}
	lasting := func(check DiagnosisCheck) bool {
		proto, port := dialed(check)
		return slices.ContainsFunc(r.Faults, func(f FaultInfo) bool {
			reshaped := links[f.Node] <= 1 && slices.ContainsFunc(r.Timeline, func(e FaultEventEvidence) bool {
				return e.Event.Type == replacedBy[f.Type] && e.Event.Node == f.Node &&
					e.Result == EventApplied && e.AppliedOffset < test.EndOffset
			})
			hits := (f.Protocol == "" || proto == "" || f.Protocol == proto) && (f.Port == 0 || port == 0 || f.Port == port)
			return hits && (f.Type != FaultNetem || f.LossPercent > 0) && !reshaped
		})
	}
	// A timed impairment still in force when this test ended counts too: nothing
	// shows it lifted before the check failed, and no post-run dial clears it,
	// since it may have lifted before those dials. A resolver outage counts only
	// against a check that may have failed on a resolver. A resolver that still
	// answers, only late, does not count, as a delay without loss does not.
	// ponytail: a resolver delay past netdoc's DNS budget, which a campaign's
	// dns_delay sweep reaches, fails DNS alone yet is not held.
	baselines := netemBaselines(r.Timeline)
	inForce := map[string]TimedEvent{}
	for _, item := range r.Timeline {
		if item.Result != EventApplied || item.AppliedOffset >= test.EndOffset {
			continue
		}
		if item.Event.healthy(baselines[item.Event.Node+"\x00"+item.Event.Segment]) {
			delete(inForce, item.Event.target())
		} else {
			inForce[item.Event.target()] = item.Event
		}
	}
	held := func(check DiagnosisCheck) bool {
		for _, e := range inForce {
			if e.Type == FaultScheduledLink || e.Type == FaultScheduledNetem && e.LossPercent > 0 ||
				e.Type == FaultScheduledDNS && e.Outcome != DNSOutcomeDelay && resolves(check) {
				return true
			}
		}
		return false
	}
	// The post-run dials run once the schedule has stopped and before cleanup,
	// so under the lasting faults. A bare connect that one completed where the
	// check connects shows a fault that stops every packet did not fail that
	// check. It shows nothing about loss, which may drop the next packet; loss
	// is cleared here only because it seldom fails a bare connect alone: in 236
	// Hunt and native runs at 5 to 30% loss with nothing else wrong, it failed
	// egress once and the target's connect never, and a post-run connect that
	// fails keeps it held. A check that sends more can still fail under a
	// lasting fault one connect clears: a path-MTU black hole passes the
	// handshake, and loss has more packets to drop.
	// ponytail: the rare loss that alone failed egress still pairs with a
	// recovery beside it.
	reached := func(check DiagnosisCheck) bool {
		switch check.ID {
		case string(diagnostic.ProbeInternet):
			return slices.ContainsFunc(r.Evidence.FamilyReachability, func(f FamilyReachabilityEvidence) bool {
				return f.Node == test.Node && f.State == FamilyStateReachable
			})
		case string(diagnostic.ProbeTargetTCP):
			return targetErr == nil && slices.ContainsFunc(r.Evidence.ControlledTargets, func(item ControlledTargetEvidence) bool {
				addr, err := netip.ParseAddrPort(item.To)
				return err == nil && item.From == test.Node && item.Reachable && int(addr.Port()) == target.Port &&
					slices.ContainsFunc(check.Attempts, func(a DiagnosisAttempt) bool { return a.IP == addr.Addr().String() })
			})
		}
		return false
	}
	// A target_tcp or http row is still down only when every address it tried
	// has a post-run dial from this test's node, on the port that row dialed,
	// that is unreachable. The simulator dials once, after the scenario's last
	// test, when every scheduled event has been applied or skipped, so that dial
	// says where each address ended. A reachable or missing record for an
	// attempted address keeps the finding, whichever record comes first; for http
	// a reachable one shows only that the port answered, never that HTTP did, so
	// it vetoes nothing and proves nothing. Identical unreachable records agree,
	// so they still count as down; a live run records one dial per node, address
	// and port, so duplicates come only from a hand-built report. A record whose
	// To does not parse is skipped; a live run builds To with netip.AddrPortFrom,
	// so it cannot produce one. Other checks keep their pairing, before or after
	// these rows: a link that dropped internet_tcp is still a transient even when
	// the target stays down.
	// ponytail: the dial is the state after the scenario's last test, not during
	// this one, so an address that recovered and failed again before then, an IPv6
	// dial still settling after link-up, or a later test's lasting fault reads as
	// down.
	stillDown := func(check DiagnosisCheck) bool {
		_, port := dialed(check)
		if port == 0 || len(check.Attempts) == 0 {
			return false
		}
		for _, attempt := range check.Attempts {
			ip, err := netip.ParseAddr(attempt.IP)
			if err != nil {
				return false
			}
			seen := false
			for _, item := range r.Evidence.ControlledTargets {
				addr, err := netip.ParseAddrPort(item.To)
				if err != nil || item.From != test.Node || addr.Addr() != ip || int(addr.Port()) != port {
					continue
				}
				if item.Reachable {
					return false
				}
				seen = true
			}
			if !seen {
				return false
			}
		}
		return true
	}
	failed, restored := "", FaultEventEvidence{}
	for _, check := range test.Diagnosis.Checks {
		dials := check.ID == string(diagnostic.ProbeTargetTCP) || check.ID == string(diagnostic.ProbeHTTP)
		if check.Status != "FAIL" || dials && stillDown(check) {
			continue
		}
		if i := slices.IndexFunc(healed, func(h FaultEventEvidence) bool {
			return h.Event.explains(check, lasting(check) && !reached(check) || held(check))
		}); i >= 0 {
			failed, restored = check.ID, healed[i]
			break
		}
	}
	if failed == "" {
		return nil
	}
	prose := strings.ToLower(test.Diagnosis.Summary)
	for _, check := range test.Diagnosis.Checks {
		prose += " " + strings.ToLower(check.Detail) + " " + strings.ToLower(check.Fix)
	}
	for _, word := range temporalWords {
		if strings.Contains(prose, word) {
			return nil
		}
	}
	return []Suggestion{{Code: SuggestTransientReportedPermanent, Test: test.Name, Probe: failed,
		Message: "The simulator restored this path during the same diagnostic run, but the diagnosis describes the failure " +
			"without indicating that what it observed was a moment rather than a lasting state.",
		Evidence: fmt.Sprintf("%s recovered at +%s, inside the run +%s..+%s that reported %s as FAIL; summary: %s",
			restored.State, offsetLabel(time.Duration(restored.AppliedOffset))[1:],
			offsetLabel(time.Duration(test.StartOffset))[1:], offsetLabel(time.Duration(test.EndOffset))[1:], failed, test.Diagnosis.Summary)}}
}

// missedWindow fires when an impairment opened and closed entirely inside one
// run and that run found nothing at all to say.
func (r *Report) missedWindow(test *TestOutcome) []Suggestion {
	baselines := netemBaselines(r.Timeline)
	var opened *FaultEventEvidence
	for i := range r.Timeline {
		item := r.Timeline[i]
		// A before_test change is applied before the test it names starts, so it
		// never opens or closes an impairment inside that run.
		if item.Result != EventApplied || item.Event.BeforeTest != "" || item.AppliedOffset < test.StartOffset || item.AppliedOffset >= test.EndOffset {
			continue
		}
		if !item.Event.healthy(baselines[item.Event.Node+"\x00"+item.Event.Segment]) {
			if opened == nil {
				opened = &r.Timeline[i]
			}
			continue
		}
		if opened == nil {
			continue
		}
		for _, check := range test.Diagnosis.Checks {
			if flagged(check.Status) {
				return nil
			}
		}
		return []Suggestion{{Code: SuggestTransientMissed, Test: test.Name,
			Message: "An impairment opened and closed entirely inside this run and no check reported anything. " +
				"A single sample per path cannot see a fault shorter than the run itself.",
			Evidence: fmt.Sprintf("%s at +%s until %s at +%s, inside the run +%s..+%s",
				opened.State, offsetLabel(time.Duration(opened.AppliedOffset))[1:], item.State, offsetLabel(time.Duration(item.AppliedOffset))[1:],
				offsetLabel(time.Duration(test.StartOffset))[1:], offsetLabel(time.Duration(test.EndOffset))[1:])}}
	}
	return nil
}

// dependencyContradictions looks for a probe that succeeded while a probe it
// depends on failed. With a timed fault schedule that can be honest, since the
// network changed between the two, so a transition inside the run makes it
// temporally explainable and is not reported. Without one it is a contradiction
// the DAG produced on a network that never changed.
func (r *Report) dependencyContradictions(test *TestOutcome) []Suggestion {
	var out []Suggestion
	explained := len(transitionsDuring(r.Timeline, time.Duration(test.StartOffset), time.Duration(test.EndOffset))) > 0
	for id, deps := range probeDeps {
		child := checkByID(test.Diagnosis, string(id))
		if child == nil || (child.Status != "PASS" && child.Status != "WARN") {
			continue
		}
		for _, dep := range deps {
			parent := checkByID(test.Diagnosis, string(dep))
			if parent == nil || parent.Status != "FAIL" {
				continue
			}
			if explained {
				continue
			}
			out = append(out, Suggestion{Code: SuggestTimelineInconsistent, Test: test.Name, Probe: string(id),
				Message: fmt.Sprintf("%s reported %s while %s, which it depends on, reported FAIL, and the network did not change during this run. "+
					"Check whether the dependent probe is reading stale upstream state.", id, child.Status, dep),
				Evidence: fmt.Sprintf("%s: %s; %s: %s", dep, parent.Detail, id, child.Detail)})
		}
	}
	sortSuggestions(out)
	return out
}

func checkByID(d *Diagnosis, id string) *DiagnosisCheck {
	for i := range d.Checks {
		if d.Checks[i].ID == id {
			return &d.Checks[i]
		}
	}
	return nil
}

// sortSuggestions keeps a map-driven rule's output in a stable order. Stable
// matters: suggestion order feeds the hunt's diagnosis fingerprint, so equal
// probes reordering between runs would read as nondeterminism.
func sortSuggestions(in []Suggestion) {
	slices.SortStableFunc(in, func(a, b Suggestion) int { return strings.Compare(a.Probe, b.Probe) })
}
