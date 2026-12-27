package simulation

import (
	"testing"
	"time"
)

// finishedSuggestions reads the suggestions the shipped path stores: the report
// is finished at full precision, as the runner does it.
func finishedSuggestions(rep *Report) map[string]bool {
	rep.finish()
	return codes(rep.Suggestions)
}

// A before_test change is applied before its test starts. A stamp that ties the
// test's start exactly is still before it, so it is neither a recovery inside
// the run nor a transition that explains a contradiction inside it.
func TestBoundaryRecoveryTiedToTestStartIsNotInsideTheRun(t *testing.T) {
	start := 31650 * time.Microsecond
	timeline := []FaultEventEvidence{
		applied(0, TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: "t1"}),
		applied(start, TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "t2"}),
	}
	test := TestOutcome{Name: "t2", StartOffset: Millis(start), EndOffset: Millis(time.Second),
		Diagnosis: &Diagnosis{Summary: "the target is unreachable: remote port closed or firewalled",
			Checks: []DiagnosisCheck{{ID: "target_tcp", Status: "FAIL", Detail: "port 80 unreachable"}}}}
	if finishedSuggestions(timedReport(timeline, test))[SuggestTransientReportedPermanent] {
		t.Error("a recovery applied before the test started was reported as healing inside it")
	}
}

func TestBoundaryTransitionTiedToTestStartDoesNotHideAContradiction(t *testing.T) {
	start := 31650 * time.Microsecond
	timeline := []FaultEventEvidence{
		applied(start, TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "t2"}),
	}
	test := TestOutcome{Name: "t2", StartOffset: Millis(start), EndOffset: Millis(time.Second),
		Diagnosis: diag("ok",
			DiagnosisCheck{ID: "dns", Status: "FAIL", Detail: "no answer"},
			DiagnosisCheck{ID: "target_tcp", Status: "PASS", Detail: "connected"})}
	if !finishedSuggestions(timedReport(timeline, test))[SuggestTimelineInconsistent] {
		t.Error("a boundary change applied before the test hid a contradiction inside it")
	}
}

// A clock-scheduled recovery inside the run is still what the run saw.
func TestClockRecoveryInsideTheRunIsStillReportedPermanent(t *testing.T) {
	timeline := []FaultEventEvidence{
		applied(0, TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown}),
		applied(400*time.Millisecond, TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp}),
	}
	test := TestOutcome{Name: "t", EndOffset: Millis(time.Second),
		Diagnosis: &Diagnosis{Summary: "the target is unreachable: remote port closed or firewalled",
			Checks: []DiagnosisCheck{{ID: "target_tcp", Status: "FAIL", Detail: "port 80 unreachable"}}}}
	if !finishedSuggestions(timedReport(timeline, test))[SuggestTransientReportedPermanent] {
		t.Error("a clock recovery inside the run was not reported as healing inside it")
	}
}
