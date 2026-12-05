package simulation

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// routeCase is a finished two-test run whose client independently could not
// reach a whole address family. That measurement is what makes the run about
// routing at all, so it belongs in the shared fixture rather than in the cases
// that happen to want it.
func routeCase(first, second TestOutcome, routes ...RouteEvidence) *Report {
	report := &Report{Tests: []TestOutcome{first, second}}
	report.Evidence.Routes = routes
	report.Evidence.FamilyReachability = []FamilyReachabilityEvidence{
		{Node: "client", Family: "ipv4", State: FamilyStateUnreachable}}
	return report
}

func diagnosisWith(id, status string) *Diagnosis {
	return &Diagnosis{Checks: []DiagnosisCheck{{ID: id, Status: status}}}
}

func diagnosisWithCause(id, status, cause string) *Diagnosis {
	return &Diagnosis{Checks: []DiagnosisCheck{{ID: id, Status: status, Cause: cause}}}
}

func TestRouteSuggestionsNeedAControlOnAnotherPath(t *testing.T) {
	selectedDefault := RouteEvidence{Node: "client", Destination: internetEndpointsForFamily("ipv4")[0], Segment: "client-lan", Selected: true}
	failedDefault := TestOutcome{Node: "client", Target: "target.test:80", Diagnosis: diagnosisWith("internet_tcp", "WARN")}
	reachedTarget := diagnosisWith("target_tcp", "PASS")

	cases := []struct {
		name     string
		report   *Report
		code     string
		evidence string
	}{
		{
			// The hunt generator repeats the first test to watch a timeline. A
			// second run of the same probe over the same path proves nothing about
			// routing, and its empty source segment used to reach the report as a
			// hole in the middle of the evidence sentence.
			name: "repeat of the same test on the same path",
			report: routeCase(failedDefault,
				TestOutcome{Node: "client", Target: "target.test:80", Diagnosis: reachedTarget},
				selectedDefault),
		},
		{
			name: "specific route to another target",
			report: routeCase(failedDefault,
				TestOutcome{Node: "client", Target: "routed-target.test:80", Diagnosis: reachedTarget},
				selectedDefault),
			code:     "wrong_default_route_evidence",
			evidence: "selected segment client-lan failed; a specific route reached routed-target.test:80",
		},
		{
			name: "control bound to another interface",
			report: routeCase(failedDefault,
				TestOutcome{Node: "client", Target: "target.test:80", SourceSegment: "working-lan", Diagnosis: reachedTarget},
				selectedDefault),
			code:     "alternate_route_available",
			evidence: "selected segment client-lan failed; segment working-lan reached target.test:80",
		},
		{
			// No selected route to name, but the control still took another
			// interface: the sentence has to stay readable without one.
			name: "no selected route in the evidence",
			report: routeCase(failedDefault,
				TestOutcome{Node: "client", Target: "target.test:80", SourceSegment: "working-lan", Diagnosis: reachedTarget}),
			code:     "alternate_route_available",
			evidence: "the selected default path failed; segment working-lan reached target.test:80",
		},
		{
			name: "control did not reach the target",
			report: routeCase(failedDefault,
				TestOutcome{Node: "client", Target: "routed-target.test:80", Diagnosis: diagnosisWith("target_tcp", "FAIL")},
				selectedDefault),
		},
		{
			name: "selected path worked",
			report: routeCase(TestOutcome{Node: "client", Diagnosis: diagnosisWith("internet_tcp", "PASS")},
				TestOutcome{Node: "client", Target: "routed-target.test:80", Diagnosis: reachedTarget},
				selectedDefault),
		},
		{
			// The egress row warned, but the client's own dial still reached
			// the family. That is latency, a cold first packet, or one address
			// of several, and none of them is a routing fact. On a two-test
			// scenario the control passes regardless, so without the
			// reachability requirement this fires for whatever the run broke.
			name: "egress warned while the family still answered",
			report: func() *Report {
				report := routeCase(failedDefault,
					TestOutcome{Node: "client", Target: "routed-target.test:80", Diagnosis: reachedTarget},
					selectedDefault)
				report.Evidence.FamilyReachability = []FamilyReachabilityEvidence{
					{Node: "client", Family: "ipv4", State: FamilyStateReachable}}
				return report
			}(),
		},
		{
			// The family really is gone and netdoc named the route cause. The
			// user has been sent to their routing table already, so what is
			// left is a wish about how much route detail to print.
			name: "netdoc already named the route cause",
			report: routeCase(
				TestOutcome{Node: "client", Target: "target.test:80",
					Diagnosis: diagnosisWithCause("internet_tcp", "WARN", diagnostic.RouteCauseNoDefaultRoute)},
				TestOutcome{Node: "client", Target: "routed-target.test:80", Diagnosis: reachedTarget},
				selectedDefault),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.report.routeSuggestions()
			if tc.code == "" {
				if len(got) != 0 {
					t.Fatalf("want no suggestion, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one suggestion, got %+v", got)
			}
			if got[0].Code != tc.code {
				t.Errorf("code: want %q, got %q", tc.code, got[0].Code)
			}
			if got[0].Evidence != tc.evidence {
				t.Errorf("evidence:\nwant %q\ngot  %q", tc.evidence, got[0].Evidence)
			}
		})
	}
}

// Millis writes whole milliseconds, rounded toward zero, and reads them back. A
// bare time.Duration would write nanoseconds under an `_ms` name.
func TestMillisWritesWholeMillisecondsAndReadsThemBack(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "0"}, {999 * time.Microsecond, "0"}, {time.Millisecond, "1"},
		{1999 * time.Microsecond, "1"}, {2500 * time.Millisecond, "2500"}, {-1500 * time.Microsecond, "-1"},
	}
	for _, c := range cases {
		blob, err := json.Marshal(Millis(c.d))
		if err != nil || string(blob) != c.want {
			t.Errorf("Millis(%v) marshals to %s (err %v), want %s", c.d, blob, err, c.want)
		}
	}
	var m Millis
	if err := json.Unmarshal([]byte("2500"), &m); err != nil || time.Duration(m) != 2500*time.Millisecond {
		t.Fatalf("2500 reads as %v (err %v), want 2.5s", time.Duration(m), err)
	}
	if err := json.Unmarshal([]byte("null"), &m); err != nil || time.Duration(m) != 2500*time.Millisecond {
		t.Errorf("null changed the value to %v (err %v)", time.Duration(m), err)
	}
	if err := json.Unmarshal([]byte("9223372036855"), &m); err == nil {
		t.Errorf("a value past the range of a duration was accepted")
	}
	if got := Millis(1500 * time.Microsecond).String(); got != "1.5ms" {
		t.Errorf("String() = %q, want the time.Duration form 1.5ms", got)
	}
}

// A healthy run once reported duration_ms as 139948270 for about 140 ms. The
// JSON now carries the milliseconds the field name promises, and the text report
// still rounds the same value to 140ms.
func TestReportWritesItsTimingInMilliseconds(t *testing.T) {
	r := &Report{Scenario: "probe", Result: ResultPass, Duration: Millis(139948270),
		Faults: []FaultInfo{{Type: FaultNetem, Node: "client", Latency: Millis(500 * time.Microsecond),
			Jitter: Millis(3 * time.Second)}},
		Evidence: Evidence{DNSQueries: []DNSQueryEvidence{{Node: "target", Offset: Millis(31334791), OffsetKnown: true}}}}
	var js bytes.Buffer
	if err := r.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"duration_ms": 139,`, `"latency_ms": 0,`, `"jitter_ms": 3000`, `"offset_ms": 31,`} {
		if !strings.Contains(js.String(), want) {
			t.Errorf("JSON lacks %s:\n%s", want, js.String())
		}
	}
	var text bytes.Buffer
	r.WriteText(&text)
	if !strings.Contains(text.String(), "140ms") {
		t.Errorf("text report lost its rounding of 139948270ns:\n%s", text.String())
	}
}

// Every time.Duration reachable from a simulation document is named `_ms` only if
// it is a Millis. The check walks the types, so a field added later is covered
// without anyone remembering this test.
func TestNoSimulationDocumentWritesADurationAsNanoseconds(t *testing.T) {
	durationType := reflect.TypeOf(time.Duration(0))
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if !field.IsExported() {
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if field.Type == durationType && strings.HasSuffix(name, "_ms") {
				t.Errorf("%s.%s is a time.Duration written as %q; its type must be Millis", typ.Name(), field.Name, name)
			}
			walk(field.Type)
		}
	}
	for _, document := range []any{Report{}, CampaignResult{}, HuntResult{}, ChallengeResult{}} {
		walk(reflect.TypeOf(document))
	}
	// A walk that stopped early would pass for the wrong reason.
	for _, reached := range []any{TimedEvent{}, PacketConditionEvidence{}, TestOutcome{}, FaultEvent{}} {
		if typ := reflect.TypeOf(reached); !seen[typ] {
			t.Errorf("the walk never reached %s", typ.Name())
		}
	}
}
