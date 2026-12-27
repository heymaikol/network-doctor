package simulation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bvHeader and bvTests make a two-node scenario with three named tests. Each case
// supplies only its faults block, so the cases differ in exactly one thing.
const bvHeader = `
name: boundary
topology:
  nodes:
    - {name: client, role: client, address: 10.77.0.10, gateway: 10.77.0.1}
    - {name: target, address: 10.77.0.20}
`

const bvTests = `
tests:
  - {name: first, node: client, target: 10.77.0.20:80}
  - {name: second, node: client, target: 10.77.0.20:80}
  - {name: third, node: client, target: 10.77.0.20:80}
expect:
  verdict: ok
`

func bvScenario(faults string) string {
	return bvHeader + faults + bvTests
}

func bvLink(events string) string {
	return "faults:\n  - {type: scheduled_link, node: target, events: [" + events + "]}\n"
}

func TestBoundaryTriggerRules(t *testing.T) {
	cases := []struct {
		name, faults, want string // want is empty when the scenario must parse
	}{
		{"accepts a named anchor", bvLink("{before_test: second, state: down}"), ""},
		{"accepts a zero clock offset", bvLink("{at: 0s, state: down}"), ""},
		{"rejects a missing trigger", bvLink("{state: down}"), "one of at or before_test is required"},
		{"rejects an explicitly empty at", bvLink(`{at: "", state: down}`), "at must not be empty"},
		{"rejects an explicitly empty before_test", bvLink(`{before_test: "", state: down}`), "before_test must name a test"},
		{"rejects a whitespace-only anchor", bvLink(`{before_test: "   ", state: down}`), "before_test must name a test"},
		{"rejects both triggers", bvLink("{at: 0ms, before_test: second, state: down}"), "mutually exclusive"},
		{"rejects both triggers when at is empty", bvLink(`{at: "", before_test: second, state: down}`), "mutually exclusive"},
		{"rejects a fault that mixes kinds", bvLink("{at: 0ms, state: down}, {before_test: second, state: up}"), "mix at and before_test"},
		{"rejects an unknown key in an event", bvLink("{before_test: second, state: down, stat: x}"), "field stat not found in type simulation.ScheduledEvent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario(strings.NewReader(bvScenario(tc.faults)))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// A boundary anchor belongs to scheduled_link alone. Checked on the fault directly,
// so the DNS service declaration cannot hide the rule.
func TestBoundaryAnchorIsLinkOnly(t *testing.T) {
	f := Fault{Type: FaultScheduledDNS, Service: "svc",
		Events: []ScheduledEvent{{BeforeTest: "second", Outcome: DNSOutcomeAnswer}}}
	err := f.validateEvents(func(int, *ScheduledEvent) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "only by scheduled_link") {
		t.Fatalf("err = %v, want the scheduled_link-only rule", err)
	}
}

// bvWithTests is bvScenario with the tests block supplied, for cases where the
// names are the point.
func bvWithTests(faults, tests string) string {
	return bvHeader + faults + "\ntests:\n" + tests + "expect:\n  verdict: ok\n"
}

func TestBoundaryAnchorsNeedExplicitNames(t *testing.T) {
	anchorSynth := bvLink(`{before_test: "client 10.77.0.20:80", state: down}`)
	cases := []struct {
		name, raw, want string // want is empty when the scenario must parse
	}{
		{"accepts a named anchor", bvScenario(bvLink("{before_test: second, state: down}")), ""},
		{"refuses an anchor to an unnamed test", bvWithTests(anchorSynth,
			"  - {name: first, node: client, target: 10.77.0.20:80}\n  - {node: client, target: 10.77.0.20:80}\n"),
			"names a test with no name of its own"},
		{"refuses an explicit name that collides with a synthesised one", bvWithTests(anchorSynth,
			"  - {name: \"client 10.77.0.20:80\", node: client, target: 10.77.0.20:80}\n  - {node: client, target: 10.77.0.20:80}\n"),
			"matches 2 tests"},
		{"refuses an unknown anchor", bvScenario(bvLink("{before_test: nope, state: down}")), "matches no test"},
		{"refuses two tests with one name", bvWithTests(bvLink("{before_test: second, state: down}"),
			"  - {name: second, node: client, target: 10.77.0.20:80}\n  - {name: second, node: client, target: 10.77.0.20:80}\n"),
			"matches 2 tests"},
		{"refuses a blank test name in a boundary scenario", bvWithTests(bvLink("{before_test: second, state: down}"),
			"  - {name: first, node: client, target: 10.77.0.20:80}\n  - {name: second, node: client, target: 10.77.0.20:80}\n  - {name: \"   \", node: client, target: 10.77.0.20:80}\n"),
			"needs every test named"},
		{"keeps a clock-only scenario with a blank name valid", bvWithTests(
			"faults:\n  - {type: scheduled_link, node: target, events: [{at: 0s, state: down}]}\n",
			"  - {name: \"   \", node: client, target: 10.77.0.20:80}\n"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario(strings.NewReader(tc.raw))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// Anchor resolution is a pure function of the validated scenario. Running it again
// must reach the same event in the same place, and must not rename a test. Full
// Validate is not repeated here: topology normalisation rejects a second pass for
// every topology, with or without anchors, which is pre-existing in topology.go.
func TestBoundaryResolutionIsRepeatable(t *testing.T) {
	s, err := ParseScenario(strings.NewReader(bvWithTests(
		bvLink("{before_test: second, state: down}"),
		"  - {name: first, node: client, target: 10.77.0.20:80}\n  - {name: second, node: client, target: 10.77.0.20:80}\n  - {node: client, target: 10.77.0.20:80}\n")))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{s.Tests[0].Name, s.Tests[1].Name, s.Tests[2].Name}
	first, err := resolveBoundaries(s.Faults, s.Tests, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := resolveBoundaries(s.Faults, s.Tests, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 || len(second) != 1 || first[0].test != second[0].test ||
		first[0].event.key() != second[0].event.key() {
		t.Fatalf("resolution changed between runs: %+v then %+v", first, second)
	}
	for i, want := range names {
		if s.Tests[i].Name != want {
			t.Fatalf("test %d renamed by resolution: %q, was %q", i, s.Tests[i].Name, want)
		}
	}
	if names[2] != "client 10.77.0.20:80" {
		t.Fatalf("synthesised name = %q", names[2])
	}
}

// A campaign adds clock faults, so it cannot share a scenario with anchors. The
// refusal holds on Validate, and on a scenario run without Validate.
func TestBoundaryAnchorsRefuseCampaigns(t *testing.T) {
	anchored := bvScenario(bvLink("{before_test: second, state: down}"))
	// Parsing validates; the campaign check runs before the campaign's own rules, so
	// an empty block is enough to reach it.
	if _, err := ParseScenario(strings.NewReader(anchored + "campaign: {}\n")); err == nil ||
		!strings.Contains(err.Error(), "cannot declare a campaign") {
		t.Fatalf("ParseScenario: %v", err)
	}
	s, err := ParseScenario(strings.NewReader(anchored))
	if err != nil {
		t.Fatal(err)
	}
	s.Campaign = &CampaignSpec{}
	env := &fakeEnv{}
	rep := Run(context.Background(), s, &fakeBackend{caps: supported(), env: env}, Options{Netdoc: "netdoc"})
	if !strings.Contains(rep.Error, "cannot declare a campaign") || env.execs != 0 || len(env.applied) != 0 {
		t.Fatalf("Run: error %q, execs %d, applied %d", rep.Error, env.execs, len(env.applied))
	}
}

// The hunt rule for a link down from the start means a clock event at offset zero.
// An anchored change is not one, even though its offset field is zero too.
func TestBoundaryIsNotAHuntClockOrigin(t *testing.T) {
	mutation := GeneratedMutation{ID: "link.transient_down", Node: "target", Segment: "lan"}
	down := func(anchor string) *Report {
		return &Report{Timeline: []FaultEventEvidence{{Result: EventApplied, Event: TimedEvent{
			Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: anchor}}}}
	}
	if mutationObserved(mutation, down(""), ObservedTruth{}) != true {
		t.Fatal("a clock-origin link down at offset zero must count")
	}
	if mutationObserved(mutation, down("second"), ObservedTruth{}) {
		t.Fatal("an anchored link down was counted as a clock-origin change")
	}
}

// Anchors and test names use the same canonical text, so the report can match them.
func TestBoundaryAnchorCanonicalTextMatchesTheTestName(t *testing.T) {
	const name = "second\x1b[31m  "
	events := canonicalTimeline([]FaultEventEvidence{{Result: EventSkipped, Event: TimedEvent{
		Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: name}}})
	outcome := canonicalTests([]TestOutcome{{Name: name}})
	if events[0].Event.BeforeTest != huntCanonicalText(name) || events[0].Event.BeforeTest != outcome[0].Name {
		t.Fatalf("anchor %q does not match the test name %q", events[0].Event.BeforeTest, outcome[0].Name)
	}
}

// bvEnv is the fake environment with a scripted answer from ApplyTimedEvent.
type bvEnv struct {
	*fakeEnv
	answer func(TimedEvent) (string, error)
}

func (e *bvEnv) ApplyTimedEvent(_ context.Context, event TimedEvent) (string, error) {
	return e.answer(event)
}

// bvBackend hands Run one fixed environment.
type bvBackend struct{ env Env }

func (b bvBackend) Capabilities(context.Context) Capabilities { return supported() }

func (b bvBackend) Prepare(context.Context, *Scenario, string) (Env, error) { return b.env, nil }

func bvParse(t *testing.T, raw string) *Scenario {
	t.Helper()
	s, err := ParseScenario(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKernelLinkReadback(t *testing.T) {
	const up = "2: veth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP"
	cases := []struct {
		name, raw string
		wantUp    bool
		wantErr   bool
	}{
		{"reads an up link", up, true, false},
		{"reads a down link", "2: veth0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN", false, false},
		{"reads a peer-qualified up link", "2: veth0@if3: <BROADCAST,UP> mtu 1500", true, false},
		{"reads a peer-qualified down link", "2: veth0@if3: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN", false, false},
		{"does not take LOWER_UP for UP", "2: veth0: <LOWER_UP> mtu 1500", false, false},
		{"refuses empty output", "", false, true},
		{"refuses output with no flag list", "2: veth0: mtu 1500 state DOWN", false, true},
		// The only brackets are an alias after the header, so they are not the flag list.
		{"refuses a down reading taken from an alias", "2: veth0: mtu 1500 alias <BROADCAST>", false, true},
		{"refuses a flag list placed after another field", "2: veth0: mtu 1500 <UP>", false, true},
		{"refuses a peer-qualified line whose flag list is not first", "2: veth0@if3: mtu 1500 <UP>", false, true},
		{"refuses two lines", up + "\n" + up, false, true},
		{"refuses another device's line", "2: veth1: <BROADCAST,UP> mtu 1500", false, true},
		{"refuses an empty flag list", "2: veth0: <> mtu 1500", false, true},
		{"refuses two flag lists", "2: veth0: <UP> mtu <1500>", false, true},
		{"refuses a flag containing a space", "2: veth0: <UP, LOWER_UP> mtu 1500", false, true},
		{"refuses output that names no interface", "garbage <UP>", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseKernelLinkFlags(tc.raw, "veth0")
			if (err != nil) != tc.wantErr || got != tc.wantUp {
				t.Fatalf("parseKernelLinkFlags = (%v, %v), want up=%v and error=%v", got, err, tc.wantUp, tc.wantErr)
			}
		})
	}
}

// A change that is not confirmed keeps no observation of its own. A readback that
// reads down with an error is not evidence of a down link, and an empty readback
// is not confirmation of one.
func TestBoundaryFailureKeepsNoObservation(t *testing.T) {
	answers := map[string]func(TimedEvent) (string, error){
		"reports an error with a readback": func(TimedEvent) (string, error) {
			return "kernel link up=false", errors.New("link did not settle")
		},
		"returns an empty readback": func(TimedEvent) (string, error) { return "", nil },
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}")))
			rep := Run(context.Background(), s, bvBackend{&bvEnv{fakeEnv: &fakeEnv{}, answer: answer}}, Options{Netdoc: "netdoc"})
			if len(rep.Timeline) != 1 || rep.Timeline[0].Result != EventFailed || rep.Timeline[0].Observed != "" {
				t.Fatalf("timeline = %+v", rep.Timeline)
			}
		})
	}
}

// Every requested change has a record on every exit path, and the record carries
// the fingerprint the run would report. A clock-only scenario keeps its legacy
// empty record on the same paths.
func TestBoundaryExitPathsRecordEveryChange(t *testing.T) {
	anchored := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}")))
	want := timelineFingerprint(timelineFrom(anchored.Faults))
	cases := []struct {
		name    string
		backend Backend
		opts    Options
	}{
		{"unsupported platform", &fakeBackend{caps: Capabilities{Backend: "fake", Reason: "no netns"}, env: &fakeEnv{}}, Options{Netdoc: "netdoc"}},
		{"prepare failure", &fakeBackend{caps: supported(), prepareErr: errors.New("no privileges")}, Options{Netdoc: "netdoc"}},
		{"fault injection failure", &fakeBackend{caps: supported(), env: &fakeEnv{faultErr: errors.New("no tc")}}, Options{Netdoc: "netdoc"}},
		{"hold abandons the run", bvBackend{&fakeEnv{}}, Options{Netdoc: "netdoc",
			Hold: func(context.Context, Env) error { return errors.New("held") }}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := Run(context.Background(), bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}"))), tc.backend, tc.opts)
			if rep.Error == "" || len(rep.Timeline) != 2 || rep.TimelineID != want {
				t.Fatalf("error %q, timeline %+v, id %q (want %q)", rep.Error, rep.Timeline, rep.TimelineID, want)
			}
			for i, e := range rep.Timeline {
				if e.Result != EventSkipped || !strings.Contains(e.State, "before test") {
					t.Fatalf("entry %d = %+v, want a skipped boundary change", i, e)
				}
			}
		})
	}
}

func TestClockOnlyEarlyExitKeepsTheLegacyRecord(t *testing.T) {
	clock := bvParse(t, bvScenario("faults:\n  - {type: scheduled_link, node: target, events: [{at: 0s, state: down}]}\n"))
	rep := Run(context.Background(), clock, &fakeBackend{caps: Capabilities{Backend: "fake", Reason: "no netns"}, env: &fakeEnv{}}, Options{Netdoc: "netdoc"})
	// finish turns a nil timeline into an empty list at HEAD as well, so the check is
	// on the entries, not on nil.
	if len(rep.Timeline) != 0 || rep.TimelineID != "" {
		t.Fatalf("clock-only early exit recorded timeline %+v id %q", rep.Timeline, rep.TimelineID)
	}
}

// A panic inside a change propagates to the report as it always has. The change in
// flight keeps a failed record, the rest are skipped, and cleanup still runs.
func TestBoundaryPanicKeepsEveryRecord(t *testing.T) {
	env := &bvEnv{fakeEnv: &fakeEnv{}, answer: func(TimedEvent) (string, error) { panic("kernel exploded") }}
	s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}")))
	rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if !strings.Contains(rep.Error, "simulator panic") {
		t.Fatalf("error = %q", rep.Error)
	}
	if len(rep.Timeline) != 2 || rep.Timeline[0].Result != EventFailed || rep.Timeline[1].Result != EventSkipped {
		t.Fatalf("timeline = %+v", rep.Timeline)
	}
	if env.cleanups != 1 {
		t.Fatalf("cleanups = %d, want 1", env.cleanups)
	}
}

// bvKernelSays answers a link change the way the netns backend does: with the state
// the kernel reports after readback.
func bvKernelSays(e TimedEvent) (string, error) {
	if e.State == LinkStateUp {
		return "kernel link up=true", nil
	}
	return "kernel link up=false", nil
}

// A change confirmed just before a cancellation stays on the record, and the test it
// preceded does not start.
func TestBoundaryCancellationAfterApplication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := &bvEnv{fakeEnv: &fakeEnv{}, answer: func(e TimedEvent) (string, error) {
		observed, err := bvKernelSays(e)
		cancel()
		return observed, err
	}}
	s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}")))
	rep := Run(ctx, s, bvBackend{env}, Options{Netdoc: "netdoc"})
	// The first test has no change before it, so it runs. The cancellation lands
	// during the change before the second test, which therefore never starts.
	if len(rep.Tests) != 1 || env.execs != 1 || !strings.Contains(rep.Error, "did not run") || rep.Result != ResultError {
		t.Fatalf("tests %d, execs %d, error %q", len(rep.Tests), env.execs, rep.Error)
	}
	if len(rep.Timeline) != 2 || rep.Timeline[0].Result != EventApplied ||
		rep.Timeline[0].Observed != "kernel link up=false" || rep.Timeline[1].Result != EventSkipped {
		t.Fatalf("timeline = %+v", rep.Timeline)
	}
}

// A cancelled run applies nothing: the change is recorded as skipped, not applied.
func TestBoundaryCancelledBeforeApplication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	env := &bvEnv{fakeEnv: &fakeEnv{}, answer: func(e TimedEvent) (string, error) {
		calls++
		return bvKernelSays(e)
	}}
	s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}")))
	rep := Run(ctx, s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if calls != 0 || len(rep.Timeline) != 2 || rep.Timeline[0].Result != EventSkipped ||
		rep.Timeline[1].Result != EventSkipped || !strings.Contains(rep.Error, "did not take effect") || rep.Result != ResultError {
		t.Fatalf("calls %d, error %q, timeline %+v", calls, rep.Error, rep.Timeline)
	}
}

// A diagnostic that times out under a live run context is a result, not a
// cancellation: the sequence goes on and the next change still applies.
func TestBoundaryContinuesAfterADiagnosticTimeout(t *testing.T) {
	env := &bvEnv{fakeEnv: &fakeEnv{timedOut: true}, answer: bvKernelSays}
	s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}, {before_test: third, state: up}")))
	rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if len(rep.Tests) != 3 || rep.Error != "" {
		t.Fatalf("tests %d, error %q", len(rep.Tests), rep.Error)
	}
	for i, e := range rep.Timeline {
		if e.Result != EventApplied {
			t.Fatalf("entry %d = %+v, want applied", i, e)
		}
	}
}

// Boundary evidence reports only times that exist. A skipped change has no applied
// time. A clock change keeps the legacy fields, zero offsets included.
func TestBoundaryEvidenceWireFields(t *testing.T) {
	anchored := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: "second"}
	clock := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown}
	cases := []struct {
		name       string
		evidence   FaultEventEvidence
		has, lacks []string
	}{
		{"a skipped change has no applied time",
			FaultEventEvidence{Event: anchored, State: anchored.summary(), Result: EventSkipped},
			nil, []string{"applied_offset_ms", "scheduled_offset_ms"}},
		{"an applied change has its applied time and no scheduled offset",
			FaultEventEvidence{Event: anchored, State: anchored.summary(), Result: EventApplied,
				AppliedOffset: Millis(5 * time.Millisecond), Observed: "kernel link up=false"},
			[]string{`"applied_offset_ms":5`}, []string{"scheduled_offset_ms"}},
		{"a skipped clock change keeps the legacy zero fields",
			FaultEventEvidence{Event: clock, State: clock.summary(), Result: EventSkipped},
			[]string{`"scheduled_offset_ms":0`, `"applied_offset_ms":0`, `"offset_ms":0`}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := json.Marshal(tc.evidence)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.has {
				if !strings.Contains(string(blob), want) {
					t.Fatalf("%s lacks %s", blob, want)
				}
			}
			for _, gone := range tc.lacks {
				if strings.Contains(string(blob), gone) {
					t.Fatalf("%s carries %s, which has no value for this change", blob, gone)
				}
			}
		})
	}
}

// Marshal and unmarshal agree on what a boundary change is, and a clock change
// keeps an offset of zero on the wire.
func TestBoundaryEvidenceRoundTrip(t *testing.T) {
	anchored := FaultEventEvidence{Event: TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan",
		State: LinkStateUp, BeforeTest: "third"}, State: "target/lan link up before test \"third\"", Result: EventSkipped}
	blob, err := json.Marshal(anchored)
	if err != nil {
		t.Fatal(err)
	}
	var back FaultEventEvidence
	if err := json.Unmarshal(blob, &back); err != nil {
		t.Fatal(err)
	}
	if back.Event.BeforeTest != "third" || back.Event.Offset != 0 || back.Result != EventSkipped || back.Event.State != LinkStateUp {
		t.Fatalf("round trip changed the change: %+v from %s", back, blob)
	}
	clockBlob, err := json.Marshal(TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(clockBlob), `"offset_ms":0`) {
		t.Fatalf("clock offset zero dropped: %s", clockBlob)
	}
}

// A change that panics keeps a record with the time its attempt began, not a
// made-up zero.
func TestBoundaryPanickedChangeKeepsItsAttemptTime(t *testing.T) {
	env := &bvEnv{fakeEnv: &fakeEnv{}, answer: func(TimedEvent) (string, error) { panic("kernel exploded") }}
	s := bvParse(t, bvScenario(bvLink("{before_test: second, state: down}")))
	rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if len(rep.Timeline) != 1 {
		t.Fatalf("timeline = %+v", rep.Timeline)
	}
	blob, err := json.Marshal(rep.Timeline[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"applied_offset_ms"`) || !strings.Contains(string(blob), `"result":"`+EventFailed+`"`) {
		t.Fatalf("panicked change record = %s", blob)
	}
}

// Within one fault the anchors must name strictly later tests, so one link cannot
// change twice before the same test or out of order.
func TestBoundaryAnchorsOrderWithinAFault(t *testing.T) {
	cases := []struct {
		name, faults, want string
	}{
		{"accepts increasing anchors", bvLink("{before_test: first, state: down}, {before_test: third, state: up}"), ""},
		{"refuses anchors out of order", bvLink("{before_test: third, state: down}, {before_test: first, state: up}"), "must name a later test than the event before it"},
		{"refuses two changes before one test", bvLink("{before_test: second, state: down}, {before_test: second, state: up}"), "must name a later test than the event before it"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario(strings.NewReader(bvScenario(tc.faults)))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// One link changes at most once before each test, across all faults. Different links
// may change at the same boundary.
func TestBoundaryLinkChangesOncePerTestAcrossFaults(t *testing.T) {
	sameLink := bvLink("{before_test: second, state: down}") +
		"  - {type: scheduled_link, node: target, events: [{before_test: second, state: up}]}\n"
	otherLink := bvLink("{before_test: second, state: down}") +
		"  - {type: scheduled_link, node: client, events: [{before_test: second, state: up}]}\n"

	_, err := ParseScenario(strings.NewReader(bvScenario(sameLink)))
	if err == nil || !strings.Contains(err.Error(), `already changes before test "second"`) {
		t.Fatalf("same link twice: error = %v", err)
	}
	if _, err := ParseScenario(strings.NewReader(bvScenario(otherLink))); err != nil {
		t.Fatalf("two different links at one boundary: %v", err)
	}
}

// The resolved order is by test index, then by the change's key, whichever order the
// faults were written in, and it does not change between calls.
func TestBoundaryResolutionOrderIsDeterministic(t *testing.T) {
	faults := bvLink("{before_test: third, state: down}") +
		"  - {type: scheduled_link, node: client, events: [{before_test: second, state: up}]}\n" +
		"  - {type: scheduled_link, node: target, events: [{before_test: second, state: down}]}\n"
	s := bvParse(t, bvScenario(faults))
	first, err := resolveBoundaries(s.Faults, s.Tests, false)
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 3; round++ {
		again, err := resolveBoundaries(s.Faults, s.Tests, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(again) != len(first) {
			t.Fatalf("round %d has %d changes, first had %d", round, len(again), len(first))
		}
		for i := range first {
			if again[i].test != first[i].test || again[i].event.key() != first[i].event.key() {
				t.Fatalf("round %d differs at %d", round, i)
			}
		}
	}
	for i := 1; i < len(first); i++ {
		a, b := first[i-1], first[i]
		if a.test > b.test || (a.test == b.test && a.event.key() > b.event.key()) {
			t.Fatalf("change %d sorts before change %d: %+v then %+v", i, i-1, b, a)
		}
	}
}

// Boundary changes count against the same timeline ceiling as clock events. A scenario
// has at most 32 tests and each link changes at most once before each test, so three
// nodes give sixty-four changes, which are accepted, and a sixty-fifth is refused.
func TestBoundaryTimelineCeiling(t *testing.T) {
	header := strings.Replace(bvHeader, "    - {name: target, address: 10.77.0.20}\n",
		"    - {name: target, address: 10.77.0.20}\n    - {name: aux, address: 10.77.0.30}\n", 1)
	var tests strings.Builder
	tests.WriteString("tests:\n")
	for i := 0; i < 32; i++ {
		fmt.Fprintf(&tests, "  - {name: t%d, node: client, target: 10.77.0.20:80}\n", i)
	}
	tests.WriteString("expect:\n  verdict: ok\n")

	fault := func(node string, first, last int) string {
		var events []string
		for i := first; i <= last; i++ {
			events = append(events, fmt.Sprintf("{before_test: t%d, state: down}", i))
		}
		return "  - {type: scheduled_link, node: " + node + ", events: [" + strings.Join(events, ", ") + "]}\n"
	}
	four := "faults:\n" + fault("target", 0, 15) + fault("target", 16, 31) +
		fault("client", 0, 15) + fault("client", 16, 31)
	five := four + fault("aux", 0, 0)

	if _, err := ParseScenario(strings.NewReader(header + four + tests.String())); err != nil {
		t.Fatalf("64 boundary changes: %v", err)
	}
	_, err := ParseScenario(strings.NewReader(header + five + tests.String()))
	if err == nil || !strings.Contains(err.Error(), "65 scheduled events, maximum is 64") {
		t.Fatalf("65 boundary changes: error = %v", err)
	}
}

// The clock fingerprints and wire events below are the phase 2 golden output. Anchors
// must never change a clock identity, so these stay as they were.
func TestClockFingerprintsArePinned(t *testing.T) {
	cases := []struct {
		name, faults, fingerprint string
		events                    []string
	}{
		{"clock-link-valid",
			"faults:\n  - {type: scheduled_link, node: server, events: [{at: 0ms, state: down}, {at: 50ms, state: up}]}\n",
			"c1a71c482f08eb2d",
			[]string{
				`{"offset_ms":0,"type":"scheduled_link","node":"server","segment":"lan","state":"down"}`,
				`{"offset_ms":50,"type":"scheduled_link","node":"server","segment":"lan","state":"up"}`,
			}},
		{"clock-link-zero-only",
			"faults:\n  - {type: scheduled_link, node: server, events: [{at: 0s, state: up}]}\n",
			"46710c878edb9a71",
			[]string{`{"offset_ms":0,"type":"scheduled_link","node":"server","segment":"lan","state":"up"}`}},
		{"clock-netem-valid",
			"faults:\n  - {type: scheduled_netem, node: client, events: [{at: 0ms, latency: 5ms}, {at: 30ms, loss_percent: 100}]}\n",
			"90debffebca0055e",
			[]string{
				`{"offset_ms":0,"type":"scheduled_netem","node":"client","segment":"lan","latency_ms":5}`,
				`{"offset_ms":30,"type":"scheduled_netem","node":"client","segment":"lan","loss_percent":100}`,
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(minimalScenario, "tests:", tc.faults+"tests:", 1)
			s, err := ParseScenario(strings.NewReader(raw))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			tl := timelineFrom(s.Faults)
			if got := timelineFingerprint(tl); got != tc.fingerprint {
				t.Fatalf("fingerprint = %s, want %s", got, tc.fingerprint)
			}
			if len(tl) != len(tc.events) {
				t.Fatalf("%d events, want %d", len(tl), len(tc.events))
			}
			for i, e := range tl {
				blob, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				if string(blob) != tc.events[i] {
					t.Fatalf("event %d = %s, want %s", i, blob, tc.events[i])
				}
			}
		})
	}
}

// bvNamedTests lists tests by exact name, in the order given.
func bvNamedTests(names ...string) string {
	var b strings.Builder
	b.WriteString("tests:\n")
	for _, n := range names {
		fmt.Fprintf(&b, "  - {name: %s, node: client, target: 10.77.0.20:80}\n", strconv.Quote(n))
	}
	b.WriteString("expect:\n  verdict: ok\n")
	return b.String()
}

// One event whose anchor imitates two events must not share an identity with them.
// Before the anchor restriction, the forged scenario parsed and hashed the same.
func TestBoundaryAnchorNamesCannotForgeAnIdentity(t *testing.T) {
	legit := bvParse(t, bvHeader+bvLink("{before_test: a, state: down}, {before_test: x, state: up}")+bvNamedTests("a", "x"))
	events := timelineFrom(legit.Faults)
	forged := "a\n" + events[1].key()
	raw := bvHeader + "faults:\n  - {type: scheduled_link, node: target, events: [{before_test: " +
		strconv.Quote(forged) + ", state: down}]}\n" + bvNamedTests(forged)
	s, err := ParseScenario(strings.NewReader(raw))
	if err == nil {
		t.Fatalf("forged anchor accepted: identity %s, two-event identity %s",
			timelineFingerprint(timelineFrom(s.Faults)), timelineFingerprint(events))
	}
	if !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("error = %v, want a control-character refusal", err)
	}
}

// The same requested changes, with the tests listed in opposite orders, run in
// opposite orders. The identity must follow the order that ran.
func TestBoundaryIdentityFollowsExecutionOrder(t *testing.T) {
	forward := bvHeader + bvLink("{before_test: first, state: down}, {before_test: second, state: up}") +
		bvNamedTests("first", "second", "third")
	reverse := bvHeader + bvLink("{before_test: second, state: up}, {before_test: first, state: down}") +
		bvNamedTests("second", "first", "third")
	run := func(raw string) *Report {
		env := &bvEnv{fakeEnv: &fakeEnv{}, answer: bvKernelSays}
		rep := Run(context.Background(), bvParse(t, raw), bvBackend{env}, Options{Netdoc: "netdoc"})
		if rep.Error != "" || len(rep.Timeline) != 2 {
			t.Fatalf("error %q, timeline %+v", rep.Error, rep.Timeline)
		}
		return rep
	}
	a, b := run(forward), run(reverse)
	if a.Timeline[0].Event.BeforeTest != "first" || b.Timeline[0].Event.BeforeTest != "second" {
		t.Fatalf("execution orders are not opposite: %q then %q", a.Timeline[0].Event.BeforeTest, b.Timeline[0].Event.BeforeTest)
	}
	executed := func(r *Report) string {
		var events []TimedEvent
		for _, item := range r.Timeline {
			events = append(events, item.Event)
		}
		return timelineFingerprint(events)
	}
	if a.TimelineID != executed(a) || b.TimelineID != executed(b) {
		t.Fatalf("identity does not follow the run: forward %s (ran %s), reverse %s (ran %s)",
			a.TimelineID, executed(a), b.TimelineID, executed(b))
	}
	if a.TimelineID == b.TimelineID {
		t.Fatalf("opposite execution orders share identity %s", a.TimelineID)
	}
}

// An unusable flag list is refused whichever state the change asked for. A usable
// reading is accepted only when it matches that state.
func TestKernelLinkReadingForBothStates(t *testing.T) {
	const upLine = "2: veth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP"
	const downLine = "2: veth0: <BROADCAST,MULTICAST> mtu 1500 state DOWN"
	cases := []struct {
		name, readback string
		upOK, downOK   bool
	}{
		{"an up reading", upLine, true, false},
		{"a down reading", downLine, false, true},
		{"no flag list", "2: veth0: mtu 1500 state DOWN", false, false},
		{"empty output", "", false, false},
		{"another device", "2: veth1: <BROADCAST,UP> mtu 1500", false, false},
		{"two flag lists", "2: veth0: <UP> mtu <1500>", false, false},
		{"an empty flag", "2: veth0: <UP,> mtu 1500", false, false},
	}
	for _, tc := range cases {
		for _, want := range []string{LinkStateUp, LinkStateDown} {
			observed, err := kernelLinkReading(tc.readback, "veth0", want)
			wantOK := tc.upOK
			if want == LinkStateDown {
				wantOK = tc.downOK
			}
			if (err == nil) != wantOK {
				t.Fatalf("%s asking for %s: error = %v, want accepted=%v", tc.name, want, err, wantOK)
			}
			if err == nil && observed != "kernel link up="+strconv.FormatBool(want == LinkStateUp) {
				t.Fatalf("%s asking for %s: reading %q", tc.name, want, observed)
			}
		}
	}
}

// A change that reads back the wrong state is a failure. It keeps no observation.
// An error the environment returns is kept with its control bytes removed.
func TestBoundaryFailureKeepsNoObservationAndNoControlBytes(t *testing.T) {
	cases := []struct {
		name   string
		answer func(TimedEvent) (string, error)
		want   string
	}{
		{"a wrong state", func(TimedEvent) (string, error) { return "kernel link up=false", nil }, "does not confirm"},
		{"an error with a NUL", func(TimedEvent) (string, error) {
			return "kernel link up=false", errors.New("link\x00 failed")
		}, "failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := &bvEnv{fakeEnv: &fakeEnv{}, answer: tc.answer}
			s := bvParse(t, bvScenario(bvLink("{before_test: second, state: up}")))
			rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
			if len(rep.Timeline) != 1 {
				t.Fatalf("timeline = %+v", rep.Timeline)
			}
			item := rep.Timeline[0]
			if item.Result != EventFailed || item.Observed != "" || !strings.Contains(item.Error, tc.want) {
				t.Fatalf("evidence = %+v", item)
			}
			if rep.Result != ResultError {
				t.Fatalf("a failed boundary change reported result %s", rep.Result)
			}
			if strings.ContainsRune(item.Error, 0) {
				t.Fatalf("error carries a raw NUL: %q", item.Error)
			}
		})
	}
}

// A programmatic scenario that never passed Validate still cannot mix clock and
// boundary triggers. Run refuses it before anything is applied.
func TestBoundaryMixedTriggersRefusedOnTheRunPath(t *testing.T) {
	s := &Scenario{
		Tests: []Test{
			{Name: "first", Node: "client", Target: "10.77.0.20:80"},
			{Name: "second", Node: "client", Target: "10.77.0.20:80"},
		},
		Faults: []Fault{
			{Type: FaultScheduledLink, Node: "target", Events: []ScheduledEvent{{At: "0ms", State: LinkStateDown}}},
			{Type: FaultScheduledLink, Node: "target", Events: []ScheduledEvent{{BeforeTest: "second", State: LinkStateUp}}},
		},
	}
	env := &fakeEnv{}
	rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if !strings.Contains(rep.Error, "mix at and before_test") || rep.Result != ResultError || env.execs != 0 || len(env.applied) != 0 {
		t.Fatalf("error %q, result %s, execs %d, applied %d", rep.Error, rep.Result, env.execs, len(env.applied))
	}
}

// Validating a test twice must not turn its synthesized name into an explicit one,
// so an anchor on that name is still refused.
func TestBoundaryAnchorNamesStaySynthesizedAcrossValidation(t *testing.T) {
	nodes := map[string]*Node{"client": {Name: "client"}}
	tests := []Test{{Node: "client", Target: "10.77.0.20:80"}}
	for round := 0; round < 2; round++ {
		if err := tests[0].validate(nodes); err != nil {
			t.Fatal(err)
		}
	}
	if !tests[0].generatedName || tests[0].Name != "client 10.77.0.20:80" {
		t.Fatalf("after two validations: generated %v, name %q", tests[0].generatedName, tests[0].Name)
	}
	if _, err := testIndex(tests, "client 10.77.0.20:80"); err == nil || !strings.Contains(err.Error(), "no name of its own") {
		t.Fatalf("anchor on a synthesized name: error = %v", err)
	}
}

// before_test must be a YAML string. An unquoted number or boolean is refused, so
// it cannot decode into the name of a test that happens to share its spelling.
func TestBoundaryAnchorMustBeAYAMLString(t *testing.T) {
	cases := []struct {
		name, event, want string
	}{
		{"an unquoted number", "{before_test: 1, state: down}", "before_test must be a YAML string"},
		{"an unquoted boolean", "{before_test: true, state: down}", "before_test must be a YAML string"},
		{"a null", "{before_test: ~, state: down}", "before_test must be a YAML string"},
		{"a quoted number", `{before_test: "1", state: down}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario(strings.NewReader(bvHeader + bvLink(tc.event) + bvNamedTests("1", "true")))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// An applied change has no error. The placeholder that marks an attempt as unfinished
// must not survive a confirmed application.
func TestBoundaryAppliedEventHasNoError(t *testing.T) {
	env := &bvEnv{fakeEnv: &fakeEnv{}, answer: bvKernelSays}
	s := bvParse(t, bvScenario(bvLink("{before_test: first, state: down}, {before_test: second, state: up}")))
	rep := Run(context.Background(), s, bvBackend{env}, Options{Netdoc: "netdoc"})
	if rep.Error != "" || len(rep.Timeline) != 2 {
		t.Fatalf("error %q, timeline %+v", rep.Error, rep.Timeline)
	}
	for i, item := range rep.Timeline {
		if item.Result != EventApplied || item.Error != "" {
			t.Fatalf("applied event %d has result %s and error %q", i, item.Result, item.Error)
		}
	}
}

// D5. A struct-level boundary event, built without parsing, can carry a name with a
// control byte, and its key then read as two events. Every control byte is covered. An
// ordinary timeline keeps its identity.
func TestBoundaryKeyEscapesControlBytesInNames(t *testing.T) {
	down := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: "a"}
	up := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "x"}
	two := timelineFingerprint([]TimedEvent{down, up})
	if two != "569095f03cdea687" {
		t.Fatalf("ordinary two-event identity = %s, want 569095f03cdea687", two)
	}
	for _, c := range []string{"\x00", "\n", "\r", "\t", "\x7f", "\x1b", "\u0085"} {
		forged := down
		forged.BeforeTest = "a" + c + up.key()
		if got := timelineFingerprint([]TimedEvent{forged}); got == two {
			t.Fatalf("control byte %q: one forged event shares identity %s with two events", c, two)
		}
	}
	// A name that spells out the escaped form is an ordinary name, and it must not
	// collide with the escaped key for the same bytes.
	escaped := down
	escaped.BeforeTest = "a\n" + up.key()
	literal := down
	literal.BeforeTest = strconv.Quote(escaped.BeforeTest)
	if timelineFingerprint([]TimedEvent{escaped}) == timelineFingerprint([]TimedEvent{literal}) {
		t.Fatal("an escaped key collides with an ordinary name spelled the same way")
	}
}

// keyPayload is one value for a free-text field, with a label that names it in a failure.
type keyPayload struct{ label, value string }

// keyPayloads are the values a free-text field can hold once the canonical key must
// stay unambiguous: empty and ordinary text, every delimiter class, the escape marker,
// literal escape sequences, invalid UTF-8, and every C0 and C1 control byte.
func keyPayloads(forged string) []keyPayload {
	ps := []keyPayload{
		{"empty", ""},
		{"ordinary", "value"},
		{"space", "a b"},
		{"non-ascii", "café"},
		{"raw-NUL", "a\x00b"},
		{"raw-LF", "a\nb"},
		{"raw-CRLF", "a\r\nb"},
		{"raw-NEL", "a\u0085b"},
		{"raw-marker", "\x01abc"},
		{"marker-then-quoted-LF", "\x01" + strconv.Quote("\n")},
		{"literal-marker-then-quoted-LF", `\x01"\n"`},
		{"quoted-LF-as-text", strconv.Quote("a\nb")},
		{"invalid-UTF-8", "\xff"},
		{"forged-pair", forged},
	}
	for c := rune(0); c <= 0x1f; c++ {
		ps = append(ps, keyPayload{fmt.Sprintf("C0-%02x", c), "a" + string(c) + "b"})
	}
	for c := rune(0x7f); c <= 0x9f; c++ {
		ps = append(ps, keyPayload{fmt.Sprintf("C1-%02x", c), "a" + string(c) + "b"})
	}
	return ps
}

// freeTextField is one free-text field of a timed event and how a test sets it.
type freeTextField struct {
	name string
	set  func(e *TimedEvent, v string)
}

// Every free-text field of a timed event must keep the key stream unambiguous: no raw
// newline, the same separator count as an ordinary event of its shape, and no two
// different values sharing a key. Programmatic events reach key() without scenario
// validation, so the payloads are fed straight in.
func TestEveryFreeTextFieldKeepsTheKeyStreamUnambiguous(t *testing.T) {
	fields := []freeTextField{
		{"Type", func(e *TimedEvent, v string) { e.Type = v }},
		{"Node", func(e *TimedEvent, v string) { e.Node = v }},
		{"Segment", func(e *TimedEvent, v string) { e.Segment = v }},
		{"Service", func(e *TimedEvent, v string) { e.Service = v }},
		{"Outcome", func(e *TimedEvent, v string) { e.Outcome = v }},
		{"State", func(e *TimedEvent, v string) { e.State = v }},
		{"BeforeTest", func(e *TimedEvent, v string) { e.BeforeTest = v }},
	}
	base := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", Service: "svc",
		Outcome: DNSOutcomeAnswer, State: LinkStateDown, BeforeTest: "a"}
	clock := base
	clock.BeforeTest = ""
	// A boundary event adds exactly two fields to a clock event, so its key holds
	// exactly two more separators.
	if got, want := strings.Count(base.key(), "\x00"), strings.Count(clock.key(), "\x00")+2; got != want {
		t.Fatalf("boundary key has %d separators, want %d (clock key plus two fields)", got, want)
	}
	legitUp := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "x"}
	forged := "down\x00before_test\x00a\n" + legitUp.key()
	for _, f := range fields {
		t.Run(f.name, func(t *testing.T) {
			want := strings.Count(base.key(), "\x00")
			seen := map[string]string{}
			for _, p := range keyPayloads(forged) {
				if f.name == "BeforeTest" && p.label == "empty" {
					continue // an empty name is a clock event, a different shape
				}
				e := base
				f.set(&e, p.value)
				k := e.key()
				if strings.Contains(k, "\n") {
					t.Errorf("%s %s: a raw newline reaches the key", f.name, p.label)
				}
				if n := strings.Count(k, "\x00"); n != want {
					t.Errorf("%s %s: key has %d separators, want %d", f.name, p.label, n, want)
				}
				if prev, ok := seen[k]; ok && prev != p.value {
					t.Errorf("%s: %q and %q share one key", f.name, prev, p.value)
				}
				seen[k] = p.value
			}
		})
	}
}

// The forgery that ran through State: one event whose State carries the two-event
// stream of the anchored pair. It must not take the pair's identity.
func TestForgedStateCannotImitateTheAnchoredPair(t *testing.T) {
	legitDown := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: "a"}
	legitUp := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "x"}
	if got := timelineFingerprint([]TimedEvent{legitDown, legitUp}); got != "569095f03cdea687" {
		t.Fatalf("legitimate anchored pair = %s, want 569095f03cdea687", got)
	}
	forged := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan",
		State: "down\x00before_test\x00a\n" + legitUp.key()}
	if got := timelineFingerprint([]TimedEvent{forged}); got == "569095f03cdea687" {
		t.Fatalf("forged State shares identity %s with the anchored pair", got)
	}
}

// An ordinary anchored event keeps its legacy key bytes. Changing them would move every
// identity already recorded for that anchor.
func TestOrdinaryBoundaryKeyKeepsItsLegacyBytes(t *testing.T) {
	e := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateDown, BeforeTest: "a"}
	want := strings.Join([]string{"00000000000000000000", "scheduled_link", "target", "lan", "", "0", "0",
		"0.00", "0", "", "0", "down", "before_test", "a"}, "\x00")
	if got := e.key(); got != want {
		t.Fatalf("ordinary anchored key = %q, want %q", got, want)
	}
}

// A link up accepts the kernel reading with the note that follows it, and nothing
// else: the readback must still be the kernel's state for the requested link state.
func TestBoundaryReadbackAcceptsRestoreNote(t *testing.T) {
	up := TimedEvent{Type: FaultScheduledLink, Node: "target", Segment: "lan", State: LinkStateUp, BeforeTest: "a"}
	for _, obs := range []string{"kernel link up=true", "kernel link up=true; no captured state to restore", "kernel link up=true; restored 2 address(es) and 1 route(s), verified"} {
		if err := confirmBoundaryReadback(up, obs); err != nil {
			t.Errorf("%q refused: %v", obs, err)
		}
	}
	for _, obs := range []string{"kernel link up=false", "kernel link up=truex", "kernel link up=true;"} {
		if err := confirmBoundaryReadback(up, obs); err == nil {
			t.Errorf("%q accepted for a link up", obs)
		}
	}
}
