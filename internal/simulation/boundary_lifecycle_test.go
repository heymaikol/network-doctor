package simulation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Boundary lifecycle tests. They drive the public Run path against a private
// environment, so nothing here needs a namespace or a privilege.
//
// Every test here must execute. A tree without the before_test contract fails
// the anchored tests at parse time, with the parser's own message. Nothing
// skips. Clock-based (at) events appear only in the legacy guards, and no
// scenario mixes the two, because the contract rejects a mix.

// boundaryWatchdog is how long a test waits for a run before failing. It is a
// deadline for a hung run, not a timing assumption: a healthy run finishes in
// milliseconds.
const boundaryWatchdog = 30 * time.Second

// Test names. Anchors name exactly one of these, so a test is renamed here and
// nowhere else.
const (
	nameBaseline = "baseline"
	nameOutage   = "outage"
	nameRecovery = "recovery"
	nameFinal    = "final"
)

var standardTests = []string{nameBaseline, nameOutage, nameRecovery}

// boundaryEnv is a private Env over the shared fakeEnv. It keeps one ordered
// trace of what the runner and the environment did. Link state is a small
// kernel model, and each apply reads it back in the approved form.
type boundaryEnv struct {
	*fakeEnv
	mu sync.Mutex
	// trace is the order in which things happened: "hold", "apply <node>
	// <state>", "exec N", and last "cleanup".
	trace []string
	// confirmed lists the applies whose readback matched the request. changed
	// lists every apply that reached the kernel, confirmed or not.
	confirmed []string
	changed   []string
	// kernel is each node's link state. opFail makes ip link set fail, which
	// leaves the kernel unchanged. misread makes the kernel change while the
	// readback reports the opposite state.
	kernel  map[string]bool
	opFail  map[string]error
	misread map[string]bool
	// observed replaces the approved observation for an apply that otherwise
	// succeeds, to test an environment that reports a different form.
	observed map[string]string
	// block names an apply that waits for its context, as ip does once it is
	// cancelled. entered is closed when that apply starts.
	block     string
	entered   chan struct{}
	enterOnce sync.Once
	// cancelAfterApply cancels the run once that apply is confirmed.
	cancelAfterApply string
	// runs counts diagnostic executions. cancelAfter, blockExec and panicAt each
	// act on one execution number; zero disables each. blockExec never answers
	// and ends only at its own deadline.
	runs        int
	cancelAfter int
	blockExec   int
	panicAt     int
	cancel      context.CancelFunc
	// evidenceErr is returned by Evidence, to test a failure after the tests.
	evidenceErr error
	// pairKey, when it matches an apply, reports pairObs with pairErr, as an apply
	// whose restore is incomplete does: the kernel reads the state, and an error is returned.
	pairKey, pairObs string
	pairErr          error
}

func newBoundaryEnv() *boundaryEnv {
	return &boundaryEnv{
		fakeEnv:  &fakeEnv{stdout: okReport},
		kernel:   map[string]bool{"client": true, "server": true},
		opFail:   map[string]error{},
		misread:  map[string]bool{},
		observed: map[string]string{},
		entered:  make(chan struct{}),
	}
}

// ApplyTimedEvent models ip link set followed by the readback. The observation
// is "kernel link up=<bool>", the approved form, and it reports what the kernel
// read back. An operation that fails returns an error and no observation. The
// runner, not this fake, decides whether a readback confirms the request.
func (e *boundaryEnv) ApplyTimedEvent(ctx context.Context, event TimedEvent) (string, error) {
	key := event.Node + " " + event.State
	e.note("apply " + key)
	if key == e.block {
		e.enterOnce.Do(func() { close(e.entered) })
		<-ctx.Done()
		return "", ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if key == e.pairKey {
		e.kernel[event.Node] = event.State == LinkStateUp
		e.changed = append(e.changed, key)
		return e.pairObs, e.pairErr
	}
	if err := e.opFail[key]; err != nil {
		return "", err
	}
	want := event.State == LinkStateUp
	e.kernel[event.Node] = want
	e.changed = append(e.changed, key)
	// The readback is what the kernel reports. A misread reports the state
	// opposite to the one the link reached, and the runner must refuse it.
	seen := e.kernel[event.Node]
	if e.misread[key] {
		seen = !seen
	}
	observation := "kernel link up=" + strconv.FormatBool(seen)
	if obs, ok := e.observed[key]; ok {
		observation = obs
	}
	if seen == want {
		e.confirmed = append(e.confirmed, key)
		if key == e.cancelAfterApply {
			e.cancel()
		}
	}
	return observation, nil
}

func (e *boundaryEnv) Exec(ctx context.Context, node string, argv, env []string) ExecResult {
	e.mu.Lock()
	e.runs++
	n := e.runs
	e.trace = append(e.trace, fmt.Sprintf("exec %d", n))
	e.mu.Unlock()
	if n == e.panicAt {
		panic("probe exploded")
	}
	if n == e.blockExec {
		<-ctx.Done()
		return ExecResult{TimedOut: true, Err: ctx.Err()}
	}
	// Only the scripted outage above times out. A healthy diagnostic answers from
	// the script, so the per-test deadline must not turn that answer into a timeout
	// when the test goroutine is descheduled past it. Parent cancellation is still
	// reported as cancellation.
	if err := ctx.Err(); errors.Is(err, context.Canceled) {
		return ExecResult{Err: err, Cancelled: true}
	}
	res := e.fakeEnv.Exec(context.WithoutCancel(ctx), node, argv, env)
	if n == e.cancelAfter {
		e.cancel()
	}
	return res
}

func (e *boundaryEnv) Evidence(ctx context.Context) (Evidence, error) {
	if e.evidenceErr != nil {
		return Evidence{}, e.evidenceErr
	}
	return e.fakeEnv.Evidence(ctx)
}

func (e *boundaryEnv) Cleanup(ctx context.Context, keep bool) CleanupInfo {
	e.note("cleanup")
	return e.fakeEnv.Cleanup(ctx, keep)
}

func (e *boundaryEnv) note(entry string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.trace = append(e.trace, entry)
}

func (e *boundaryEnv) snapshot() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.trace...)
}

// count returns how many trace entries equal entry.
func (e *boundaryEnv) count(entry string) int {
	n := 0
	for _, got := range e.snapshot() {
		if got == entry {
			n++
		}
	}
	return n
}

// boundaryBackend hands a Run the private environment and nothing else.
type boundaryBackend struct{ env *boundaryEnv }

func (b *boundaryBackend) Capabilities(context.Context) Capabilities { return supported() }

func (b *boundaryBackend) Prepare(context.Context, *Scenario, string) (Env, error) {
	return b.env, nil
}

// assertBoundaryLifecycle holds for every run here: cleanup ran exactly once,
// and it is the last thing the trace records, so nothing touched the topology
// after cleanup began.
func assertBoundaryLifecycle(t *testing.T, env *boundaryEnv) {
	t.Helper()
	trace := env.snapshot()
	if len(trace) == 0 || trace[len(trace)-1] != "cleanup" {
		t.Errorf("cleanup is not the last event: %v", trace)
	}
	if env.cleanups != 1 {
		t.Errorf("cleanups = %d, want 1", env.cleanups)
	}
}

// boundaryYAML writes the two-node scenario. Every test runs from the client,
// and the faults act on the server's link. Tests carry the names that anchors
// refer to.
func boundaryYAML(faults []string, names []string) string {
	var b strings.Builder
	b.WriteString("name: boundary\ntopology:\n  nodes:\n")
	b.WriteString("    - {name: client, role: client, address: 10.77.0.10, gateway: 10.77.0.1}\n")
	b.WriteString("    - {name: server, address: 10.77.0.1}\n")
	if len(faults) > 0 {
		b.WriteString("faults:\n")
		for _, f := range faults {
			b.WriteString("  - " + f + "\n")
		}
	}
	b.WriteString("tests:\n")
	for _, name := range names {
		fmt.Fprintf(&b, "  - {name: %s, node: client, target: example.test:80}\n", name)
	}
	b.WriteString("expect:\n  verdict: ok\n")
	return b.String()
}

// linkFault is one scheduled_link fault over the given events.
func linkFault(node string, events ...string) string {
	return fmt.Sprintf("{type: scheduled_link, node: %s, events: [%s]}", node, strings.Join(events, ", "))
}

// timedLink spells a clock-based link event. Only the legacy guards use it.
func timedLink(at, state string) string {
	return fmt.Sprintf("{at: %s, state: %s}", at, state)
}

// anchoredLink spells a link event anchored to a named test, using the
// before_test key the contract adds. The anchored tests build faults only
// through this helper.
func anchoredLink(test, state string) string {
	return fmt.Sprintf("{before_test: %s, state: %s}", test, state)
}

// boundaryScenario parses a scenario that uses only clock-based events, which
// every tree must accept.
func boundaryScenario(t *testing.T, faults []string, names []string) *Scenario {
	t.Helper()
	s, err := ParseScenario(strings.NewReader(boundaryYAML(faults, names)))
	if err != nil {
		t.Fatalf("scenario: %v", err)
	}
	return s
}

// anchoredScenario parses a scenario whose link events are anchored to named
// tests. A rejection fails the test on any tree that lacks the contract.
func anchoredScenario(t *testing.T, faults []string, names []string) *Scenario {
	t.Helper()
	s, err := ParseScenario(strings.NewReader(boundaryYAML(faults, names)))
	if err != nil {
		t.Fatalf("anchored scenario rejected: %v", err)
	}
	return s
}

// rejectionOf returns why a scenario is rejected. A scenario that parses fails
// the test: a mixed or misnamed scenario must never reach Run.
func rejectionOf(t *testing.T, faults []string, names []string) string {
	t.Helper()
	_, err := ParseScenario(strings.NewReader(boundaryYAML(faults, names)))
	if err == nil {
		t.Fatal("scenario was accepted, want it rejected")
	}
	return err.Error()
}

// outageScenario takes the server link down before the outage test and back up
// before the recovery test.
func outageScenario(t *testing.T) *Scenario {
	t.Helper()
	return anchoredScenario(t, []string{linkFault("server",
		anchoredLink(nameOutage, LinkStateDown), anchoredLink(nameRecovery, LinkStateUp))}, standardTests)
}

// startBoundaryRun runs the scenario on its own goroutine, so a test can act on
// the environment while the run is in flight.
func startBoundaryRun(ctx context.Context, s *Scenario, env *boundaryEnv, opts Options) <-chan *Report {
	done := make(chan *Report, 1)
	go func() { done <- Run(ctx, s, &boundaryBackend{env: env}, opts) }()
	return done
}

func awaitBoundaryRun(t *testing.T, done <-chan *Report) *Report {
	t.Helper()
	select {
	case rep := <-done:
		return rep
	case <-time.After(boundaryWatchdog):
		t.Fatal("the run did not return: a run must release itself even when a fault cannot finish")
		return nil
	}
}

func runBoundary(t *testing.T, s *Scenario, env *boundaryEnv) *Report {
	t.Helper()
	return awaitBoundaryRun(t, startBoundaryRun(context.Background(), s, env, Options{Netdoc: "netdoc"}))
}

// awaitSignal waits for the environment to reach a step the test depends on.
func awaitSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(boundaryWatchdog):
		t.Fatal("the environment never reached the step the test waits for")
	}
}

// linkEvidence returns the timeline entries for one link event, in order.
func linkEvidence(rep *Report, node, state string) []FaultEventEvidence {
	var out []FaultEventEvidence
	for _, item := range rep.Timeline {
		if item.Event.Type == FaultScheduledLink && item.Event.Node == node && item.Event.State == state {
			out = append(out, item)
		}
	}
	return out
}

// onlyLinkEvidence returns the single timeline entry for a link event. A missing
// entry or a duplicate fails the test.
func onlyLinkEvidence(t *testing.T, rep *Report, node, state string) FaultEventEvidence {
	t.Helper()
	events := linkEvidence(rep, node, state)
	if len(events) != 1 {
		t.Fatalf("%s %s has %d timeline entries, want exactly 1: %+v", node, state, len(events), events)
	}
	return events[0]
}

// assertStoppedAt checks the behaviour of a boundary failure: the run ends in
// ERROR, its error names the test the run stopped before, and the error carries
// the cause. The wording around those facts is not part of the contract, so the
// sentence is not matched. An empty cause matches any error.
func assertStoppedAt(t *testing.T, rep *Report, test, cause string) {
	t.Helper()
	if rep.Result != ResultError {
		t.Errorf("result = %s, want ERROR", rep.Result)
	}
	if !strings.Contains(rep.Error, fmt.Sprintf("%q", test)) || !strings.Contains(rep.Error, cause) {
		t.Errorf("error = %q, want it to name the test %q and carry %q", rep.Error, test, cause)
	}
}

func joined(list []string) string { return strings.Join(list, ";") }

var errLinkRefused = errors.New("ip link set: RTNETLINK answers: Operation not permitted")

// legacyTests are the names for the clock-based guards, which predate names.
var legacyTests = []string{"first", "second"}

// Clock-based events keep their own failure rule: a failed timed link is
// recorded and the run goes on. The anchored contract must not change that.
func TestLegacyTimedLinkFailureDoesNotAbortLaterTests(t *testing.T) {
	s := boundaryScenario(t, []string{linkFault("server", timedLink("0ms", LinkStateDown))}, legacyTests)
	env := newBoundaryEnv()
	env.opFail["server down"] = errors.New("ip link set: Operation not permitted")
	rep := runBoundary(t, s, env)
	if env.runs != 2 {
		t.Errorf("runs = %d, want 2: a failed timed event must not stop later tests", env.runs)
	}
	// The run result is logged, not asserted. Whether a failed clock-based event
	// changes it is the open result decision (F-4), and this test does not impose it.
	t.Logf("legacy result for a failed timed link on this tree: result=%s error=%q", rep.Result, rep.Error)
	events := linkEvidence(rep, "server", LinkStateDown)
	if len(events) != 1 || events[0].Result != EventFailed || !strings.Contains(events[0].Error, "Operation not permitted") {
		t.Errorf("timed evidence = %+v", events)
	}
	assertBoundaryLifecycle(t, env)
}

// A clock-based event that has not come due when the run ends is recorded as
// skipped and is never applied. The run result is logged, not asserted (F-4).
func TestLegacyPendingTimedEventIsSkippedAtRunEnd(t *testing.T) {
	s := boundaryScenario(t, []string{linkFault("server", timedLink("30s", LinkStateUp))}, legacyTests)
	env := newBoundaryEnv()
	rep := runBoundary(t, s, env)
	if n := env.count("apply server up"); n != 0 {
		t.Errorf("a pending timed event was applied %d times after the run ended", n)
	}
	events := linkEvidence(rep, "server", LinkStateUp)
	if len(events) != 1 || events[0].Result != EventSkipped {
		t.Errorf("pending timed evidence = %+v, want one skipped event", events)
	}
	t.Logf("legacy result for a pending timed link on this tree: result=%s error=%q", rep.Result, rep.Error)
	if env.runs != 2 {
		t.Errorf("runs = %d, want 2", env.runs)
	}
	assertBoundaryLifecycle(t, env)
}

// The anchored contract. Every test below parses its scenario, and none skips.

// The anchored key must parse, bound to a test by name.
func TestBoundaryAnchoredKeyParsesByTestName(t *testing.T) {
	anchoredScenario(t, []string{linkFault("server", anchoredLink(nameOutage, LinkStateDown))}, standardTests)
}

// A boundary and a clock event may not share a fault.
func TestBoundaryRejectsClockAndBoundaryInOneFault(t *testing.T) {
	fault := linkFault("server", timedLink("0s", LinkStateDown), anchoredLink(nameOutage, LinkStateUp))
	if msg := rejectionOf(t, []string{fault}, standardTests); !strings.Contains(msg, "mix") {
		t.Errorf("rejection = %q, want it to say the fault cannot mix the two", msg)
	}
}

// A boundary and a clock event may not share a scenario, even across faults.
// The contract's exact wording is not given, so the check asks only that the
// rejection names the mix.
func TestBoundaryRejectsClockAndBoundaryAcrossFaults(t *testing.T) {
	faults := []string{
		linkFault("client", timedLink("0s", LinkStateDown)),
		linkFault("server", anchoredLink(nameOutage, LinkStateUp)),
	}
	if msg := rejectionOf(t, faults, standardTests); !strings.Contains(msg, "mix") {
		t.Errorf("rejection = %q, want it to say the scenario cannot mix the two", msg)
	}
}

// A name that matches no test is rejected, so an anchor cannot silently drift.
func TestBoundaryRejectsAnUnknownTestName(t *testing.T) {
	msg := rejectionOf(t, []string{linkFault("server", anchoredLink("missing", LinkStateDown))}, standardTests)
	if !strings.Contains(msg, "matches no test") {
		t.Errorf("rejection = %q, want it to say the name matches no test", msg)
	}
}

// Cancellation before an anchored event is attempted records that event as
// skipped, not failed. Nothing is applied for it, and the next test does not start.
func TestBoundaryCancelledBeforeEventSkipsItAndTheNextTest(t *testing.T) {
	s := anchoredScenario(t, []string{linkFault("server", anchoredLink(nameOutage, LinkStateDown))}, standardTests)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := newBoundaryEnv()
	// Cancel inside the baseline test, so the boundary before the outage test
	// finds the run cancelled.
	env.cancel, env.cancelAfter = cancel, 1
	rep := awaitBoundaryRun(t, startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc"}))
	if got, want := env.snapshot(), []string{"exec 1", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v: the event is skipped, not attempted", got, want)
	}
	assertStoppedAt(t, rep, nameOutage, "context canceled")
	if ev := onlyLinkEvidence(t, rep, "server", LinkStateDown); ev.Result != EventSkipped {
		t.Errorf("evidence = %+v, want skipped", ev)
	}
	assertBoundaryLifecycle(t, env)
}

// Cancellation during an anchored apply records that apply as failed, with the
// cancellation as its cause. It is never recorded as applied.
func TestBoundaryCancelledDuringApplyIsRecordedAsFailedNotApplied(t *testing.T) {
	s := anchoredScenario(t, []string{linkFault("server", anchoredLink(nameOutage, LinkStateDown))}, standardTests)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := newBoundaryEnv()
	env.block = "server down"
	done := startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc"})
	awaitSignal(t, env.entered)
	cancel()
	rep := awaitBoundaryRun(t, done)
	ev := onlyLinkEvidence(t, rep, "server", LinkStateDown)
	if ev.Result != EventFailed || ev.Observed != "" || !strings.Contains(ev.Error, "context canceled") {
		t.Errorf("evidence = %+v, want failed with no observation and the cancellation as its cause", ev)
	}
	assertStoppedAt(t, rep, nameOutage, "context canceled")
	if len(env.confirmed) != 0 {
		t.Errorf("a cancelled apply was confirmed: %v", env.confirmed)
	}
	if got, want := env.snapshot(), []string{"exec 1", "apply server down", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v", got, want)
	}
	assertBoundaryLifecycle(t, env)
}

// Cancellation right after a successful apply leaves that apply applied. The
// recovery after it is unreached, so it is skipped.
func TestBoundaryCancelledAfterConfirmedApplyStaysApplied(t *testing.T) {
	s := outageScenario(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := newBoundaryEnv()
	env.cancel, env.cancelAfterApply = cancel, "server down"
	rep := awaitBoundaryRun(t, startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc"}))
	down := onlyLinkEvidence(t, rep, "server", LinkStateDown)
	if down.Result != EventApplied || down.Observed != "kernel link up=false" {
		t.Errorf("down evidence = %+v, want applied with kernel link up=false", down)
	}
	if up := onlyLinkEvidence(t, rep, "server", LinkStateUp); up.Result != EventSkipped {
		t.Errorf("up evidence = %+v, want skipped", up)
	}
	if got, want := env.snapshot(), []string{"exec 1", "apply server down", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v: the outage diagnostic must not start after cancellation", got, want)
	}
	if rep.Result != ResultError {
		t.Errorf("result = %s, want ERROR: the run was cancelled", rep.Result)
	}
	if n := env.count("apply server up"); n != 0 {
		t.Errorf("the unreached recovery was applied %d times", n)
	}
	assertBoundaryLifecycle(t, env)
}

// A failed link-down means the outage was never confirmed. The outage test does
// not run, the recovery is skipped, and the failure text reaches the report.
func TestBoundaryFailedLinkDownNeverRunsTheOutageTest(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.opFail["server down"] = errLinkRefused
	rep := runBoundary(t, s, env)
	if env.runs != 1 {
		t.Errorf("runs = %d, want 1: the outage test must not run against an unconfirmed outage", env.runs)
	}
	if n := env.count("apply server up"); n != 0 {
		t.Errorf("the recovery was applied %d times after the run had already failed", n)
	}
	down := onlyLinkEvidence(t, rep, "server", LinkStateDown)
	if down.Result != EventFailed || down.Observed != "" || !strings.Contains(down.Error, "Operation not permitted") {
		t.Errorf("down evidence = %+v, want failed with no observation", down)
	}
	if up := onlyLinkEvidence(t, rep, "server", LinkStateUp); up.Result != EventSkipped {
		t.Errorf("up evidence = %+v, want skipped", up)
	}
	assertStoppedAt(t, rep, nameOutage, "Operation not permitted")
	assertBoundaryLifecycle(t, env)
}

// A failed link-up leaves the link down. The test after it does not run, and
// the evidence says the recovery failed.
func TestBoundaryFailedLinkUpLeavesTheOutageAndStopsTheRun(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.opFail["server up"] = errors.New("ip link set: RTNETLINK answers: Device or resource busy")
	rep := runBoundary(t, s, env)
	if env.runs != 2 {
		t.Errorf("runs = %d, want 2: the test after a failed recovery must not run", env.runs)
	}
	if got := joined(env.confirmed); got != "server down" {
		t.Errorf("confirmed = %q, want only the outage", got)
	}
	if env.kernel["server"] {
		t.Error("the kernel link is up, want it left down after the failed recovery")
	}
	down := onlyLinkEvidence(t, rep, "server", LinkStateDown)
	if down.Result != EventApplied || down.Observed != "kernel link up=false" {
		t.Errorf("down evidence = %+v, want applied with kernel link up=false", down)
	}
	up := onlyLinkEvidence(t, rep, "server", LinkStateUp)
	if up.Result != EventFailed || up.Observed != "" || !strings.Contains(up.Error, "Device or resource busy") {
		t.Errorf("up evidence = %+v, want failed with no observation", up)
	}
	assertStoppedAt(t, rep, nameRecovery, "Device or resource busy")
	assertBoundaryLifecycle(t, env)
}

// Readback is the only evidence that a link operation worked. An operation that
// failed without changing the link, and one that changed it before the readback
// disagreed, are both failed events. Neither keeps an observation.
func TestBoundaryFailedAndMismatchedReadbackAreNotApplied(t *testing.T) {
	cases := []struct {
		name      string
		setup     func(*boundaryEnv)
		changed   string
		wantCause string
	}{
		{
			name:      "operation failed",
			setup:     func(e *boundaryEnv) { e.opFail["server down"] = errLinkRefused },
			changed:   "",
			wantCause: "Operation not permitted",
		},
		{
			name:      "readback disagrees",
			setup:     func(e *boundaryEnv) { e.misread["server down"] = true },
			changed:   "server down",
			wantCause: "does not confirm down",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := outageScenario(t)
			env := newBoundaryEnv()
			tc.setup(env)
			rep := runBoundary(t, s, env)
			if got := joined(env.confirmed); got != "" {
				t.Errorf("confirmed = %q, want none", got)
			}
			if got := joined(env.changed); got != tc.changed {
				t.Errorf("changed = %q, want %q", got, tc.changed)
			}
			down := onlyLinkEvidence(t, rep, "server", LinkStateDown)
			if down.Result != EventFailed || down.Observed != "" || !strings.Contains(down.Error, tc.wantCause) {
				t.Errorf("down evidence = %+v, want failed with no observation and cause %q", down, tc.wantCause)
			}
			if env.runs != 1 {
				t.Errorf("runs = %d, want 1", env.runs)
			}
			assertStoppedAt(t, rep, nameOutage, tc.wantCause)
			assertBoundaryLifecycle(t, env)
		})
	}
}

// An apply counts as applied only when its observation is the approved form. An
// environment that reports success with any other observation fails the event.
// The failed event keeps no observation, so it claims neither the requested
// state nor the unapproved one.
func TestBoundaryRejectsAnObservationOutsideTheApprovedForm(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.observed["server down"] = "fake"
	rep := runBoundary(t, s, env)
	if down := onlyLinkEvidence(t, rep, "server", LinkStateDown); down.Result != EventFailed || down.Observed != "" {
		t.Errorf("down evidence = %+v, want failed with no observation", down)
	}
	if env.runs != 1 {
		t.Errorf("runs = %d, want 1: the outage test must not run on an unapproved observation", env.runs)
	}
	if up := onlyLinkEvidence(t, rep, "server", LinkStateUp); up.Result != EventSkipped {
		t.Errorf("up evidence = %+v, want skipped", up)
	}
	assertStoppedAt(t, rep, nameOutage, "")
	assertBoundaryLifecycle(t, env)
}

// When a precondition is unmet, no diagnostic runs past it. The executions
// counted are exactly the tests before the unmet boundary.
func TestBoundaryUnsatisfiedPreconditionNeverRunsTheNextTest(t *testing.T) {
	outageDown := linkFault("server", anchoredLink(nameOutage, LinkStateDown))
	outageBoth := linkFault("server", anchoredLink(nameOutage, LinkStateDown), anchoredLink(nameRecovery, LinkStateUp))
	cases := []struct {
		name      string
		faults    []string
		setup     func(*boundaryEnv, context.CancelFunc)
		wantRuns  int
		stopsAt   string
		wantCause string
	}{
		{
			name:   "cancelled before the outage boundary",
			faults: []string{outageDown},
			setup: func(e *boundaryEnv, cancel context.CancelFunc) {
				e.cancel, e.cancelAfter = cancel, 1
			},
			wantRuns:  1,
			stopsAt:   nameOutage,
			wantCause: "context canceled",
		},
		{
			name:      "link-down fails",
			faults:    []string{outageDown},
			setup:     func(e *boundaryEnv, _ context.CancelFunc) { e.opFail["server down"] = errLinkRefused },
			wantRuns:  1,
			stopsAt:   nameOutage,
			wantCause: "Operation not permitted",
		},
		{
			name:      "link-up fails",
			faults:    []string{outageBoth},
			setup:     func(e *boundaryEnv, _ context.CancelFunc) { e.opFail["server up"] = errLinkRefused },
			wantRuns:  2,
			stopsAt:   nameRecovery,
			wantCause: "Operation not permitted",
		},
		{
			name:      "readback disagrees before recovery",
			faults:    []string{outageBoth},
			setup:     func(e *boundaryEnv, _ context.CancelFunc) { e.misread["server up"] = true },
			wantRuns:  2,
			stopsAt:   nameRecovery,
			wantCause: "does not confirm up",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := anchoredScenario(t, tc.faults, standardTests)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			env := newBoundaryEnv()
			tc.setup(env, cancel)
			rep := awaitBoundaryRun(t, startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc"}))
			if env.runs != tc.wantRuns {
				t.Errorf("runs = %d, want %d", env.runs, tc.wantRuns)
			}
			assertStoppedAt(t, rep, tc.stopsAt, tc.wantCause)
			assertBoundaryLifecycle(t, env)
		})
	}
}

// Evidence matches what the environment did. An applied entry is one the
// environment confirmed. A failed entry stays failed even when its change reached
// the kernel. An event that never came due is skipped and was never applied.
func TestBoundaryEvidenceIsTruthfulForFailedAndSkippedEvents(t *testing.T) {
	faults := []string{
		linkFault("server", anchoredLink(nameOutage, LinkStateDown), anchoredLink(nameRecovery, LinkStateUp)),
		linkFault("client", anchoredLink(nameFinal, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, []string{nameBaseline, nameOutage, nameRecovery, nameFinal})
	env := newBoundaryEnv()
	env.misread["server up"] = true
	rep := runBoundary(t, s, env)
	if env.runs != 2 {
		t.Errorf("runs = %d, want 2", env.runs)
	}
	down := onlyLinkEvidence(t, rep, "server", LinkStateDown)
	if down.Result != EventApplied || down.Observed != "kernel link up=false" {
		t.Errorf("down evidence = %+v, want applied with kernel link up=false", down)
	}
	up := onlyLinkEvidence(t, rep, "server", LinkStateUp)
	if up.Result != EventFailed || up.Observed != "" {
		t.Errorf("up evidence = %+v, want failed with no observation", up)
	}
	skipped := onlyLinkEvidence(t, rep, "client", LinkStateDown)
	if skipped.Result != EventSkipped || skipped.Error != "" {
		t.Errorf("client evidence = %+v, want skipped", skipped)
	}
	if n := env.count("apply client down"); n != 0 {
		t.Errorf("a skipped event was applied %d times", n)
	}
	var claimed []string
	for _, item := range rep.Timeline {
		if item.Result == EventApplied {
			claimed = append(claimed, item.Event.Node+" "+item.Event.State)
		}
	}
	slices.Sort(claimed)
	want := slices.Clone(env.confirmed)
	slices.Sort(want)
	if !slices.Equal(claimed, want) {
		t.Errorf("applied evidence %v, confirmed by the environment %v", claimed, want)
	}
	assertStoppedAt(t, rep, nameRecovery, "does not confirm up")
	assertBoundaryLifecycle(t, env)
}

// An anchored event runs once per run, however many repeats there are. The
// timeline holds one entry per boundary event.
func TestBoundaryEachEventAppliesExactlyOnceAcrossRepeats(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	rep := awaitBoundaryRun(t, startBoundaryRun(context.Background(), s, env, Options{Netdoc: "netdoc", Repeat: 3}))
	if n := env.count("apply server down"); n != 1 {
		t.Errorf("outage applied %d times, want 1", n)
	}
	if n := env.count("apply server up"); n != 1 {
		t.Errorf("recovery applied %d times, want 1", n)
	}
	if len(rep.Timeline) != 2 {
		t.Errorf("timeline has %d entries, want 2: one per boundary event, however many repeats", len(rep.Timeline))
	}
	if down := onlyLinkEvidence(t, rep, "server", LinkStateDown); down.Result != EventApplied || down.Observed != "kernel link up=false" {
		t.Errorf("down evidence = %+v", down)
	}
	if up := onlyLinkEvidence(t, rep, "server", LinkStateUp); up.Result != EventApplied || up.Observed != "kernel link up=true" {
		t.Errorf("up evidence = %+v", up)
	}
	if env.runs != 9 {
		t.Errorf("runs = %d, want 9: three tests, each repeated three times", env.runs)
	}
	if rep.Result != ResultPass {
		t.Errorf("result = %s, want PASS: no event failed", rep.Result)
	}
	assertBoundaryLifecycle(t, env)
}

// Distinct links that share a boundary apply once each, in canonical order,
// before the test they precede. The canonical order is the timeline's own key
// order, which puts node names ascending. The faults are declared server first,
// so the expectation shows that declaration order does not decide it.
func TestBoundarySameBoundaryEventsApplyInCanonicalOrderBeforeTheTest(t *testing.T) {
	faults := []string{
		linkFault("server", anchoredLink(nameOutage, LinkStateDown)),
		linkFault("client", anchoredLink(nameOutage, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, []string{nameBaseline, nameOutage})
	env := newBoundaryEnv()
	rep := runBoundary(t, s, env)
	want := []string{"exec 1", "apply client down", "apply server down", "exec 2", "cleanup"}
	if got := env.snapshot(); !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v", got, want)
	}
	for _, node := range []string{"client", "server"} {
		if ev := onlyLinkEvidence(t, rep, node, LinkStateDown); ev.Result != EventApplied || ev.Observed != "kernel link up=false" {
			t.Errorf("%s evidence = %+v, want applied with kernel link up=false", node, ev)
		}
	}
	if rep.Result != ResultPass {
		t.Errorf("result = %s, want PASS", rep.Result)
	}
	assertBoundaryLifecycle(t, env)
}

// When the second of two events at one boundary fails, the first stays applied
// and nothing is rolled back. The test does not run, and cleanup runs once with
// nothing after it.
func TestBoundaryPartialBoundaryFailureCleansUpOnce(t *testing.T) {
	faults := []string{
		linkFault("client", anchoredLink(nameOutage, LinkStateDown)),
		linkFault("server", anchoredLink(nameOutage, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, []string{nameBaseline, nameOutage})
	env := newBoundaryEnv()
	env.opFail["server down"] = errLinkRefused
	rep := runBoundary(t, s, env)
	want := []string{"exec 1", "apply client down", "apply server down", "cleanup"}
	if got := env.snapshot(); !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v", got, want)
	}
	if got := joined(env.confirmed); got != "client down" {
		t.Errorf("confirmed = %q, want the first event only", got)
	}
	if ev := onlyLinkEvidence(t, rep, "client", LinkStateDown); ev.Result != EventApplied || ev.Observed != "kernel link up=false" {
		t.Errorf("client evidence = %+v, want applied", ev)
	}
	if ev := onlyLinkEvidence(t, rep, "server", LinkStateDown); ev.Result != EventFailed || ev.Observed != "" {
		t.Errorf("server evidence = %+v, want failed with no observation", ev)
	}
	assertStoppedAt(t, rep, nameOutage, "Operation not permitted")
	assertBoundaryLifecycle(t, env)
}

// When the first of two changes at one boundary fails, the second is never
// applied. The test the boundary precedes does not run, the second change is
// recorded as skipped, and cleanup still completes.
func TestBoundaryFirstOfSameBoundaryFailureStopsTheRest(t *testing.T) {
	faults := []string{
		linkFault("server", anchoredLink(nameOutage, LinkStateDown)),
		linkFault("client", anchoredLink(nameOutage, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, []string{nameBaseline, nameOutage})
	env := newBoundaryEnv()
	env.opFail["client down"] = errLinkRefused
	rep := runBoundary(t, s, env)
	if got, want := env.snapshot(), []string{"exec 1", "apply client down", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v: the second change must not apply and the outage test must not run", got, want)
	}
	if env.runs != 1 {
		t.Errorf("runs = %d, want 1: the diagnostic behind the failed boundary must not run", env.runs)
	}
	if ev := onlyLinkEvidence(t, rep, "server", LinkStateDown); ev.Result != EventSkipped {
		t.Errorf("server evidence = %+v, want skipped", ev)
	}
	if rep.Result != ResultError {
		t.Errorf("result = %s, want ERROR", rep.Result)
	}
	if !rep.Cleanup.Done {
		t.Errorf("cleanup = %+v, want it to complete", rep.Cleanup)
	}
	assertBoundaryLifecycle(t, env)
}

// The error that stopped a run is the one it reports. A cleanup failure that
// follows is reported beside it and must not replace it.
func TestBoundaryApplicationErrorSurvivesCleanupFailure(t *testing.T) {
	s := anchoredScenario(t, []string{linkFault("server", anchoredLink(nameOutage, LinkStateDown))}, standardTests)
	env := newBoundaryEnv()
	env.opFail["server down"] = errLinkRefused
	env.cleanupErrors = []string{"node client: holder exited: signal: killed"}
	rep := runBoundary(t, s, env)
	assertStoppedAt(t, rep, nameOutage, "Operation not permitted")
	if strings.Contains(rep.Error, "holder exited") {
		t.Errorf("cleanup error reached the run error: %q", rep.Error)
	}
	if len(rep.Cleanup.Errors) != 1 || !strings.Contains(rep.Cleanup.Errors[0], "holder exited") {
		t.Errorf("cleanup errors = %v, want the holder failure", rep.Cleanup.Errors)
	}
	assertBoundaryLifecycle(t, env)
}

// The application error survives a failure while collecting evidence. The
// evidence failure is appended, not written over the first error.
func TestBoundaryApplicationErrorSurvivesEvidenceFailure(t *testing.T) {
	s := anchoredScenario(t, []string{linkFault("server", anchoredLink(nameOutage, LinkStateDown))}, standardTests)
	env := newBoundaryEnv()
	env.opFail["server down"] = errLinkRefused
	env.evidenceErr = errors.New("netns listing failed")
	rep := runBoundary(t, s, env)
	assertStoppedAt(t, rep, nameOutage, "Operation not permitted")
	if !strings.Contains(rep.Error, "collecting evidence failed") || !strings.Contains(rep.Error, "netns listing failed") {
		t.Errorf("error = %q: the evidence failure must be appended to the application error", rep.Error)
	}
	assertBoundaryLifecycle(t, env)
}

// When Hold abandons the run, every boundary is recorded as skipped and no
// diagnostic runs. Each boundary here is anchored to a test Hold would precede.
func TestBoundaryHoldFailureSkipsEveryBoundary(t *testing.T) {
	faults := []string{
		linkFault("server", anchoredLink(nameBaseline, LinkStateDown)),
		linkFault("client", anchoredLink(nameOutage, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, standardTests)
	env := newBoundaryEnv()
	rep := awaitBoundaryRun(t, startBoundaryRun(context.Background(), s, env, Options{
		Netdoc: "netdoc",
		Hold: func(context.Context, Env) error {
			env.note("hold")
			return errors.New("holder did not answer")
		},
	}))
	if got, want := env.snapshot(), []string{"hold", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v", got, want)
	}
	for _, node := range []string{"server", "client"} {
		if ev := onlyLinkEvidence(t, rep, node, LinkStateDown); ev.Result != EventSkipped || ev.Observed != "" {
			t.Errorf("%s evidence = %+v, want skipped", node, ev)
		}
	}
	if !strings.Contains(rep.Error, "run was abandoned before its tests") || !strings.Contains(rep.Error, "holder did not answer") {
		t.Errorf("error = %q, want the abandonment and its cause", rep.Error)
	}
	if rep.Result != ResultError {
		t.Errorf("result = %s, want ERROR", rep.Result)
	}
	assertBoundaryLifecycle(t, env)
}

// A boundary anchored to the first test is applied after Hold returns and
// before that test runs.
func TestBoundaryFirstTestAnchorAppliesAfterHold(t *testing.T) {
	s := anchoredScenario(t, []string{linkFault("server", anchoredLink(nameBaseline, LinkStateDown))}, standardTests)
	env := newBoundaryEnv()
	rep := awaitBoundaryRun(t, startBoundaryRun(context.Background(), s, env, Options{
		Netdoc: "netdoc",
		Hold: func(context.Context, Env) error {
			env.note("hold")
			return nil
		},
	}))
	if got, want := env.snapshot(), []string{"hold", "apply server down", "exec 1"}; len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("trace = %v, want it to begin %v", got, want)
	}
	if ev := onlyLinkEvidence(t, rep, "server", LinkStateDown); ev.Result != EventApplied || ev.Observed != "kernel link up=false" {
		t.Errorf("evidence = %+v, want applied with kernel link up=false", ev)
	}
	if rep.Error != "" {
		t.Errorf("error = %q, want none", rep.Error)
	}
	assertBoundaryLifecycle(t, env)
}

// A diagnostic that times out is a test outcome, not a run failure. The next
// boundary still applies, and the run finishes with its parent context live.
func TestBoundaryTestTimeoutRecoversWhileTheRunLives(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.blockExec = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rep := awaitBoundaryRun(t, startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc", TestTimeout: 20 * time.Millisecond}))
	if err := ctx.Err(); err != nil {
		t.Fatalf("the parent context ended: %v", err)
	}
	if rep.Error != "" {
		t.Errorf("error = %q, want none: a diagnostic timeout is a test outcome", rep.Error)
	}
	if len(rep.Tests) != 3 {
		t.Fatalf("tests = %d, want 3", len(rep.Tests))
	}
	if got := rep.Tests[1].ProcessOutcome; got != ProcessTimedOut {
		t.Errorf("outage process outcome = %q, want %q", got, ProcessTimedOut)
	}
	if got := rep.Tests[2].ProcessOutcome; got != ProcessExited {
		t.Errorf("recovery process outcome = %q, want %q", got, ProcessExited)
	}
	want := []string{"exec 1", "apply server down", "exec 2", "apply server up", "exec 3", "cleanup"}
	if got := env.snapshot(); !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v", got, want)
	}
	if ev := onlyLinkEvidence(t, rep, "server", LinkStateUp); ev.Result != EventApplied || ev.Observed != "kernel link up=true" {
		t.Errorf("recovery evidence = %+v, want applied with kernel link up=true", ev)
	}
	assertBoundaryLifecycle(t, env)
}

// A healthy scripted answer does not depend on the per-test deadline, but parent
// cancellation still ends a diagnostic. Both are checked with no clock involved
// beyond a deadline that has already passed.
func TestBoundaryHealthyExecIgnoresOnlyTheDeadline(t *testing.T) {
	env := newBoundaryEnv()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if res := env.Exec(expired, "client", []string{"probe"}, nil); res.TimedOut || res.Cancelled || res.Err != nil {
		t.Fatalf("expired deadline: %+v, want the scripted answer", res)
	}
	parent, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	if res := env.Exec(parent, "client", []string{"probe"}, nil); !res.Cancelled || res.TimedOut {
		t.Fatalf("canceled parent: %+v, want cancelled and not timed out", res)
	}
}

// A panic inside a diagnostic is reported in the run error, and the environment
// is torn down once. No boundary after the panic is applied.
func TestBoundaryPanicPropagatesWithCleanupAndNoFurtherApply(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.panicAt = 2
	rep := runBoundary(t, s, env)
	if !strings.HasPrefix(rep.Error, "simulator panic: probe exploded") {
		t.Errorf("error = %q, want the recovered panic", rep.Error)
	}
	want := []string{"exec 1", "apply server down", "exec 2", "cleanup"}
	if got := env.snapshot(); !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v: nothing is applied after the panic", got, want)
	}
	if up := onlyLinkEvidence(t, rep, "server", LinkStateUp); up.Result != EventSkipped {
		t.Errorf("recovery evidence = %+v, want skipped", up)
	}
	if !rep.Cleanup.Done || len(rep.Cleanup.Errors) != 0 {
		t.Errorf("cleanup = %+v, want a clean teardown", rep.Cleanup)
	}
	if rep.Result != ResultError {
		t.Errorf("result = %s, want ERROR", rep.Result)
	}
	assertBoundaryLifecycle(t, env)
}

// Once cancellation stops a run, no anchored event is applied, including the
// events still ahead. Each is recorded as skipped.
func TestBoundaryNoEventIsAppliedOnceTheRunStopped(t *testing.T) {
	faults := []string{
		linkFault("server", anchoredLink(nameOutage, LinkStateDown)),
		linkFault("client", anchoredLink(nameRecovery, LinkStateDown)),
	}
	s := anchoredScenario(t, faults, standardTests)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := newBoundaryEnv()
	env.cancel, env.cancelAfter = cancel, 1
	rep := awaitBoundaryRun(t, startBoundaryRun(ctx, s, env, Options{Netdoc: "netdoc"}))
	if got, want := env.snapshot(), []string{"exec 1", "cleanup"}; !slices.Equal(got, want) {
		t.Errorf("trace = %v, want %v: nothing may touch the topology once the run stopped", got, want)
	}
	assertStoppedAt(t, rep, nameOutage, "context canceled")
	for _, node := range []string{"server", "client"} {
		if ev := onlyLinkEvidence(t, rep, node, LinkStateDown); ev.Result != EventSkipped {
			t.Errorf("%s evidence = %+v, want skipped", node, ev)
		}
	}
	assertBoundaryLifecycle(t, env)
}
