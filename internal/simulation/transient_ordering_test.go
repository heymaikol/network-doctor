package simulation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// The transient-connectivity-loss scenario runs netdoc three times: a healthy
// first run, an outage run in which the target must be unreachable, and a
// healthy final run. Two boundary link events sit between them: the target goes
// down after the healthy run ends and before the outage run starts, and comes
// back up after the outage run ends and before the recovery run starts.
//
// These tests script netdoc's runs and duration and run the shipped scenario
// under a virtual clock. The environment keeps its own ordered record of what
// it was asked to do, and the tests compare that record with the one the
// outage must produce. The netns tests in netns_integration_test.go check the
// same boundaries against real kernel links.
const (
	transientScenarioName = "transient-connectivity-loss"
	healthyTestName       = "target reachable before the outage"
	outageTestName        = "target unreachable during the outage"
	recoveryTestName      = "target reachable after recovery"
	// transientProbeExit is what the outage run spends beyond its probe budget:
	// the netdoc process exiting after its target probe hits the deadline.
	transientProbeExit = 30 * time.Millisecond
	// linkApplyCost is how long a link change takes to apply. A boundary is
	// stamped once its apply returns, so a barrier that stamps the next run's
	// start before applying shows as a later applied offset. The trace cannot
	// see that order, since it logs netdoc's start on entry to Exec.
	linkApplyCost = 5 * time.Millisecond
)

// scriptedHealthy is netdoc's report for a run in which the target answers.
const scriptedHealthy = `{"checks":[` +
	`{"id":"dns","name":"dns","status":"PASS","ms":1},` +
	`{"id":"target_tcp","name":"tcp","status":"PASS","ms":1},` +
	`{"id":"http","name":"http","status":"PASS","ms":1}],` +
	`"verdict":"ok","summary":"reachable","ok":true}`

// scriptedOutage is netdoc's report for the run in which the target is gone.
const scriptedOutage = `{"checks":[` +
	`{"id":"dns","name":"dns","status":"PASS","ms":1},` +
	`{"id":"target_tcp","name":"tcp","status":"FAIL","cause":"timeout","ms":1000,"detail":"no answer"},` +
	`{"id":"http","name":"http","status":"SKIP","ms":0}],` +
	`"verdict":"service","summary":"target did not answer","ok":false}`

// scriptedRun is one netdoc invocation: how long it takes and what it prints.
type scriptedRun struct {
	// fixed is how long the run takes when it does not wait on its probe budget.
	fixed time.Duration
	// spendsBudget marks the outage run, whose target probe waits out the whole
	// -timeout it was given, so the run lasts that long plus the process exit.
	spendsBudget bool
	stdout       string
}

// scriptedEnv answers each netdoc invocation with the next scripted run. Under
// testing/synctest the durations are virtual. Every link event reads back the
// kernel state it requested, the way the netns environment reads it.
type scriptedEnv struct {
	*fakeEnv
	runs []scriptedRun
	// staleReadback makes every link event read back the opposite of its
	// request. Only the negative check uses it.
	staleReadback bool

	orderMu sync.Mutex
	calls   int
	order   []string
	// applyReturns is when each link apply returned, on the environment's clock.
	applyReturns []linkReturn
}

// linkReturn is one link apply's return: the state asked for, and the instant
// the environment handed the change back.
type linkReturn struct {
	state string
	at    time.Time
}

// timeoutArg returns the -timeout value in a netdoc argv, and whether it is there.
func timeoutArg(argv []string) (time.Duration, bool) {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "-timeout" {
			d, err := time.ParseDuration(argv[i+1])
			return d, err == nil
		}
	}
	return 0, false
}

func newTransientEnv(first time.Duration) *scriptedEnv {
	return &scriptedEnv{fakeEnv: &fakeEnv{}, runs: []scriptedRun{
		{fixed: first, stdout: scriptedHealthy},
		{spendsBudget: true, stdout: scriptedOutage},
		{fixed: 40 * time.Millisecond, stdout: scriptedHealthy},
	}}
}

func (e *scriptedEnv) log(entry string) {
	e.orderMu.Lock()
	defer e.orderMu.Unlock()
	e.order = append(e.order, entry)
}

// executed is the environment's own ordered record: each netdoc start with the
// budget it was given, each netdoc end, and each link event it was asked to apply.
func (e *scriptedEnv) executed() []string {
	e.orderMu.Lock()
	defer e.orderMu.Unlock()
	return append([]string(nil), e.order...)
}

func (e *scriptedEnv) Exec(ctx context.Context, node string, argv, env []string) ExecResult {
	e.orderMu.Lock()
	if e.calls >= len(e.runs) {
		e.orderMu.Unlock()
		return ExecResult{Err: errors.New("netdoc ran more often than the test scripted")}
	}
	run := e.runs[e.calls]
	e.calls++
	e.orderMu.Unlock()

	budget, _ := timeoutArg(argv)
	e.log("start " + budget.String())
	wait := run.fixed
	if run.spendsBudget {
		wait = budget + transientProbeExit
	}
	time.Sleep(wait)
	res := e.fakeEnv.Exec(ctx, node, argv, env)
	res.Stdout = []byte(run.stdout)
	e.log("end")
	return res
}

func (e *scriptedEnv) ApplyTimedEvent(ctx context.Context, event TimedEvent) (string, error) {
	observed, err := e.fakeEnv.ApplyTimedEvent(ctx, event)
	if event.Type != FaultScheduledLink {
		return observed, err
	}
	e.log("link " + event.State)
	time.Sleep(linkApplyCost)
	e.orderMu.Lock()
	e.applyReturns = append(e.applyReturns, linkReturn{state: event.State, at: time.Now()})
	e.orderMu.Unlock()
	if err != nil {
		return "", err
	}
	up := event.State == LinkStateUp
	if e.staleReadback {
		up = !up
	}
	return "kernel link up=" + strconv.FormatBool(up), nil
}

type scriptedBackend struct{ env *scriptedEnv }

func (b *scriptedBackend) Capabilities(context.Context) Capabilities { return supported() }

func (b *scriptedBackend) Prepare(context.Context, *Scenario, string) (Env, error) {
	return b.env, nil
}

// runTransient runs the shipped scenario with the scripted runs at a probe
// budget of probe. A zero probe leaves the budget to Run's default. Call it
// inside a synctest bubble.
func runTransient(t *testing.T, env *scriptedEnv, probe time.Duration) *Report {
	t.Helper()
	s, err := LibraryScenario(transientScenarioName)
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), s, &scriptedBackend{env: env}, Options{Netdoc: "netdoc", ProbeTimeout: probe})
}

// linkEdges is the link transitions that applied, split by state. A transition
// that did not apply is kept apart, so it cannot count as one of the two edges.
type linkEdges struct {
	down, up, unapplied []FaultEventEvidence
}

func linkEdgesOf(rep *Report) linkEdges {
	var out linkEdges
	for _, item := range rep.Timeline {
		if item.Event.Type != FaultScheduledLink {
			continue
		}
		switch {
		case item.Result != EventApplied:
			out.unapplied = append(out.unapplied, item)
		case item.Event.State == LinkStateDown:
			out.down = append(out.down, item)
		case item.Event.State == LinkStateUp:
			out.up = append(out.up, item)
		}
	}
	return out
}

// checkTransientOrdering checks the four boundaries against the offsets the
// report stamps. Under synctest a boundary and a run edge can share an instant,
// so equality here proves nothing alone: checkExecutionTrace is the ordering
// proof, and these offsets must agree with it.
func checkTransientOrdering(t *testing.T, rep *Report) {
	t.Helper()
	if len(rep.Tests) != 3 {
		t.Fatalf("want three diagnostic runs, got %d", len(rep.Tests))
	}
	for i, want := range []string{healthyTestName, outageTestName, recoveryTestName} {
		if got := rep.Tests[i].Name; got != want {
			t.Errorf("diagnostic %d is %q, want %q", i+1, got, want)
		}
	}
	edges := linkEdgesOf(rep)
	if len(edges.down) != 1 || len(edges.up) != 1 {
		t.Errorf("want one applied down and one applied up, got %d down, %d up, %d unapplied",
			len(edges.down), len(edges.up), len(edges.unapplied))
		return
	}
	healthy, outage, recovered := rep.Tests[0], rep.Tests[1], rep.Tests[2]
	down, up := edges.down[0].AppliedOffset, edges.up[0].AppliedOffset

	if down < healthy.EndOffset {
		t.Errorf("link down applied at %s, before the healthy run ended at %s", down, healthy.EndOffset)
	}
	if down > outage.StartOffset {
		t.Errorf("link down applied at %s, after the outage run started at %s", down, outage.StartOffset)
	}
	if up <= outage.StartOffset {
		t.Errorf("link up applied at %s, before the outage run started at %s: the outage was not in force",
			up, outage.StartOffset)
	}
	if up < outage.EndOffset {
		t.Errorf("link up applied at %s, before the outage run ended at %s", up, outage.EndOffset)
	}
	if up > recovered.StartOffset {
		t.Errorf("link up applied at %s, after the recovery run started at %s", up, recovered.StartOffset)
	}
}

// checkAppliedAtReturn checks that no applied link edge is stamped earlier than
// the instant its apply returned. The report's offsets run from T0, and the
// report's start is T0 here: nothing blocks between them, so StartedAt plus an
// offset is the instant on the environment's clock.
func checkAppliedAtReturn(t *testing.T, rep *Report, returns []linkReturn) {
	t.Helper()
	edges := linkEdgesOf(rep)
	for _, item := range slices.Concat(edges.down, edges.up) {
		state := item.Event.State
		i := slices.IndexFunc(returns, func(r linkReturn) bool { return r.state == state })
		if i < 0 {
			t.Errorf("link %s is applied but its apply never returned", state)
			continue
		}
		if stamped := rep.StartedAt.Add(time.Duration(item.AppliedOffset)); stamped.Before(returns[i].at) {
			t.Errorf("link %s stamped at %s, before its apply returned at %s",
				state, stamped.Format(time.RFC3339Nano), returns[i].at.Format(time.RFC3339Nano))
		}
	}
}

// checkExecutionTrace compares the environment's ordered record with the one the
// outage must produce: a healthy run, the link down, the outage run, the link up,
// and the recovery run, each netdoc given budget. It reads nothing from the report.
func checkExecutionTrace(t *testing.T, got []string, budget time.Duration) {
	t.Helper()
	start := "start " + budget.String()
	want := []string{start, "end", "link down", start, "end", "link up", start, "end"}
	if !slices.Equal(got, want) {
		t.Errorf("execution order\n got: %q\nwant: %q", got, want)
	}
}

// wireTimelineEvent is one timeline entry as the report carries it. The anchor
// is read from the wire form, where a consumer reads it.
type wireTimelineEvent struct {
	Event struct {
		Type       string `json:"type"`
		State      string `json:"state"`
		BeforeTest string `json:"before_test"`
	} `json:"event"`
	Result   string `json:"result"`
	Observed string `json:"observed"`
	Error    string `json:"error"`
}

// timelineViolations lists what the report's timeline gets wrong for the
// migrated scenario. It must hold exactly two boundary link events: a down
// anchored to the outage diagnostic and an up anchored to the recovery
// diagnostic, each applied and reading back the state it requested. Nothing else
// may be on the timeline, so a clock-timed or duplicate event fails here.
func timelineViolations(rep *Report) []string {
	raw, err := json.Marshal(rep.Timeline)
	if err != nil {
		return []string{"timeline does not marshal: " + err.Error()}
	}
	return wireViolations(raw)
}

// wireViolations is timelineViolations over a JSON timeline. The predicate
// self-test calls it with a literal wire form.
func wireViolations(raw []byte) []string {
	var wire []wireTimelineEvent
	if err := json.Unmarshal(raw, &wire); err != nil {
		return []string{"timeline wire form: " + err.Error()}
	}
	var out []string
	if len(wire) != 2 {
		out = append(out, fmt.Sprintf("want exactly two timeline events, the down and the up boundary, got %d: %s", len(wire), raw))
	}
	anchorFor := map[string]string{LinkStateDown: outageTestName, LinkStateUp: recoveryTestName}
	seen := map[string]int{}
	for _, w := range wire {
		if w.Event.Type != FaultScheduledLink {
			out = append(out, fmt.Sprintf("timeline event of type %q, want only %q", w.Event.Type, FaultScheduledLink))
			continue
		}
		want, ok := anchorFor[w.Event.State]
		if !ok {
			out = append(out, fmt.Sprintf("link event requests state %q, want down or up", w.Event.State))
			continue
		}
		seen[w.Event.State]++
		if w.Event.BeforeTest != want {
			out = append(out, fmt.Sprintf("%s event anchored before %q, want %q", w.Event.State, w.Event.BeforeTest, want))
		}
		if w.Result != EventApplied {
			out = append(out, fmt.Sprintf("%s event result %q, want %q (%s)", w.Event.State, w.Result, EventApplied, w.Error))
		}
		wantObserved := "kernel link up=" + strconv.FormatBool(w.Event.State == LinkStateUp)
		if w.Observed != wantObserved {
			out = append(out, fmt.Sprintf("%s event read back %q, want %q", w.Event.State, w.Observed, wantObserved))
		}
	}
	for _, state := range []string{LinkStateDown, LinkStateUp} {
		if seen[state] != 1 {
			out = append(out, fmt.Sprintf("want exactly one %s event, got %d", state, seen[state]))
		}
	}
	return out
}

func checkTransientTimeline(t *testing.T, rep *Report) {
	t.Helper()
	for _, v := range timelineViolations(rep) {
		t.Error(v)
	}
}

// TestTransientOutageOrdering runs the shipped scenario at several probe budgets
// and run durations. The default case leaves the budget unset, so netdoc must
// be given the production default.
func TestTransientOutageOrdering(t *testing.T) {
	cases := []struct {
		name   string
		probe  time.Duration // zero leaves the budget to Run's default
		budget time.Duration // the -timeout netdoc must be given
		first  time.Duration
	}{
		{"shipped timing at the 1s budget", time.Second, time.Second, 285 * time.Millisecond},
		{"slow initial diagnostic", time.Second, time.Second, 1200 * time.Millisecond},
		{"late-start outage diagnostic", time.Second, time.Second, 1500 * time.Millisecond},
		{"1.5s budget", 1500 * time.Millisecond, 1500 * time.Millisecond, 285 * time.Millisecond},
		{"default budget, outage probe spends all of it", 0, diagnostic.DefaultProbeTimeout, 285 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env := newTransientEnv(tc.first)
				rep := runTransient(t, env, tc.probe)
				checkTransientOrdering(t, rep)
				checkTransientTimeline(t, rep)
				checkExecutionTrace(t, env.executed(), tc.budget)
			})
		})
	}
}

// TestTransientOutageApplicationEvidence checks the evidence for the two
// transitions: each is applied once, a transition that fails to apply cannot
// pass, and a readback that contradicts its request cannot pass either.
func TestTransientOutageApplicationEvidence(t *testing.T) {
	t.Run("each transition is applied exactly once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := newTransientEnv(285 * time.Millisecond)
			rep := runTransient(t, env, time.Second)
			checkTransientTimeline(t, rep)
			checkExecutionTrace(t, env.executed(), time.Second)
		})
	})

	t.Run("an applied offset is no earlier than its change returned", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := newTransientEnv(285 * time.Millisecond)
			rep := runTransient(t, env, time.Second)
			checkAppliedAtReturn(t, rep, env.applyReturns)
		})
	})

	t.Run("a transition that fails to apply is not a pass", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := newTransientEnv(285 * time.Millisecond)
			env.applyErr = errors.New("ip link set refused")
			rep := runTransient(t, env, time.Second)
			// The contract is only that a failed transition is not a pass. How
			// the run records the rest of the schedule after it is C's choice,
			// so this does not pin how many transitions are unapplied.
			edges := linkEdgesOf(rep)
			if len(edges.down) != 0 || len(edges.up) != 0 || len(edges.unapplied) == 0 {
				t.Fatalf("want no transition applied and at least one unapplied, got %d down, %d up, %d unapplied",
					len(edges.down), len(edges.up), len(edges.unapplied))
			}
			if rep.Result == ResultPass {
				t.Errorf("result %s although a link transition failed to apply", rep.Result)
			}
		})
	})

	t.Run("a readback that contradicts its request is not a pass", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			env := newTransientEnv(285 * time.Millisecond)
			env.staleReadback = true
			rep := runTransient(t, env, time.Second)
			// Match the readback violation itself: other violations, such as a
			// clock-timed DNS event, must not be what makes this pass.
			for _, v := range timelineViolations(rep) {
				if strings.Contains(v, "read back") {
					return
				}
			}
			t.Error("link events that read back the opposite of their request were accepted")
		})
	})
}

// TestTransientTimelinePredicate pins the timeline predicate on literal wire
// forms. The ordering tests can only pass if the predicate accepts a correct
// migrated timeline, so this checks it accepts one and rejects each way the
// timeline can go wrong. It needs no simulation run.
func TestTransientTimelinePredicate(t *testing.T) {
	down := `{"event":{"type":"scheduled_link","node":"target","segment":"lan","state":"down","before_test":"` + outageTestName + `"},"state":"link down","observed":"kernel link up=false","result":"applied","applied_offset_ms":300}`
	up := `{"event":{"type":"scheduled_link","node":"target","segment":"lan","state":"up","before_test":"` + recoveryTestName + `"},"state":"link up","observed":"kernel link up=true","result":"applied","applied_offset_ms":1500}`
	dns := `{"event":{"type":"scheduled_dns","node":"resolver","service":"outage-metronome","outcome":"delay"},"state":"","result":"applied","applied_offset_ms":0}`
	migrated := "[" + down + "," + up + "]"

	if got := wireViolations([]byte(migrated)); len(got) != 0 {
		t.Fatalf("the migrated shape was rejected: %q", got)
	}
	for _, tc := range []struct {
		name, wire, want string
	}{
		{"a clock-timed DNS event", "[" + dns + "," + down + "," + up + "]", "want exactly two timeline events"},
		{"a duplicate down", "[" + down + "," + down + "," + up + "]", "want exactly one down event, got 2"},
		{"a down with no anchor", "[" + strings.Replace(down, outageTestName, "", 1) + "," + up + "]", "anchored before"},
		{"a down that reads back up", "[" + strings.Replace(down, "up=false", "up=true", 1) + "," + up + "]", "read back"},
		{"an up that was not applied", "[" + down + "," + strings.Replace(up, `"result":"applied"`, `"result":"error"`, 1) + "]", `result "error"`},
	} {
		got := wireViolations([]byte(tc.wire))
		found := false
		for _, v := range got {
			found = found || strings.Contains(v, tc.want)
		}
		if !found {
			t.Errorf("%s: want a violation containing %q, got %q", tc.name, tc.want, got)
		}
	}
}
