package diagnostic

import (
	"testing"
	"time"
)

// A Watch pause is an interval in which no pass runs. The session cannot see
// the interval itself: the first pass after it is an ordinary pass whose Begin
// comes later. These tests pin what that first pass may reuse. A resume that
// asks for a fresh pass gets one, a resume that does not is shown to reuse only
// rows inside the reuse window, each labelled with the time it was sampled, and
// no pause can make a published pass describe a network it did not measure.

// reusedRows lists the rows of a published pass that answered from an earlier
// pass rather than running in this one.
func reusedRows(res map[ProbeID]ProbeResult) []ProbeID {
	var out []ProbeID
	for _, id := range watchIDs() {
		if _, ok := res[id].ReusedFrom(); ok {
			out = append(out, id)
		}
	}
	return out
}

// A healthy resume inside the reuse window reuses the stable rows, labels each
// one with the pre-gap time it was sampled, and still explains the network the
// same way a fresh pass does.
func TestWatchPauseHealthyResumeReusesWithItsOwnTimestamp(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)
	sampled := clock.Now()

	clock.Advance(10 * time.Second) // the paused interval, with no pass in it
	res, runs, _ := watchPass(t, s, n)
	if runs[ProbeTLS] != 0 {
		t.Fatalf("TLS ran %d times on resume inside max age, want reuse", runs[ProbeTLS])
	}
	if got, ok := res[ProbeTLS].ReusedFrom(); !ok || !got.Equal(sampled) {
		t.Errorf("reused TLS is labelled %v (reused %v), want its pre-pause sample %v", got, ok, sampled)
	}
	assertFreshDiagnosis(t, n, res)
}

// A resume that asks for a fresh pass measures every row even inside the window,
// and the pass after it reuses again. A pause must not switch reuse off for good.
func TestWatchPauseForcedResumeMeasuresEveryRowThenReuses(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	clock.Advance(10 * time.Second)
	s.Force()
	res, runs, _ := watchPass(t, s, n)
	for _, id := range watchIDs() {
		if runs[id] != 1 {
			t.Errorf("forced resume ran %s %d times, want 1", id, runs[id])
		}
	}
	if got := reusedRows(res); len(got) != 0 {
		t.Errorf("forced resume reused %v", got)
	}
	assertFreshDiagnosis(t, n, res)

	clock.Advance(5 * time.Second)
	res, runs, _ = watchPass(t, s, n)
	if runs[ProbeTLS] != 0 {
		t.Errorf("the pass after a forced resume ran TLS %d times, want reuse", runs[ProbeTLS])
	}
	assertFreshDiagnosis(t, n, res)
}

// A gap longer than max age cannot reuse a row, with or without a request for a
// fresh pass, because the whole measurement has aged out.
func TestWatchPauseLongerThanMaxAgeMeasuresEveryRow(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	clock.Advance(watchMaxAge + 30*time.Second)
	res, runs, _ := watchPass(t, s, n)
	for _, id := range watchIDs() {
		if runs[id] != 1 {
			t.Errorf("resume after a pause longer than max age ran %s %d times, want 1", id, runs[id])
		}
	}
	if got := reusedRows(res); len(got) != 0 {
		t.Errorf("resume after a pause longer than max age reused %v", got)
	}
	assertFreshDiagnosis(t, n, res)
}

// A route change reported while the session is paused refuses the reuse a
// resume would otherwise make, so the first pass after the gap measures again.
func TestWatchPauseRouteChangeRefusesResumeReuse(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	clock.Advance(10 * time.Second)
	s.Invalidate()
	res, runs, _ := watchPass(t, s, n)
	if runs[ProbeTLS] != 1 {
		t.Errorf("resume after a route change while paused ran TLS %d times, want 1", runs[ProbeTLS])
	}
	if got := reusedRows(res); len(got) != 0 {
		t.Errorf("resume after a route change while paused reused %v", got)
	}
	assertFreshDiagnosis(t, n, res)
}

// The target goes down during the pause. The first resumed pass reuses rows that
// still say OK, so its verdicts differ from the last published pass and it is
// refused. The failure is published only from a confirming pass measured in full.
func TestWatchPauseFailureAfterResumeIsConfirmedByAFreshPass(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	clock.Advance(10 * time.Second)
	n.targetDown = true
	res, runs, passes := watchPass(t, s, n)
	if passes != 2 {
		t.Fatalf("failure after resume took %d attempts, want 2: the reused pass that saw it is discarded", passes)
	}
	if got := res[ProbeTargetTCP].Status; got != StatusFail {
		t.Fatalf("published target TCP as %v, want fail", got)
	}
	if got := reusedRows(res); len(got) != 0 {
		t.Errorf("published failure reused %v", got)
	}
	for _, id := range watchIDs() {
		if res[id].Status != StatusSkip && runs[id] != 1 {
			t.Errorf("confirming pass ran %s %d times, want 1", id, runs[id])
		}
	}
	assertFreshDiagnosis(t, n, res)
}

// A pause that spans an outage leaves the session unsettled, so the first pass
// after resume runs every row, whatever the gap.
func TestWatchPauseDuringOutageResumeRunsEveryRow(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)

	n.targetDown = true
	clock.Advance(5 * time.Second)
	watchPass(t, s, n)

	clock.Advance(10 * time.Second) // paused while failing
	res, runs, passes := watchPass(t, s, n)
	if passes != 1 {
		t.Fatalf("resume during an outage took %d attempts, want 1", passes)
	}
	if res[ProbeTargetTCP].Status != StatusFail {
		t.Fatalf("resume during an outage published target TCP as %v, want fail", res[ProbeTargetTCP].Status)
	}
	if got := reusedRows(res); len(got) != 0 {
		t.Errorf("resume during an outage reused %v", got)
	}
	for _, id := range watchIDs() {
		if res[id].Status != StatusSkip && runs[id] != 1 {
			t.Errorf("resume during an outage ran %s %d times, want 1", id, runs[id])
		}
	}
	assertFreshDiagnosis(t, n, res)
}

// A degraded network is still settled: its warning is not a failure. A resume
// inside the window keeps the warning, reuses the stable rows, and labels them
// with their pre-pause sample time, while the warning row runs fresh.
func TestWatchPauseDegradedResumeKeepsWarningAndLabels(t *testing.T) {
	clock := newWatchClock()
	n := newWatchNet()
	n.egressIPv6Down = true
	s := NewWatchSession(clock.Now)
	watchPass(t, s, n)
	sampled := clock.Now()

	clock.Advance(5 * time.Second) // paused while degraded
	res, runs, passes := watchPass(t, s, n)
	if passes != 1 {
		t.Fatalf("degraded resume took %d attempts, want 1", passes)
	}
	if got := res[ProbeInternet].Status; got != StatusWarn {
		t.Fatalf("degraded resume published the internet row as %v, want warn", got)
	}
	if runs[ProbeInternet] != 1 {
		t.Errorf("degraded resume reused the internet row: ran %d times", runs[ProbeInternet])
	}
	if runs[ProbeTLS] != 0 {
		t.Errorf("degraded resume ran TLS %d times, want reuse", runs[ProbeTLS])
	}
	if got, ok := res[ProbeTLS].ReusedFrom(); !ok || !got.Equal(sampled) {
		t.Errorf("reused TLS is labelled %v (reused %v), want its pre-pause sample %v", got, ok, sampled)
	}
	assertFreshDiagnosis(t, n, res)
}
