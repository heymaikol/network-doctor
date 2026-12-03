//go:build integration

package diagnostic

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// watchTimingEnv turns on per-pass timing in BenchmarkRealWatchPasses. Unset, the
// benchmark runs its ordinary loop and records nothing.
const watchTimingEnv = "NETDOC_WATCH_PASS_TIMES"

func passTimesRequested() bool {
	return os.Getenv(watchTimingEnv) == "1"
}

// timedPasses runs the initial pass and the n scheduled passes under arm, appending
// each pass's duration to durs. Callers size durs to n+1 before the timer starts, so
// the timed region does not allocate.
func timedPasses(h *hourRun, arm hourArm, n int, durs []time.Duration) []time.Duration {
	for i := 0; i <= n; i++ {
		t0 := time.Now()
		h.advance(i)
		h.pass(arm)
		durs = append(durs, time.Since(t0))
	}
	return durs
}

// passTimesLine renders one process's pass timings in the fixed format the collector
// reads. ns lists the durations in pass order, index 0 being the initial pass.
func passTimesLine(sched hourSchedule, arm hourArm, n int, durs []time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "NETDOC_WATCH_PASS_NS sched=%s arm=%s b_n=%d passes=%d ns=", sched, arm, n, len(durs))
	for i, d := range durs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(d.Nanoseconds(), 10))
	}
	return b.String()
}

// reportPassTimes writes one line to stderr after the timer stops. Go's b.N=1 run is
// calibration and writes nothing. The line goes to stderr because Go prints the
// benchmark's name to stdout before the body runs, and a stdout line here would split
// the result line.
func reportPassTimes(b *testing.B, sched hourSchedule, arm hourArm, durs []time.Duration) {
	if b.N <= 1 {
		return
	}
	if len(durs) != b.N+1 {
		b.Fatalf("recorded %d passes, want %d: the initial pass plus %d scheduled", len(durs), b.N+1, b.N)
	}
	fmt.Fprintln(os.Stderr, passTimesLine(sched, arm, b.N, durs))
}

// TestTimedPassesRecordsInitialPlusScheduled checks the count the output line carries:
// the recorded passes are the initial pass plus n scheduled ones, and the hour published
// each of them.
func TestTimedPassesRecordsInitialPlusScheduled(t *testing.T) {
	const n = 3
	h := newHourRun(t, scheduleStable)
	durs := timedPasses(h, armIncremental, n, make([]time.Duration, 0, n+1))
	if len(durs) != n+1 {
		t.Fatalf("recorded %d durations, want %d", len(durs), n+1)
	}
	if got := h.result().published; got != n+1 {
		t.Errorf("hour published %d passes, want %d", got, n+1)
	}
	line := passTimesLine(scheduleStable, armIncremental, n, durs)
	if want := "passes=4 ns="; !strings.Contains(line, want) {
		t.Errorf("line %q lacks %q", line, want)
	}
	if got := len(strings.Split(line[strings.Index(line, "ns=")+len("ns="):], ",")); got != n+1 {
		t.Errorf("line carries %d ns values, want %d", got, n+1)
	}
}
