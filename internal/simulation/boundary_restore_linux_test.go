//go:build linux

package simulation

import (
	"fmt"
	"strings"
	"testing"
)

// A link up whose restore is incomplete reads the kernel state, but the change is
// not confirmed: the boundary stops before the test it precedes, and keeps no reading.
func TestBoundaryRestoreIncompleteStopsWithoutAReading(t *testing.T) {
	s := outageScenario(t)
	env := newBoundaryEnv()
	env.pairKey = "server up"
	env.pairObs = "kernel link up=true"
	env.pairErr = fmt.Errorf("%w: 1 route(s) blocked by live routes, kept for the next up: 10.66.0.0/24", errRestoreIncomplete)
	rep := runBoundary(t, s, env)
	up := onlyLinkEvidence(t, rep, "server", LinkStateUp)
	if up.Result != EventFailed || up.Observed != "" || !strings.Contains(up.Error, "restore is incomplete") {
		t.Errorf("up evidence = %+v, want failed with no reading and the restore named", up)
	}
	if rep.Result != ResultError || env.runs != 2 || !env.kernel["server"] {
		t.Errorf("result = %s, runs = %d, kernel up = %v: want ERROR, the recovery test not run, the link left up", rep.Result, env.runs, env.kernel["server"])
	}
}
