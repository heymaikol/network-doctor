package app

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestNoReferenceGuidanceInteractiveOnly(t *testing.T) {
	prior := termIsTerminal
	t.Cleanup(func() { termIsTerminal = prior })
	for _, selection := range []string{"internet_tcp", "iface,internet_tcp"} {
		for _, mode := range []struct{ out, err, json bool }{{true, true, false}, {true, true, true}, {false, true, false}, {true, false, false}, {false, false, false}} {
			stdout, stderr := privateErrorCapture{fd: 11}, privateErrorCapture{fd: 12}
			termIsTerminal = func(fd uintptr) bool { return fd == 11 && mode.out || fd == 12 && mode.err }
			args := []string{"--no-history", "--no-update-check", "--no-reference-egress", "--check", selection, "fixture.invalid."}
			if mode.json {
				args = append(args, "--json")
			}
			want := "netdoc: -check internet_tcp runs a built-in reference service, which -no-reference-egress forbids; drop one of the two\n"
			if mode.out && mode.err && !mode.json {
				want = "netdoc: -check internet_tcp conflicts with --no-reference-egress\nNo network checks ran.\nKeep --no-reference-egress.\nSpecify only the checks you intend.\nWithout --check, default checks run.\n"
			}
			guardRefusal(t)
			if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.String() != want {
				t.Fatalf("code=%d out=%q got=%q want=%q for %+v", code, stdout.String(), stderr.String(), want, mode)
			}
		}
	}
}

func guardRefusal(t *testing.T) {
	prior := runAll
	runAll = func(context.Context, []diagnostic.Probe, time.Duration) map[diagnostic.ProbeID]diagnostic.ProbeResult {
		t.Fatal("a rejected argument reached actual check dispatch")
		return nil
	}
	t.Cleanup(func() { runAll = prior })
}

func TestNoReferenceOmittedSelectorDoesNotImplyNoChecks(t *testing.T) {
	plans := capturePasses(t)
	for _, selection := range [][]string{{"--check", "iface"}, nil} {
		args := append([]string{"--json", "--no-update-check", "--no-history", "--no-reference-egress", "fixture.invalid."}, selection...)
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 0 {
			t.Fatalf("fake plan failed: %d / %s", code, &err)
		}
	}
	if len(*plans) != 2 || len((*plans)[0]) != 1 || (*plans)[0][0] != diagnostic.ProbeIface || len((*plans)[1]) <= len((*plans)[0]) {
		t.Fatalf("expected omitted selector to restore additional permitted checks; plans %v", *plans)
	}
	for _, id := range diagnostic.ReferenceEgressProbes(true, false) {
		if hasProbe((*plans)[1], id) {
			t.Errorf("omitting --check allowed built-in reference probe %v", id)
		}
	}
}
