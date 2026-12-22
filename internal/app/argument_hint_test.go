package app

import (
	"bytes"
	"testing"
)

type privateErrorCapture struct {
	bytes.Buffer
	fd uintptr
}

func (w *privateErrorCapture) Fd() uintptr  { return w.fd }
func (w *privateErrorCapture) Close() error { return nil }

func TestInteractiveArgumentHintPreservesTheMachineContract(t *testing.T) {
	prior := termIsTerminal
	t.Cleanup(func() { termIsTerminal = prior })
	for _, scenario := range []struct {
		args          []string
		reason, extra string
	}{
		{[]string{"--watch-interval=3s"}, "netdoc: -watch-interval requires -watch\n", "For one check, remove --watch-interval.\n"},
		{[]string{"fixture.invalid.:70000"}, "netdoc: invalid port: enter a port number from 1 to 65535\n", ""},
	} {
		for _, mode := range []struct{ out, err, json bool }{
			{true, true, false}, {true, true, true}, {true, false, false}, {false, true, false}, {false, false, false},
		} {
			stdout, stderr := privateErrorCapture{fd: 11}, privateErrorCapture{fd: 12}
			termIsTerminal = func(fd uintptr) bool { return fd == 11 && mode.out || fd == 12 && mode.err }
			args := append([]string{"--no-history", "--no-update-check"}, scenario.args...)
			if mode.json {
				args = append([]string{"--json"}, args...)
			}
			expected := scenario.reason
			if mode.out && mode.err && !mode.json {
				expected += "No network checks ran.\n" + scenario.extra
			}
			if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.String() != expected {
				t.Fatalf("code=%d stdout=%q stderr=%q expected=%q (%+v)", code, stdout.String(), stderr.String(), expected, mode)
			}
		}
	}
}
