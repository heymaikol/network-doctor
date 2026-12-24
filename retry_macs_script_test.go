package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The script repeats a run only when a machine GitHub never provided is the
// run's one problem. Repeating anything else would hide a failure.
func TestRetryMacsRepeatsOnlyRunsWithoutAMachine(t *testing.T) {
	scripts := copyScripts(t, "retry-macs.sh")
	// The answers of gh after its --jq filter: a run is "id sha status
	// conclusion attempt branch", a job that did not succeed "id machine name".
	const stub = `#!/bin/sh
case "$*" in
*POST*) echo "$*" >> "$TRACE" ;;
*pulls*) printf '%s\n' aaa bbb ccc ddd eee fff ;;
*commits/main*) echo mmm ;;
*workflows/ci.yml/runs*) cat <<'RUNS'
1 aaa completed failure 1 no-mac
2 bbb completed failure 1 really-failed
3 ccc completed cancelled 1 stopped-by-a-person
4 ddd completed failure 5 asked-often-enough
5 eee in_progress null 1 still-running
6 old completed cancelled 1 replaced
7 fff completed success 2 passed-later
8 fff completed cancelled 1 its-older-run
9 mmm completed cancelled 2 main
RUNS
;;
*runs/1/jobs* | *runs/4/jobs* | *runs/6/jobs* | *runs/8/jobs* | *runs/9/jobs*) echo '10 0 test (macos-latest)' ;;
*runs/2/jobs*) printf '%s\n' '10 0 test (macos-latest)' '20 77 linux (race)' ;;
*runs/3/jobs*) echo '30 0 test (macos-latest)' ;;
*check-runs/10/*) echo 'The job was not acquired by Runner of type hosted even after multiple attempts' ;;
*check-runs/30/*) echo 'The run was canceled by @someone.' ;;
*) echo "unexpected: $*" >&2; exit 9 ;;
esac
`
	bin := t.TempDir()
	// #nosec G306 -- owner execution is needed for this fixed stub in t.TempDir.
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(bin, "calls")
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "TRACE=" + trace, "GITHUB_REPOSITORY=o/r"}
	script := filepath.Join(scripts, "retry-macs.sh")
	if out, code := runSh(t, bin, script, env, "-n"); code != 0 || !strings.Contains(out, "no-mac: run 1 got no machine") {
		t.Fatalf("-n: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(trace); err == nil {
		t.Fatal("-n repeated a run")
	}
	out, code := runSh(t, bin, script, env)
	// #nosec G304 -- trace is a fixed filename inside t.TempDir.
	got, err := os.ReadFile(trace)
	const want = "api --method POST repos/o/r/actions/runs/1/rerun-failed-jobs\napi --method POST repos/o/r/actions/runs/9/rerun-failed-jobs\n"
	if err != nil || code != 0 || string(got) != want {
		t.Fatalf("exit %d, read %v; repeated:\n%s\nwant:\n%s\noutput:\n%s", code, err, got, want, out)
	}
}
