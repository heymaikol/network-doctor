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
	// The answers of gh after its --jq filter: a run is "id revision status
	// conclusion attempt branch", a job that did not succeed "id machine name". Only
	// the runs of one revision can be asked for: a list of the latest runs would
	// lose an older request.
	const stub = `#!/bin/sh
case "$*" in
*POST*) echo "$*" >> "$TRACE" ;;
*pulls*)
	printf '%s\n' 'aaa no-mac' 'bbb really-failed' 'ccc stopped-by-a-person' 'ddd asked-often-enough' 'eee still-running' \
		'fff passed-later' 'ggg answer-broke-off' 'hhh repeated-by-hand' 'kkk too-slow' 'lll twin-that-passed' 'lll twin-without-a-mac'
	[ -e "$TRACE.pulls" ] || echo 'iii pushed-meanwhile'
	: > "$TRACE.pulls"
	;;
*commits/main*) echo 'mmm main' ;;
*ci.yml/runs?head_sha=*)
	call=$*
	sha=${call#*head_sha=}
	grep "^[0-9]* ${sha%%&*} " <<'RUNS' | cut -d' ' -f1,3-
1 aaa completed failure 1 no-mac
2 bbb completed failure 1 really-failed
3 ccc completed cancelled 1 stopped-by-a-person
4 ddd completed failure 5 asked-often-enough
5 eee in_progress null 1 still-running
6 old completed cancelled 1 no-mac
7 fff completed success 2 passed-later
8 fff completed cancelled 1 passed-later
9 mmm completed cancelled 2 main
10 ggg completed failure 1 answer-broke-off
11 hhh completed failure 1 repeated-by-hand
12 iii completed failure 1 pushed-meanwhile
13 kkk completed timed_out 1 too-slow
14 lll completed success 1 twin-that-passed
15 lll completed cancelled 1 twin-without-a-mac
16 mmm completed cancelled 1 closed-with-the-revision-of-main
RUNS
;;
*--paginate*runs/2/jobs*) printf '%s\n' '10 0 test (macos-latest)' '20 77 linux (race)' ;;
*--paginate*runs/3/jobs*) echo '30 0 test (macos-latest)' ;;
*--paginate*runs/10/jobs*) echo '40 0 test (macos-latest)' ;;
*--paginate*runs/*/jobs*) echo '10 0 test (macos-latest)' ;;
*check-runs/10/*) echo 'The job was not acquired by Runner of type hosted even after multiple attempts' ;;
*check-runs/30/*) echo 'The run was canceled by @someone.' ;;
*check-runs/40/*) echo 'The job was not acquired by Runner of type hosted even after multiple attempts'; exit 1 ;;
*runs/9\ *) echo 'completed cancelled 2' ;;
*runs/11\ *) echo 'queued null 2' ;;
*runs/15\ *) echo 'completed cancelled 1' ;;
*runs/*) echo 'completed failure 1' ;;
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
	if err := os.Remove(trace + ".pulls"); err != nil {
		t.Fatal(err)
	}
	out, code := runSh(t, bin, script, env)
	// #nosec G304 -- trace is a fixed filename inside t.TempDir.
	got, err := os.ReadFile(trace)
	const want = "api --method POST repos/o/r/actions/runs/1/rerun-failed-jobs\napi --method POST repos/o/r/actions/runs/15/rerun-failed-jobs\napi --method POST repos/o/r/actions/runs/9/rerun-failed-jobs\n"
	if err != nil || code != 0 || string(got) != want {
		t.Fatalf("exit %d, read %v; repeated:\n%s\nwant:\n%s\noutput:\n%s", code, err, got, want, out)
	}
}
