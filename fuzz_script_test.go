package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A search that breaks off has found some targets. Running only those must not
// pass for running them all.
func TestFuzzScriptStopsWhenTheSearchBreaksOff(t *testing.T) {
	scripts, bin := copyScripts(t, "fuzz.sh"), t.TempDir()
	for name, stub := range map[string]string{
		"git": "#!/bin/sh\nprintf 'a_test.go\\nfunc FuzzA(f *testing.F) {\\n'\nexit 1\n",
		"go":  "#!/bin/sh\necho linux\n",
	} {
		// #nosec G306 -- owner execution is needed for these fixed stubs in t.TempDir.
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	out, code := runSh(t, t.TempDir(), filepath.Join(scripts, "fuzz.sh"), []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")})
	if code != 1 || !strings.Contains(out, "search for fuzz targets failed") {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
}

// CI's fuzz job is this script, so it must run every target there is and must
// not pass when a target failed or was never run.
func TestFuzzScriptRunsEveryTarget(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("no Git on this machine: %v", err)
	}
	scripts := copyScripts(t, "fuzz.sh")
	root := filepath.Dir(scripts)
	const failing = "one/testdata/fuzz/FuzzBroken/1"
	for name, body := range map[string]string{
		"root_test.go":    "func FuzzRoot(f *testing.F) {}\n",
		"one/a_test.go":   "func FuzzGood(f *testing.F) {}\nfunc FuzzBroken(f *testing.F) {}\n",
		"two/b_test.go":   "func FuzzGone(f *testing.F) {}\nfunc TestFuzz(t *testing.T) {}\n",
		"two/untested.go": "func FuzzNoTest() {}\n",
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "--quiet", "--template="}, {"add", "."}} {
		// #nosec G204 -- Git arguments are fixed above, in t.TempDir.
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = root, checkScriptEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	// What go test really prints: a target it cannot find is still a success.
	const stub = `#!/bin/sh
if [ "$1" = env ]; then echo "$SYSTEM"; exit; fi
echo "$*" >> "$TRACE"
case "$BROKEN $*" in
yes*FuzzBroken*)
	mkdir -p one/testdata/fuzz/FuzzBroken && echo 'string("bad input")' > ` + failing + `
	exit 1 ;;
yes*FuzzGone*) echo "testing: warning: no fuzz tests to fuzz" ;;
esac
`
	bin := t.TempDir()
	// #nosec G306 -- owner execution is needed for this fixed stub in t.TempDir.
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	const all = "test -run=^$ -fuzz=^FuzzBroken$ -fuzztime=3s ./one\n" +
		"test -run=^$ -fuzz=^FuzzGone$ -fuzztime=3s ./two\n" +
		"test -run=^$ -fuzz=^FuzzGood$ -fuzztime=3s ./one\n" +
		"test -run=^$ -fuzz=^FuzzRoot$ -fuzztime=3s ./.\n"
	for _, tc := range []struct {
		system, broken string
		code           int
		says           []string
	}{
		{"linux", "no", 0, []string{"4 targets, failed: none"}},
		{"linux", "yes", 1, []string{"4 targets, failed: FuzzBroken FuzzGone", failing, "bad input"}},
		{"darwin", "yes", 1, []string{"4 targets, failed: FuzzBroken\n", "FuzzGone is not built on darwin"}},
	} {
		trace := filepath.Join(t.TempDir(), "calls")
		out, code := runSh(t, t.TempDir(), filepath.Join(scripts, "fuzz.sh"), []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "TRACE=" + trace, "BROKEN=" + tc.broken, "SYSTEM=" + tc.system}, "3s")
		// #nosec G304 -- trace is a fixed filename inside t.TempDir.
		got, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		calls := strings.SplitAfter(string(got), "\n")
		slices.Sort(calls)
		if code != tc.code || strings.Join(calls, "") != all {
			t.Errorf("%s broken=%s: exit %d, want %d; calls:\n%s\noutput:\n%s", tc.system, tc.broken, code, tc.code, got, out)
		}
		for _, want := range tc.says {
			if !strings.Contains(out, want) {
				t.Errorf("%s broken=%s: output lacks %q:\n%s", tc.system, tc.broken, want, out)
			}
		}
	}
}
