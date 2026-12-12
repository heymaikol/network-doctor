package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the contributor script in a scratch layout with stubbed tools, so
// observing its ordinary go test step cannot recurse into this package. Keep
// source guards for CI-only tools and privileges, which must not be invoked.
const (
	checkScript  = "scripts/check.sh"
	checkWrapper = "scripts/check"
)

func readCheckScript(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(checkScript)
	if err != nil {
		t.Fatalf("read %s: %v", checkScript, err)
	}
	return string(body)
}

// readCheckScriptCode returns the script with comment lines and the usage()
// here-document removed, so an assertion that a command is absent is not
// satisfied or defeated by prose. The script explains what it leaves to CI by
// naming those tools, in both places, and a naive substring search over the
// whole file reads that explanation as a call.
func readCheckScriptCode(t *testing.T) string {
	t.Helper()
	var code strings.Builder
	inUsage := false
	for _, line := range strings.Split(readCheckScript(t), "\n") {
		trimmed := strings.TrimSpace(line)
		// The usage() here-document is prose for the same reason a comment
		// is: it names the tools the script leaves to CI in order to explain
		// the split, and a substring search would read those names as calls.
		if strings.HasPrefix(trimmed, "cat <<") {
			inUsage = true
			continue
		}
		if inUsage {
			if trimmed == "EOF" {
				inUsage = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		code.WriteString(line)
		code.WriteByte('\n')
	}
	return code.String()
}

func TestCheckScriptIsCommittedExecutable(t *testing.T) {
	// The documented invocation is `./scripts/check.sh`, and older callers use
	// `./scripts/check`, so both need the execute bit in the committed tree.
	// The filesystem mode cannot be asserted here: a Windows checkout does not
	// carry it. git's index does, so ask git.
	for _, path := range []string{checkScript, checkWrapper} {
		// #nosec G204 -- path comes from the fixed list on the line above.
		out, err := exec.Command("git", "ls-files", "--stage", "--", path).Output()
		if err != nil {
			t.Skipf("git unavailable, or this is not a checkout: %v", err)
		}
		fields := strings.Fields(string(out))
		if len(fields) == 0 {
			t.Fatalf("%s is not tracked by git", path)
		}
		if fields[0] != "100755" {
			t.Errorf("%s is committed as mode %s, want 100755: ./%s would not be "+
				"directly executable for a contributor who just cloned",
				path, fields[0], path)
		}
	}
}

func TestCheckScriptUsageMatchesTheOptionsItAccepts(t *testing.T) {
	// Assert on what --help actually prints rather than on a slice of the
	// file, so adding a header line cannot change the help text without
	// this test noticing, and an option cannot be added to the parser
	// without reaching the usage text.
	//
	// Running --help does not recurse the way running the script bare would:
	// usage() prints and exits before the first check step.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("no POSIX shell on this machine: %v", err)
	}
	out, err := exec.Command("sh", checkScript, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("%s --help: %v\n%s", checkScript, err, out)
	}
	help := string(out)
	for _, want := range []string{"./scripts/check.sh", "--race", "--help"} {
		if !strings.Contains(help, want) {
			t.Errorf("the usage text printed by --help does not mention %q:\n%s", want, help)
		}
	}
	// The network caveat is what a contributor on a cold module cache is
	// most likely to be bitten by, so it has to survive a header edit too.
	if !strings.Contains(help, "Network:") {
		t.Errorf("--help no longer says when the Go toolchain needs the network:\n%s", help)
	}
}

func TestContributingStatesWhatTheCheckScriptNeedsToRun(t *testing.T) {
	// The script is #!/bin/sh, so a Go toolchain alone is not enough on
	// Windows. Saying otherwise sends a contributor looking for a bug in
	// their setup.
	body, err := os.ReadFile("CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(body)
	if !strings.Contains(doc, "POSIX shell") {
		t.Error("CONTRIBUTING.md does not say the script needs a POSIX shell")
	}
	if strings.Contains(doc, "it behaves the same on Linux, macOS and Windows") {
		t.Error("CONTRIBUTING.md claims the script runs the same everywhere; " +
			"a Windows contributor needs Git Bash or WSL to run /bin/sh")
	}
}

func TestCheckScriptLeavesTheExpensiveGateToCI(t *testing.T) {
	// The value of a fast check is that it is fast. If one of these ever moves
	// into it, that should be a deliberate edit to this list rather than a
	// contributor quietly discovering the script now takes ten minutes.
	script := readCheckScriptCode(t)
	for _, unwanted := range []string{
		"-tags integration",
		"-tags netns_integration",
		"-tags acceptance",
		"-tags container",
		"-fuzz=",
		"golangci-lint",
		"govulncheck",
		"goreleaser",
	} {
		if strings.Contains(script, unwanted) {
			t.Errorf("%s runs %q, which belongs in CI: it is slow, "+
				"platform-specific, or needs the network", checkScript, unwanted)
		}
	}
}

func TestCheckScriptNeedsNoPrivileges(t *testing.T) {
	script := readCheckScriptCode(t)
	for _, unwanted := range []string{"sudo", "sysctl", "docker ", "podman "} {
		if strings.Contains(script, unwanted) {
			t.Errorf("%s uses %q; the fast check must run unprivileged and "+
				"without a container runtime", checkScript, unwanted)
		}
	}
}

func TestContinuousIntegrationRunsTheCheckScript(t *testing.T) {
	// Without this the script is documentation that compiles nothing: it could
	// break and no contributor would find out until they ran it.
	workflow, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	if !strings.Contains(string(workflow), "./"+checkScript) {
		t.Fatalf("ci.yml does not run ./%s, so it can rot unnoticed", checkScript)
	}
}

func TestContributingAndREADMEPointAtTheCheckScript(t *testing.T) {
	for _, doc := range []string{"CONTRIBUTING.md", "README.md"} {
		// #nosec G304 -- doc comes from the fixed list on the line above.
		body, err := os.ReadFile(doc)
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		if !strings.Contains(string(body), checkScript) {
			t.Errorf("%s does not mention %s", doc, checkScript)
		}
	}
}

// checkScriptEnv keeps these scratch-only commands out of the caller's Git
// repository, including when the tests run from a Git hook.
func checkScriptEnv() []string {
	env := os.Environ()
	for i := len(env) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.ToUpper(env[i]), "GIT_") {
			env = append(env[:i], env[i+1:]...)
		}
	}
	return append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}

// runSh runs script under sh from dir. The script path is made absolute so dir
// can be a directory the script does not live in; ToSlash keeps it usable by
// the Git Bash sh on Windows.
func runSh(t *testing.T, dir, script string, env []string, args ...string) (out string, code int) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("no POSIX shell on this machine: %v", err)
	}
	abs, err := filepath.Abs(script)
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- script is a path this test built, args are literals.
	cmd := exec.Command("sh", append([]string{filepath.ToSlash(abs)}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(checkScriptEnv(), env...)
	b, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		t.Fatalf("run %s: %v", script, err)
	}
	return string(b), code
}

// copyScripts copies the committed scripts into a scratch repository layout and
// returns the scripts directory. Running the copies rather than the originals
// means a wrapper that stops forwarding its arguments runs check.sh bare in a
// directory with no repository, which fails fast, instead of recursing into
// this test through the real gate's `go test ./...`.
func copyScripts(t *testing.T, names ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "project with spaces", "scripts")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		// #nosec G304 -- name comes from literals in this file's calls.
		body, err := os.ReadFile(filepath.Join("scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		// #nosec G703 -- dir is inside t.TempDir and name is a literal.
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCheckScriptRunsOrderedChecks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("no Git on this machine: %v", err)
	}
	scripts := copyScripts(t, "check.sh")
	bin := filepath.Dir(scripts)
	files := []string{"a with space.go", "literal$.go"}
	for _, name := range append(files, "untracked.go") {
		// #nosec G703 -- fixture names are fixed above and bin is inside t.TempDir.
		if err := os.WriteFile(filepath.Join(bin, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Use a real Git index: Git Bash on Windows may resolve git.exe ahead of
	// an extensionless Git stub. The untracked file must not reach gofmt.
	for _, args := range [][]string{{"init", "--quiet", "--template="}, append([]string{"add", "--"}, files...)} {
		// #nosec G204 -- Git arguments and filenames are fixed above, in t.TempDir.
		cmd := exec.Command("git", args...)
		cmd.Dir = bin
		cmd.Env = checkScriptEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	const stub = `#!/bin/sh
test -d scripts || exit 91
tool=${0##*/}
{
    printf '%s|%s|%s' "$tool" "$GOOS" "$CGO_ENABLED"
    printf ' <%s>' "$@"
    printf '\n'
} >> "$TRACE"
if [ "$tool" = gofmt ] && [ "$FAIL_STEP" = format ]; then printf 'a with space.go\n'; fi
# Fail whichever call is number FAIL_AT, so every step can be made to fail.
[ "$(($(wc -l < "$TRACE")))" != "${FAIL_AT:-0}" ] || exit 17
`
	for _, name := range []string{"gofmt", "go"} {
		// #nosec G306 G703 -- owner execution is needed for these fixed stubs in t.TempDir.
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const format = "gofmt|| <-l> <a with space.go> <literal$.go>\n"
	const fast = format + `go|| <vet> <./...>
go||0 <build> <./...>
go|darwin| <build> <./...>
go|windows| <build> <./...>
go|freebsd| <build> <./...>
go|| <test> <./...>
`
	const race = fast + "go|| <test> <-race> <./...>\n"
	type checkCase struct {
		name, fail, trace string
		args              []string
		failAt, code      int
	}
	cases := []checkCase{
		{name: "default", trace: fast},
		{name: "race is opt-in and last", args: []string{"--race"}, trace: race},
		{name: "git listing failure stops", fail: "git", code: 128},
		{name: "unformatted stops", fail: "format", trace: format, code: 1},
	}
	// Fail each call of both runs in turn. The run has to stop at that call
	// and exit non-zero, so no step can be skipped or have its failure
	// swallowed. A failed gofmt reaches the script through xargs, whose status
	// differs between GNU and BSD, so any non-zero exit will do for call 1.
	for _, run := range []checkCase{{trace: fast}, {args: []string{"--race"}, trace: race}} {
		calls := strings.SplitAfter(run.trace, "\n")
		for i := 1; i < len(calls); i++ {
			cases = append(cases, checkCase{name: fmt.Sprintf("%v call %d fails", run.args, i), args: run.args,
				failAt: i, trace: strings.Join(calls[:i], ""), code: 17})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trace := filepath.Join(t.TempDir(), "steps")
			env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"TRACE=" + trace, "GOOS=", "CGO_ENABLED=", "FAIL_STEP=" + tc.fail, "FAIL_AT=" + fmt.Sprint(tc.failAt)}
			if tc.fail == "git" {
				env = append(env, "GIT_DIR="+filepath.Join(t.TempDir(), "missing.git"), "LC_ALL=C")
			}
			out, code := runSh(t, t.TempDir(), filepath.Join(scripts, "check.sh"), env, tc.args...)
			// #nosec G304 -- trace is a fixed filename inside t.TempDir.
			got, err := os.ReadFile(trace)
			if tc.fail == "git" {
				// Neither gofmt nor go should start after Git fails.
				if code != tc.code || !errors.Is(err, os.ErrNotExist) || !strings.Contains(out, "not a git repository") {
					t.Fatalf("Git failure: exit %d, want %d; trace read: %v\n%s\nscript output:\n%s", code, tc.code, err, got, out)
				}
				return
			}
			badCode := code != tc.code && (tc.failAt != 1 || code == 0)
			if err != nil || badCode || string(got) != tc.trace {
				t.Fatalf("exit %d, want %d; trace read: %v\ngot:\n%s\nwant:\n%s\nscript output:\n%s", code, tc.code, err, got, tc.trace, out)
			}
		})
	}
}

func TestCheckScriptAndWrapperAgreeFromAnotherDirectory(t *testing.T) {
	// --help and an unknown option both exit before the script changes into the
	// repository root, so the committed scripts can be run from a directory
	// that is neither their own nor the repository. The wrapper has to find
	// check.sh from its own path, not from the working directory, and must not
	// add or lose a byte of output or change the exit status.
	scripts := copyScripts(t, "check", "check.sh")
	elsewhere := t.TempDir()
	for _, tc := range []struct {
		name     string
		args     []string
		wantCode int
		wantText string
	}{
		{"help", []string{"--help"}, 0, "./scripts/check.sh --race"},
		{"short help", []string{"-h"}, 0, "./scripts/check.sh --race"},
		{"unknown option", []string{"--bogus"}, 2, "check.sh: unknown option --bogus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			direct, directCode := runSh(t, elsewhere, filepath.Join(scripts, "check.sh"), nil, tc.args...)
			wrapped, wrappedCode := runSh(t, elsewhere, filepath.Join(scripts, "check"), nil, tc.args...)
			if directCode != tc.wantCode || wrappedCode != tc.wantCode {
				t.Errorf("exit codes: check.sh=%d, check=%d, want %d\n%s\n%s",
					directCode, wrappedCode, tc.wantCode, direct, wrapped)
			}
			if !strings.Contains(direct, tc.wantText) {
				t.Errorf("check.sh %v output lacks %q:\n%s", tc.args, tc.wantText, direct)
			}
			if wrapped != direct {
				t.Errorf("check output differs from check.sh:\n%s\n--- vs ---\n%s", wrapped, direct)
			}
		})
	}
}

func TestCheckWrapperForwardsArgumentsAndExitStatus(t *testing.T) {
	// Copy the committed wrapper next to a stub check.sh that echoes each
	// argument on its own line and exits with a chosen status. That proves the
	// forwarding without running the real gate, which would recurse.
	scripts := copyScripts(t, "check")
	stub := "for arg in \"$@\"; do printf '[%s]\\n' \"$arg\"; done\nexit \"$STUB_EXIT\"\n"
	if err := os.WriteFile(filepath.Join(scripts, "check.sh"), []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		exit string
		want string
		code int
	}{
		{"race passes and succeeds", []string{"--race"}, "0", "[--race]\n", 0},
		{"awkward arguments survive", []string{"--race", "a b", ""}, "7", "[--race]\n[a b]\n[]\n", 7},
		{"no arguments", nil, "3", "", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runSh(t, t.TempDir(), filepath.Join(scripts, "check"),
				[]string{"STUB_EXIT=" + tc.exit}, tc.args...)
			if out != tc.want || code != tc.code {
				t.Errorf("got exit %d and %q, want exit %d and %q", code, out, tc.code, tc.want)
			}
		})
	}
}
