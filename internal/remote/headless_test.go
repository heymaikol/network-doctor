package remote

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/sshverify"
)

// withoutTerminal makes the run a headless one for the rest of the test. useFakeSSH
// restores the terminal check when the test ends.
func withoutTerminal(t *testing.T) {
	t.Helper()
	sshverify.TerminalAvailable = func() bool { return false }
}

// I2, headless: a destination whose route is not known as direct starts no ssh that
// connects. The connection is the only call that passes -T, and none does here.
func TestHeadlessRunStartsNoConnectionForAnUnknownRoute(t *testing.T) {
	for _, mode := range []string{"configproxy", "configproxycommand", "configexec"} {
		t.Run(mode, func(t *testing.T) {
			argvPath, _ := useFakeSSH(t, mode)
			withoutTerminal(t)
			_, err := Run(context.Background(), "ideapad", "", Request{})
			if err == nil || !strings.Contains(err.Error(), "run it from a terminal") {
				t.Fatalf("a headless run of a %s route returned %v; want the refusal", mode, err)
			}
			if !configReadRuns() {
				noSSHRan(t, argvPath)
				return
			}
			// The connection is the only call that passes -T; the configuration read never does.
			for _, line := range readLines(t, argvPath) {
				if line == "-T" {
					t.Fatalf("a headless run started a connection for a %s route: argv %q", mode, readLines(t, argvPath))
				}
			}
		})
	}
}

// I2, headless: a direct route connects only with the batch options, so no password,
// keyboard-interactive or passphrase prompt can be answered, and no host-key question.
func TestHeadlessRunConnectsOnlyWithBatchOptions(t *testing.T) {
	argvPath, _ := useFakeSSH(t, "config")
	if configReadRuns() {
		withoutTerminal(t)
		_, _ = Run(context.Background(), "ideapad", "", Request{})
	} else {
		// No route is read on this platform, so a headless run never reaches ssh. RunBatch with a
		// terminal makes the batch connection without the read, and it carries the same pins.
		_, _ = RunBatch(context.Background(), "ideapad", "", Request{})
	}
	argv := strings.Join(readLines(t, argvPath), " ")
	for _, want := range []string{"BatchMode=yes", "PreferredAuthentications=publickey", "ProxyJump=none", "KnownHostsCommand=none"} {
		if !strings.Contains(argv, want) {
			t.Errorf("a headless connection lacks %q: argv %q", want, argv)
		}
	}
}

// A headless connection pins the host and port its configuration read classified, so the
// connection goes where the read said it goes. The fake reports 10.0.0.5 on port 22.
func TestHeadlessConnectionPinsTheClassifiedEndpoint(t *testing.T) {
	if !configReadRuns() {
		t.Skip("this platform refuses the configuration read, so no endpoint is classified and none is pinned; the refusal is checked in internal/sshverify")
	}
	argvPath, _ := useFakeSSH(t, "config")
	withoutTerminal(t)
	_, _ = Run(context.Background(), "ideapad", "", Request{})
	argv := strings.Join(readLines(t, argvPath), " ")
	for _, want := range []string{"HostName=10.0.0.5", "Port=22"} {
		if !strings.Contains(argv, want) {
			t.Errorf("a headless connection is not pinned to %q: argv %q", want, argv)
		}
	}
}

// The positive control on a terminal: the same direct route runs without the batch
// options, so the user can answer what ssh asks, as before.
func TestTerminalRunKeepsTheInteractiveTransport(t *testing.T) {
	argvPath, _ := useFakeSSH(t, "config")
	_, _ = Run(context.Background(), "ideapad", "", Request{})
	argv := strings.Join(readLines(t, argvPath), " ")
	if strings.Contains(argv, "BatchMode=yes") {
		t.Errorf("a terminal run was made batch: argv %q", argv)
	}
}

// A missing ssh is reported headless too, and the cause is named: the route cannot be
// read, so nothing is connected, and the user can see which program was missing.
func TestHeadlessRunNamesAMissingSSH(t *testing.T) {
	previous := sshProgram
	sshProgram = "netdoc-ssh-not-installed-for-test"
	t.Cleanup(func() { sshProgram = previous })
	withoutTerminal(t)
	_, err := Run(context.Background(), "server", "", Request{TimeoutMs: 3000})
	if err == nil || !strings.Contains(err.Error(), "netdoc-ssh-not-installed-for-test") {
		t.Fatalf("a headless run with no ssh returned %v; want the missing program named", err)
	}
}

// A headless batch run whose connection stalls after the route was established is the
// transport's own deadline, so it is marked as a run timeout. The route read answers, and the
// worker never does. On a platform that refuses the read, RunBatch with a terminal makes the batch
// connection instead, so the batch deadline is the one checked there.
func TestHeadlessBatchDeadlineIsMarkedAsARunTimeout(t *testing.T) {
	useFakeSSH(t, "configthenhang")
	savedAllowance := transportAllowance
	transportAllowance = 300 * time.Millisecond
	t.Cleanup(func() { transportAllowance = savedAllowance })
	var err error
	if configReadRuns() {
		withoutTerminal(t)
		_, err = Run(context.Background(), "ideapad", "", Request{})
	} else {
		// No route is read on this platform. RunBatch with a terminal makes the batch connection
		// without the read, and its own deadline is the one that ends the run.
		_, err = RunBatch(context.Background(), "ideapad", "", Request{})
	}
	if err == nil || !errors.Is(err, ErrRunTimedOut) {
		t.Fatalf("a stalled headless batch run returned %v; want a run timeout", err)
	}
}

// Negative control, headless: a route read that stalls is a gate, not the run's deadline. It
// refuses the run, and the refusal does not carry the run-timeout mark, so the profile pass ends
// on it as it does on any refusal. The read stops after its own budget, which takes about ten
// seconds. On a platform that refuses the read, the refusal comes before any stall, so there this
// checks only that the refusal is not a run timeout.
func TestHeadlessRouteReadTimeoutIsNotARunTimeout(t *testing.T) {
	if !configReadRuns() {
		t.Skip("this platform refuses the configuration read before it can stall, so the stalled read this test needs never happens; the refusal is checked in internal/sshverify")
	}
	if testing.Short() {
		t.Skip("the route read waits out its own budget")
	}
	useFakeSSH(t, "hang")
	withoutTerminal(t)
	_, err := Run(context.Background(), "ideapad", "", Request{})
	if err == nil {
		t.Fatal("a headless run whose route read stalled returned no error")
	}
	if errors.Is(err, ErrRunTimedOut) {
		t.Fatalf("a stalled route read is marked as a run timeout: %v", err)
	}
}

func TestRunForPassEnforcesRouteAndValidationInvariants(t *testing.T) {
	argvPath, _ := useFakeSSH(t, "config")
	withoutTerminal(t)

	// Destination and command validation must still run before route checks,
	// matching Run and RunBatch.
	if _, err := RunForPass(context.Background(), "-oProxyCommand=id", "", Request{}, false, PassRoute{}); err == nil || strings.Contains(err.Error(), "run it from a terminal") {
		t.Fatalf("RunForPass bad dest = %v, want destination validation error", err)
	}
	if _, err := RunForPass(context.Background(), "ideapad", "bad cmd", Request{}, false, PassRoute{}); err == nil || strings.Contains(err.Error(), "run it from a terminal") {
		t.Fatalf("RunForPass bad command = %v, want command validation error", err)
	}
	noSSHRan(t, argvPath)

	// Zero (unverified) PassRoute must fail closed on batch calls with a clear
	// message (never empty parentheses) and without invoking ssh.
	if _, err := RunForPass(context.Background(), "ideapad", "", Request{}, true, PassRoute{}); err == nil || strings.Contains(err.Error(), "()") {
		t.Fatalf("RunForPass(zero PassRoute) = %v, want explicit refusal without empty ()", err)
	}
	noSSHRan(t, argvPath)

	if !configReadRuns() {
		return
	}

	// A PassRoute read while a terminal was present must not be reused once the
	// terminal is gone: headless mode must re-read the route under headless rules.
	useFakeSSH(t, "config")
	sshverify.TerminalAvailable = func() bool { return true }
	termRoute := ReadPassRoute(context.Background(), "ideapad")
	if !termRoute.Direct() || !termRoute.Verified() || termRoute.headless {
		t.Fatalf("terminal ReadPassRoute = direct:%t verified:%t headless:%t, want true/true/false",
			termRoute.Direct(), termRoute.Verified(), termRoute.headless)
	}
	// Switch to a proxied config and detach the terminal: RunForPass must not
	// trust the terminal-classified PassRoute and must re-read and refuse.
	argvPathTerm, _ := useFakeSSH(t, "configproxy")
	withoutTerminal(t)
	if _, err := RunForPass(context.Background(), "ideapad", "", Request{}, true, termRoute); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("headless RunForPass with terminal-classified PassRoute = %v, want fresh proxy refusal", err)
	}
	for _, line := range readLines(t, argvPathTerm) {
		if line == "-T" {
			t.Fatalf("headless RunForPass connected using a terminal-classified PassRoute: %q", readLines(t, argvPathTerm))
		}
	}

	// A headless-verified PassRoute for "ideapad" must not be accepted for another destination.
	argvPathHeadless, _ := useFakeSSH(t, "config")
	withoutTerminal(t)
	pr := ReadPassRoute(context.Background(), "ideapad")
	if !pr.Direct() || !pr.Verified() {
		t.Fatalf("ReadPassRoute(ideapad) = direct:%t verified:%t, want true/true", pr.Direct(), pr.Verified())
	}
	if _, err := RunForPass(context.Background(), "other-host", "", Request{}, true, pr); err == nil || strings.Contains(err.Error(), "()") {
		t.Fatalf("RunForPass(mismatched dest) = %v, want explicit refusal without empty ()", err)
	}

	// Using the headless-verified PassRoute for its own destination must pin
	// HostName and Port without running ssh -G again.
	_ = os.Remove(argvPathHeadless)
	_, _ = RunForPass(context.Background(), "ideapad", "", Request{}, true, pr)
	lines := readLines(t, argvPathHeadless)
	argv := strings.Join(lines, " ")
	for _, want := range []string{"-T", "BatchMode=yes", "HostName=10.0.0.5", "Port=22"} {
		if !strings.Contains(argv, want) {
			t.Errorf("RunForPass argv lacks %q: %q", want, argv)
		}
	}
	for _, line := range lines {
		if line == "-G" {
			t.Errorf("RunForPass re-ran ssh -G despite headless-verified PassRoute: %q", lines)
		}
	}

	// A non-direct headless-verified PassRoute must fail closed on both batch and
	// sequential (non-batch) calls without invoking ssh again, while still
	// reporting invalid command errors first.
	argvPath2, _ := useFakeSSH(t, "configproxy")
	withoutTerminal(t)
	proxied := ReadPassRoute(context.Background(), "ideapad")
	if proxied.Direct() || !proxied.Verified() {
		t.Fatalf("proxied PassRoute = direct:%t verified:%t, want false/true", proxied.Direct(), proxied.Verified())
	}
	_ = os.Remove(argvPath2)
	if _, err := RunForPass(context.Background(), "ideapad", "bad cmd", Request{}, false, proxied); err == nil || strings.Contains(err.Error(), "proxy") {
		t.Fatalf("RunForPass(proxied, bad cmd) = %v, want command validation error first", err)
	}
	if _, err := RunForPass(context.Background(), "ideapad", "", Request{}, true, proxied); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("RunForPass(proxied, batch) = %v, want proxy refusal", err)
	}
	if _, err := RunForPass(context.Background(), "ideapad", "", Request{}, false, proxied); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("RunForPass(proxied, non-batch) = %v, want proxy refusal", err)
	}
	noSSHRan(t, argvPath2)

	// Headless non-batch call with a mismatched destination must ignore pr
	// (never reuse "ideapad"'s direct PassRoute for "other-host") and perform
	// a fresh Route read.
	argvPathMismatch, _ := useFakeSSH(t, "configproxy")
	withoutTerminal(t)
	if _, err := RunForPass(context.Background(), "other-host", "", Request{}, false, pr); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("RunForPass(mismatched non-batch) = %v, want fresh proxy refusal", err)
	}
	for _, line := range readLines(t, argvPathMismatch) {
		if line == "-T" {
			t.Fatalf("RunForPass(mismatched non-batch) connected instead of re-reading route: %q", readLines(t, argvPathMismatch))
		}
	}

	// Headless -> terminal transition: a direct headless PassRoute stays batch
	// without re-reading -G; a proxied headless PassRoute on non-batch runs
	// interactively when a terminal is now available.
	argvPathAttach, _ := useFakeSSH(t, "config")
	sshverify.TerminalAvailable = func() bool { return true }
	_ = os.Remove(argvPathAttach)
	_, _ = RunForPass(context.Background(), "ideapad", "", Request{}, true, pr)
	attachBatchLines := readLines(t, argvPathAttach)
	if !strings.Contains(strings.Join(attachBatchLines, " "), "BatchMode=yes") {
		t.Errorf("attached direct RunForPass(batch=true) lost BatchMode=yes: %q", attachBatchLines)
	}
	for _, line := range attachBatchLines {
		if line == "-G" {
			t.Errorf("attached direct RunForPass(batch=true) re-ran ssh -G: %q", attachBatchLines)
		}
	}
	_ = os.Remove(argvPathAttach)
	_, _ = RunForPass(context.Background(), "ideapad", "", Request{}, false, proxied)
	attachSeqArgs := strings.Join(readLines(t, argvPathAttach), " ")
	if !strings.Contains(attachSeqArgs, "-T") || strings.Contains(attachSeqArgs, "BatchMode=yes") {
		t.Errorf("attached non-direct RunForPass(batch=false) = %q, want interactive -T without BatchMode=yes", attachSeqArgs)
	}
}
