//go:build unix

package sshverify

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeCanaryClient is a client that answers the canary's probes the way OpenSSH does,
// except for the one behaviour named in broken. It keys each answer on the probe's
// configuration file, so each probe is exercised on its own.
func fakeCanaryClient(t *testing.T, broken string) string {
	t.Helper()
	return writeFakeClient(t, fakeCanaryScript(broken))
}

// writeFakeClient writes an executable fake client with the given script text.
func writeFakeClient(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- the test writes an executable fake ssh client on purpose
		t.Fatal(err)
	}
	return path
}

// fakeCanaryScript is the script text of a client that answers every probe correctly,
// except for the one behaviour named in broken.
func fakeCanaryScript(broken string) string {
	return `#!/bin/sh
BROKEN="` + broken + `"
cfg=""
prev=""
last=""
for a in "$@"; do
  if [ "$prev" = "-F" ]; then cfg="$a"; fi
  prev="$a"
  last="$a"
done
# Every file read is announced, and each Include is followed to its own includes. A
# client that stops following at the first level is the include-announcement break.
walk() {
  echo "debug1: Reading configuration data $1" >&2
  for i in $(sed -n 's/^Include //p' "$1"); do
    if [ "$BROKEN" = include-announcement ] && [ "$2" -ge 1 ]; then continue; fi
    walk "$i" $(( $2 + 1 ))
  done
}
walk "$cfg" 0
case "$(cat "$cfg")" in
  *"Match !canonical exec"*) [ "$BROKEN" = canonical-positive ] || echo "debug1: Executing command: 'true'" >&2 ;;
  *"Match canonical exec"*) [ "$BROKEN" = canonical-exec ] && echo "debug1: Executing command: 'true'" >&2 ;;
  *"Match host canary exec"*) echo "debug1: Executing command: 'true'" >&2 ;;
esac
case "$(cat "$cfg")" in
  *"ProxyJump 127.0.0.2"*) [ "$BROKEN" = proxyjump-positive ] || echo "proxyjump [127.0.0.2]" ;;
  *"ProxyJump none"*) [ "$BROKEN" = proxyjump ] && echo "proxyjump bastion" ;;
esac
case "$(cat "$cfg")" in
  *"KnownHostsCommand touch"*)
    echo "knownhostscommand touch x"
    if [ "$BROKEN" = knownhostscommand ]; then
      sentinel=$(sed -n 's/.*KnownHostsCommand touch //p' "$cfg"); touch "$sentinel"
    fi ;;
  *"KnownHostsCommand none"*) echo "knownhostscommand none" ;;
esac
case "$(cat "$cfg")" in
  *'User ${NETDOC_CANARY_VAR}u'*)
    if [ "$BROKEN" = environment ]; then echo 'user ${netdoc_canary_var}u'; else echo "user alphau"; fi ;;
esac
hn="127.0.0.1"
case "$(cat "$cfg")" in
  *'HostName ${NETDOC_CANARY_VAR}.example'*)
    hn='${netdoc_canary_var}.example'
    if [ "$BROKEN" = environment-literal ]; then echo "identityfile alpha/k"; else echo 'identityfile ${NETDOC_CANARY_VAR}/k'; fi ;;
  *'Host ${NETDOC_CANARY_VAR}'*)
    if [ "$BROKEN" = environment-host ]; then hn="127.0.0.9"; else hn="$last"; fi ;;
esac
case "$(cat "$cfg")" in
  *"CanonicalizeHostname yes"*)
    if [ "$BROKEN" = canonicalizehostname ] || [ "$BROKEN" = canonicalizehostname-positive ]; then echo "canonicalizehostname false"; else echo "canonicalizehostname true"; fi ;;
  *)
    if [ "$BROKEN" = canonicalizehostname ]; then echo "canonicalizehostname true"; else echo "canonicalizehostname false"; fi ;;
esac
echo "hostname $hn"
exit 0
`
}

// A client that answers every probe correctly passes the canary.
func TestCanaryPassesAClientThatAnswersEveryProbe(t *testing.T) {
	if err := ensureCanary(context.Background(), fakeCanaryClient(t, "")); err != nil {
		t.Fatalf("a correct client failed the canary: %v", err)
	}
}

// Each positive and negative control is shown to refuse the client that breaks it, and
// the refusal names the probe. Each break is a different way the client could be wrong.
func TestCanaryNamesTheProbeThatFails(t *testing.T) {
	cases := []struct{ broken, probe string }{
		{"canonical-exec", probeCanonicalExec},
		{"canonical-positive", probeCanonicalExec},
		{"proxyjump", probeProxyJump},
		{"proxyjump-positive", probeProxyJump},
		{"knownhostscommand", probeKnownHostsCommand},
		{"canonicalizehostname", probeCanonicalize},
		{"canonicalizehostname-positive", probeCanonicalize},
		{"include-announcement", probeIncludeAnnounce},
		{"environment", probeEnvironment},
		{"environment-literal", probeEnvironment},
		{"environment-host", probeEnvironment},
	}
	for _, c := range cases {
		t.Run(c.broken, func(t *testing.T) {
			err := ensureCanary(context.Background(), fakeCanaryClient(t, c.broken))
			if err == nil || !strings.Contains(err.Error(), `"`+c.probe+`"`) {
				t.Fatalf("a client broken as %q returned %v; want a refusal naming probe %q", c.broken, err, c.probe)
			}
		})
	}
}

// The version is asked for after the probes have finished. A client that takes too long
// to say it is still refused for the probe it failed, and that refusal is still kept.
func TestSlowVersionKeepsTheFinishedCanary(t *testing.T) {
	client := writeFakeClient(t, "#!/bin/sh\nif [ \"$1\" = -V ]; then exec sleep 60; fi\n"+fakeCanaryScript("environment")[len("#!/bin/sh\n"):])
	err := ensureCanary(context.Background(), client)
	if err == nil || !strings.HasPrefix(err.Error(), `the installed ssh client failed canary probe "environment"`) {
		t.Fatalf("refusal = %v, want the failed probe", err)
	}
	if _, ok := canaries.Load(client); !ok {
		t.Fatal("the finished check was not kept")
	}
}

// A wrapper that waits for a child is ended together with that child, which would
// otherwise hold the output open until outputGrace has passed as well.
func TestVersionQueryEndsWithItsChildren(t *testing.T) {
	client := writeFakeClient(t, "#!/bin/sh\nsleep 60\necho OpenSSH_9.9p2\n")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	line, err := versionLine(ctx, client)
	if took := time.Since(start); err == nil || took >= outputGrace {
		t.Fatalf("version = %q, %v after %v, want an error before %v", line, err, took, outputGrace)
	}
}

// A client that exits and leaves a child behind does not leave it running.
func TestVersionQueryEndsWhatItLeavesBehind(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	client := writeFakeClient(t, "#!/bin/sh\nsleep 60 >/dev/null 2>&1 &\necho $! > '"+pidFile+"'\necho OpenSSH_10.0p2\n")
	if line, err := versionLine(context.Background(), client); err != nil || line != "OpenSSH_10.0p2" {
		t.Fatalf("version = %q, %v", line, err)
	}
	data, err := os.ReadFile(pidFile) // #nosec G304 -- a file in this test's directory
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("the fake client wrote %q, not a PID", data)
	}
	requireEnded(t, pid, "the client's child")
}

// Only a User that did not expand is known to come from an old release. Any other
// failure keeps its own words, whatever the version is, and so does a new client and
// one that names no release.
func TestCanaryNamesAnOldRelease(t *testing.T) {
	const old = " looks too old, this works from OpenSSH 10.0p2: "
	for _, c := range []struct{ version, broken, want string }{
		{"echo 'OpenSSH_9.9p2, LibreSSL 3.3.6' >&2", "environment", "OpenSSH 9.9p2" + old},
		{"echo 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.13, OpenSSL 3.0.2' >&2", "environment", "OpenSSH 8.9p1" + old},
		{"echo 'OpenSSH_10.0p2, OpenSSL 3.5.4' >&2", "environment", ""},
		{"echo 'OpenSSH_10.2p1, OpenSSL 3.5.4' >&2", "environment", ""},
		{"echo 'another client 1.0' >&2", "environment", ""},
		{"exit 1", "environment", ""},
		{"echo 'OpenSSH_9.9p2, LibreSSL 3.3.6' >&2", "environment-literal", ""},
		{"echo 'OpenSSH_9.9p2, LibreSSL 3.3.6' >&2", "proxyjump", ""},
	} {
		client := writeFakeClient(t, "#!/bin/sh\nif [ \"$1\" = -V ]; then "+c.version+"; exit; fi\n"+fakeCanaryScript(c.broken)[len("#!/bin/sh\n"):])
		err := ensureCanary(context.Background(), client)
		if err == nil || !strings.HasPrefix(err.Error(), c.want+"the installed ssh client failed canary probe ") {
			t.Errorf("%s, broken as %q: %v, want it to begin with %q and the probe", c.version, c.broken, err, c.want)
		}
	}
}

// A canary that runs out of its own budget is not a verdict on the client, so it is not
// kept: the next read with the same client runs the probes again. A caller that has no
// deadline of its own must not turn a slow first run into a permanent refusal.
func TestCanaryTimeoutIsNotKept(t *testing.T) {
	flag := filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	slowFirst := "#!/bin/sh\nif [ -e '" + flag + "' ]; then sleep 5; fi\n" + fakeCanaryScript("")[len("#!/bin/sh\n"):]
	client := writeFakeClient(t, slowFirst)
	saved := resolveTimeout
	t.Cleanup(func() { resolveTimeout = saved })

	// The first run's budget is short enough that its first probe cannot finish; the
	// second run gets the normal budget, so a healthy client is not failed by a short one.
	resolveTimeout = 300 * time.Millisecond
	if err := ensureCanary(context.Background(), client); err == nil {
		t.Fatal("a canary that ran out of its budget reported a pass")
	}
	resolveTimeout = saved
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if err := ensureCanary(context.Background(), client); err != nil {
		t.Fatalf("a timed-out canary was kept, so a client that now answers was refused: %v", err)
	}
}

// Even when a later concurrent probe fails immediately while an earlier probe
// takes longer before failing, the refusal must still report the earlier probe
// in deterministic order.
func TestCanaryRefusalOrderIsDeterministicUnderConcurrency(t *testing.T) {
	script := `#!/bin/sh
cfg=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-F" ]; then cfg="$a"; fi
  prev="$a"
done
case "$(cat "$cfg")" in
  *"Match host canary exec"*)
    # Delay probe 0 (marker-exec) then omit the exec marker so it fails slowly.
    sleep 0.1
    echo "debug1: Reading configuration data $cfg" >&2
    echo "hostname 127.0.0.1"
    exit 0 ;;
esac
` + fakeCanaryScript("include-announcement")[len("#!/bin/sh\n"):]
	err := ensureCanary(context.Background(), writeFakeClient(t, script))
	if err == nil || !strings.Contains(err.Error(), `"`+probeMarkerExec+`"`) {
		t.Fatalf("concurrent multi-failure canary = %v, want earlier probe %q to win deterministically", err, probeMarkerExec)
	}
}

// A pre-canceled context must abort runCanary before spawning the client and
// must not cache the failure in canaries.
func TestCanaryPreCanceledContextSpawnsNoClientAndIsNotKept(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "spawned")
	script := "#!/bin/sh\ntouch '" + ran + "'\n" + fakeCanaryScript("")[len("#!/bin/sh\n"):]
	client := writeFakeClient(t, script)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ensureCanary(canceled, client); err == nil {
		t.Fatal("pre-canceled ensureCanary returned nil, want error")
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("pre-canceled ensureCanary spawned the ssh client")
	}
	if err := ensureCanary(context.Background(), client); err != nil {
		t.Fatalf("live ensureCanary after pre-canceled call failed (cancellation was cached): %v", err)
	}
}
