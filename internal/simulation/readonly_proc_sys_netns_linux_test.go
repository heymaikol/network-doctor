//go:build netns_integration && linux

package simulation

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// readOnlyProcSysChild marks the re-executed test that runs inside the
// read-only /proc/sys namespace.
const readOnlyProcSysChild = "NETDOC_SIM_TEST_READ_ONLY_PROC_SYS"

// Rootless Podman mounts /proc/sys read-only inside the container, and every user
// namespace the simulator creates below it inherits that mount with its lock.
// These tests reproduce that state natively: unshare gives a user namespace that
// keeps the caller's uid and capabilities, and the test process then binds a
// read-only /proc/sys over the one it inherited, before it starts a simulation.

// runUnderReadOnlyProcSys re-runs one test of this binary in the read-only
// namespace and fails the caller if the re-run fails.
func runUnderReadOnlyProcSys(t *testing.T, name string) {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skipf("unshare is needed for a read-only /proc/sys namespace: %v", err)
	}
	// --net gives the re-run a network namespace this user owns, so a test that
	// builds a simulation in-process has somewhere to put its bridges.
	cmd := exec.Command(unshare,
		"--user", "--map-user="+strconv.Itoa(os.Getuid()), "--map-group="+strconv.Itoa(os.Getgid()),
		"--keep-caps", "--net", "--mount", "--pid", "--fork", "--mount-proc",
		os.Args[0], "-test.run=^"+name+"$")
	cmd.Env = append(os.Environ(), readOnlyProcSysChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under a read-only /proc/sys: %v\n%s", name, err, out)
	}
}

// enterReadOnlyProcSys replaces this process's /proc/sys with a read-only bind
// mount of a procfs it mounts itself. The mounts are undone when the test ends,
// so the temporary directory can be removed.
func enterReadOnlyProcSys(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	proc, sys := filepath.Join(dir, "proc"), filepath.Join(dir, "sys")
	for _, path := range []string{proc, sys} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mount := func(source, target string, flags uintptr, fstype string) {
		t.Helper()
		if err := syscall.Mount(source, target, fstype, flags, ""); err != nil {
			t.Fatalf("mount %q on %q: %v", source, target, err)
		}
	}
	mount("proc", proc, 0, "proc")
	t.Cleanup(func() { _ = syscall.Unmount(proc, 0) })
	mount(filepath.Join(proc, "sys"), sys, syscall.MS_BIND, "")
	t.Cleanup(func() { _ = syscall.Unmount(sys, 0) })
	mount("", sys, syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
	mount(sys, "/proc/sys", syscall.MS_BIND, "")
	t.Cleanup(func() { _ = syscall.Unmount("/proc/sys", 0) })
	if _, err := os.Stat("/proc/sys/net/ipv4/ip_forward"); err != nil {
		t.Fatal(err)
	}
	// The write must fail for the read-only reason, not for a missing capability.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o600); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("writing /proc/sys/net/ipv4/ip_forward: %v, want a read-only file system", err)
	}
}

// readOnlyIPv6Scenario is a client and its target on one segment, with no
// router. The namespaces it creates start with IPv6 enabled, so the disable_ipv6
// values are already right and need no write. A read-only /proc/sys refuses every
// write, even one that repeats the current value, so the client must still come
// up without one.
const readOnlyIPv6Scenario = `name: read-only-ipv6-direct
description: An IPv6 client and target on one segment, with no router. Their namespaces start with IPv6 enabled, so the run needs no write that a read-only /proc/sys would refuse.
topology:
  segments:
    - {name: lan, ipv6: "2001:db8:79:1::/64"}
  nodes:
    - name: client
      role: client
      resolver: "2001:db8:79:1::53"
      interfaces:
        - {segment: lan, ipv6: "2001:db8:79:1::10/64"}
    - name: resolver
      interfaces:
        - {segment: lan, ipv6: "2001:db8:79:1::53/64"}
      services:
        - name: v6-resolver
          type: dns
          records:
            - {name: v6-target.test, address: "2001:db8:79:1::20"}
    - name: target
      interfaces:
        - {segment: lan, ipv6: "2001:db8:79:1::20/64"}
      services:
        - {name: v6-http, type: http, port: 80}
tests:
  - {name: IPv6 client reaches its target directly, node: client, target: "v6-target.test:80"}
expect:
  checks:
    - {id: iface, status: PASS}
`

// TestReadOnlyProcSysStartsIPv6NodeWithoutRewritingIt pins the disable_ipv6 part:
// a namespace whose IPv6 values already allow IPv6 starts under a read-only
// /proc/sys, and the same scenario still fails if the value must change.
func TestReadOnlyProcSysStartsIPv6NodeWithoutRewritingIt(t *testing.T) {
	requireBackend(t)
	const name = "TestReadOnlyProcSysStartsIPv6NodeWithoutRewritingIt"
	if os.Getenv(readOnlyProcSysChild) == "" {
		runUnderReadOnlyProcSys(t, name)
		return
	}
	enterReadOnlyProcSys(t)
	path := filepath.Join(t.TempDir(), "read-only-ipv6-direct.yaml")
	if err := os.WriteFile(path, []byte(readOnlyIPv6Scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := runScenario(t, path)
	if rep.Error != "" || !rep.Cleanup.Done {
		t.Fatalf("run failed: error=%q cleanup=%+v", rep.Error, rep.Cleanup)
	}
}

// TestReadOnlyProcSysRoutesIPv4ThroughRouter is the routed case from the field.
// The router's namespace refuses the global ip_forward write. This test shows
// the setup no longer fails on that refusal. It does not show the per-interface
// step is needed: on a host whose init namespace forwards, a new namespace
// already starts with ip_forward=1. TestPerInterfaceForwardingRoutesWithTheGlobalSwitchOff
// covers the case where the switch starts at 0.
func TestReadOnlyProcSysRoutesIPv4ThroughRouter(t *testing.T) {
	requireBackend(t)
	const name = "TestReadOnlyProcSysRoutesIPv4ThroughRouter"
	if os.Getenv(readOnlyProcSysChild) == "" {
		runUnderReadOnlyProcSys(t, name)
		return
	}
	enterReadOnlyProcSys(t)
	rep := runScenario(t, "healthy-routed-network")
	if rep.Error != "" || !rep.Cleanup.Done {
		t.Fatalf("run failed: error=%q cleanup=%+v", rep.Error, rep.Cleanup)
	}
	if rep.Result != "PASS" {
		t.Fatalf("result = %s, want PASS", rep.Result)
	}
	// The evidence's IPv4Forwarding is the router's configured setting from its
	// status file, not a reading of the kernel, so this checks the configuration
	// only. Nothing here shows the per-interface flags took effect.
	if len(rep.Evidence.Routers) != 1 || !rep.Evidence.Routers[0].IPv4Forwarding {
		t.Fatalf("router evidence = %+v, want one router forwarding IPv4", rep.Evidence.Routers)
	}
}

// abortedSetupScenario is a library scenario whose router needs IPv6
// forwarding. Under a read-only /proc/sys that write is refused, so the router's
// holder fails before it reports ready. The client and resolver holders, which
// started first, are then left waiting for a start that never comes.
// docs/simulation.md names this case.
const (
	abortedSetupScenario = "dual-stack-healthy"
	abortedSetupRefusal  = "enable namespace IPv6 forwarding"
)

// TestReadOnlyProcSysAbortedSetupReportsCleanTeardown is the report a user reads.
// The setup error has to stay, and tearing down holders that never started is
// not a cleanup failure.
func TestReadOnlyProcSysAbortedSetupReportsCleanTeardown(t *testing.T) {
	requireBackend(t)
	const name = "TestReadOnlyProcSysAbortedSetupReportsCleanTeardown"
	if os.Getenv(readOnlyProcSysChild) == "" {
		runUnderReadOnlyProcSys(t, name)
		return
	}
	enterReadOnlyProcSys(t)
	rep := runScenario(t, abortedSetupScenario)
	if !strings.Contains(rep.Error, abortedSetupRefusal) {
		t.Fatalf("report error = %q, want the setup refusal kept", rep.Error)
	}
	if !rep.Cleanup.Done || len(rep.Cleanup.Errors) != 0 {
		t.Fatalf("cleanup done=%t errors=%q, want a clean teardown of an aborted setup",
			rep.Cleanup.Done, rep.Cleanup.Errors)
	}
}

// TestReadOnlyProcSysAbortedSetupReleasesEverything checks what the report
// cannot show: every holder ends, its namespaces and links go with it, and the
// workspace is removed. The test runs in a network namespace it owns, so the
// links it counts can only belong to this run.
func TestReadOnlyProcSysAbortedSetupReleasesEverything(t *testing.T) {
	requireBackend(t)
	const name = "TestReadOnlyProcSysAbortedSetupReleasesEverything"
	if os.Getenv(readOnlyProcSysChild) == "" {
		runUnderReadOnlyProcSys(t, name)
		return
	}
	enterReadOnlyProcSys(t)
	baseline := interfaceNames(t)
	e, ctx := prepareAbortedSetup(t)

	type held struct {
		np         *nodeProc
		net, mount string
	}
	var live []held
	for _, np := range e.nodes {
		if np.cmd == nil {
			continue
		}
		// A holder that has ended has no namespace link to read.
		netNS, errNet := os.Readlink(procNamespace(np.pid, "net"))
		mountNS, errMount := os.Readlink(procNamespace(np.pid, "mnt"))
		if errNet != nil || errMount != nil {
			continue
		}
		live = append(live, held{np: np, net: netNS, mount: mountNS})
	}
	if len(live) != 2 {
		t.Fatalf("%d holders were still waiting for a start, want 2 (the client and the resolver)", len(live))
	}
	for _, h := range live {
		if !slices.Contains(holdersOf(t, "net", h.net), h.np.pid) {
			t.Fatalf("holder %s is not visible through its network namespace, so the check below would prove nothing", h.np.node.Name)
		}
	}
	if names := interfaceNames(t); len(names) <= len(baseline) {
		t.Fatalf("links before teardown = %v, want the baseline %v plus the run's bridges and holder links", names, baseline)
	}
	if _, err := os.Stat(e.work); err != nil {
		t.Fatalf("workspace before teardown: %v", err)
	}

	info := e.Cleanup(ctx, false)
	if !info.Done || len(info.Errors) != 0 {
		t.Errorf("cleanup done=%t errors=%q, want a clean teardown", info.Done, info.Errors)
	}
	for _, h := range live {
		switch {
		case h.np.cmd.ProcessState == nil:
			t.Errorf("holder %s was not reaped", h.np.node.Name)
		case !h.np.cmd.ProcessState.Success():
			t.Errorf("holder %s ended with %v, want a clean stop of a holder that never started",
				h.np.node.Name, h.np.cmd.ProcessState)
		}
		if err := syscall.Kill(h.np.pid, 0); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("holder %s pid %d still answers signals: %v", h.np.node.Name, h.np.pid, err)
		}
		if pids := holdersOf(t, "net", h.net); len(pids) != 0 {
			t.Errorf("holder %s network namespace %s is still held by pids %v", h.np.node.Name, h.net, pids)
		}
		if pids := holdersOf(t, "mnt", h.mount); len(pids) != 0 {
			t.Errorf("holder %s mount namespace %s is still held by pids %v", h.np.node.Name, h.mount, pids)
		}
	}
	awaitLinks(t, baseline)
	if _, err := os.Stat(e.work); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("workspace after teardown: %v, want it removed", err)
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mounts), e.work) {
		t.Errorf("the director's mount table still names the workspace %s", e.work)
	}
}

// TestReadOnlyProcSysTeardownFailureStaysVisible keeps the holder fix honest: a
// teardown that really fails must still say so. A mount left on a directory in
// the workspace makes RemoveAll fail with EBUSY. That failure has to reach the
// result, and the rest of the teardown still has to finish.
func TestReadOnlyProcSysTeardownFailureStaysVisible(t *testing.T) {
	requireBackend(t)
	const name = "TestReadOnlyProcSysTeardownFailureStaysVisible"
	if os.Getenv(readOnlyProcSysChild) == "" {
		runUnderReadOnlyProcSys(t, name)
		return
	}
	enterReadOnlyProcSys(t)
	baseline := interfaceNames(t)
	e, ctx := prepareAbortedSetup(t)

	pinned := filepath.Join(e.work, "pinned")
	if err := os.Mkdir(pinned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("tmpfs", pinned, "tmpfs", 0, ""); err != nil {
		t.Fatalf("mount on %s: %v", pinned, err)
	}
	t.Cleanup(func() {
		_ = syscall.Unmount(pinned, 0)
		_ = os.RemoveAll(e.work)
	})

	info := e.Cleanup(ctx, false)
	if info.Done || !strings.Contains(strings.Join(info.Errors, "\n"), syscall.EBUSY.Error()) {
		t.Fatalf("cleanup done=%t errors=%q, want the busy workspace reported as an incomplete teardown",
			info.Done, info.Errors)
	}
	for _, np := range e.nodes {
		if np.cmd != nil && np.cmd.ProcessState == nil {
			t.Errorf("holder %s was not reaped after a teardown failure", np.node.Name)
		}
	}
	awaitLinks(t, baseline)
}

// prepareAbortedSetup builds abortedSetupScenario in-process, in the network
// namespace the test owns, and checks that setup failed with the refusal. The
// environment it returns still owns its holders and workspace, so the caller
// has to clean it up. The deferred cleanup covers an assertion that stops the
// test first; Cleanup caches its result, so the explicit call stays safe.
func prepareAbortedSetup(t *testing.T) (*netnsEnv, context.Context) {
	t.Helper()
	s, err := LibraryScenario(abortedSetupScenario)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	env, err := DefaultBackend(false, nil).Prepare(ctx, s, NewID())
	if env == nil {
		t.Fatalf("Prepare returned no environment to tear down (error %v)", err)
	}
	t.Cleanup(func() { env.Cleanup(context.Background(), false) })
	if err == nil || !strings.Contains(err.Error(), abortedSetupRefusal) {
		t.Fatalf("Prepare error = %v, want the setup refusal", err)
	}
	return env.(*netnsEnv), ctx
}

// procNamespace is the namespace link of a process in this test's /proc.
func procNamespace(pid int, kind string) string {
	return filepath.Join("/proc", strconv.Itoa(pid), "ns", kind)
}

// holdersOf lists the processes whose namespace of the given kind is link. A
// process that exits while /proc is scanned has no link left to match, so it is
// skipped rather than reported.
func holdersOf(t *testing.T, kind, link string) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		got, err := os.Readlink(procNamespace(pid, kind))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s namespace of pid %d: %v", kind, pid, err)
		}
		if got == link {
			pids = append(pids, pid)
		}
	}
	return pids
}

// interfaceNames lists the links in this test's network namespace.
func interfaceNames(t *testing.T) []string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		names = append(names, iface.Name)
	}
	slices.Sort(names)
	return names
}

// linkReleaseWait bounds how long a finished teardown may take to show its links
// gone. A holder's veth peer leaves this namespace only once the kernel releases
// the holder's own namespace, which happens after the holder is reaped and on the
// kernel's schedule. With eight simulations running at once on the development
// host, the peer was still visible right after Cleanup in 1 to 3 of 25 runs, and
// gone within about 100 ms in every run. Ten seconds is a wide margin, and a link
// that outlives it is a leak.
const linkReleaseWait = 10 * time.Second

// awaitLinks waits until this namespace holds exactly the links it held before
// the run. Nothing is filtered out. A kernel-created link such as the tunl0
// fallback device, which the kernel gives every new namespace while the ipip
// module is loaded, is in the baseline because it was there first. Every other
// link has to be gone by the deadline.
func awaitLinks(t *testing.T, baseline []string) {
	t.Helper()
	deadline := time.Now().Add(linkReleaseWait)
	for {
		got := interfaceNames(t)
		if slices.Equal(got, baseline) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("links %v still present %s after teardown, want the baseline %v", got, linkReleaseWait, baseline)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
