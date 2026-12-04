//go:build netns_integration && linux

package simulation

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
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
	cmd := exec.Command(unshare,
		"--user", "--map-user="+strconv.Itoa(os.Getuid()), "--map-group="+strconv.Itoa(os.Getgid()),
		"--keep-caps", "--mount", "--pid", "--fork", "--mount-proc",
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
