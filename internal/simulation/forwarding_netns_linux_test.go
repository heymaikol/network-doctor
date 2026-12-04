//go:build netns_integration && linux

package simulation

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// forwardingRouterChild marks the re-executed test that owns the router's
// network namespace.
const forwardingRouterChild = "NETDOC_SIM_TEST_FORWARDING_ROUTER"

// TestPerInterfaceForwardingRoutesWithTheGlobalSwitchOff is the check that the
// per-interface fallback does not lean on the host's defaults. On this host a new
// namespace inherits ip_forward=1 from the init namespace, so the routed scenario
// passes even without the fallback. Here the router's global switches are written
// to 0 before any interface exists, the router must not forward, and then the
// helper turns forwarding on per interface and the packet crosses.
func TestPerInterfaceForwardingRoutesWithTheGlobalSwitchOff(t *testing.T) {
	requireBackend(t)
	const name = "TestPerInterfaceForwardingRoutesWithTheGlobalSwitchOff"
	if os.Getenv(forwardingRouterChild) == "" {
		// This check needs a writable /proc/sys. statfs(2) reports whether the mount
		// holding the sysctl is read-only without writing anything, which matters:
		// this process is in the host's namespace, where a write would change the host.
		var fs unix.Statfs_t
		if err := unix.Statfs(ipv4ForwardPath, &fs); err != nil {
			t.Fatal(err)
		}
		if fs.Flags&unix.ST_RDONLY != 0 {
			t.Skip("this check needs a writable /proc/sys, and this run's /proc/sys is read-only")
		}
		unshare := lookTool(t, "unshare")
		// Root inside the namespace, so ip and nsenter keep the capabilities they
		// are run with. Nothing here starts the simulator's own director, which is
		// the one place that needs the caller's uid mapped to itself.
		cmd := exec.Command(unshare, "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^"+name+"$")
		cmd.Env = append(os.Environ(), forwardingRouterChild+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s in a router namespace: %v\n%s", name, err, out)
		}
		return
	}
	for _, tool := range []string{"ip", "nsenter", "ping"} {
		lookTool(t, tool)
	}
	// Writing 0 here is what the simulator never does itself: it is the state a
	// host whose init namespace does not forward would give this router. The write
	// lands in this router's own namespace, which the child created.
	for _, path := range []string{ipv4ForwardPath, "/proc/sys/net/ipv4/conf/all/forwarding", "/proc/sys/net/ipv4/conf/default/forwarding"} {
		if err := os.WriteFile(path, []byte("0\n"), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}

	client := startNetns(t)
	server := startNetns(t)
	run := func(argv ...string) {
		t.Helper()
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
		}
	}
	inNetns := func(pid int, argv ...string) []string {
		return append([]string{"nsenter", "-t", strconv.Itoa(pid), "-n", "--"}, argv...)
	}
	run("ip", "link", "add", "ec", "type", "veth", "peer", "name", "rc0")
	run("ip", "link", "add", "es", "type", "veth", "peer", "name", "rs0")
	run("ip", "link", "set", "ec", "netns", strconv.Itoa(client.Process.Pid))
	run("ip", "link", "set", "es", "netns", strconv.Itoa(server.Process.Pid))
	run(append(inNetns(client.Process.Pid), "sh", "-c",
		"ip link set lo up && ip link set ec name eth0 && ip addr add 10.91.1.2/24 dev eth0 && ip link set eth0 up && ip route add default via 10.91.1.1")...)
	run(append(inNetns(server.Process.Pid), "sh", "-c",
		"ip link set lo up && ip link set es name eth0 && ip addr add 10.91.2.2/24 dev eth0 && ip link set eth0 up && ip route add 10.91.1.0/24 via 10.91.2.1")...)
	run("ip", "addr", "add", "10.91.1.1/24", "dev", "rc0")
	run("ip", "link", "set", "rc0", "up")
	run("ip", "addr", "add", "10.91.2.1/24", "dev", "rs0")
	run("ip", "link", "set", "rs0", "up")

	// The control. With every switch at 0 the router drops the packet, so the
	// later success is the helper's doing and not a route that was always there.
	if reached(client.Process.Pid) {
		t.Fatal("packet crossed the router before forwarding was enabled")
	}
	if err := RunForward([]string{"rc0", "rs0"}); err != nil {
		t.Fatalf("RunForward: %v", err)
	}
	if !reached(client.Process.Pid) {
		t.Fatal("packet did not cross the router after per-interface forwarding was enabled")
	}
	if raw, err := os.ReadFile(ipv4ForwardPath); err != nil || strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("global ip_forward = %q, %v; the helper must not change it", raw, err)
	}
}

// reached reports whether one ping from the client namespace gets an answer.
func reached(clientPid int) bool {
	return exec.Command("nsenter", "-t", strconv.Itoa(clientPid), "-n", "--",
		"ping", "-c", "1", "-W", "2", "10.91.2.2").Run() == nil
}

// startNetns starts a sleeping process that owns a fresh network namespace of
// this user namespace. The namespace goes with the process, which the test
// cleanup kills, and only that process.
func startNetns(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("unshare", "--net", "sleep", "120")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got, err := os.Readlink("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/ns/net"); err == nil && got != own {
			return cmd
		}
		if time.Now().After(deadline) {
			t.Fatal("the sleeping process never entered its own network namespace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lookTool returns the path of an external tool the test needs, or skips.
func lookTool(t *testing.T, tool string) string {
	t.Helper()
	path, err := exec.LookPath(tool)
	if err != nil {
		t.Skipf("%s is needed for this check: %v", tool, err)
	}
	return path
}
