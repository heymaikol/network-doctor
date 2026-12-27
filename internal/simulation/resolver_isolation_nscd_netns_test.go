//go:build netns_integration && linux

package simulation

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// glibc asks the nscd daemon for name lookups over the Unix socket it was built
// with, /var/run/nscd/socket. A network namespace does not scope a Unix socket
// path, so a node that could see the host's socket would be answered from the
// host's cache, with no resolver of the node's own involved. These tests stand
// up a fake nscd on that path inside the director's private /run and check that
// no node sees it. The socket may exist before the node starts or appear after,
// provided the directory it is in was masked when the node started.

// glibcNscdSocket is the path glibc connects to. On distributions where /var/run
// links to /run it lands in the director's private /run; otherwise it lands in
// /var/run, which stageHostRun covers when that is a directory.
const glibcNscdSocket = "/var/run/nscd/socket"

// nscdLen is a name's length in the wire format. Request keys are capped at 4096
// bytes by serveFakeNscd, so the narrowing cannot overflow.
func nscdLen(name []byte) int32 {
	// #nosec G115 -- len(name) is at most 4097: serveFakeNscd rejects longer keys.
	return int32(len(name))
}

// fakeNscdAddress is the IPv4 answer the fake gives example.test. The simulated
// zone answers 10.77.0.20, so this address can only come from the host's cache.
const fakeNscdAddress = "192.0.2.99"

// fakeNscdAddress6 is the IPv6 counterpart for the gethostbyname path.
const fakeNscdAddress6 = "2001:db8::99"

// nscd wire constants, from glibc's nscd/nscd-client.h and nscd-types.h.
const (
	nscdProtocolVersion = 2
	nscdGetHostByName   = 4
	nscdGetHostByNameV6 = 5
	nscdGetFDHst        = 13
	nscdGetAI           = 14
	nscdAFInet          = 2
	nscdAFInet6         = 10
)

// stageHostRun gives the director its own empty /run, and its own /var/run when
// that is a directory rather than a link. The mounts are in the director's
// mount namespace only, so the host's runtime directories are not touched.
func stageHostRun(t *testing.T) {
	t.Helper()
	mounted := []string{"/run"}
	if info, err := os.Lstat("/var/run"); err == nil && info.IsDir() {
		mounted = append(mounted, "/var/run")
	}
	for _, dir := range mounted {
		if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "mode=0755"); err != nil {
			t.Fatalf("mount private %s: %v", dir, err)
		}
	}
	t.Cleanup(func() {
		for i := len(mounted) - 1; i >= 0; i-- {
			if err := syscall.Unmount(mounted[i], syscall.MNT_DETACH); err != nil {
				t.Errorf("detach private %s: %v", mounted[i], err)
			}
		}
	})
}

// listenHostSocket serves a Unix socket at path, creating its directory, until
// the test ends. The socket is in the director's private /run, so it is not a
// host socket.
func listenHostSocket(t *testing.T, path string, serve func(net.Conn)) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen on %s: %v", path, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
}

// startFakeNscd serves nscd requests at glibcNscdSocket. It answers only the
// lookups a getent call makes, and only for example.test, with the wrong
// address. Any other name is reported as not found.
func startFakeNscd(t *testing.T) {
	t.Helper()
	listenHostSocket(t, glibcNscdSocket, serveFakeNscd)
}

func serveFakeNscd(c net.Conn) {
	defer c.Close()
	var hdr [3]int32
	if err := binary.Read(c, binary.NativeEndian, &hdr); err != nil {
		return
	}
	reqType, keyLen := hdr[1], hdr[2]
	if keyLen < 0 || keyLen > 4096 {
		return
	}
	key := make([]byte, keyLen)
	if _, err := io.ReadFull(c, key); err != nil {
		return
	}
	name := strings.TrimRight(string(key), "\x00")
	known := name == "example.test"
	nameBytes := append([]byte(name), 0)
	v4 := net.ParseIP(fakeNscdAddress).To4()
	v6 := net.ParseIP(fakeNscdAddress6).To16()

	switch reqType {
	case nscdGetFDHst:
		// Closing without passing a descriptor sends glibc to the socket queries.
		return
	case nscdGetAI:
		if !known {
			_ = binary.Write(c, binary.NativeEndian, [6]int32{nscdProtocolVersion, 0, 0, 0, 0, 1})
			return
		}
		_ = binary.Write(c, binary.NativeEndian, [6]int32{nscdProtocolVersion, 1, 1, 4, nscdLen(nameBytes), 0})
		_, _ = c.Write(v4)
		_, _ = c.Write([]byte{nscdAFInet})
		_, _ = c.Write(nameBytes)
	case nscdGetHostByName:
		if !known {
			_ = binary.Write(c, binary.NativeEndian, [8]int32{nscdProtocolVersion, 0, 0, 0, 0, 0, 0, 1})
			return
		}
		_ = binary.Write(c, binary.NativeEndian, [8]int32{nscdProtocolVersion, 1, nscdLen(nameBytes), 0, nscdAFInet, 4, 1, 0})
		_, _ = c.Write(nameBytes)
		_, _ = c.Write(v4)
	case nscdGetHostByNameV6:
		if !known {
			_ = binary.Write(c, binary.NativeEndian, [8]int32{nscdProtocolVersion, 0, 0, 0, 0, 0, 0, 1})
			return
		}
		_ = binary.Write(c, binary.NativeEndian, [8]int32{nscdProtocolVersion, 1, nscdLen(nameBytes), 0, nscdAFInet6, 16, 1, 0})
		_, _ = c.Write(nameBytes)
		_, _ = c.Write(v6)
	}
}

// requireNscdControl asks glibc, from the director, for a name the fake answers.
// The answer proves this glibc consults nscd and reaches the fake, so a node
// lookup that comes back clean means something. Without the answer the bypass
// cannot happen on this glibc, and the test skips with that reason. The director
// resolves with no nameserver configured, so the control sends no query to any
// real resolver.
func requireNscdControl(t *testing.T) {
	t.Helper()
	cmd := exec.Command("getent", "ahosts", "example.test")
	cmd.Env = simEnv()
	out, err := cmd.Output()
	if !strings.Contains(string(out), fakeNscdAddress) {
		t.Skipf("this glibc did not answer example.test from nscd here (control lookup printed %q, err %v), so an nscd bypass cannot occur on it", out, err)
	}
}

// checkNodeLookups runs the three getent lookups that glibc sends to nscd through
// different requests, and requires the simulated answer with no host-cache one.
func checkNodeLookups(ctx context.Context, t *testing.T, ne *netnsEnv) {
	t.Helper()
	for _, args := range [][]string{
		{"getent", "ahostsv4", "example.test"},
		{"getent", "hosts", "example.test"},
		{"getent", "ahosts", "example.test"},
	} {
		res := ne.Exec(ctx, "client", args, nil)
		out := string(res.Stdout)
		if !strings.Contains(out, "10.77.0.20") || strings.Contains(out, fakeNscdAddress) || strings.Contains(out, fakeNscdAddress6) {
			t.Errorf("%s example.test in client answered %q, want the simulated 10.77.0.20 and no host-cache address", strings.Join(args[:2], " "), out)
		}
	}
}

// Started before the node: the node's own /run must not show it.
func TestNodeLookupsIgnoreHostNscd(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		stageHostRun(t)
		stageHostEtc(t, map[string]string{"resolv.conf": "domain .\n"})
		startFakeNscd(t)
		requireNscdControl(t)

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")
		checkNodeLookups(ctx, t, ne)
	})
}

// Started after the node: a socket a host daemon creates later, in a runtime
// directory that existed when the node started, must not appear in that node.
func TestNodeLookupsIgnoreHostNscdStartedLater(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		stageHostRun(t)
		stageHostEtc(t, map[string]string{"resolv.conf": "domain .\n"})

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		startFakeNscd(t)
		requireNscdControl(t)
		checkNodeLookups(ctx, t, ne)
	})
}

// systemd-resolved listens on a socket under /run, and its NSS module connects
// to it. Another host daemon's socket under /run is the same kind of exposure.
// Both sockets are created after the node started, under the director's private
// /run, and neither may be visible from the node.
func TestNodeCannotReachHostRuntimeSockets(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		stageHostRun(t)
		// The host's resolv.conf links into /run, which is empty here, so the
		// director's /etc is staged too, with a resolver file that links nowhere.
		stageHostEtc(t, map[string]string{"resolv.conf": "domain .\n"})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		resolved := "/run/systemd/resolve/io.systemd.Resolve"
		listenHostSocket(t, resolved, func(c net.Conn) { _ = c.Close() })
		startFakeNscd(t)
		for _, path := range []string{resolved, glibcNscdSocket} {
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("control: the director cannot see its own socket %s: %v", path, err)
			}
			res := ne.Exec(ctx, "client", []string{"test", "-e", path}, nil)
			if res.ExitCode != 1 {
				t.Errorf("test -e %s in client: exit %d, want 1 (absent from the node)", path, res.ExitCode)
			}
		}
	})
}
