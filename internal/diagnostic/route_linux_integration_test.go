//go:build linux && integration

package diagnostic

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNetlinkExchangeRawTruncationRetryAndBoundary(t *testing.T) {
	// Loopback index is always 1 on Linux; verify kernel responds first.
	wantName, wantMTU, wantFacts := linkFacts(1)
	if wantName == "" {
		t.Skip("kernel did not answer RTM_GETLINK for loopback in this environment")
	}
	linkBody := make([]byte, ifInfoMsgLen)
	linkBody[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(linkBody[4:], 1)

	// Measure exact reply size from the kernel.
	fullScratch := make([]byte, netlinkReplyMax)
	fullRaw, seq, err := netlinkExchangeRaw(unix.RTM_GETLINK, linkBody, fullScratch, netlinkReplyMax)
	if err != nil {
		t.Fatalf("full RTM_GETLINK failed: %v", err)
	}
	exactLen := len(fullRaw)
	if exactLen <= 64 {
		t.Fatalf("unexpectedly small RTM_GETLINK reply: %d bytes", exactLen)
	}
	if _, err := netlinkMessagesSeq(fullRaw, seq); err != nil {
		t.Fatalf("full reply did not frame cleanly: %v", err)
	}

	// 1. Short scratch (64B) triggers MSG_TRUNC -> retry at maxBuf -> succeeds with seq=2.
	shortRaw, retrySeq, err := netlinkExchangeRaw(unix.RTM_GETLINK, linkBody, make([]byte, 64), netlinkReplyMax)
	if err != nil {
		t.Fatalf("short-buffer retry failed: %v", err)
	}
	if retrySeq != 2 {
		t.Errorf("retry seq = %d, want 2 after MSG_TRUNC retry", retrySeq)
	}
	if msgs, err := netlinkMessagesSeq(shortRaw, retrySeq); err != nil || len(msgs) == 0 {
		t.Fatalf("retried reply did not parse cleanly: msgs=%d err=%v", len(msgs), err)
	}

	// 2. Exact boundary: len(scratch) == exactLen, maxBuf == exactLen -> succeeds on first try.
	exactRaw, exactSeq, err := netlinkExchangeRaw(unix.RTM_GETLINK, linkBody, make([]byte, exactLen), exactLen)
	if err != nil {
		t.Fatalf("exact-boundary (%dB) failed: %v", exactLen, err)
	}
	if exactSeq != 1 || len(exactRaw) != exactLen {
		t.Errorf("exact-boundary got seq=%d len=%d, want seq=1 len=%d", exactSeq, len(exactRaw), exactLen)
	}

	// 3. One byte short of exactLen with room in maxBuf -> retries and succeeds.
	minusOneRaw, minusOneSeq, err := netlinkExchangeRaw(unix.RTM_GETLINK, linkBody, make([]byte, exactLen-1), exactLen)
	if err != nil {
		t.Fatalf("exactLen-1 retry failed: %v", err)
	}
	if minusOneSeq != 2 || len(minusOneRaw) != exactLen {
		t.Errorf("exactLen-1 retry got seq=%d len=%d, want seq=2 len=%d", minusOneSeq, len(minusOneRaw), exactLen)
	}

	// 4. Budget smaller than reply -> MUST refuse with errNetlinkTruncated, never accept partial data.
	for _, capBytes := range []int{0, 8, 64, exactLen - 1} {
		if raw, _, err := netlinkExchangeRaw(unix.RTM_GETLINK, linkBody, make([]byte, 64), capBytes); !errors.Is(err, errNetlinkTruncated) || len(raw) != 0 {
			t.Errorf("maxBuf=%d got raw=%dB err=%v, want errNetlinkTruncated and empty raw", capBytes, len(raw), err)
		}
	}

	// 5. Same short-buffer retry check for RTM_GETROUTE on loopback.
	routeBody := routeLookupRequest(netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 0)
	routeRaw, routeSeq, err := netlinkExchangeRaw(unix.RTM_GETROUTE, routeBody, make([]byte, 32), netlinkReplyMax)
	if err != nil {
		t.Fatalf("short-buffer RTM_GETROUTE retry failed: %v", err)
	}
	if routeSeq != 2 {
		t.Errorf("RTM_GETROUTE retry seq = %d, want 2", routeSeq)
	}
	gotDec, ok, err := parseRouteReplyRaw(routeRaw, routeSeq, nil)
	if err != nil || !ok || gotDec.Iface != wantName || gotDec.MTU != wantMTU || gotDec.TunnelKind != wantFacts.Kind {
		t.Errorf("retried RTM_GETROUTE = %+v (ok=%v err=%v), want iface=%q mtu=%d", gotDec, ok, err, wantName, wantMTU)
	}
	if raw, _, err := netlinkExchangeRaw(unix.RTM_GETROUTE, routeBody, make([]byte, 32), 32); !errors.Is(err, errNetlinkTruncated) || len(raw) != 0 {
		t.Errorf("over-budget RTM_GETROUTE = len=%d err=%v, want errNetlinkTruncated", len(raw), err)
	}
}

func TestNetlinkExchangeDumpSmallChunkRetryAndBudgetRefusal(t *testing.T) {
	body := make([]byte, rtMsgLen)
	body[0] = unix.AF_INET6
	baseline, err := netlinkExchangeFlags(unix.RTM_GETROUTE, body, unix.NLM_F_DUMP)
	if err != nil || len(baseline) == 0 {
		t.Skipf("kernel returned no IPv6 routes in this environment (len=%d err=%v)", len(baseline), err)
	}
	// Tiny chunkSize forces errDumpChunkTruncated -> retries once at netlinkReplyMax.
	retried, err := netlinkExchangeDump(unix.RTM_GETROUTE, body, unix.NLM_F_DUMP, 64, netlinkReplyMax)
	if err != nil {
		t.Fatalf("dump chunk retry failed: %v", err)
	}
	if len(retried) == 0 {
		t.Fatal("retried dump returned 0 messages, want non-empty IPv6 route dump")
	}
	// Tight maxBuf below dump size must refuse instead of returning partial routes.
	if msgs, err := netlinkExchangeDump(unix.RTM_GETROUTE, body, unix.NLM_F_DUMP, 64, 64); err == nil || len(msgs) != 0 {
		t.Errorf("over-budget dump returned msgs=%d err=%v, want error", len(msgs), err)
	}
}

func TestOpenNetlinkSocketFailsClosedOnInvalidTimeout(t *testing.T) {
	// Verify a valid timeout configures a non-zero SO_RCVTIMEO on the socket.
	fd, err := openNetlinkSocket(netlinkTimeout)
	if err != nil {
		t.Fatalf("openNetlinkSocket(netlinkTimeout): %v", err)
	}
	tv, err := unix.GetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO)
	_ = unix.Close(fd)
	if err != nil {
		t.Fatalf("GetsockoptTimeval(SO_RCVTIMEO): %v", err)
	}
	if tv.Sec == 0 && tv.Usec == 0 {
		t.Fatalf("SO_RCVTIMEO = %+v, want non-zero timeout", tv)
	}

	// Sub-microsecond positive remainders must clamp up to a non-zero timeout
	// because SO_RCVTIMEO == 0 disables receive timeouts on Linux.
	fdTiny, err := openNetlinkSocket(time.Nanosecond)
	if err != nil {
		t.Fatalf("openNetlinkSocket(1ns): %v", err)
	}
	tvTiny, err := unix.GetsockoptTimeval(fdTiny, unix.SOL_SOCKET, unix.SO_RCVTIMEO)
	_ = unix.Close(fdTiny)
	if err != nil {
		t.Fatalf("GetsockoptTimeval(1ns): %v", err)
	}
	if tvTiny.Sec == 0 && tvTiny.Usec == 0 {
		t.Fatalf("1ns SO_RCVTIMEO = %+v, want clamped non-zero timeout", tvTiny)
	}

	// Zero or negative timeouts must fail closed and close the socket (no FD leak).
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	for range 16 {
		for _, bad := range []time.Duration{0, -time.Millisecond} {
			if gotFD, err := openNetlinkSocket(bad); !errors.Is(err, unix.EAGAIN) || gotFD != -1 {
				if gotFD >= 0 {
					_ = unix.Close(gotFD)
				}
				t.Fatalf("openNetlinkSocket(%v) = (%d, %v), want (-1, EAGAIN)", bad, gotFD, err)
			}
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd after: %v", err)
	}
	if len(after) > len(before)+2 {
		t.Errorf("open FD count grew from %d to %d after failed openNetlinkSocket calls", len(before), len(after))
	}

	// Configuring SO_RCVTIMEO on a closed descriptor must return an error.
	if err := setNetlinkRecvTimeout(fd, netlinkTimeout); !errors.Is(err, unix.EBADF) {
		t.Errorf("setNetlinkRecvTimeout(closed fd) = %v, want EBADF", err)
	}
}

func TestRecvNetlinkReplyRejectsNonKernelSenderAndTimesOut(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer func() {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	}()

	// An already-expired deadline must fail immediately without calling Recvmsg,
	// even when no SO_RCVTIMEO is set on the descriptor.
	buf := make([]byte, 128)
	if _, _, err := recvNetlinkReply(fds[0], buf, 1, time.Now().Add(-time.Millisecond)); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("expired deadline = %v, want EAGAIN", err)
	}

	// Send a header carrying the expected sequence (1) so only the non-kernel
	// sender check (not sequence mismatch) rejects the datagram.
	hdr := make([]byte, nlMsgHdrLen)
	binary.NativeEndian.PutUint32(hdr[0:4], nlMsgHdrLen)
	binary.NativeEndian.PutUint32(hdr[8:12], 1)
	if _, err := unix.Write(fds[1], hdr); err != nil {
		t.Fatalf("write to socketpair: %v", err)
	}
	// Set a short timeout and verify non-netlink datagram is never accepted.
	if err := setNetlinkRecvTimeout(fds[0], 15*time.Millisecond); err != nil {
		t.Fatalf("setNetlinkRecvTimeout: %v", err)
	}
	if _, _, err := recvNetlinkReply(fds[0], buf, 1, time.Now().Add(20*time.Millisecond)); err == nil {
		t.Fatal("non-netlink sender was accepted, want rejection/timeout")
	}
	if err := setNetlinkRecvTimeout(fds[0], 0); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("setNetlinkRecvTimeout(0) = %v, want EAGAIN", err)
	}
	if err := setNetlinkRecvTimeout(fds[0], -time.Millisecond); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("setNetlinkRecvTimeout(-1ms) = %v, want EAGAIN", err)
	}
}

func TestConcurrentRouteAndLinkLookups(t *testing.T) {
	if _, ok := lookupRouteDecision(net.ParseIP("127.0.0.1"), nil); !ok {
		t.Skip("kernel did not answer loopback route lookup")
	}
	// Exercise both one shared pass lookup set (contending on linkCache) and
	// independent per-goroutine passes simultaneously.
	sharedRouteFor, sharedRouteForZone := newPassRouteLookups()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 25 {
				routeFor, routeForZone := sharedRouteFor, sharedRouteForZone
				if i%2 == 1 {
					routeFor, routeForZone = newPassRouteLookups()
				}
				dst := net.IPv4(127, 0, 0, byte((g+i)%10+1)) // #nosec G115 -- value is in [1, 10]
				d, ok := routeFor(dst, nil)
				if !ok || d.Unreachable || d.Iface == "" {
					t.Errorf("goroutine %d iter %d: decision=%+v ok=%v", g, i, d, ok)
					return
				}
				if got, ok := routeForZone(net.ParseIP("fe80::1"), nil, "lo"); ok && !got.Unreachable && got.Iface != "lo" {
					t.Errorf("goroutine %d iter %d: scoped=%+v", g, i, got)
					return
				}
				name, mtu, _ := linkFacts(1)
				if name == "" || mtu <= 0 {
					t.Errorf("goroutine %d iter %d: linkFacts(1)=(%q, %d)", g, i, name, mtu)
					return
				}
				_ = defaultRoutesFor(counterfactualIPv6)
			}
		})
	}
	wg.Wait()
}

func TestLinkDetailsMatchesNetInterfaces(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("net.Interfaces unavailable: %v", err)
	}
	for _, ifi := range ifaces {
		name, mtu, facts := linkFacts(ifi.Index)
		if name == "" {
			continue
		}
		wantP2P := ifi.Flags&net.FlagPointToPoint != 0
		wantLo := ifi.Flags&net.FlagLoopback != 0
		wantNoLL := len(ifi.HardwareAddr) == 0
		if name != ifi.Name || mtu != ifi.MTU ||
			facts.Name != ifi.Name ||
			facts.PointToPoint != wantP2P ||
			facts.Loopback != wantLo ||
			facts.NoLinkLayer != wantNoLL {
			t.Errorf("linkFacts(%d/%s) = (%q, %d, %+v), want (%q, %d, p2p=%t lo=%t noll=%t)",
				ifi.Index, ifi.Name, name, mtu, facts, ifi.Name, ifi.MTU, wantP2P, wantLo, wantNoLL)
		}
	}
}
