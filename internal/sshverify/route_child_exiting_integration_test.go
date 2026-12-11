//go:build darwin && integration

package sshverify

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// lingeringSocket returns a loopback TCP socket whose last close waits in SO_LINGER: the peer
// reads nothing and more is queued than it can take. Closing the peer resets the connection,
// which ends the wait. A process holding the socket stays in its exit, before it is a zombie.
func lingeringSocket(t *testing.T) (*os.File, net.Conn) {
	t.Helper()
	// A close lingers only while bytes are still queued. On hosted runners it held only when
	// hundreds of kilobytes were, so the peer's buffer is small, set before it listens, the
	// sender's is large, and the backlog is checked before the socket is handed over.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4096) }); cerr != nil {
			return cerr
		}
		return err
	}}
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sock, err := conn.(*net.TCPConn).File() // A close-on-exec duplicate of the same socket.
	_ = conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sock.Close() }) // Runs after the peer's close, which ends any linger.
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	fd := int(sock.Fd())
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	for sent, buf := 0, make([]byte, 64<<10); ; sent += len(buf) {
		if _, err := unix.Write(fd, buf); errors.Is(err, unix.EAGAIN) {
			break
		} else if err != nil || sent > 256<<20 {
			t.Fatalf("filling the send queue: sent %d, %v", sent, err)
		}
	}
	// SO_NWRITE is the bytes still in the send buffer, far more than the 4 KiB peer can take.
	if queued, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NWRITE); err != nil || queued <= 256<<10 {
		t.Fatalf("the send queue holds %d bytes (%v); want more than the peer can take", queued, err)
	}
	// A non-blocking socket does not linger, so the close must block. The 10 s linger only
	// bounds a child the test leaves behind; the test resets the peer long before.
	if err := unix.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER_SEC, &unix.Linger{Onoff: 1, Linger: 10}); err != nil {
		t.Fatal(err)
	}
	return sock, peer
}

// TestDarwinExitingChildCalibration holds the killed child exiting, so every run checks
// processEnded against that state rather than only the runs that happen to catch it.
func TestDarwinExitingChildCalibration(t *testing.T) {
	sock, peer := lingeringSocket(t)
	calibrateChildStates(t, sock, func() { _ = peer.Close() })
}
