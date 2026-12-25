//go:build !windows

package diagnostic

import (
	"net"
	"os"
	"syscall"
	"testing"
)

// connectionResetErrno is this platform's reset errno, for tests that simulate one.
var connectionResetErrno error = syscall.ECONNRESET

// blockedHereErrno is what this platform says when its own firewall stops a dial.
var blockedHereErrno error = syscall.EPERM

// hostUnreachableErrno is this platform's errno for a host without a route.
var hostUnreachableErrno error = syscall.EHOSTUNREACH

func TestConnectionResetMatchesUnixErrnos(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ECONNRESET, syscall.EPIPE} {
		err := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", errno)}
		if !isConnectionReset(err) {
			t.Errorf("%v not classed as a reset", errno)
		}
	}
}
