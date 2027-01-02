//go:build windows

package diagnostic

import (
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// connectionResetErrno is this platform's reset errno, for tests that simulate one.
var connectionResetErrno error = windows.WSAECONNRESET

// connectionAbortedErrno is this platform's errno for a socket this computer gave up.
var connectionAbortedErrno error = windows.WSAECONNABORTED

// hostUnreachableErrno is this platform's errno for a host without a route.
var hostUnreachableErrno error = windows.WSAEHOSTUNREACH

func TestConnectionResetMatchesWinsockErrors(t *testing.T) {
	err := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", windows.WSAECONNRESET)}
	if !isConnectionReset(err) {
		t.Error("WSAECONNRESET not classed as a reset")
	}
}
