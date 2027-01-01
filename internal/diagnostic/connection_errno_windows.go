//go:build windows

package diagnostic

import (
	"errors"

	"golang.org/x/sys/windows"
)

const connectionRefusedErrno = windows.WSAECONNREFUSED

func isConnectionRefused(err error) bool { return errors.Is(err, connectionRefusedErrno) }

// isConnectionReset reports that the other end reset an open socket. Windows
// uses a WSA error here. Go's syscall.ECONNRESET is a value of its own there,
// so the Unix constants never match.
func isConnectionReset(err error) bool { return errors.Is(err, windows.WSAECONNRESET) }

// isConnectionAborted reports an open socket that this computer gave up: its
// own security software, or a peer that stopped acknowledging. It does not say
// that the other end cut it.
func isConnectionAborted(err error) bool { return errors.Is(err, windows.WSAECONNABORTED) }

// isUnreachable reports a dial that found no way to the network or the host.
func isUnreachable(err error) bool {
	return errors.Is(err, windows.WSAENETUNREACH) || errors.Is(err, windows.WSAEHOSTUNREACH)
}
