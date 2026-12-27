//go:build !windows

package diagnostic

import (
	"errors"
	"syscall"
)

const connectionRefusedErrno = syscall.ECONNREFUSED

func isConnectionRefused(err error) bool { return errors.Is(err, connectionRefusedErrno) }

// isConnectionReset reports a reset, or a write to a socket the peer already
// closed, on a socket that was already open.
func isConnectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// isConnectionAborted reports an open socket that this computer gave up. It
// does not say that the other end cut it.
func isConnectionAborted(err error) bool { return errors.Is(err, syscall.ECONNABORTED) }

// isUnreachable reports a dial that found no way to the network or the host.
func isUnreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}
