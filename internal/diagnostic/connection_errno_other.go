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

// isBlockedHere reports a connection this machine itself refused to start.
// EACCES is left out: an ICMPv6 reply from a remote filter gives it too.
func isBlockedHere(err error) bool { return errors.Is(err, syscall.EPERM) }

// isUnreachable reports a dial that found no way to the network or the host.
func isUnreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}
