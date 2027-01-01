//go:build !linux

package diagnostic

import "net"

// routeCovered is needed on Linux only: elsewhere the route lookup names the
// prefix of the route it chose.
func routeCovered(net.IP) bool { return false }
