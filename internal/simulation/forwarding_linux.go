//go:build linux

package simulation

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// These are the nested rtnetlink attributes that carry one IPv4 device setting,
// numbered as linux/if_link.h and linux/ip.h define them. Only the forwarding
// flag is ever set.
const (
	afInet             = 2 // AF_INET, the family key inside IFLA_AF_SPEC
	ifLinkInetConf     = 1 // IFLA_INET_CONF, the device settings inside AF_INET
	ipv4DevconfForward = 1 // IPV4_DEVCONF_FORWARDING, the device's "forwarding" sysctl
)

// native is the byte order netlink uses for every header and attribute field.
var native = binary.NativeEndian

// RunForward is the helper the director runs inside a router's namespaces. It
// turns IPv4 forwarding on for each named interface and reads the flag back from
// /proc/sys. The kernel checks the forwarding flag of the interface a packet
// arrived on, so this forwards the way the global ip_forward switch does, without
// the global sysctl write that a read-only /proc/sys refuses.
func RunForward(names []string) error {
	if len(names) == 0 {
		return errors.New("no interfaces named")
	}
	for _, name := range names {
		if !validInterfaceName(name) {
			return fmt.Errorf("%q is not an interface name", name)
		}
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		if err := setIPv4Forwarding(iface.Index); err != nil {
			return fmt.Errorf("enable IPv4 forwarding on %s: %w", name, err)
		}
		// #nosec G304 -- name passed validInterfaceName and is an interface this run generated.
		raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/forwarding")
		if err != nil {
			return fmt.Errorf("verify IPv4 forwarding on %s: %w", name, err)
		}
		if got := strings.TrimSpace(string(raw)); got != "1" {
			return fmt.Errorf("IPv4 forwarding on %s remained %q", name, got)
		}
	}
	return nil
}

// validInterfaceName accepts a kernel interface name that cannot leave the
// sysctl directory it is spliced into.
func validInterfaceName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) < unix.IFNAMSIZ &&
		!strings.ContainsAny(name, "/\x00 \t\r\n")
}

// setIPv4Forwarding sends one RTM_SETLINK for the interface with the given index
// and waits for the kernel's acknowledgement.
func setIPv4Forwarding(index int) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }() // the reply is already read; a close error cannot change it
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, forwardingRequest(index, 1), 0, kernel); err != nil {
		return err
	}
	reply := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, reply, 0)
	if err != nil {
		return err
	}
	return netlinkAck(reply[:n])
}

// forwardingRequest encodes an RTM_SETLINK that sets IPv4 forwarding on one
// interface: an nlmsghdr, an ifinfomsg, then IFLA_AF_SPEC holding AF_INET holding
// IFLA_INET_CONF holding FORWARDING=1. Rtnetlink has no helper for this tree, so
// the offsets are written out here.
func forwardingRequest(index int, seq uint32) []byte {
	flag := netlinkAttr(ipv4DevconfForward, native.AppendUint32(nil, 1))
	spec := netlinkAttr(uint16(unix.IFLA_AF_SPEC), netlinkAttr(afInet, netlinkAttr(ifLinkInetConf, flag)))
	body := make([]byte, 16)                                        // struct ifinfomsg: family, pad, type, index, flags, change
	native.PutUint32(body[4:], uint32(index))                       //nolint:gosec // G115: a kernel interface index is a small positive int
	msg := make([]byte, 16)                                         // struct nlmsghdr: length, type, flags, sequence, pid
	native.PutUint32(msg[0:], uint32(len(msg)+len(body)+len(spec))) //nolint:gosec // G115: the request is a few dozen bytes
	native.PutUint16(msg[4:], unix.RTM_SETLINK)
	native.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	native.PutUint32(msg[8:], seq)
	return append(append(msg, body...), spec...)
}

// netlinkAttr encodes one attribute: its length, its type, then its payload.
// Every payload used here is a multiple of four bytes, so no padding is needed.
func netlinkAttr(typ uint16, payload []byte) []byte {
	attr := make([]byte, 4, 4+len(payload))
	native.PutUint16(attr[0:], uint16(4+len(payload))) //nolint:gosec // G115: every payload here is a few bytes
	native.PutUint16(attr[2:], typ)
	return append(attr, payload...)
}

// netlinkAck reads the first message of a reply. An NLMSG_ERROR carries zero for
// success, or a negative errno.
func netlinkAck(msg []byte) error {
	const header = 16 // struct nlmsghdr
	if len(msg) < header+4 {
		return errors.New("short netlink reply")
	}
	if typ := native.Uint16(msg[4:]); typ != unix.NLMSG_ERROR {
		return fmt.Errorf("netlink reply type %d, want an acknowledgement", typ)
	}
	if code := int32(native.Uint32(msg[header:])); code != 0 { //nolint:gosec // G115: the kernel sends a negative errno as its 32-bit pattern
		return syscall.Errno(-code) //nolint:gosec // G115: -code is a positive errno
	}
	return nil
}
