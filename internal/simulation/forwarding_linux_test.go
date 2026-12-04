//go:build linux

package simulation

import (
	"errors"
	"syscall"
	"testing"
)

// TestForwardingRequestEncodesTheForwardingFlag checks the bytes of the
// RTM_SETLINK against the layout in linux/netlink.h, linux/rtnetlink.h and
// linux/if_link.h, with the lengths worked out by hand: the forwarding attribute
// is 8 bytes, IFLA_INET_CONF 12, AF_INET 16, IFLA_AF_SPEC 20, and the request is
// a 16-byte header and a 16-byte ifinfomsg in front of that.
func TestForwardingRequestEncodesTheForwardingFlag(t *testing.T) {
	msg := forwardingRequest(7, 42)
	if len(msg) != 52 {
		t.Fatalf("request is %d bytes, want 52", len(msg))
	}
	le := native
	checks := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"nlmsg_len", uint64(le.Uint32(msg[0:])), 52},
		{"nlmsg_type RTM_SETLINK", uint64(le.Uint16(msg[4:])), 19},
		{"nlmsg_flags REQUEST|ACK", uint64(le.Uint16(msg[6:])), 5},
		{"nlmsg_seq", uint64(le.Uint32(msg[8:])), 42},
		{"ifi_family AF_UNSPEC", uint64(msg[16]), 0},
		{"ifi_index", uint64(le.Uint32(msg[20:])), 7},
		{"IFLA_AF_SPEC len", uint64(le.Uint16(msg[32:])), 20},
		{"IFLA_AF_SPEC type", uint64(le.Uint16(msg[34:])), 26},
		{"AF_INET len", uint64(le.Uint16(msg[36:])), 16},
		{"AF_INET type", uint64(le.Uint16(msg[38:])), 2},
		{"IFLA_INET_CONF len", uint64(le.Uint16(msg[40:])), 12},
		{"IFLA_INET_CONF type", uint64(le.Uint16(msg[42:])), 1},
		{"FORWARDING len", uint64(le.Uint16(msg[44:])), 8},
		{"FORWARDING type", uint64(le.Uint16(msg[46:])), 1},
		{"FORWARDING value", uint64(le.Uint32(msg[48:])), 1},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestNetlinkAckReportsTheKernelsErrno(t *testing.T) {
	reply := func(errno int32) []byte {
		msg := make([]byte, 20)
		native.PutUint32(msg[0:], 20)
		native.PutUint16(msg[4:], 2)              // NLMSG_ERROR
		native.PutUint32(msg[16:], uint32(errno)) //nolint:gosec // G115: a test errno is a small negative value
		return msg
	}
	if err := netlinkAck(reply(0)); err != nil {
		t.Errorf("acknowledgement returned %v, want nil", err)
	}
	if err := netlinkAck(reply(-int32(syscall.EINVAL))); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("negative errno returned %v, want EINVAL", err)
	}
	if err := netlinkAck(make([]byte, 8)); err == nil {
		t.Error("a short reply was accepted")
	}
}

func TestValidInterfaceNameStaysInsideTheSysctlDirectory(t *testing.T) {
	for _, name := range []string{"ne1a2b3", "eth0", "wg-edge"} {
		if !validInterfaceName(name) {
			t.Errorf("%q rejected, want accepted", name)
		}
	}
	for _, name := range []string{"", ".", "..", "../eth0", "a/b", "eth 0", "sixteen-chars-xy", "eth0\n"} {
		if validInterfaceName(name) {
			t.Errorf("%q accepted, want rejected", name)
		}
	}
}
