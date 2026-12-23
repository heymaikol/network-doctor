package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// TestPingSaysHowManyAnswered: the status line of a finished ping says in words
// what came out, on every system, and nothing where the output leaves it open.
func TestPingSaysHowManyAnswered(t *testing.T) {
	for name, tc := range map[string]struct{ output, want string }{
		"Linux": {`PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.131 ms
--- 127.0.0.1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3092ms
rtt min/avg/max/mdev = 0.044/0.099/0.131/0.033 ms`, "all 4 pings answered"},
		"Linux, some lost":   {"4 packets transmitted, 3 received, 25% packet loss, time 3004ms", "3 of 4 pings answered"},
		"Linux, unreachable": {"4 packets transmitted, 0 received, +4 errors, 100% packet loss, time 3079ms", "none of 4 pings answered, and many devices ignore pings"},
		"macOS":              {"4 packets transmitted, 4 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 0.051/0.107/0.139/0.033 ms", "all 4 pings answered"},
		"Windows": {`Reply from 192.0.2.7: bytes=32 time=1ms TTL=64
Reply from 192.0.2.7: bytes=32 time=1ms TTL=64
Request timed out.
Reply from 192.0.2.7: bytes=32 time=1ms TTL=64
    Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),
    Minimum = 1ms, Maximum = 1ms, Average = 1ms`, "3 of 4 pings answered"},
		"Windows in German":   {strings.Repeat("Antwort von 192.0.2.7: Bytes=32 Zeit=1ms TTL=64\n", 4) + "    Pakete: Gesendet = 4, Empfangen = 4, Verloren = 0", "all 4 pings answered"},
		"Windows, no answer":  {"    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),", "none of 4 pings answered, and many devices ignore pings"},
		"Windows, a router":   {strings.Repeat("Reply from 192.0.2.1: Destination host unreachable.\n", 4) + "    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),", ""},
		"stopped":             {"64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.131 ms", ""},
		"a name not resolved": {"ping: shop.invalid: Name or service not known", ""},
		"more than were sent": {"4 packets transmitted, 8 received", ""},
	} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.cur = jobState{name: pingName, status: JobDone, dur: 3 * time.Second, lines: strings.Split(tc.output, "\n")}
		want := "ping the host: done · 3s"
		if tc.want != "" {
			want += " · " + tc.want
		}
		if got := ansi.Strip(m.jobStatusLine()); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		m.cur.name = "trace the path"
		if got := ansi.Strip(m.jobStatusLine()); strings.Contains(got, "ping") {
			t.Errorf("%s: another tool says %q", name, got)
		}
	}
}
