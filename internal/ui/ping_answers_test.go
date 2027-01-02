package ui

import (
	"strconv"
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
		"more than were sent": {"4 packets transmitted, 8 received, 0% packet loss", ""},
		"Linux in German":     {"4 Pakete übertragen, 4 empfangen, 0% Paketverlust, Zeit 3004ms", "all 4 pings answered"},
		"Windows, IPv6":       {strings.Repeat("Reply from ::1: time<1ms \n", 4) + "    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\nApproximate round trip times in milli-seconds:\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms", "all 4 pings answered"},
		"Windows in Japanese": {strings.Repeat("192.0.2.7 からの応答: バイト数 =32 時間 =1ms TTL=64\n", 4) + "    パケット数: 送信 = 4、受信 = 4、損失 = 0 (0% の損失)、\nラウンド トリップの概算時間 (ミリ秒):\n    最小 = 1ms、最大 = 1ms、平均 = 1ms", "all 4 pings answered"},
		"Windows in French":   {"Réponse de 192.0.2.7 : octets=32 temps=20 ms TTL=64\nDélai d’attente de la demande dépassé.\n    Paquets : envoyés = 2, reçus = 1, perdus = 1 (perte 50%),", "1 of 2 pings answered"},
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
		m.cur.name = traceName
		if got := ansi.Strip(m.jobStatusLine()); strings.Contains(got, "ping") {
			t.Errorf("%s: another tool says %q", name, got)
		}
	}
}

// TestTraceSaysHowFarItGot: the same for a trace, which never calls the last
// step that answered the place of a fault.
func TestTraceSaysHowFarItGot(t *testing.T) {
	const linux = "traceroute to shop.example (203.0.113.9), 20 hops max, 60 byte packets\n"
	for name, tc := range map[string]struct{ output, want string }{
		"Linux":              {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  *\n 3  shop.example (203.0.113.9)  9.1 ms", "reached in 3 steps"},
		"one step":           {"traceroute to 127.0.0.1 (127.0.0.1), 20 hops max, 60 byte packets\n 1  localhost (127.0.0.1)  0.858 ms", "reached in 1 step"},
		"Linux, silent end":  {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  198.51.100.4 (198.51.100.4)  4 ms\n 3  *\n20  *", "step 2 answered last, many networks hide the rest"},
		"Linux, refused":     {linux + " 1  _gateway (192.0.2.1)  0.858 ms !H", "step 1 turned the trace away"},
		"Linux, all silent":  {linux + " 1  *\n20  *", "no step answered, many networks hide them"},
		"macOS":              {"traceroute: Warning: shop.example has multiple addresses; using 203.0.113.9\ntraceroute to shop.example (203.0.113.9), 20 hops max, 40 byte packets\n 1  192.0.2.1 (192.0.2.1)  3.2 ms\n 2  203.0.113.9 (203.0.113.9)  9 ms", "reached in 2 steps"},
		"IPv6":               {"traceroute to shop.example (2001:db8::9), 20 hops max, 80 byte packets\n 1  2001:db8::1 (2001:db8::1)  1 ms\n 2  shop.example (2001:db8::9)  9 ms", "reached in 2 steps"},
		"Windows":            {"\nTracing route to shop.example [203.0.113.9]\nover a maximum of 20 hops:\n\n  1    <1 ms    <1 ms    <1 ms  192.0.2.1 \n  2     *        *        *     Request timed out.\n  3     9 ms     9 ms     9 ms  shop.example [203.0.113.9] \n\nTrace complete.", "reached in 3 steps"},
		"Windows in German":  {"Routenverfolgung zu 203.0.113.9 über maximal 20 Hops\n\n  1    <1 ms    <1 ms    <1 ms  192.0.2.1 \n  2     *        *        *     Zeitüberschreitung der Anforderung.\n\nAblaufverfolgung beendet.", "step 1 answered last, many networks hide the rest"},
		"Windows, a router":  {"Tracing route to 203.0.113.9 over a maximum of 20 hops\n\n  1  192.0.2.7  reports: Destination host unreachable.\n\nTrace complete.", "step 1 turned the trace away"},
		"macOS, IPv6":        {"traceroute6 to shop.example (2001:db8::9) from 2001:db8::7, 20 hops max, 28 byte packets\n 1  router.example (2001:db8::1)  1.1 ms\n 2  shop.example (2001:db8::9)  9 ms", "reached in 2 steps"},
		"steps ran out":      {linux + "19  *\n20  198.51.100.4 (198.51.100.4)  4 ms", "step 20 answered last, the trace ended there"},
		"target, !H":         {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  shop.example (203.0.113.9)  9.1 ms !H", "step 2 turned the trace away"},
		"target, !X":         {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  shop.example (203.0.113.9)  9.1 ms !X", "step 2 turned the trace away"},
		"time cut off":       {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  shop.example (203.0.113.9)", ""},
		"number cut off":     {linux + " 1  _gateway (192.0.2.1)  0.858 ms\n 2  shop.example (203.0.113.9)  9.1", ""},
		"Windows in Chinese": {"通过最多 20 个跃点跟踪到 203.0.113.9 的路由\n\n  1    <1 毫秒   <1 毫秒   <1 毫秒 203.0.113.9 \n\n跟踪完成。", ""},
		"target, !10":        {linux + " 1  shop.example (203.0.113.9)  9.1 ms !10", "step 1 turned the trace away"},
		"silent after !X":    {linux + " 1  _gateway (192.0.2.1)  0.858 ms !X\n 2  *\n20  *", "step 1 answered last, many networks hide the rest"},
		"target !X, silent":  {linux + " 1  shop.example (203.0.113.9)  9.1 ms !X\n 2  *\n20  *", "step 1 answered last, many networks hide the rest"},
		"Windows, target":    {"Tracing route to 203.0.113.9 over a maximum of 20 hops\n\n  1    <1 ms    <1 ms    <1 ms  192.0.2.1 \n  2  203.0.113.9  reports: Destination net unreachable.\n\nTrace complete.", "step 2 turned the trace away"},
		"target, !F-1400":    {linux + " 1  shop.example (203.0.113.9)  9.1 ms !F-1400", "step 1 turned the trace away"},
		"target, !<13>":      {linux + " 1  shop.example (203.0.113.9)  9.1 ms !<13>", "step 1 turned the trace away"},
		"target, bare !":     {linux + " 1  shop.example (203.0.113.9)  9.1 ms !", "reached in 1 step"},
		"GNU inetutils":      {"traceroute to shop.example (203.0.113.9), 20 hops max\n  1   192.0.2.1  0.585ms \n  2   203.0.113.9  9.120ms ", "reached in 2 steps"},
		"a VLAN":             {"traceroute to fe80::9%eth0.7 (fe80::9%eth0.7), 20 hops max, 80 byte packets\n 1  fe80::9%eth0.7 (fe80::9%eth0.7)  1 ms", "reached in 1 step"},
		"numbers only":       {linux + " 1  192.0.2.1  0.858 ms\n 2  203.0.113.9  9.1 ms", "reached in 2 steps"},
		"Windows, two lost":  {"Tracing route to 203.0.113.9 over a maximum of 20 hops\n\n  1     *        *       <1 ms  203.0.113.9 \n\nTrace complete.", "reached in 1 step"},
		// A row nobody here knows: nothing is said, not even of the rows around it.
		"unknown note":         {linux + " 1  203.0.113.9 [unrecognized]", ""},
		"unknown mark":         {linux + " 1  203.0.113.9  0.410 ms !ZZ", ""},
		"unknown letter":       {linux + " 1  203.0.113.9  0.410 ms !Y", ""},
		"name, no address":     {linux + " 1  router.invalid  0.410 ms", ""},
		"unknown words":        {linux + " 1  203.0.113.9 unknown annotation 1 ms", ""},
		"word like an address": {linux + " 1  203.0.113.9 (face)  1 ms", ""},
		"words behind":         {linux + " 1  203.0.113.9  1 ms and more", ""},
		"two times":            {linux + " 1  203.0.113.9  1 ms  2 ms", ""},
		"no time at all":       {linux + " 1  *  *  *  203.0.113.9", ""},
		"silent, unknown note": {linux + " 1  * [unrecognized]", ""},
		"unknown, then known":  {linux + " 1  192.0.2.1 [unrecognized]\n 2  shop.example (203.0.113.9)  9.1 ms", ""},
		"known, then unknown":  {linux + " 1  shop.example (203.0.113.9)  9.1 ms\n 2  ?", ""},
		"row without number":   {linux + " 1  192.0.2.1  0.858 ms\n    203.0.113.9  9.1 ms", ""},
		"cannot send":          {linux + " 1  traceroute: sendto: No route to host\n 2  *", ""},
		"Windows, failure":     {"Tracing route to 203.0.113.9 over a maximum of 20 hops\n\n  1  General failure.\n\nTrace complete.", ""},
		"Windows, unknown":     {"Tracing route to 203.0.113.9 over a maximum of 20 hops\n\n  1  203.0.113.9  reports: Something else.\n\nTrace complete.", ""},
		"no such name":         {"shop.invalid: Name or service not known\nCannot handle \"host\" cmdline arg `shop.invalid' on position 1 (argc 7)", ""},
		"cut off at the top":   {" 1  _gateway (192.0.2.1)  0.858 ms", ""},
	} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.cur = jobState{name: traceName, status: JobDone, dur: 3 * time.Second, lines: strings.Split(tc.output, "\n")}
		want := "trace the path: done · 3s"
		if tc.want != "" {
			want += " · " + tc.want
		}
		if got := ansi.Strip(m.jobStatusLine()); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		// Stopped half way, the steps after it are unknown and not hidden.
		m.cur.status = JobCanceled
		if got := ansi.Strip(m.jobStatusLine()); strings.Contains(got, "step") {
			t.Errorf("%s, stopped: %q", name, got)
		}
	}
}

// TestDigSaysWhatTheServerAnswered: the same for dig, which has fixed words for
// it. nslookup has none, so nothing is said about it.
func TestDigSaysWhatTheServerAnswered(t *testing.T) {
	head := func(status, kind string, answers int) string {
		return ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: " + status + ", id: 34455\n;; flags: qr rd ra; QUERY: 1, ANSWER: " + strconv.Itoa(answers) + ", AUTHORITY: 0, ADDITIONAL: 1\n\n;; QUESTION SECTION:\n;shop.example.\t\t\tIN\t" + kind + "\n\n"
	}
	for name, tc := range map[string]struct{ output, want string }{
		"one address":       {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t\t300\tIN\tA\t203.0.113.9\n", "1 address found"},
		"behind an alias":   {head("NOERROR", "AAAA", 3) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tCNAME\tcdn.example.\ncdn.example.\t300\tIN\tAAAA\t2001:db8::9\ncdn.example.\t300\tIN\tAAAA\t2001:db8::a\n", "2 addresses found"},
		"none of a kind":    {head("NOERROR", "AAAA", 0) + ";; AUTHORITY SECTION:\nexample.\t300\tIN\tSOA\tns.example. admin.example. 1 7200 900 1209600 86400\n", "the DNS server gave no IPv6 address"},
		"only name servers": {head("NOERROR", "A", 0) + ";; AUTHORITY SECTION:\nexample.\t300\tIN\tNS\tns.example.\n\n;; ADDITIONAL SECTION:\nns.example.\t300\tIN\tA\t192.0.2.53\n", "the DNS server gave no IPv4 address"},
		"answer and more":   {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tA\t203.0.113.9\n\n;; AUTHORITY SECTION:\nexample.\t300\tIN\tNS\tns.example.\n\n;; ADDITIONAL SECTION:\nns.example.\t300\tIN\tA\t192.0.2.53\n", "1 address found"},
		"an alias only":     {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tCNAME\tcdn.example.\n", "the DNS server gave no IPv4 address"},
		"cut off":           {head("NOERROR", "A", 2) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tA\t203.0.113.9\n", ""},
		"asked again":       {head("NOERROR", "A", 2) + ";; Truncated, retrying in TCP mode.\n" + head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tA\t203.0.113.9\n", "1 address found"},
		"no such name":      {head("NXDOMAIN", "A", 0), "the DNS server knows no such name"},
		"server trouble":    {head("SERVFAIL", "A", 0), "the DNS server gave an error (SERVFAIL)"},
		"no server":         {";; communications error to 192.0.2.53#53: timed out\n\n; <<>> DiG 9.18.51 <<>> +time=2 +tries=1 shop.example\n;; global options: +cmd\n;; no servers could be reached", "no DNS server answered"},
		"nslookup":          {"Server:  dns.example\nAddress:  192.0.2.53\n\n*** dns.example can't find shop.example: Non-existent domain", ""},
		"stopped":           {"", ""},
		// The rest is what dig 9.18 prints for the replies of a broken server.
		"header only":         {strings.SplitAfter(head("NOERROR", "A", 0), "id: 34455\n")[0], ""},
		"no question":         {strings.SplitAfter(head("NOERROR", "A", 0), "ADDITIONAL: 1\n")[0], ""},
		"error, no question":  {strings.SplitAfter(head("REFUSED", "A", 0), "ADDITIONAL: 1\n")[0], "the DNS server gave an error (REFUSED)"},
		"still truncated":     {strings.Replace(head("NOERROR", "A", 0), "flags: qr", "flags: qr tc", 1), ""},
		"longer than it says": {strings.Replace(head("NOERROR", "A", 0), ";; QUESTION", ";; WARNING: Message has 28 extra bytes at end\n\n;; QUESTION", 1), ""},
		"bad data":            {";; Warning: Message parser reports malformed message packet.\n" + head("NOERROR", "A", 1), ""},
		"no reply to read":    {";; Got bad packet: bad compression pointer\n58 bytes\ncf 6b 81 80 00 01 00 01", ""},
		"another name":        {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nother.example.\t300\tIN\tA\t203.0.113.9\n", ""},
		"another type":        {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tAAAA\t2001:db8::9\n", ""},
		"IPv4 for AAAA":       {head("NOERROR", "AAAA", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tA\t203.0.113.9\n", ""},
		"text for AAAA":       {head("NOERROR", "AAAA", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tTXT\t\"v=spf1 -all\"\n", ""},
		"another class":       {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tCH\tA\t203.0.113.9\n", ""},
		"not an address":      {head("NOERROR", "A", 1) + ";; ANSWER SECTION:\nshop.example.\t300\tIN\tA\t203.0.113\n", ""},
		"TCP refused":         {";; Truncated, retrying in TCP mode.\n;; Connection to 192.0.2.53#53(192.0.2.53) for shop.example failed: connection refused.\n;; no servers could be reached", ""},
		"short reply":         {";; Warning: short (< header size) message received\n;; communications error to 192.0.2.53#53: timed out\n;; no servers could be reached", ""},
		"another question":    {";; ;; Question section mismatch: got other.example/A/IN\n;; communications error to 192.0.2.53#53: timed out\n;; no servers could be reached", ""},
	} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.cur = jobState{name: dnsName, status: JobDone, dur: 40 * time.Millisecond, lines: strings.Split(tc.output, "\n")}
		want := "DNS lookup: done · 40ms"
		if tc.want != "" {
			want += " · " + tc.want
		}
		if got := ansi.Strip(m.jobStatusLine()); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		// Stopped at any line, it says the same or nothing, and nothing at all when
		// it did not end by itself.
		lines := m.cur.lines
		for i := range lines {
			m.cur.lines = lines[:i]
			if got := toolAnswer(&m.cur); got != "" && got != tc.want {
				t.Errorf("%s, first %d lines: %q, want %q or nothing", name, i, got, tc.want)
			}
		}
		m.cur.lines = lines
		for _, status := range []JobStatus{JobCanceled, JobTimedOut} {
			if m.cur.status = status; toolAnswer(&m.cur) != "" {
				t.Errorf("%s, status %v: %q, want nothing", name, status, toolAnswer(&m.cur))
			}
		}
	}
}
