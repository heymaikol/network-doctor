package snapshot

import (
	"encoding/json"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
)

// TestSupportReplacesANameThatASecretTakesIn holds that a name read inside a
// secret is replaced where it stands alone as well, in that text and in others.
func TestSupportReplacesANameThatASecretTakesIn(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{"zqpass", "password was zqpass@db.zqcorp.example then sshpass -p zqpass"},
		{"zqpass", "password=zqpass@db.zqcorp.example then sshpass -p zqpass"},
		{"zqpass", "passphrase: red user=zqpass fox: tried zqpass"},
		{"zqpass", "password was red user=zqpass, tried zqpass"},
		{"db.zqcorp.example", "password is https://db.zqcorp.example/ then tried db.zqcorp.example"},
		{"zqpass", "cert is for /MACHINE:zqpass zqpass"},
		{"zqpass", "host=zqpass@nas refused, zqpass is unknown"},
		{"zqpass", "host=zqpass:22 refused, zqpass is down"},
		{"zqpass", "user=CORP\\zqpass refused, zqpass is unknown"},
		{"zqpass", "4@zqpass..al then zqpass"},
		{"zqpass", "host=//zqpass: refused, zqpass is down"},
		{"zqpass", "\"I-key\":SSID=zqpass=\tzqpass2\tzqpass@h"},
		{"zqnas", `"cert is for zqnas "`},
		{"zqnas", `"https://zqnas', "`},
		{"zqpass", "https://h.example/?user=zqpass' "},
		{"zqpass", "https://user=zqpass@h.example.."},
		{"zqnas", "host: zqnas., then zqnas"},
		{"zqnas", "http://zqnas.'x cert is for zqnas,zqnas"},
		{"zqnas", "https://zqnas/" + strings.Repeat("%41", 400) + "?user=b' then zqnas"},
		{"zqnas", "host=https://zqnas:8443 refused: zqnas"},
		{"zqnas", "hostname=/socks5://zqnas zqnas"},
		{"zqnas", "password=https://zqnas/ then zqnas"},
		{"zqnas", "Cookie: cert is for zqnas\nthen zqnas"},
		{"zqnas", "https://a/?u=https://zqnas/ then zqnas"},
		{"zqnas", "https://zqnas?" + strings.Repeat("%41", 400) + " then zqnas"},
		{"zqnas", "https://{user}@zqnas/ refused, zqnas is down"},
		{"zqnas", "HTTPS://zqnas:port/ refused, zqnas is down"},
		{"zqnas", "https://zqnas:99999/ refused, zqnas is down"},
		{"zqnas", `x/\p cert is for zqnas e/`},
		{"zqnas", `C:\cert is for zqnas =/`},
		{"zqnas", "C:\\e\ncert is for zqnas s\\"},
	} {
		s := supportFixture()
		s.Checks[0].Detail, s.Diagnosis.Summary = c.text, "tried "+c.name
		data, err := json.Marshal(SanitizeForSupport(s))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "zq") {
			t.Errorf("%q leaves a name in %q and %q", c.text, SanitizeForSupport(s).Checks[0].Detail, SanitizeForSupport(s).Diagnosis.Summary)
		}
	}
}

// A Wi-Fi name can hold a colon and a number, which makes no host of its first
// word. An address with a port stays an address, not a host's name.
func TestSupportReadsAPortOnlyOnAHost(t *testing.T) {
	s := supportFixture()
	s.Checks[0].Detail, s.Diagnosis.Summary = "ssid=Kitchen:5 joined", "the Kitchen is far"
	if got := SanitizeForSupport(s); strings.Contains(got.Checks[0].Detail, "Kitchen") || got.Diagnosis.Summary != s.Diagnosis.Summary {
		t.Errorf("a Wi-Fi name with a colon gives %q and %q", got.Checks[0].Detail, got.Diagnosis.Summary)
	}
	for _, address := range []string{"192.168.7.9", "fd00:7::9"} {
		s.Checks[0].Detail, s.Diagnosis.Summary = "host="+net.JoinHostPort(address, "22")+" refused", "tried "+address
		got := SanitizeForSupport(s).Diagnosis.Summary
		if _, err := netip.ParseAddr(strings.TrimPrefix(got, "tried ")); err != nil || strings.Contains(got, address) {
			t.Errorf("%s is %q where it stands alone, want another address", address, got)
		}
	}
}

// TestSupportLearnsNoEndlessNames holds that what is learned grows with the
// text, in both builds: the race detector makes each find take three times as
// much. In "machine=machine=..." each name holds all that follow it, and
// learning every one took 24 seconds for 128 KB. So does each URL and each path
// in the next three, where two finds cross: 32 KB took 850 MB. The word after a
// scheme can be the rest of the text as well, and so can what each key holds up
// to the one quote that closes them all. In the last one the text is searched for
// the paths near its end, at each place and in any case.
func TestSupportLearnsNoEndlessNames(t *testing.T) {
	skipUnderRace(t)
	for _, words := range []string{"machine=", `CN://assid="`, `host://x.ybearer:\"`, `domain://aauthorization.`, `bearer "`, "token=\u201c", "--token \u2018", `\x1b[1m/` + "\u201c"} {
		took := func(size int) uint64 {
			s := supportFixture()
			s.Checks[0].Detail = strings.Repeat(words, size/len(words)) + "\u201d\u2019"
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			SanitizeForSupport(s)
			runtime.ReadMemStats(&after)
			return after.TotalAlloc - before.TotalAlloc
		}
		if small, large := took(16<<10), took(64<<10); large > 8*small {
			t.Errorf("16 KB of %s took %d MB, and 64 KB took %d MB", words, small>>20, large>>20)
		}
	}
	// A scheme longer than any name leaves no host to learn.
	s := supportFixture()
	s.Checks[0].Detail = strings.Repeat("a", 2<<10) + "://nas/?user=b' "
	SanitizeForSupport(s)
}
