package snapshot

import (
	"strings"
	"testing"
)

// TestSupportReadsTerminalCodes puts the codes of a terminal in front of and
// behind each kind of name and secret. A tool that writes them out, or a log
// that escapes them, must not glue their last letter to the word beside them.
func TestSupportReadsTerminalCodes(t *testing.T) {
	texts := []string{
		"joined <zqnet> again", "on <zqbox> now", "user <zqal> refused", "tried <zqnas.example> twice", "at </home/zqal/x> now",
		"from <10.77.3.9> on", "from <fd00:77::9> on", "<password>: zqpass", "<Authorization>: Bearer zqtoken", "Authorization: <Bearer> zqtoken",
		"get <https://zqnas.example/zq?token=zq> now",
	}
	old := localIdentity
	localIdentity = func() (string, string) { return "zqbox", "zqal" }
	t.Cleanup(func() { localIdentity = old })
	for _, code := range []string{
		"\x1b[1m", `\x1b[1m`, `\x1B[0m`, `\033[1m`, `\u001b[1m`, `\x1b[38;5;208m`, `\x1b[?25l`,
		"\x1b(B\x1b[m", `\x1b(B\x1b[m`, `\033(0`,
	} {
		for _, text := range texts {
			s := supportFixture()
			s.Target = &Target{Raw: "zqnas.example", Host: "zqnas.example", Port: 443}
			s.Checks[0].Observed.SSID = "zqnet"
			s.Checks[0].Detail = strings.NewReplacer("<", code, ">", code).Replace(text)
			got := SanitizeForSupport(s).Checks[0].Detail
			if strings.Contains(got, "zq") || strings.Contains(got, "10.77.3.9") || strings.Contains(got, "fd00:77::9") {
				t.Errorf("%q is left as %q", s.Checks[0].Detail, got)
			}
		}
	}
}
