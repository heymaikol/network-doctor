package snapshot

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestSupportNeedsEachRule holds the shortest texts that show a name or a
// secret, or stop the program, once a single condition of the redaction is
// taken away.
func TestSupportNeedsEachRule(t *testing.T) {
	support := func(text, summary string) string {
		s := supportFixture()
		s.Checks[0].Detail, s.Diagnosis.Summary = text, summary
		data, err := json.Marshal(SanitizeForSupport(s))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	leaves := func(text, summary string) bool {
		got := support(text, summary)
		return strings.Contains(got, "zq") || strings.Contains(got, "10.77.3.9") || strings.Contains(got, "fd00:77::9")
	}
	// Known from here wherever else it stands.
	for _, text := range []string{
		"user=zqab;", "http://zqab/@", "s://user=zqab'", "s://user=zqab@h.", "qªhttp://zqab", "me/http://zqab", "D:http://zqab",
		`@/http://zqab`, `/home/ s\http://zqab`, "C:\\e\nP\\http://zqab", `s://:\\ssid=zqab ,\`,
	} {
		if leaves(text, "tried zqab") {
			t.Errorf("%q leaves a name", text)
		}
	}
	for _, text := range []string{
		"zqab9://h", "</home/zqab", ":/zqa", "ls ~zqab/x", "\x1b[yauth=zqab", "eyJbzqabcde.", "A-a7-d4-18zqpass0247", "2/home/zqal6okuxn--x",
		"sid=,'zqab'", "https://h/?token=x = zqab", "io10.77.3.9: x", "bfd00:77::95sid",
		"dial [fd00:77::9]:443/zqab", "h.example#zqab", "gw::77:9%zqab", "gw:::77:9%zqab",
		`password=-----BEGIN\u0020PRIVATE KEY-----a-----END\u0020PRIVATE KEY-----{a zqab}`,
		"https://h/a.b.example,-----BEGIN PRIVATE KEY-----a-----END PRIVATE KEY-----)zqab",
		"zqAbCdEfGhIjKlMnOpQr" + strings.Repeat("-", 40), "zqAbCdEfGhIjKlMnOpQr" + strings.Repeat("_", 40),
	} {
		if leaves(text, "") {
			t.Errorf("%q is left as it is", text)
		}
	}
	if leaves("A/home/zqab", "tried /home/zqab") {
		t.Error("a known path is left after a letter")
	}
	if got := support("pin=a', refused'", ""); !strings.Contains(got, "refused") {
		t.Errorf("a quote with a comma after it hides the reason: %s", got)
	}
	s := supportFixture()
	s.Checks[0].Observed.Routes[0].Prefix, s.Diagnosis.Summary = "zqab", "tried zqab"
	if got := SanitizeForSupport(s); strings.Contains(got.Diagnosis.Summary, "zq") {
		t.Errorf("a prefix that is none is left in %q", got.Diagnosis.Summary)
	}
	// Each ends where a rule reads on, or has it read the same place again.
	for _, text := range []string{"sid=/=", "/>~", "/\t~", `pin='\`, `pin='' =\''`, "cert is valid for ", "[::", "10.77.3.9]"} {
		leaves(text, "")
	}
}

// TestValueEndNeedsEachRule holds where a value with escaped quotes ends. What
// one reading leaves of it another one hides, so no whole text shows it.
func TestValueEndNeedsEachRule(t *testing.T) {
	for _, c := range []struct {
		text string
		end  int
	}{
		{`\"\"" "`, 7},
		{`\"\\\\" `, 8},
		{`'\\''' `, 7},
		{`a x`, 1},
	} {
		if got := newValueText(c.text).valueEnd(0); got != c.end {
			t.Errorf("%s ends at %d and not at %d", c.text, got, c.end)
		}
	}
}

// TestSupportNeedsEachRuleBesideKnownNames does the same for a name the
// snapshot holds in a field of its own.
func TestSupportNeedsEachRuleBesideKnownNames(t *testing.T) {
	for _, c := range []struct{ ssid, host, text string }{
		{"zq\xffx", "", "a\\tzq\xffx up"},
		{"", "zqé.example", `zq\u00e9.example`},
		{"", "ⓐzq", "Ⓐzq"},
		{"", "nas", "nas.7ézq"},
		{"", "nas", "nas.corp_zqb up"},
		{"\xa9zq", "", "cafézq up"},
		{"", "", "at mongodb+srv://zqh/x, zqh"},
		{"", "", "user:\u2029zqal"},
		{"", "", "Bearer\u0085zqpass"},
		{"", "", "cert is for zqa, zqb, not c"},
		{"", "", "fe80::1%zq.10.77.3.9"},
		{"", "", "password=`zqa b"},
		{"", "", "password=“zqa b"},
	} {
		s := supportFixture()
		s.Checks[0].Detail = c.text
		if c.ssid != "" {
			s.Checks[0].Observed.SSID = c.ssid
		}
		if c.host != "" {
			s.Target = &Target{Raw: c.host, Host: c.host, Port: 443}
		}
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zq") || strings.Contains(got, "10.77.3.9") {
			t.Errorf("%q is left as %q", c.text, got)
		}
	}
}

// TestSupportNeedsEachRuleOfAField does the same for the fields that hold no
// text.
func TestSupportNeedsEachRuleOfAField(t *testing.T) {
	s := supportFixture()
	s.Options.PublicDNS = "fec0::53"
	if got := SanitizeForSupport(s).Options.PublicDNS; got == "fec0::53" {
		t.Errorf("a resolver of the site is left as %q", got)
	}
	for _, u := range []string{"http://[::1", "http://zqh:port/"} {
		s = supportFixture()
		s.Checks[0].Observed.Portal.RedirectURL = u
		if got := SanitizeForSupport(s).Checks[0].Observed.Portal.RedirectURL; strings.Contains(got, "zq") {
			t.Errorf("a portal without a readable address is left as %q", got)
		}
	}
	// A profile without a finding has nothing to redact there.
	SanitizeProfileForSupport(ProfileSnapshot{Components: []ProfileComponent{{ID: "a", Snapshot: supportFixture()}}})

	// Two networks never share a name, and none has the name of an address in a text.
	s = supportFixture()
	s.Checks[0].Observed.Routes = nil
	for i := range 300 {
		s.Checks[0].Observed.Routes = append(s.Checks[0].Observed.Routes, Route{Prefix: fmt.Sprintf("10.%d.%d.0/20", i/16, i%16*16)})
	}
	seen := map[string]bool{}
	for _, r := range SanitizeForSupport(s).Checks[0].Observed.Routes {
		// Without a name left, a network has none.
		if r.Prefix != "" && seen[r.Prefix] {
			t.Fatalf("two networks are both called %s", r.Prefix)
		}
		seen[r.Prefix] = true
	}
	s = supportFixture()
	s.Checks[0].Observed.Routes[0].Prefix = "10.9.9.0/24"
	s.Checks = append(s.Checks, Check{ID: "tcp", Name: "TCP", Status: StatusPass, Ran: true, Detail: "10.0.1.0 and 10.0.2.0"})
	if got := SanitizeForSupport(s).Checks[0].Observed.Routes[0].Prefix; got == "10.0.1.0/24" || got == "10.0.2.0/24" {
		t.Errorf("a network has the name %s of an address in the text", got)
	}
}
