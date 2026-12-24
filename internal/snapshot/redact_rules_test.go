package snapshot

import (
	"encoding/json"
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
