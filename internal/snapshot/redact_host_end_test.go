package snapshot

import (
	"fmt"
	"strings"
	"testing"
)

// TestSupportReadsAHostToItsEnd: a name no field gives is told by its shape.
// What is told to be a name goes as a whole: no last letters stay behind it.
func TestSupportReadsAHostToItsEnd(t *testing.T) {
	for _, host := range []string{
		"zqa.zqb\u00fczqc", "zqa.zqbu\u0308zqc", "zqa.zqb\u00df", "zqa.zqb\u043a\u0443", "zqa.\u00fczqb", "zqa.zqb-zqc",
		"zqa.zqb-\u00fczqc", "zqa.zqb_\u00fczqc", "zqa.\u00fczqb2", "zqa.\u00fczqb-2zqc", "zqa.zqb.zqc2", "zqa.zqb.2zqc",
		"zqa.zqb.zqc_\u00fc", "zqa.zqb.zqc2.zqd3", "zqa.zqb.zqc",
	} {
		for _, text := range []string{"%s", "dial tcp %s:443", "PTR %s.", "seen %s, up", "(%s)", "%s/zqx", "%s zqa.zqb"} {
			s := supportFixture()
			s.Checks[0].Detail = fmt.Sprintf(text, host)
			got := SanitizeForSupport(s).Checks[0].Detail
			if strings.Contains(got, "zq") || strings.ContainsAny(got, "\u00fc\u0308\u00df\u043a\u0443_") || strings.Contains(got, "invalid-") || strings.Contains(got, "invalid2") {
				t.Errorf("%+q is written as %+q", s.Checks[0].Detail, got)
			}
		}
	}
	// These have a dot and no host.
	for _, text := range []string{"took 1.5\u00b5s", "took 2.75ms", "netdoc v2.6.0", "10.5 %"} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != text {
			t.Errorf("%+q is written as %+q", text, got)
		}
	}
}
