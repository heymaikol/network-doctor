package snapshot

import (
	"strings"
	"testing"
)

// TestSupportReadsAHostWithDotsInARow holds that a name with an empty label, or
// one that begins with a hyphen, is replaced as a host as well.
func TestSupportReadsAHostWithDotsInARow(t *testing.T) {
	for _, text := range []string{"a..zqab", "zqab..corp", "dial nas...zqab.example failed", "1..zqab", "zqab.-.corp", "nas.-zqab.corp"} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zq") {
			t.Errorf("sanitized %q as %q", text, got)
		}
	}
}
