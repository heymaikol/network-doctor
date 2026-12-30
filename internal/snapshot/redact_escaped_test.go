package snapshot

import (
	"strings"
	"testing"
)

// TestSupportReadsAnEscapedSeparator holds that a key is one with a backslash
// before its separator, as nmcli and properties files write it.
func TestSupportReadsAnEscapedSeparator(t *testing.T) {
	for _, text := range []string{
		`password\=zqab`, `password\: zqab`, `password\\=zqab`, `password \= zqab`, `"password"\: zqab`, `--password\=zqab`,
		`api_key\=zqab`, `pwd\=zqab`, `my-pin\:zqab`, `pin\=zqab`, `key\=zqab`, `sid\\=zqab`, `Authorization\: zqab`, `Authorization\\: zqab`, `Cookie\: zqab`,
		`Proxy-Authorization\: Basic zqab`, `X-Api-Key\: zqab`, `username\=zqab`, `ssid\: zqab`, `host\=zqab`,
		`cookie\ :zqab`, "secret\\\t=zqab", "Cookie\\\n: zqab", `api_key\\ : zqab`, `my-pin\ :zqab`, `password\ \= zqab`,
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zq") {
			t.Errorf("sanitized %q as %q", text, got)
		}
	}
}
