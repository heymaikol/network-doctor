package snapshot

import (
	"strings"
	"testing"
)

// TestSupportHidesWhatTheReleaseHid holds texts v2.6.0 redacted and a later
// reader kept a secret of.
func TestSupportHidesWhatTheReleaseHid(t *testing.T) {
	for _, text := range []string{
		"\"cookie\"\tauthorization\n:zqab",
		"Cookie\tx Proxy-Authorization\n: zqab",
		"-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY----zqab",
		"-----BEGIN PRIVATE KEY-----x-----END PRIVATE\nKEY----- zqab",
		"-----BEGIN RSA PRIVATE KEY-----\nx ---- END PRIVATE KEY ----\nzqab\n-----END RSA PRIVATE KEY-----",
		"----BEGIN PRIVATE KEY----x----END PRIVATE KEY-----BEGIN PRIVATE KEY-----zqab",
		"machine: -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----'zqab",
		"/-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----a=zqab",
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zq") {
			t.Errorf("sanitized %q as %q", text, got)
		}
	}
}
