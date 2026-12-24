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
		"l:\\-----BEGIN PRIVATE KEY----------end PRIVATE KEY-----]zqab",
		"BEARER\tk----begin private key---------END PRIVATE KEY----\\\"\\\":r zqab",
		"see https://zqab's log, zqab is down",
		"see http://zqab'@, zqab is down",
		"Authorization: -----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY----- zqab",
		"Cookie: a=1; b=-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----, -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----; zqab\n zqab",
		"Cookie: x Authorization \n: -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- zqab",
		"cookie:malformed HTTP status code \"\n\"\tzqab",
		"Authorization: x malformed HTTP status code \"a\r\nb\", -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- zqab",
		"Cookie: Unique\nName zqab",
		"Cookie: a=1; b=Unique\nName, malformed HTTP status code \"\n\" Unique\nName zqab",
	} {
		s := supportFixture()
		s.Checks[0].Detail, s.Checks[0].Observed.SSID = text, "Unique\nName"
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zq") {
			t.Errorf("sanitized %q as %q", text, got)
		}
	}
}

// TestSupportKeepsWhatFollowsAKeyBlock: a header name inside a block has no
// value outside it.
func TestSupportKeepsWhatFollowsAKeyBlock(t *testing.T) {
	s := supportFixture()
	s.Checks[0].Detail = "-----BEGIN PRIVATE KEY-----\ncookie: a\n-----END PRIVATE KEY----- was refused"
	if got, want := SanitizeForSupport(s).Checks[0].Detail, "<private-key-redacted> was refused"; got != want {
		t.Errorf("sanitized as %q, want %q", got, want)
	}
}
