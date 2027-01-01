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
		"user: -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----\\zqab",
		"machine='-----BEGIN PRIVATE KEY----------END PRIVATE KEY-----)zqab",
		"cert is for -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----\\\"zqab",
		"host: -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----)-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----)zqab",
		"fe80::1%'-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----,zqab",
		"password=-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----'x zqab' refused",
		"token: -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----'x zqab",
		"/-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----a=zqab",
		"l:\\-----BEGIN PRIVATE KEY----------end PRIVATE KEY-----]zqab",
		"D:\\'-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----]zqab",
		"see (/srv/\"x'-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----]zqab",
		"BEARER\tk----begin private key---------END PRIVATE KEY----\\\"\\\":r zqab",
		"see https://zqab's log, zqab is down",
		"see http://zqab'@, zqab is down",
		"Authorization: -----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY----- zqab",
		"Cookie: a=1; b=-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----, -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----; zqab\n zqab",
		"Cookie: x Authorization \n: -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- zqab",
		"cookie:malformed HTTP status code \"\n\"\tzqab",
		"Authorization: x malformed HTTP status code \"a\r\nb\", -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- zqab",
		"Cookie: Unique\nName zqab",
		"(-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----\\zqab",
		"password=-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----=\\\"a b\\\", zqab",
		"6@zqab/h zqab/zqabC",
		"zqab.x://9",
		"session zqAbCdEfGhIjKlMnOpQr refused",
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
// value outside it, and only a name or a path that began before the block goes on
// after, or a quote it opens in a key's value.
func TestSupportKeepsWhatFollowsAKeyBlock(t *testing.T) {
	for text, want := range map[string]string{
		"-----BEGIN PRIVATE KEY-----\ncookie: a\n-----END PRIVATE KEY----- was refused":        "<private-key-redacted> was refused",
		"[ -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----]refused in /srv/x and /srv/y": "[ <private-key-redacted>]refused in path-1 and path-2",
		"user: a, -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----)refused":               "user=user-2, <private-key-redacted>)refused",
		"user: -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----=\\\"a b\\\" unreachable":  "user=<redacted> unreachable",
		"see -----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----'s owner, who isn't here":    "see <private-key-redacted> owner, who isn't here",
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("sanitized %q as %q, want %q", text, got, want)
		}
	}
}
