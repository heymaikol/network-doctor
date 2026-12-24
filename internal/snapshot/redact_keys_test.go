package snapshot

import "testing"

// TestSupportReadsKeysAsPeopleWriteThem holds the names of secrets that are
// written with a space.
func TestSupportReadsKeysAsPeopleWriteThem(t *testing.T) {
	for text, want := range map[string]string{
		"API key: x9k2":                 "API key=<redacted>",
		"Private Key = x9k2":            "Private Key=<redacted>",
		"the network key: x9k2 was old": "the network key=<redacted> was old",
		"WPA2 key: x9k2, wifi key=x9k2": "WPA2 key=<redacted>, wifi key=<redacted>",
		"recovery code: x9k2":           "recovery code=<redacted>",
		"2FA code: 80417":               "2FA code=<redacted>",
		"the private key was refused":   "the private key was refused",
		"exit code: 1, status code: 2":  "exit code: 1, status code: 2",
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("sanitized %q as %q, want %q", text, got, want)
		}
	}
}
