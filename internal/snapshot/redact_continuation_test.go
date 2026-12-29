package snapshot

import "testing"

// TestSupportHidesAQuotedContinuation pins both sides of one boundary. A quote
// right after a credential value, with a space behind it, opens a run that is
// still the value when a quote of its kind closes it. Where nothing closes it,
// or it closes one that was open, the words behind it stay.
func TestSupportHidesAQuotedContinuation(t *testing.T) {
	pinLocalIdentity(t)
	const block = "-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----"
	const short = "----BEGIN PRIVATE KEY----x----END PRIVATE KEY----"
	for text, want := range map[string]string{
		"password=" + block + "aa:bb:cc:dd:ee:ff' x9k2q'":         "password=<redacted>",
		"password=" + block + "http://a:b@c/d' x9k2q'":            "password=<redacted>",
		"password=" + block + block + "aa:bb:cc:dd:ee:ff' x9k2q'": "password=<redacted>",
		"password=" + block + block + "http://a:b@c/d' x9k2q'":    "password=<redacted>",
		"password=" + short + "aa:bb:cc:dd:ee:ff' x9k2q'":         "password=<redacted>",
		"password=" + short + "http://a:b@c/d' x9k2q'":            "password=<redacted>",
		`password=Bearer apassword\:a:' x9k2q'`:                   "password=<redacted>",
		"password=x' x9k2q'":                                      "password=<redacted>",
		`password=x" x9k2q"`:                                      "password=<redacted>",
		"password=x' y'z'":                                        "password=<redacted>",
		"password=x' don't'":                                      "password=<redacted>",
		"password=x' x9k2q', retrying":                            "password=<redacted>, retrying",
		"password='ab'cd' x9k2q'":                                 "password=<redacted>",
		"can't read password=x' x9k2q'":                           "can't read password=<redacted>",

		"password=' x9k2q', retrying":        "password=<redacted>, retrying",
		"password=x retrying":                "password=<redacted> retrying",
		"password=x' retrying":               "password=<redacted> retrying",
		"password=x'' a'":                    "password=<redacted> a'",
		"password=x' then 'y'":               "password=<redacted> then 'y'",
		"password='a b' then 'c d'":          "password=<redacted> then 'c d'",
		"token=James' laptop isn't here":     "token=<redacted> laptop isn't here",
		"read 'password=x' but don't retry":  "read 'password=<redacted> but don't retry",
		"'password=x' and 'y' were rejected": "'password=<redacted> and 'y' were rejected",
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("%q is written %q, want %q", text, got, want)
		}
	}
}
