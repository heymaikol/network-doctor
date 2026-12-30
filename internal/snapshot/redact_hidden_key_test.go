package snapshot

import (
	"strings"
	"testing"
)

// TestSupportOutputDoesNotTellAWordWithKeyLetters has words that a generator
// made and that hold "pwd", "psk" or "jwt" by chance, where output hides them.
// The text around them has to read as it does around any other word.
func TestSupportOutputDoesNotTellAWordWithKeyLetters(t *testing.T) {
	t.Parallel()
	pinLocalIdentity(t)
	const plain = "QTdh36UrtH"
	for _, word := range []string{
		"QDXDPwdDQ3", "QR27QVcPWd", "QSEpsk7hyx", "QDPSkiK48S", "QC7fUzfpSK", "QJwtr9y6KX", "QX6SxAU67g", "QLN38Cpwdk", "QTfL44UPWD",
		"QTmzCpsK2x", "QL7PskbP7Z", "QWTaJwt2F3", "QJWTVBKZ4Q", "QBX5UJPWD6", "QJwtDqNn58", "DBAdminPwd", "qhomewlpsk",
	} {
		for _, text := range []string{
			`Head "https://app.example": failed to parse Location header "smtp://hooks.example/a)b/%s": parse "smtp://hooks.example/a)b/%s": invalid URL escape "%zz"`,
			"'https://hooks.example/cb?n=a&b&code=%s=QGe5Rs47k7' refused",
			"SSID:%s\thost=maple.example",
			"%s: no carrier, retrying",
			"joined %s = 192.0.2.80",
			`token="%s: a", retrying in 5 s`,
			"token=%s: retrying in 5 s",
			`malformed HTTP status code "%s": machine=maple.example, dial tcp`,
		} {
			var out [2]string
			for i, w := range []string{plain, word} {
				s := supportFixture()
				s.Checks[0].Observed.SSID = w
				s.Checks[0].Detail = strings.ReplaceAll(text, "%s", w)
				b, err := Encode(SanitizeForSupport(s))
				if err != nil {
					t.Fatal(err)
				}
				out[i] = string(b)
			}
			if out[0] != out[1] {
				t.Errorf("%q tells %q from %q:\n%s", text, plain, word, firstDifference([]byte(out[0]), []byte(out[1])))
			}
		}
	}
}

// TestSupportHidesTheValueOfAShortKey keeps every key a person writes one, in
// a longer secret too, and what follows a URL that is a longer key itself.
func TestSupportHidesTheValueOfAShortKey(t *testing.T) {
	pinLocalIdentity(t)
	for _, key := range []string{
		"pwd", "PWD", "Pwd", "db_pwd", "dbpwd", "DBPWD", "Dbpwd", "dbPwd", "DBPwd", "DBPwdV2", "pwd1", "pwdHash", "PwdHash", "mypwdhash", "MYPWDHASH2", "wifi-psk", "WIFI_PSK", "wpa2psk", "wifiPsk",
		"psk", "jwt", "userJwt", "auth_jwt", "oauth2Jwt", "X-JWT-Assertion", "QSEpsk7hyx",
	} {
		for _, text := range []string{"%s=redwood", "%s: redwood", `"%s": "redwood"`, `{\"%s\":\"redwood\"}`} {
			if got := supportDetail(strings.ReplaceAll(text, "%s", key)); strings.Contains(got, "redwood") {
				t.Errorf("%s with %s shows the value: %q", text, key, got)
			}
		}
		if key == "QSEpsk7hyx" {
			continue // Hidden itself, it is read as a generated word.
		}
		if got := supportDetail(`token=maple,` + key + `="fig redwood"`); strings.Contains(got, "redwood") {
			t.Errorf("%s in a token shows the value: %q", key, got)
		}
	}
	//nolint:gosec // G101: made-up texts, no credentials.
	for text, want := range map[string]string{
		`Post "https://maple.example/oauth/token": dial tcp: i/o timeout`:  `Post "https://host-4.invalid/path": dial tcp: i/o timeout`,
		`Location header "https://maple.example/oauth/token": EOF`:         `Location header "https://host-4.invalid/path": EOF`,
		`Location header \"https://maple.example/oauth/token\": EOF`:       `Location header \"<redacted>": EOF`,
		`a Location header \\\"https://maple.example/oauth/token\\\": EOF`: `a Location header \\\"<redacted>": EOF`,
		`xLocation header "https://maple.example/oauth/token": EOF`:        `xLocation header "https://host-4.invalid/path": EOF`,
		`malformed HTTP status code "QDXDPwdDQ3": redwood`:                 `malformed HTTP status code "<redacted>"`,
		`xLocation header "https://maple.example/oauth/token": redwood`:    `xLocation header "https://host-4.invalid/path=<redacted>`,
		`xLocation header \"https://maple.example/oauth/token\": redwood`:  `xLocation header \"<redacted>"`,
		`xGet "https://maple.example/oauth/token": redwood`:                `xGet "https://host-4.invalid/path=<redacted>`,
		`login "https://maple.example/oauth/token": redwood`:               `login "https://host-4.invalid/path=<redacted>`,
		`{"https://maple.example/oauth/token": "redwood"}`:                 `{"https://host-4.invalid/path=<redacted>`,
		"https://maple.example/password:x: http://c maple.example":         "https://host-4.invalid/path: http://host-5.invalid host-4.invalid",
		`https://maple.example/oauth/token: redwood`:                       `https://host-4.invalid/path=<redacted>`,
	} {
		if got := supportDetail(text); got != want {
			t.Errorf("%q\n got %q\nwant %q", text, got, want)
		}
	}
	// Only an error that Go itself writes is one. A value written there by hand is hidden.
	for _, text := range []string{
		"%s", "%s: dial tcp: EOF", "dial %s", "dial tcp%s", "read: %s", "EOF%s", "context: %s", "tls: %s", "x509: %s", "http: %s", "net/http: %s", "remote error: %s", "remote error: tls: %s",
		"tls: failed to verify certificate: %s", "tls: failed to verify certificate: x509: %s", "parse: %s", "invalid: %s", "net/url: %s", "proxyconnect tcp: %s", `"%s"`,
	} {
		for _, form := range []string{`Get "https://maple.example/oauth/token": `, `parse \"https://maple.example/password\": `} {
			before := supportDetail(`login ` + form[strings.IndexByte(form, ' ')+1:] + strings.ReplaceAll(text, "%s", "redwood"))
			if got := supportDetail(form + strings.ReplaceAll(text, "%s", "redwood")); strings.Contains(got, "redwood") && !strings.Contains(before, "redwood") {
				t.Errorf("%s%s shows the value: %q", form, text, got)
			}
		}
	}
}

func supportDetail(text string) string {
	s := supportFixture()
	s.Checks[0].Detail = text
	return SanitizeForSupport(s).Checks[0].Detail
}
