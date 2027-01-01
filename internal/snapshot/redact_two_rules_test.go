package snapshot

import (
	"strings"
	"testing"
)

// TestSupportReadsASeparatorANameWasLearnedWith has a recorded name that ends
// in a ":". What follows it is still the key's value, and one marker hides both.
func TestSupportReadsASeparatorANameWasLearnedWith(t *testing.T) {
	pinLocalIdentity(t)
	for _, text := range []string{"passphrase: Bearer Home: redwood", "passphrase: Home: Home: redwood"} {
		s := supportFixture()
		s.Checks[0].Observed.SSID, s.Checks[0].Detail = "Home:", text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != "passphrase=<redacted>" {
			t.Errorf("%q tells of the name in it: %q", text, got)
		}
	}
}

// TestOnwardLooksForAQuoteOnce has many parts run on to the same end. Where no
// quote opens is kept, so that each does not look through the whole text again.
func TestOnwardLooksForAQuoteOnce(t *testing.T) {
	text := strings.Repeat(`a@b `, 1<<10) + `"x`
	r := &onward{t: newValueText(text), ends: map[[2]int]int{}, clean: map[int]int{}}
	for from := len(text) - 3; from >= 0; from-- {
		r.end(from, len(text), [2]int{})
	}
	if lo, ok := r.clean[len(text)]; !ok || lo != 0 {
		t.Errorf("the text without a quote that goes on is kept from %d (%v), not from 0", lo, ok)
	}
}

// TestSupportHidesACredentialBehindWhatIsLeftOut has a key's value that is read
// on past its own end, and a part behind it that is then left out. A credential
// that only that part hid is still one.
func TestSupportHidesACredentialBehindWhatIsLeftOut(t *testing.T) {
	pinLocalIdentity(t)
	check := func(ssid, text string) {
		t.Helper()
		s := Snapshot{Checks: []Check{{Detail: text, Observed: &Observed{SSID: ssid}}}}
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zqkbgx") {
			t.Errorf("%q with the SSID %q shows the credential: %q", text, ssid, got)
		}
	}
	check("g", ": cert is for\tssid=: \npassword=zqkbgx")
	check("a:", "=passworduser=certificate is for }:\n\tcookie=zqkbgx")
	check("", "api_keyhttps://a/r)@cert is for /rrefused:443: \napi_key=zqkbgx")
	check("", "https://a/r--token :443host=certificate is for https://a/r`: token=zqkbgx)")
	check("g", "lookup password>certificate is for 'https://u:zq1@h/https://h.corp=>\tpassword=zqkbgx")
	for text, want := range map[string]string{ //nolint:gosec // G101: made-up credentials for this test.
		" api_key=zqkbgx<cert is for\t]: token=zqkbgx\tpwd=/r x[":            " api_key=<redacted> x[",
		"api_key=a|cert is for  Authorization: xmachine= \"token\":\"zqkbgx": "api_key=<redacted>",
	} {
		if got := SanitizeForSupport(Snapshot{Checks: []Check{{Detail: text}}}).Checks[0].Detail; got != want {
			t.Errorf("%q is not hidden as one value: %q", text, got)
		}
	}
	for _, before := range []string{"/r", "https://a/r", "host=nas", "x"} {
		for _, words := range []string{"cert is for", "certificate is for", "certificate is valid for a.b, not", "lookup"} {
			for _, name := range []string{"'g:'", "'g:", "'g'", `"g:"`, "g:", "'nas.corp:'", "/r:"} {
				for _, key := range []string{"cookie=", "Cookie: ", "password=", "token: ", "Authorization: ", "api_key=", "x-cookie=", "Bearer ", "https://h/?token="} {
					for _, gap := range []string{"\t", " "} {
						check("", before+gap+words+gap+name+" "+key+"zqkbgx")
						check("g", before+gap+words+gap+name+"\t"+key+"zqkbgx refused")
					}
				}
			}
		}
	}
}

// TestSupportKeepsTheKeysOfBothReadings goes back to a text after another one was
// read. The keys of the other one are no keys of this one. The host "password"
// is a name, and what follows it is still the value of a key.
func TestSupportKeepsTheKeysOfBothReadings(t *testing.T) {
	pinLocalIdentity(t)
	for text, want := range map[string]string{ //nolint:gosec // G101: made-up credentials for this test.
		" password: /r x":  " host-2.invalid=<redacted> x",
		`password: /r x\n`: `host-2.invalid=<redacted> x\n`,
	} {
		s := Snapshot{Checks: []Check{{Detail: text}, {Detail: "lookup password: no such host"}}}
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("%q reads %q, not %q", text, got, want)
		}
	}
}
