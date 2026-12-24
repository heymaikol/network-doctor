package snapshot

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSupportReplacesANameThatASecretTakesIn holds that a name read inside a
// secret is replaced where it stands alone as well, in that text and in others.
func TestSupportReplacesANameThatASecretTakesIn(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{"zqpass", "password was zqpass@db.zqcorp.example then sshpass -p zqpass"},
		{"zqpass", "password=zqpass@db.zqcorp.example then sshpass -p zqpass"},
		{"zqpass", "passphrase: red user=zqpass fox: tried zqpass"},
		{"zqpass", "password was red user=zqpass, tried zqpass"},
		{"db.zqcorp.example", "password is https://db.zqcorp.example/ then tried db.zqcorp.example"},
		{"zqpass", "cert is for /MACHINE:zqpass zqpass"},
		{"zqpass", "host=zqpass@nas refused, zqpass is unknown"},
		{"zqpass", "host=zqpass:22 refused, zqpass is down"},
		{"zqpass", "user=CORP\\zqpass refused, zqpass is unknown"},
		{"zqpass", "4@zqpass..al then zqpass"},
		{"zqpass", "host=//zqpass: refused, zqpass is down"},
		{"zqpass", "\"I-key\":SSID=zqpass=\tzqpass2\tzqpass@h"},
	} {
		s := supportFixture()
		s.Checks[0].Detail, s.Diagnosis.Summary = c.text, "tried "+c.name
		data, err := json.Marshal(SanitizeForSupport(s))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "zq") {
			t.Errorf("%q leaves a name in %q and %q", c.text, SanitizeForSupport(s).Checks[0].Detail, SanitizeForSupport(s).Diagnosis.Summary)
		}
	}
}
