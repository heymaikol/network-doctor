package snapshot

import (
	"strings"
	"testing"
)

// A name the snapshot knows is replaced everywhere it appears, and it must not
// take a secret's syntax with it, nor leave a keyword that swallows the key after
// it. Each case holds hunter2 as a credential or an account name, so a run
// passes only if no sanitized detail contains it.
func TestKnownValuesDoNotDisarmCredentialRedaction(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range []struct{ name, ssid, iface, other, detail string }{
		{"key-named SSID", "password", "", "", "password=hunter2"},
		{"header-named SSID", "Cookie", "", "", "Cookie: session=hunter2"},
		{"scheme-named SSID", "Bearer", "", "", "Authorization failed: Bearer hunter2"},
		{"key-named interface", "", "RSA", "", "-----BEGIN RSA PRIVATE KEY-----\nhunter2\n-----END RSA PRIVATE KEY-----"},
		{"keyword SSID before a key", "SecretGarden", "", "", "SecretGarden: Password: hunter2"},
		{"keyword interface before a key", "", "wg-secret", "", "wg-secret: api_key = hunter2"},
		{"keyword path before a key", "", "", "read /etc/passwd ok", "cat /etc/passwd: token = hunter2"},
		{"known path in userinfo", "", "", "next=/admin then user=/admin", "connect postgres://admin:hunter2@db.internal/app failed"},
		{"punctuation SSID in userinfo", "//", "", "", "proxy https://bob:hunter2@proxy.example/ failed"},
		{"scheme glued to a word", "", "", "", "dial x_postgres://admin:hunter2@db.internal/app"},
		{"key after a bare scheme", "", "", "", "auth basic Password: hunter2 rejected"},
		{"user and password after a bare scheme", "", "", "", "auth basic alice:hunter2 rejected"},
		{"key glued inside a value", "", "", "", "Password: abc%token: hunter2"},
		{"account key glued inside a value", "", "", "", "token=x'user: hunter2 next"},
		{"bracketed value after a bare scheme's key", "", "", "", "auth basic   secret=(hunter2 x) rejected"},
		{"quoted value after a bare scheme's key", "", "", "", "auth basic passphrase='a hunter2 b' rejected"},
		{"SSID in a URL's scheme", "https", "", "", "hook https://hooks.example/services/T0/hunter2 done"},
		{"punctuation SSID in a URL's scheme", "://", "", "", "hook https://hooks.example/services/T0/hunter2 done"},
		{"literal marker before an account key", "", "", "then hunter2", "<redacted>: user=hunter2"},
		{"spaced SSID as a credential value", "Home hunter2", "", "", "passphrase: Home hunter2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := Snapshot{Checks: []Check{
				{ID: "w", Observed: &Observed{SSID: c.ssid, Interface: c.iface}},
				{ID: "x", Detail: c.detail},
				{ID: "o", Detail: c.other},
			}}
			for _, check := range SanitizeForSupport(s).Checks {
				if strings.Contains(check.Detail, "hunter2") {
					t.Fatalf("SanitizeForSupport(%q, %q) left %q, which keeps the secret", c.detail, c.other, check.Detail)
				}
			}
		})
	}
}
