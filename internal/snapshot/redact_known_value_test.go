package snapshot

import (
	"bytes"
	"strings"
	"testing"
)

// A name the snapshot knows is replaced everywhere it appears, and it must not
// take a secret's syntax with it, nor leave a keyword that swallows the key after
// it. Each case holds hunter2 as a credential or an account name. A run passes
// only if the support file holds neither it nor any other original the case
// names, and still reads back as the exact sanitized text the case expects.
func TestKnownValuesDoNotDisarmCredentialRedaction(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range []struct{ name, ssid, iface, other, detail, wantOther, want string }{
		{"key-named SSID", "password", "", "", "password=hunter2", "", "ssid-1=<redacted>"},
		{"header-named SSID", "Cookie", "", "", "Cookie: session=hunter2", "", "ssid-1: <redacted>"},
		{"scheme-named SSID", "Bearer", "", "", "Authorization failed: Bearer hunter2", "", "Authorization failed: ssid-1 <redacted>"},
		{"key-named interface", "", "RSA", "", "-----BEGIN RSA PRIVATE KEY-----\nhunter2\n-----END RSA PRIVATE KEY-----", "", "<private-key-redacted>"},
		{"keyword SSID before a key", "SecretGarden", "", "", "SecretGarden: Password: hunter2", "", "ssid-1=<redacted>"},
		{"keyword interface before a key", "", "wg-secret", "", "wg-secret: api_key = hunter2", "", "interface-1=<redacted>"},
		{"keyword path before a key", "", "", "read /etc/passwd ok", "cat /etc/passwd: token = hunter2", "read path-1 ok", "cat path-1=<redacted>"},
		{"known path in userinfo", "", "", "next=/admin then user=/admin", "connect postgres://admin:hunter2@db.internal/app failed", "next=path-1 then user=user-2", "connect postgres://host-2.invalid/path failed"},
		{"punctuation SSID in userinfo", "//", "", "", "proxy https://bob:hunter2@proxy.example/ failed", "", "proxy https://host-2.invalid/ failed"},
		{"scheme glued to a word", "", "", "", "dial x_postgres://admin:hunter2@db.internal/app", "", "dial x_postgres://host-2.invalid/path"},
		{"key after a bare scheme", "", "", "", "auth basic Password: hunter2 rejected", "", "auth basic <redacted> rejected"},
		{"user and password after a bare scheme", "", "", "", "auth basic alice:hunter2 rejected", "", "auth basic <redacted> rejected"},
		{"key glued inside a value", "", "", "", "Password: abc%token: hunter2", "", "Password=<redacted>"},
		{"account key glued inside a value", "", "", "", "token=x'user: hunter2 next", "", "token=<redacted> next"},
		{"bracketed value after a bare scheme's key", "", "", "", "auth basic   secret=(hunter2 x) rejected", "", "auth basic <redacted> rejected"},
		{"quoted value after a bare scheme's key", "", "", "", "auth basic passphrase='a hunter2 b' rejected", "", "auth basic <redacted> rejected"},
		{"SSID in a URL's scheme", "https", "", "", "hook https://hooks.example/services/T0/hunter2 done", "", "hook https://host-2.invalid/path done"},
		{"punctuation SSID in a URL's scheme", "://", "", "", "hook https://hooks.example/services/T0/hunter2 done", "", "hook https://host-2.invalid/path done"},
		{"literal marker before an account key", "", "", "then hunter2", "<redacted>: user=hunter2", "then user-2", "<redacted>: user=user-2"},
		{"spaced SSID as a credential value", "Home hunter2", "", "", "passphrase: Home hunter2", "", "passphrase=<redacted>"},
	} {
		t.Run(c.name, func(t *testing.T) {
			check := func(id, detail string, observed *Observed) Check {
				return Check{ID: id, Name: "Check", Status: StatusFail, Ran: true, DurationMs: 1, Detail: detail, Observed: observed}
			}
			s := Snapshot{Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z", Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
				Checks: []Check{
					check("w", "", &Observed{SSID: c.ssid, Interface: c.iface}),
					check("x", c.detail, nil),
					check("o", c.other, nil),
				},
				Diagnosis: Diagnosis{Verdict: "w", Summary: "failed", FailedStage: "w"},
			}
			data, err := Encode(SanitizeForSupport(s))
			if err != nil {
				t.Fatal(err)
			}
			for _, original := range []string{"hunter2", "admin", "alice", "bob", "db.internal", "proxy.example", "hooks.example", "services", "/etc/passwd", "SecretGarden", "wg-secret", "Home"} {
				if strings.Contains(c.detail+c.other+c.ssid+c.iface, original) && bytes.Contains(data, []byte(original)) {
					t.Fatalf("the support file for %q, %q keeps %q", c.detail, c.other, original)
				}
			}
			got, err := Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			wantSSID, wantIface := "", ""
			if c.ssid != "" {
				wantSSID = "ssid-1"
			}
			if c.iface != "" {
				wantIface = "interface-1"
			}
			if o := got.Checks[0].Observed; got.Checks[1].Detail != c.want || got.Checks[2].Detail != c.wantOther || o.SSID != wantSSID || o.Interface != wantIface {
				t.Fatalf("sanitized %q, %q as %q, %q with SSID %q and interface %q, want %q, %q with SSID %q and interface %q",
					c.detail, c.other, got.Checks[1].Detail, got.Checks[2].Detail, o.SSID, o.Interface, c.want, c.wantOther, wantSSID, wantIface)
			}
		})
	}
}

// A host under a known domain is a host of its own. The domain's alias is
// written first, and the name it leaves must not keep the labels in front.
func TestSubdomainOfAKnownHostIsAliasedWhole(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{Target: &Target{Raw: "example.com", Host: "example.com", Port: 443, Protocol: "https"}, Checks: []Check{
		{ID: "x", Detail: "lookup hr-payroll-db.corp.example.com failed"},
		{ID: "y", Detail: "retry hr-payroll-db.corp.example.com then example.com"},
	}}
	out := SanitizeForSupport(s)
	for _, check := range out.Checks {
		if strings.Contains(check.Detail, "payroll") || strings.Contains(check.Detail, "corp") {
			t.Fatalf("SanitizeForSupport kept a subdomain label: %q", check.Detail)
		}
	}
	first := strings.Fields(out.Checks[0].Detail)[1]
	if second := strings.Fields(out.Checks[1].Detail)[1]; first != second || first == out.Target.Host {
		t.Fatalf("subdomain aliases %q and %q, target %q: want one alias of its own", first, second, out.Target.Host)
	}
}

// A name text runs straight into an alias is a name of its own. Ending in the
// alias's ".invalid" does not make it one, and keeping it would publish every
// label in front.
func TestHostRunIntoAnAliasIsAliasedWhole(t *testing.T) {
	pinLocalIdentity(t)
	for _, s := range []Snapshot{
		{Checks: []Check{{ID: "x", Detail: "hostname=/edge; lookup db.corp.example.com/edge failed"}}},
		{Target: &Target{Raw: "/edge", Host: "/edge", Port: 443, Protocol: "https"}, Checks: []Check{
			{ID: "x", Detail: "lookup db.corp.example.com/edge failed"},
		}},
	} {
		out := SanitizeForSupport(s)
		if detail := out.Checks[0].Detail; strings.Contains(detail, "corp") || strings.Contains(detail, "db.") {
			t.Errorf("SanitizeForSupport(%q) = %q, kept a label", s.Checks[0].Detail, detail)
		}
	}
}
