package snapshot

import (
	"bytes"
	"strings"
	"testing"
)

// Each case is a defect class of a sanitizer that rewrote support text pass by
// pass: a later pass read an earlier one's marker as a key, or met a name or
// value an earlier one had already split. Every case holds synthetic secrets
// and names in forbidden; none may survive, and the sanitized text has to be
// exactly want, so the diagnostic words around each one survive too.
func TestSupportTextFindsEverythingBeforeReplacingAnything(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range []struct {
		name, ssid, detail, want string
		forbidden                []string
	}{
		// A scheme word glued to a value it ends, and the key after it.
		{"key after a glued scheme word", "", "token=x/basic bearer password: SYNTH_S1", "token=<redacted>", []string{"SYNTH_S1"}},
		{"bracketed value after a glued scheme word", "", "passwd=a,b;\"basic\nsecret=(SYNTH_S2 x)", "passwd=<redacted>", []string{"SYNTH_S2"}},
		{"quoted value after a glued scheme word", "", "password=foo,bearer token='SYNTH_S3 bar'", "password=<redacted>", []string{"SYNTH_S3", "bar"}},
		{"account and password after a glued scheme word", "", "api_key=abc/basic alice:SYNTH_S4", "api_key=<redacted>", []string{"SYNTH_S4", "alice"}},
		{"scheme word inside a credential", "", "Bearer abc/bearer\nSYNTH_S18 next", "Bearer <redacted> next", []string{"SYNTH_S18"}},
		{"scheme word glued after padding", "", "basic dG9r==/BASIC  SYNTH_S19: x", "basic <redacted>: x", []string{"SYNTH_S19"}},
		// A spaced name that ends in a key word.
		{"name ending in a credential key", "Home token", "passphrase: Home token: SYNTH_S5", "passphrase=<redacted>", []string{"SYNTH_S5", "Home"}},
		{"name ending in a key before a spaced separator", "Corp password", "passphrase: Corp password = SYNTH_S6", "passphrase=<redacted>", []string{"SYNTH_S6", "Corp"}},
		{"name ending in an account key", "Guest user", "passphrase: Guest user: SYNTH_A7", "passphrase=<redacted>", []string{"SYNTH_A7", "Guest"}},
		{"name ending in a key before a quoted value", "Home secret", "passphrase: Home secret: 'SYNTH_S8 two'", "passphrase=<redacted>", []string{"SYNTH_S8", "two", "Home"}},
		{"name ending in an account key with no secret", "Guest user", "joined Guest user: SYNTH_A9 today", "joined ssid-1=user-2 today", []string{"SYNTH_A9", "Guest"}},
		// A name a scheme word, a header, a marker or a URL splits.
		{"spaced name after a scheme word", "Home SYNTH_W1", "auth basic Home SYNTH_W1", "auth basic <redacted>", []string{"SYNTH_W1"}},
		{"spaced name starting with a scheme word", "Basic Home SYNTH_W2", "connected to Basic Home SYNTH_W2", "connected to ssid-1", []string{"SYNTH_W2"}},
		{"name holding a literal marker", "SYNTH_W3 <redacted> SYNTH_W4", "connected to SYNTH_W3 <redacted> SYNTH_W4 ok", "connected to ssid-1 ok", []string{"SYNTH_W3", "SYNTH_W4"}},
		{"name ending in a URL scheme", "SYNTH_W5 https", "dial SYNTH_W5 https://hooks.example/services/T0/SYNTH_S10 done", "dial <redacted> done", []string{"SYNTH_W5", "SYNTH_S10", "hooks.example"}},
		{"name across a userinfo scheme separator", "SYNTH_W6://alice", "dial SYNTH_W6://alice@db.internal/app", "dial <redacted>", []string{"SYNTH_W6", "alice", "db.internal"}},
		{"name holding a credential header", "SYNTH_W7 Cookie: x", "connected to SYNTH_W7 Cookie: x", "connected to ssid-1", []string{"SYNTH_W7"}},
		{"non-ASCII name after a scheme word", "café SYNTH_W8", "auth basic café SYNTH_W8", "auth basic <redacted>", []string{"SYNTH_W8", "café"}},
		{"certificate name after a scheme word and colon", "", "basic SYNTH_S11: Certificate is for synth-w9.example:9071", "basic <redacted>: Certificate is for host-2.invalid:9071", []string{"SYNTH_S11", "synth-w9"}},
		// Values a reader would end too soon.
		{"quote opened inside a value", "", "auth basic password=foo\"SYNTH_S12 two\" next", "auth basic <redacted>", []string{"SYNTH_S12", "two"}},
		{"quoted credential after a scheme word", "", "auth basic \"SYNTH_S13 two\" next", "auth basic <redacted> next", []string{"SYNTH_S13", "two"}},
		{"dollar inside a value after a scheme word", "", "auth basic password=foo$SYNTH_S14", "auth basic <redacted>", []string{"SYNTH_S14"}},
		{"quote closing an empty value", "", `api_key": ""SYNTH_S20 SYNTH_S21" ok`, `api_key<redacted>`, []string{"SYNTH_S20", "SYNTH_S21"}},
		{"scheme word after a quoted newline", "", `"basic\nBearer SYNTH_S22\tBASIC  SYNTH_S23"`, `"<redacted>"`, []string{"SYNTH_S22", "SYNTH_S23"}},
		{"quoted malformed status", "", `"malformed HTTP status code \"SYNTH_S24\" ok"`, `"<redacted>"`, []string{"SYNTH_S24"}},
		{"header after a quoted tab", "", `"x\tAuthorization: Basic SYNTH_S25\nnext"`, `"<redacted>"`, []string{"SYNTH_S25"}},
		{"name after a quoted tab", "Home Lab", `"joined\tHome Lab"`, `"<redacted>"`, []string{"Home", "Lab"}},
		{"identity key inside an earlier identity's value", "", "User : SYNTH_I1\u00a0host = SYNTH_I2 ok", "User=user-2\u00a0host=host-2.invalid ok", []string{"SYNTH_I1", "SYNTH_I2"}},
		{"identity key inside a value it does not run past", "", "host=db-host:5432 ok", "host=host-2.invalid ok", []string{"db-host"}},
		{"identity after a quoted newline", "", `"failed\nssid : SYNTH_I3 (x)"`, `"<redacted>"`, []string{"SYNTH_I3"}},
		{"identity key at a URL's end", "", "see https://x.example/app/user: SYNTH_I4 (ok)", "see https://host-2.invalid/path=user-2 (ok)", []string{"SYNTH_I4"}},
		{"identity in a URL's query", "", "see https://x.example/a?user=SYNTH_I5 ok", "see https://host-2.invalid/path ok", []string{"SYNTH_I5"}},
		{"name taking a key whose value is a key", "Lab ssid", "Lab ssid: hostname = SYNTH_I6)", "ssid-1=ssid-2=host-2.invalid", []string{"SYNTH_I6"}},
		{"value given to a name a key's value ran into", "Corp SYNTH_N1 WiFi", "passphrase: Corp SYNTH_N1 WiFi = SYNTH_S26 ok", "passphrase=<redacted> ok", []string{"SYNTH_S26", "SYNTH_N1"}},
		{"value given to a scheme credential a key's value ran into", "Bearer SYNTH_N2", "passphrase: Bearer SYNTH_N2: SYNTH_S27 ok", "passphrase=<redacted> ok", []string{"SYNTH_S27", "SYNTH_N2"}},
		{"text after a scheme credential's colon", "", "basic SYNTH_S28: connection refused", "basic <redacted>: connection refused", []string{"SYNTH_S28"}},
		{"name written against a URL", ":", "post :https://hooks.example/services/SYNTH_G1 failed", "post ssid-1https://host-2.invalid/path failed", []string{"SYNTH_G1", "hooks.example"}},
		{"name written against a path", "(", "open (/home/SYNTH_G2/x) failed", "open ssid-1path-1) failed", []string{"SYNTH_G2"}},
		{"name written against a Windows path", "(", `open (C:\Users\SYNTH_G3\x) failed`, "open ssid-1path-1) failed", []string{"SYNTH_G3"}},
		{"name written against a certificate name", "Lab ", "tls Lab certificate is for SYNTH_G4, not x", "tls ssid-1certificate is for host-2.invalid, not x", []string{"SYNTH_G4"}},
		{"marker written against a path", "", `malformed HTTP status code "x"/home/SYNTH_G5/a`, "malformed HTTP status code <redacted>", []string{"SYNTH_G5"}},
		{"name written against a word that begins nothing", "Caf\u00e9", "Caf\u00e9bar ok", "ssid-1bar ok", nil},
		{"credential that begins a certificate name", "", "basic certificate is for SYNTH_G7 ok", "basic <redacted> ok", []string{"SYNTH_G7"}},
		{"identity value that begins a certificate name", "", "user=certificate is for SYNTH_G8 ok", "user=<redacted> ok", []string{"SYNTH_G8"}},
		{"name that begins a certificate name", "My certificate", "My certificate is for SYNTH_G9 ok", "<redacted> ok", []string{"SYNTH_G9"}},
		{"name written against an IPv6 address", "(", "connect (2001:db8:aa::77) failed", "connect ssid-12001:db8::1) failed", []string{"aa::77"}},
		{"name written against a scoped address", "Lab ", "joined Lab fe80::1c2b:3cff:fe4d:5e6f%wlan0 ok", "joined ssid-1fe80::1 ok", []string{"1c2b", "5e6f"}},
		{"marker written against an address", "", `malformed HTTP status code "x"2001:db8:aa::77`, "malformed HTTP status code <redacted>", []string{"aa::77"}},
		{"name written against a bracketed address", "(", "connect ([2001:db8:aa::77]:443) failed", "connect ssid-1[2001:db8::1]:443) failed", []string{"aa::77"}},
		{"name written against a URL a longer one held", "//", `"https://alice:SYNTH_G19P~x@db.example/app\u00a0//https://hooks.example/services/SYNTH_G19"`, `"https://host-2.invalid/path"`, []string{"SYNTH_G19", "hooks.example"}},
		{"name written against a certificate name a longer one held", "(", "certificate is for a.example\u00a0(certificate is for SYNTH_G20 ok", "certificate is for host-2.invalid\u00a0ssid-1certificate is for host-3.invalid ok", []string{"SYNTH_G20"}},
		{"secret written over a certificate name a longer one held", "", `malformed HTTP status code "SYNTH_G21A"certificate is for a.example` + "\u00a0" + `certificate is for SYNTH_G21 ok`, "malformed HTTP status code <redacted>", []string{"SYNTH_G21"}},
		{"URL read on into a certificate name", "", "get https://h.example/x\u00a0certificate is for SYNTH_G22 ok", "get <redacted> ok", []string{"SYNTH_G22"}},
		{"certificate name read on into another", "", "certificate is for a.example\u00a0certificate is for SYNTH_G23 ok", "certificate is for host-2.invalid\u00a0certificate is for host-3.invalid ok", []string{"SYNTH_G23"}},
		{"certificate name read on into a Windows drive", "", `certificate is for a.example(C:\Users\SYNTH_G24\x ok`, "<redacted> ok", []string{"SYNTH_G24"}},
		{"host name read on into a certificate name", "", "x.certificate is for SYNTH_G25 ok", "<redacted> ok", []string{"SYNTH_G25"}},
		{"address zone read on into a certificate name", "", "fe80::1%certificate is for SYNTH_G26 ok", "<redacted> ok", []string{"SYNTH_G26"}},
		{"certificate name and a path after it", "", "certificate is for a.example (/home/SYNTH_G27/x) ok", "certificate is for host-2.invalid (path-1) ok", []string{"SYNTH_G27"}},
		{"closing quote of quoted text", "", "\"token=SYNTH_S15\", retrying", "\"<redacted>\", retrying", []string{"SYNTH_S15"}},
		// A marker a later pass would read as a name.
		{"credential inside an account value", "", "user=alice:token=SYNTH_S17 rest", "user=user-2 rest", []string{"SYNTH_S17", "alice"}},
		// Prose that only names a scheme.
		{"word naming a scheme", "", "proxy rejected Basic authentication: check the configured credentials and proxy authentication policy", "proxy rejected Basic authentication: check the configured credentials and proxy authentication policy", nil},
		{"word naming a scheme before a credential", "", "Basic proxy SYNTH_S16 rejected", "Basic <redacted> rejected", []string{"SYNTH_S16"}},
		{"ordinary word after a scheme word", "", "basic check: connection refused", "basic <redacted>: connection refused", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := Snapshot{
				Schema:    Schema,
				CreatedAt: "2026-08-25T12:00:00Z",
				Tool:      Tool{Version: "dev", OS: "linux", Arch: "amd64"},
				Checks: []Check{
					{ID: "w", Name: "WiFi", Status: StatusPass, Ran: true, DurationMs: 1, Observed: &Observed{SSID: c.ssid}},
					{ID: "x", Name: "Check", Status: StatusFail, Ran: true, DurationMs: 1, Detail: c.detail},
				},
				Diagnosis: Diagnosis{Verdict: "x", Summary: "failed", FailedStage: "x"},
			}
			got := SanitizeForSupport(s)
			data, err := Encode(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, original := range append(c.forbidden, "SYNTH") {
				if original == "SYNTH" && c.ssid == "" && !strings.Contains(c.detail, "SYNTH") {
					continue
				}
				if bytes.Contains(data, []byte(original)) {
					t.Errorf("support file holds %q:\n%s", original, data)
				}
			}
			// Quoted text goes whatever it holds, so what the patterns alone
			// find is held to the same names.
			r := allocatingRedactor(t)
			if c.ssid != "" {
				r.alias("ssid", c.ssid)
			}
			recognized := r.write(c.detail, r.recognized(c.detail))
			for _, original := range c.forbidden {
				// Only its quotes give a malformed status code away.
				if !strings.Contains(c.detail, "malformed HTTP status code") && strings.Contains(recognized, original) {
					t.Errorf("the patterns alone leave %q in %q", original, recognized)
				}
			}
			if got.Checks[1].Detail != c.want {
				t.Errorf("sanitized %q as %q, want %q", c.detail, got.Checks[1].Detail, c.want)
			}
		})
	}
}

// Network Doctor's own proxy findings name the Basic scheme in prose. Each is
// support text with nothing to hide, and has to reach a support file whole.
func TestShippingProxyFindingsSurviveSupport(t *testing.T) {
	pinLocalIdentity(t)
	for _, message := range []string{
		"proxy rejected Basic authentication: check the configured credentials and proxy authentication policy",
		"this probe only supports Basic proxy authentication; check the proxy's authentication policy and Proxy-Authenticate response for supported Basic challenges",
		"proxy refused CONNECT: 407 Proxy Authentication Required; proxy did not offer a supported Basic authentication challenge",
	} {
		r := newRedactor()
		r.finishCollection()
		if got := r.text(message); got != message {
			t.Errorf("sanitized %q as %q", message, got)
		}
	}
}

// The collection walk reads identities before any known value is known, so
// it can keep an identity's value that a known name runs on past, and the
// output walk then knows both: the name, and the value as a name of its own.
// Neither may hide the other, or the rest of the name stays.
func TestSupportTextKeepsNoPartOfACrossedName(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{
		Schema:    Schema,
		CreatedAt: "2026-08-25T12:00:00Z",
		Tool:      Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Checks: []Check{
			{ID: "w", Name: "WiFi", Status: StatusPass, Ran: true, DurationMs: 1, Observed: &Observed{SSID: "Home SYNTH_LAB", Interface: "password"}},
			{ID: "x", Name: "Check", Status: StatusFail, Ran: true, DurationMs: 1, Detail: "username:x/Home SYNTH_LAB, user=password"},
		},
		Diagnosis: Diagnosis{Verdict: "x", Summary: "failed", FailedStage: "x"},
	}
	got := SanitizeForSupport(s)
	data, err := Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("SYNTH")) {
		t.Errorf("support file holds part of a name:\n%s", data)
	}
	if want := "username=<redacted>, user=user-3"; got.Checks[1].Detail != want {
		t.Errorf("sanitized as %q, want %q", got.Checks[1].Detail, want)
	}
}

// TestCredentialValuesAreReadOnce pins that the values read from the keys of
// one text, nested as deeply as the text allows, visit each place a read can
// be in once between them. A read that walked on again from each key took
// quadratic time: 16,000 keys took tens of seconds.
func TestCredentialValuesAreReadOnce(t *testing.T) {
	for _, unit := range []string{`token=a"`, `token=""a`, `token='\'`, `token=\"`, "token=", "token=(", `token=a"b"`} {
		value := "password=a," + strings.Repeat(unit, 2000)
		text := newValueText(value)
		visited, reads := 0, 0
		for _, loc := range credentialKeyRE.FindAllStringIndex(value, -1) {
			text.valueEnd(loc[1])
			visited += len(text.path)
			reads++
		}
		if reads < 2000 || visited > len(value)+1 {
			t.Errorf("%q x 2000: %d reads visited %d places, over the text's %d", unit, reads, visited, len(value)+1)
		}
	}
}
