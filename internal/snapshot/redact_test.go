package snapshot

import (
	"bufio"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func supportFixture() Snapshot {
	const portalURL = "https://portal-user:portal-password@portal.unique.local/private/path?cookie=unique-cookie" //nolint:gosec // Deliberate credential sentinels verify redaction.
	clock := int64(1234)
	metric := 7
	return Snapshot{
		Schema:    Schema,
		CreatedAt: "2026-08-25T17:00:00Z",
		Tool:      Tool{Version: "1.2.3", OS: "linux", Arch: "amd64"},
		Target: &Target{
			Raw: "https://uniquesupporthost.local:8443/private", Host: "uniquesupporthost.local",
			Port: 8443, Protocol: "tls+http", PortExplicit: true,
		},
		Options: Options{
			ProbeTimeoutMs: 4000, PublicDNS: "9.9.9.9", Check: []string{"dns"},
			Source: &Source{Interface: "unique-wg-interface", IPv4: "10.23.45.67", IPv6: "fd12:3456::67"},
		},
		Checks: []Check{{
			ID: "dns", Name: "DNS uniquesupporthost.local", Status: StatusFail,
			Cause: "timeout", Ran: true, DurationMs: 12,
			Detail: "user=uniquesupportuser hostname=uniquemachine SSID=Unique Support SSID " +
				"path /home/uniquesupportuser/private/config Authorization: Bearer unique-bearer-token\n" +
				"proxy https://proxy-user:proxy-password@proxy.unique.internal/path?token=unique-query-token " +
				"certificate is for unique-cert-name AWS_SECRET_ACCESS_KEY=unique-env-secret " +
				"-----BEGIN PRIVATE KEY-----unique-private-key-----END PRIVATE KEY-----",
			Fix: "inspect C:\\Users\\uniquesupportuser\\unique-private-file and password=unique-password",
			Observed: &Observed{
				Addresses:  []string{"10.23.45.67", "10.23.45.68", "93.184.216.34"},
				SelectedIP: "10.23.45.67", Resolver: "10.23.45.68",
				ResolverTargets: []string{"10.23.45.68:53", "[fd12:3456::68]:5353"},
				SourceIP:        "203.0.113.99", Interface: "unique-wg-interface",
				SSID: "Unique Support SSID", Families: &Families{IPv4: "reachable", IPv6: "unreachable"},
				Portal: &Portal{RedirectURL: portalURL},
				Attempts: []Attempt{
					{IP: "10.23.45.67", Error: "Cookie: session=unique-cookie\nBearer unique-nested-token", Cause: "timeout"},
					{IP: "10.23.45.68", DurationMs: 3},
				},
				ClockOffsetMs: &clock, Timeout: true,
				Routes: []Route{{
					Destination: "93.184.216.34", Family: "ipv4", Interface: "unique-wg-interface",
					Gateway: "10.23.45.67", Source: "203.0.113.99", Prefix: "10.23.45.0/24",
					Metric: &metric, Table: "unique-corporate-table", TableKnown: true, InterfaceMTU: 1420,
					Tunnel: "tunnel", TunnelKind: "wireguard", Reason: "lowest_metric",
					Competing: []CompetingRoute{{Interface: "unique-ethernet-interface", Metric: 20}},
				}},
			},
		}},
		Diagnosis: Diagnosis{
			Verdict: "dns", Summary: "uniquesupporthost.local failed from unique-wg-interface at 10.23.45.67",
			Blamed: "dns", FailedStage: "dns",
			Findings: []Finding{{
				ID: "dns_failure", Verdict: "dns",
				Summary: "uniquesupporthost.local failed; token=unique-finding-token",
				Focus:   "dns", Evidence: []string{"dns"},
				CausalEvidence: []CausalEvidence{{
					Kind: EvidenceSupport, Check: "dns", Observation: ObservationDNSAnswers, Value: "10.23.45.67",
				}},
			}},
		},
	}
}

func TestSupportSerializationContainsNoSensitiveOriginals(t *testing.T) {
	original := supportFixture()
	before := supportFixture()
	sanitized := SanitizeForSupport(original)
	if !reflect.DeepEqual(original, before) {
		t.Fatal("SanitizeForSupport modified the full-fidelity snapshot")
	}
	data, err := Encode(sanitized)
	if err != nil {
		t.Fatalf("Encode sanitized snapshot: %v", err)
	}
	for _, secret := range []string{
		"uniquesupportuser", "uniquesupporthost.local", "uniquemachine", "Unique Support SSID",
		"unique-wg-interface", "unique-ethernet-interface", "unique-corporate-table",
		"/home/uniquesupportuser/private/config", `C:\Users\uniquesupportuser\unique-private-file`,
		"proxy-user", "proxy-password", "portal-user", "portal-password",
		"unique-bearer-token", "unique-query-token", "unique-cookie", "unique-nested-token",
		"unique-password", "unique-finding-token", "10.23.45.67", "10.23.45.68",
		"10.23.45.0/24", "fd12:3456::67", "fd12:3456::68", "203.0.113.99", "93.184.216.34",
		"unique-cert-name", "unique-private-key",
		"unique-env-secret",
	} {
		if strings.Contains(string(data), secret) {
			t.Errorf("serialized support snapshot leaked %q:\n%s", secret, data)
		}
	}
	for _, retained := range []string{"9.9.9.9", `"sanitized": true`, `"policy": "support-v1"`} {
		if !strings.Contains(string(data), retained) {
			t.Errorf("serialized support snapshot lost %q:\n%s", retained, data)
		}
	}
}

// TestSupportRedactsWholeCredentialValues covers credential spellings whose
// value, or part of it, used to survive support-v1. The first two are the text
// a loopback SMTP banner and a non-HTTP answer to the HTTP probe put into a
// support file through a whole headless run. Every secret is a synthetic
// sentinel, and want, when set, is the sentence that has to survive around it.
func TestSupportRedactsWholeCredentialValues(t *testing.T) {
	t.Parallel()
	pinLocalIdentity(t)
	cases := []struct{ text, want string }{
		{text: "banner: 220 synth.example ESMTP token=SYNTH_CANARY_A,SYNTH_CANARY_B x-auth-token: Bearer SYNTH_CANARY_A"},
		{text: `malformed HTTP response "{\"session_token\":\"SYNTH_CANARY_A\"}"`},
		{text: "token=SYNTH_CANARY_A;SYNTH_CANARY_B, retrying", want: "token=<redacted>, retrying"},
		{text: `password="SYNTH_CANARY_A SYNTH_CANARY_B" rejected`, want: "password=<redacted> rejected"},
		{text: "DB_PASSWORD='SYNTH_CANARY_A SYNTH_CANARY_B'"},
		{text: "token=[SYNTH_CANARY_A, SYNTH_CANARY_B] expired", want: "token=<redacted> expired"},
		{text: `{"password": "SYNTH_CANARY_A SYNTH_CANARY_B"}`},
		{text: "token := SYNTH_CANARY_A"},
		{text: "password:: SYNTH_CANARY_A"},
		{text: `{"Authorization":"Token SYNTH_CANARY_A"}`},
		{text: `"Cookie": "sid=SYNTH_CANARY_A; other=SYNTH_CANARY_B"`},
		{text: "ftp://synthuser:SYNTH_CANARY_A@files.example/"},      //nolint:gosec // Synthetic credential for redaction testing.
		{text: "postgres://synthuser:SYNTH_CANARY_A@db.example/app"}, //nolint:gosec // Synthetic credential for redaction testing.
		{text: "redis://:SYNTH_CANARY_A@cache.example:6379"},
		{text: "-----BEGIN PRIVATE KEY-----SYNTH_CANARY_A"},
		// A doubled quote, then a space, still inside the value: the banner
		// of a loopback SMTP server put each of the first three into a file.
		{text: `token="SYNTH_CANARY_A"" SYNTH_CANARY_B" afterwards`, want: "token=<redacted>"},
		{text: `token='SYNTH_CANARY_A'' SYNTH_CANARY_B' afterwards`, want: "token=<redacted> afterwards"},
		{text: `secret='SYNTH_CANARY_A\'' SYNTH_CANARY_B' afterwards`, want: "secret=<redacted> afterwards"},
		{text: `password="SYNTH_CANARY_A\"" SYNTH_CANARY_B" afterwards`, want: "password=<redacted>"},
		{text: `resolver answered Content-Type "text/plain; token=\"SYNTH_CANARY_A\"\" SYNTH_CANARY_B\" afterwards"`},
		{text: `resolver answered Content-Type "text/plain; password='SYNTH_CANARY_A\\' SYNTH_CANARY_B' afterwards"`},
		{text: `resolver answered Content-Type "text/plain; password=\"SYNTH_CANARY_A\\\"\" SYNTH_CANARY_B\" afterwards"`},
		// A scheme word after a scheme word, and a key inside a value already read.
		{text: "auth basic\nBearer SYNTH_CANARY_A rejected", want: "auth basic <redacted> rejected"},
		{text: "auth Bearer basic SYNTH_CANARY_A afterwards", want: "auth Bearer <redacted> afterwards"},
		{text: "auth basic bearer", want: "auth basic <redacted>"},
		{text: "password='SYNTH_CANARY_A token=SYNTH_CANARY_B c' afterwards", want: "password=<redacted> afterwards"},
		{text: "password=SYNTH_CANARY_A,token='SYNTH_CANARY_B'c afterwards", want: "password=<redacted> afterwards"},
	}
	for _, test := range cases {
		s := supportFixture()
		s.Checks[0].Detail, s.Checks[0].Fix, s.Checks[0].Observed.Attempts[0].Error = test.text, test.text, test.text
		before := supportFixture()
		before.CreatedAt, before.OK = "2026-08-25T16:59:55Z", true
		before.Checks[0].Status, before.Diagnosis.FailedStage = StatusPass, ""
		before.Checks[0].Detail = test.text
		s.Incident = &Incident{StartedAt: s.CreatedAt, Passes: 1, Before: &before}
		sanitized := SanitizeForSupport(s)
		data, err := Encode(sanitized)
		if err != nil {
			t.Fatalf("Encode %q: %v", test.text, err)
		}
		profile := profileFixture()
		profile.Components[0].Snapshot.Checks[0].Detail = test.text
		profileData, err := EncodeProfile(SanitizeProfileForSupport(profile))
		if err != nil {
			t.Fatalf("EncodeProfile %q: %v", test.text, err)
		}
		for name, artifact := range map[string][]byte{"snapshot": data, "profile": profileData} {
			if strings.Contains(string(artifact), "SYNTH_CANARY") {
				t.Errorf("support %s kept credential material from %q:\n%s", name, test.text, artifact)
			}
		}
		if test.want != "" && sanitized.Checks[0].Detail != test.want {
			t.Errorf("sanitized %q as %q, want %q", test.text, sanitized.Checks[0].Detail, test.want)
		}
	}

	// Every spelling of a key, separator and value above, in combination,
	// with a sentence after it that has to come through.
	for _, key := range []string{"token", `"token"`, `\"session_token\"`, "X-Auth-Token", "DB_PASSWORD", "'api-key'"} {
		for _, separator := range []string{"=", ":", " = ", ": ", ":=", " => ", "==", "::"} {
			for _, value := range []string{
				"SYNTH_CANARY_A,SYNTH_CANARY_B", "SYNTH_CANARY_A;SYNTH_CANARY_B",
				`"SYNTH_CANARY_A SYNTH_CANARY_B"`, `'SYNTH_CANARY_A,SYNTH_CANARY_B'`, `\"SYNTH_CANARY_A SYNTH_CANARY_B\"`,
				"{SYNTH_CANARY_A, {SYNTH_CANARY_B}}", "[SYNTH_CANARY_A, SYNTH_CANARY_B]",
				"Bearer SYNTH_CANARY_A", "Basic SYNTH_CANARY_A",
				// A quote escaped or doubled inside the value, or a word that
				// goes on past its closing bracket, does not end it there.
				`"SYNTH_CANARY_A\" SYNTH_CANARY_B"`, `\"SYNTH_CANARY_A\\\" SYNTH_CANARY_B\"`,
				`'SYNTH_CANARY_A''SYNTH_CANARY_B'`, "(SYNTH_CANARY_A)SYNTH_CANARY_B",
				// The same, with a space after the doubled or escaped quote.
				`"SYNTH_CANARY_A"" SYNTH_CANARY_B"`, `'SYNTH_CANARY_A'' SYNTH_CANARY_B'`,
				`\"SYNTH_CANARY_A\"\" SYNTH_CANARY_B\"`, `'SYNTH_CANARY_A\'' SYNTH_CANARY_B'`,
				`"SYNTH_CANARY_A\"" SYNTH_CANARY_B"`, `'SYNTH_CANARY_A\\' SYNTH_CANARY_B'`,
			} {
				text := key + separator + value + ", retrying"
				s := supportFixture()
				s.Checks[0].Detail = text
				got := SanitizeForSupport(s).Checks[0].Detail
				// A quote with no partner may open text to the end, so the
				// sentence is only sure to survive the patterns.
				if recognized := recognizedText(text); strings.Contains(got+recognized, "SYNTH_CANARY") || !strings.HasSuffix(recognized, ", retrying") {
					t.Errorf("sanitized %q as %q, by its patterns alone as %q", text, got, recognized)
				}
			}
		}
	}
}

// recognizedText is text with what the patterns find in it replaced, and
// quoted text that they know nothing about left in place.
func recognizedText(text string) string {
	r := &redactor{collecting: true, originalAliases: map[string]map[string]bool{}, originalIPs: map[string]bool{}, hidden: map[string]string{}, shapes: map[string][]span{}}
	return r.write(text, r.recognized(text))
}

// FuzzCredentialValue builds a credential in a format support-v1 documents: a
// credential-named key, a separator, and a value that is bare, bracketed, or
// quoted with " or ' under either convention for a quote inside it, a
// backslash or a doubled quote, optionally inside a Go-quoted string. No part
// of the secret may survive, whatever is in it: not its beginning, its middle
// or its end, neither by the patterns alone nor in a support snapshot. What is
// kept after a value is FuzzCredentialBoundary's to check, because a payload of
// any bytes can spell a second key or an open quote, which takes the rest.
func FuzzCredentialValue(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint8(1), `SYNTH_A" `, "")
	f.Add(uint8(0), uint8(1), uint8(3), `SYNTH_A' `, "")
	f.Add(uint8(4), uint8(3), uint8(3), `SYNTH_A\' `, " b")
	f.Add(uint8(4), uint8(3), uint8(0), `a\" `, ` b"\`)
	f.Add(uint8(1), uint8(4), uint8(2), "it's ", `\ x`)
	f.Add(uint8(2), uint8(2), uint8(9), `SYNTH_A" `, "")
	f.Add(uint8(5), uint8(5), uint8(10), `SYNTH_A' `, "")
	f.Add(uint8(2), uint8(6), uint8(8), `a\" `, `\\"`)
	f.Add(uint8(3), uint8(7), uint8(11), `a\' `, "")
	f.Add(uint8(3), uint8(7), uint8(4), "a, {", "} b")
	f.Add(uint8(0), uint8(2), uint8(5), "[a] ", " [b]")
	f.Add(uint8(1), uint8(0), uint8(14), `("x") `, ")")
	f.Add(uint8(0), uint8(0), uint8(7), "", ",SYNTH_B;c")
	// Each of these spells a second key, or an escape sequence nothing ends, that
	// takes the sentence after the value.
	f.Add(uint8(143), uint8(87), uint8(78), "pw\u0600:x\"a", " ")
	f.Add(uint8(0), uint8(0), uint8(6), "", "\x1b[")
	f.Add(uint8(0), uint8(0), uint8(2), "", ` password:`)
	f.Add(uint8(0), uint8(0), uint8(6), "", ` password:"abcd`)
	f.Add(uint8(3), uint8('c'), uint8(5), "\x1b", "\xea\x80\x00\xea\xea\"\"\"")
	// The key and the start of the value read as an account, the rest as a path.
	f.Add(uint8(0), uint8(1), uint8('n'), "@:/", "t7yt7@")
	f.Fuzz(func(t *testing.T, key, separator, form uint8, before, after string) {
		keys := []string{"token", `"token"`, `"session_token"`, "X-Auth-Token", "DB_PASSWORD", "'api-key'"}
		separators := []string{"=", ":", " = ", ": ", ":=", " => ", "==", "::"}
		build := func(before, after string) string {
			secret, value := before+"SYNTH_CANARY"+after, ""
			switch form % 8 {
			case 0, 1, 2, 3:
				quote := `"'`[form%8/2 : form%8/2+1]
				if form%2 == 0 {
					value = strings.NewReplacer(`\`, `\\`, quote, `\`+quote).Replace(secret)
				} else {
					value = strings.ReplaceAll(secret, quote, quote+quote)
				}
				value = quote + value + quote
			case 4, 5, 6:
				open, closer := "{[("[form%8-4:form%8-3], "}])"[form%8-4:form%8-3]
				strip := strings.NewReplacer(open, "", closer, "")
				value = open + strip.Replace(before) + open + "SYNTH_CANARY" + closer + strip.Replace(after) + closer
			default:
				value = "SYNTH_CANARY" + strings.Join(strings.Fields(after), "")
			}
			text := keys[int(key)%len(keys)] + separators[int(separator)%len(separators)] + value + ", retrying"
			if form/8%2 == 1 {
				text = strconv.Quote(text)
			}
			return text
		}
		// The second has the secret marked at both ends as well.
		for _, text := range []string{build(before, after), build("SYNTH_CANARY"+before, after+"SYNTH_CANARY")} {
			// Whatever is around it, the text is read to its end.
			newRedactor().text(before + text + after)
			s := Snapshot{Checks: []Check{{Detail: text}}}
			got, support := recognizedText(text), SanitizeForSupport(s).Checks[0].Detail
			if strings.Contains(got+"\n"+support, "SYNTH_CANARY") {
				t.Fatalf("redacted %q as %q, in a snapshot as %q", text, got, support)
			}
		}
	})
}

// FuzzCredentialBoundary puts values together from pieces that spell no key, no
// escape sequence and no open quote, so where each one ends is known from how
// it was made. It has to be hidden to exactly there, and the words after it kept.
func FuzzCredentialBoundary(f *testing.F) {
	for form := range uint8(16) {
		f.Add(form, form, form, form, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
		f.Add(form+1, form+3, form, form+1, []byte{})
		f.Add(form+2, form+5, form, form+2, []byte{form, 7, 7, form + 3})
	}
	f.Fuzz(func(t *testing.T, key, separator, form, after uint8, pieces []byte) {
		keys := []string{"token", `"token"`, `"session_token"`, "X-Auth-Token", "DB_PASSWORD", "'api-key'"}
		separators := []string{"=", ":", " = ", ": ", ":=", " => ", "==", "::"}
		suffixes := []string{", retrying", " then retry in 5 s", "; giving up", ", exit status 1: refused"}
		words := []string{"maple", "7", "plum9", ".", "-", "/x", "_"}
		quote := ""
		switch form % 8 {
		case 0, 1, 2, 3:
			quote = `"'`[form%8/2 : form%8/2+1]
			inner := `\` + quote
			if form%2 == 1 {
				inner = quote + quote
			}
			words = append(words, " ", ", ", "; ", ": ", inner+"fig"+inner, "a"+inner+"b", `\\`, "[x] {y}")
			if form%2 == 1 {
				words[len(words)-2] = "+"
			}
		case 4, 5, 6:
			open, closer := "{[("[form%8-4:form%8-3], "}])"[form%8-4:form%8-3]
			words = append(words, " ", ", ", "; ", open+"fig"+closer, open+open+"a, b"+closer+" c"+closer, `"d e"`, "'f, g'")
		default:
			words = append(words, ",", ";", "=", "+", "%2F")
		}
		if form%8 < 4 || form%8 == 7 {
			// They color a text and end nothing. In brackets, the one in them is
			// read as one more: TestSupportCredentialBoundaryPairs.
			words = append(words, "\x1b[31m", "\x1b[0m")
		}
		var value strings.Builder
		value.WriteString("SYNTH_CANARY")
		for _, piece := range pieces[:min(len(pieces), 40)] {
			value.WriteString(words[int(piece)%len(words)] + "SYNTH_CANARY")
		}
		written := quote + value.String() + quote
		if form%8 >= 4 && form%8 < 7 {
			written = "{[("[form%8-4:form%8-3] + written + "}])"[form%8-4:form%8-3]
		}
		suffix := suffixes[int(after)%len(suffixes)]
		text := keys[int(key)%len(keys)] + separators[int(separator)%len(separators)] + written + suffix
		if form/8%2 == 1 {
			text, suffix = strconv.Quote(text), suffix+`"`
		}
		got := recognizedText(text)
		if strings.Contains(got, "SYNTH") || !strings.HasSuffix(got, "<redacted>"+suffix) || strings.Count(got, "<redacted>") != 1 {
			t.Fatalf("redacted %q as %q", text, got)
		}
	})
}

// TestSupportCredentialBoundaryPairs has, for each thing that takes the words
// after a value, the nearest text that does not. What is lost is the price of
// hiding a value in every way it can be read. docs/reference.md says so.
func TestSupportCredentialBoundaryPairs(t *testing.T) {
	pinLocalIdentity(t)
	for _, test := range []struct{ text, want string }{
		{"token=((SYNTH_CANARY)\x1b[31m), retrying", "token=<redacted>, retrying"},
		{"token=((SYNTH_CANARY)\x1b[), retrying", "token=<redacted>"},
		{"token=[SYNTH_CANARY\x1b[31m]; giving up", "token=<redacted>"},
		{"token=[SYNTH_CANARY]; giving up", "token=<redacted>; giving up"},
		{"token='SYNTH_CANARY passing:', retrying", "token=<redacted>, retrying"},
		{"token='SYNTH_CANARY password:', retrying", "token=<redacted>"},
		{`token=((SYNTH_CANARY) passing:"abcd), retrying`, "token=<redacted>, retrying"},
		{`token=((SYNTH_CANARY) password:"abcd), retrying`, "token=<redacted>"},
		{`token=((SYNTH_CANARY) password:"abcd"), retrying`, "token=<redacted>, retrying"},
		{`token='SYNTH_CANARY password:"abcd"', retrying`, "token=<redacted>, retrying"},
		{strconv.Quote("'api-key'::((rw\u0600:x\"aSYNTH_CANARY) ), retrying"), `"'api-key=<redacted>, retrying"`},
		{strconv.Quote("'api-key'::((pw\u0600:x\"aSYNTH_CANARY) ), retrying"), `"'api-key=<redacted>`},
		{`token="SYNTH_CANARY b" was refused by orchard`, "token=<redacted> was refused by orchard"},
		{"token=[SYNTH_CANARY, b] was refused by orchard", "token=<redacted> was refused by orchard"},
		{"token=SYNTH_CANARY was refused by orchard", "token=<redacted> was refused by orchard"},
		{`token="SYNTH_CANARY b". Ask orchard`, "token=<redacted> Ask orchard"}, // A value goes on to the next space.
		{`"token=\"SYNTH_CANARY\" then retry"`, `"token=<redacted> then retry"`},
		{`"token=SYNTH_CANARY\" SYNTH_CANARY\""`, `"token=<redacted>`},
		{`the "token" was refused by orchard`, `the "token" was refused by orchard`},
		{`passphrase="花の川", 再試行`, "passphrase=<redacted>, 再試行"},
	} {
		if got := recognizedText(test.text); got != test.want {
			t.Errorf("redacted %q as %q, want %q", test.text, got, test.want)
		}
		s := supportFixture()
		s.Checks[0].Detail = test.text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "SYNTH_CANARY") {
			t.Errorf("sanitized %q as %q", test.text, got)
		}
	}
	// In a whole snapshot, a quote that has no partner drops the rest, and
	// quoted text is dropped where a server wrote it.
	//nolint:gosec // G101: made-up texts, no credentials.
	for text, want := range map[string]string{
		`token="SYNTH_CANARY b" refused by orchard`:                       "token=<redacted> refused by orchard",
		"passphrase\uff1d\"SYNTH_CANARY\", 再試行":                           "passphrase=<redacted>",
		`token=SYNTH_CANARY refused, "maple" said`:                        `token=<redacted> refused, "<redacted>" said`,
		`token=SYNTH_CANARY refused, "maple said`:                         `token=<redacted> refused, <redacted>`,
		`malformed HTTP status code "SYNTH_CANARY" after token=x refused`: `malformed HTTP status code "<redacted>" after token=<redacted> refused`,
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("sanitized %q as %q, want %q", text, got, want)
		}
	}
}

// TestSupportRedactsMalformedHTTPStatusCode covers the one net/http error that
// quotes a server's words without the words before them: a first line with no
// three-digit status code is reported by its second word alone, so a
// credential a space split there has lost its key. Each detail is built from
// net/http itself, the way the HTTP and proxy probes build theirs.
func TestSupportRedactsMalformedHTTPStatusCode(t *testing.T) {
	pinLocalIdentity(t)
	readErr := func(line string) string {
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(line)), nil)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("net/http read %q as a response", line)
		}
		return err.Error()
	}
	for _, line := range []string{
		"token=SYNTH_CANARY_A SYNTH_CANARY_B\r\n\r\n",
		`token="SYNTH_CANARY_A"" SYNTH_CANARY_B" afterwards` + "\r\n\r\n",
		`password='SYNTH_CANARY_A\' SYNTH_CANARY_B\"' afterwards` + "\r\n\r\n",
	} {
		for _, context := range []string{
			`HTTP response from 127.0.0.1 could not be read: Head "http://127.0.0.1:8080": net/http: HTTP/1.x transport connection broken: `,
			"no CONNECT response from proxy 127.0.0.1:3128: ",
		} {
			text := context + readErr(line)
			if !strings.Contains(text, `malformed HTTP status code "SYNTH_CANARY_B`) {
				t.Fatalf("net/http no longer reports %q by its status-code word: %q", line, text)
			}
			s := supportFixture()
			s.Checks[0].Detail = text
			before := supportFixture()
			before.CreatedAt, before.OK = "2026-08-25T16:59:55Z", true
			before.Checks[0].Status, before.Diagnosis.FailedStage = StatusPass, ""
			before.Checks[0].Detail = text
			s.Incident = &Incident{StartedAt: s.CreatedAt, Passes: 1, Before: &before}
			sanitized := SanitizeForSupport(s)
			data, err := Encode(sanitized)
			if err != nil {
				t.Fatalf("Encode %q: %v", text, err)
			}
			profile := profileFixture()
			profile.Components[0].Snapshot.Checks[0].Detail = text
			profileData, err := EncodeProfile(SanitizeProfileForSupport(profile))
			if err != nil {
				t.Fatalf("EncodeProfile %q: %v", text, err)
			}
			for name, artifact := range map[string][]byte{"snapshot": data, "profile": profileData} {
				if strings.Contains(string(artifact), "SYNTH_CANARY") {
					t.Errorf("support %s kept credential material from %q:\n%s", name, text, artifact)
				}
			}
			// What failed, and where, still reads; only the server's word goes.
			for _, detail := range []string{sanitized.Checks[0].Detail, sanitized.Incident.Before.Checks[0].Detail} {
				if !strings.HasPrefix(detail, context[:20]) || !strings.HasSuffix(detail, `malformed HTTP status code "<redacted>"`) {
					t.Errorf("sanitized %q as %q", text, detail)
				}
			}
			if sanitized.Checks[0].Cause != s.Checks[0].Cause || sanitized.Checks[0].Status != s.Checks[0].Status {
				t.Errorf("sanitizing %q changed the row's classification", text)
			}
		}
	}

	// The other net/http errors quote a whole line, or its first word. What a
	// peer wrote goes, except an SSH greeting, which says what answered.
	for line, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.6\r\n": `malformed HTTP response "SSH-2.0-OpenSSH_9.6"`,
		"XTTP/1.1 200 OK\r\n":     `malformed HTTP version "<redacted>"`,
	} {
		s := supportFixture()
		s.Checks[0].Detail = readErr(line)
		if got := SanitizeForSupport(s).Checks[0].Detail; got != want {
			t.Errorf("sanitized %q as %q, want %q", s.Checks[0].Detail, got, want)
		}
	}
}

func TestSupportPseudonymsPreserveRelationshipsAndRoundTrip(t *testing.T) {
	original := supportFixture()
	first := SanitizeForSupport(original)
	second := SanitizeForSupport(original)
	firstData, err := Encode(first)
	if err != nil {
		t.Fatal(err)
	}
	secondData, err := Encode(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstData) != string(secondData) {
		t.Fatal("the same support snapshot did not sanitize deterministically")
	}

	observed := first.Checks[0].Observed
	if observed.Addresses[0] != observed.SelectedIP || observed.SelectedIP != observed.Routes[0].Gateway ||
		observed.SelectedIP != first.Options.Source.IPv4 || observed.SelectedIP != first.Diagnosis.Findings[0].CausalEvidence[0].Value {
		t.Errorf("repeated private IP did not keep one pseudonym: %+v", first)
	}
	if observed.Addresses[0] == observed.Addresses[1] {
		t.Errorf("distinct private IPs collapsed to %q", observed.Addresses[0])
	}
	if observed.ResolverTargets[0] != net.JoinHostPort(observed.Addresses[1], "53") ||
		strings.Contains(strings.Join(observed.ResolverTargets, ","), "10.23.45.68") ||
		!strings.HasSuffix(observed.ResolverTargets[1], "]:5353") {
		t.Errorf("resolver targets lost redaction or ports: %v", observed.ResolverTargets)
	}
	rawTarget, err := url.Parse(first.Target.Raw)
	if err != nil || first.Target.Host == "" || first.Target.Host != rawTarget.Hostname() {
		t.Errorf("target relationship was not preserved: %+v", first.Target)
	}
	if !strings.Contains(first.Checks[0].Name, first.Target.Host) || !strings.Contains(first.Diagnosis.Summary, first.Target.Host) {
		t.Errorf("target pseudonym was not reused in derived text: check=%q summary=%q", first.Checks[0].Name, first.Diagnosis.Summary)
	}
	portalURL, err := url.Parse(observed.Portal.RedirectURL)
	if err != nil || portalURL.Hostname() == first.Target.Host {
		t.Errorf("distinct portal and target hostnames collapsed: target=%q portal=%q", first.Target.Host, observed.Portal.RedirectURL)
	}
	publicAlias, err := netip.ParseAddr(observed.Addresses[2])
	if err != nil || publicAlias.IsPrivate() || publicAlias == netip.MustParseAddr("93.184.216.34") {
		t.Errorf("public destination class was not preserved by its pseudonym: %q", observed.Addresses[2])
	}
	mappedPrefix, err := netip.ParsePrefix(observed.Routes[0].Prefix)
	if err != nil || !mappedPrefix.Contains(netip.MustParseAddr(observed.Routes[0].Gateway)) {
		t.Errorf("gateway %q lost its route-prefix relationship to %q", observed.Routes[0].Gateway, observed.Routes[0].Prefix)
	}
	sharedResolver := original
	sharedResolver.Options.PublicDNS = "100.64.0.53"
	if got := SanitizeForSupport(sharedResolver).Options.PublicDNS; got == sharedResolver.Options.PublicDNS {
		t.Errorf("shared-address-space resolver was retained as if it were public: %q", got)
	}

	decoded, err := Decode(firstData)
	if err != nil {
		t.Fatalf("Decode support snapshot: %v", err)
	}
	if decoded.Redaction == nil || !decoded.Redaction.Sanitized || decoded.Redaction.Policy != SupportRedactionPolicy {
		t.Fatalf("redaction metadata did not round trip: %+v", decoded.Redaction)
	}
}

// Policy-routing evidence has to survive sanitization as evidence: the table
// name is a local label and is replaced, the fact that the platform named one
// is not and is kept, and the next hop the evidence names keeps the same
// pseudonym as the route it is talking about. An artifact whose evidence no
// longer matches its own rows is one the reader cannot check and the encoder
// will not write.
func TestSupportKeepsPolicyRoutingEvidenceCheckable(t *testing.T) {
	original := supportFixture()
	route := &original.Checks[0].Observed.Routes[0]
	route.Gateway = "10.23.45.1"
	// The row the evidence is talking about: general traffic leaves by another
	// next hop on the same interface.
	original.Checks = append(original.Checks, Check{
		ID: "iface", Status: StatusPass, Ran: true, DurationMs: 2,
		Observed: &Observed{Routes: []Route{{
			Destination: "1.1.1.1", Family: "ipv4", Interface: "unique-ethernet-interface",
			Gateway: "10.23.45.9", Tunnel: "direct",
		}}},
	})
	original.Diagnosis.Findings[0].CausalEvidence = []CausalEvidence{
		{Kind: EvidenceSupport, Check: "dns", Observation: ObservationRouteNextHopDiffers, Value: "10.23.45.9"},
		{Kind: EvidenceSupport, Check: "dns", Observation: ObservationRouteTableDiffers},
	}
	safe := SanitizeForSupport(original)
	safeRoute := safe.Checks[0].Observed.Routes[0]
	if !safeRoute.TableKnown {
		t.Error("sanitization dropped the fact that the platform named a routing table")
	}
	if safeRoute.Table == "" || safeRoute.Table == route.Table {
		t.Errorf("routing table %q sanitized to %q, want a pseudonym", route.Table, safeRoute.Table)
	}
	named := safe.Diagnosis.Findings[0].CausalEvidence[0].Value
	if safeRoute.Gateway == route.Gateway || safeRoute.Gateway == named {
		t.Errorf("next hops lost their distinct pseudonyms: route=%q evidence=%q", safeRoute.Gateway, named)
	}
	if reference := safe.Checks[1].Observed.Routes[0].Gateway; named != reference {
		t.Errorf("the next hop named by the evidence sanitized to %q, want the other row's %q", named, reference)
	}
	// Encode validates every observation against the row that carries it, so a
	// redaction that broke either claim fails here.
	if _, err := Encode(safe); err != nil {
		t.Fatalf("sanitized policy-routing evidence no longer holds: %v", err)
	}
}

// Resanitizing a support artifact is not part of the support-v1 contract. This
// fixture demonstrates why callers must not use fixed-point equality to prove
// that an artifact was produced by SanitizeForSupport.
func TestSupportResanitizationChangesComprehensiveFixture(t *testing.T) {
	once := SanitizeForSupport(supportFixture())
	if once.Redaction == nil || !once.Redaction.Sanitized || once.Redaction.Policy != SupportRedactionPolicy {
		t.Fatalf("first pass has invalid redaction metadata: %+v", once.Redaction)
	}
	twice := SanitizeForSupport(once)
	onceData, err := Encode(once)
	if err != nil {
		t.Fatal(err)
	}
	twiceData, err := Encode(twice)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(once, twice) || string(onceData) == string(twiceData) {
		t.Fatal("fixture no longer demonstrates non-idempotent support redaction; reevaluate artifact validation")
	}
	t.Logf("private address changed from %s to %s; route prefix changed from %s to %s",
		once.Checks[0].Observed.SelectedIP, twice.Checks[0].Observed.SelectedIP,
		once.Checks[0].Observed.Routes[0].Prefix, twice.Checks[0].Observed.Routes[0].Prefix)
}

func TestSupportIncidentUsesOneMappingAndMarksNestedSnapshots(t *testing.T) {
	onset := supportFixture()
	onset.CreatedAt = "2026-08-25T17:00:00Z"
	before := supportFixture()
	before.CreatedAt, before.OK = "2026-08-25T16:59:55Z", true
	before.Checks[0].Status, before.Diagnosis.FailedStage = StatusPass, ""
	recovered := supportFixture()
	recovered.CreatedAt, recovered.OK = "2026-08-25T17:00:05Z", true
	recovered.Checks[0].Status, recovered.Diagnosis.FailedStage = StatusPass, ""
	onset.Incident = &Incident{
		StartedAt: onset.CreatedAt, EndedAt: recovered.CreatedAt, Passes: 1,
		Before: &before, Recovered: &recovered,
	}

	data, err := Encode(SanitizeForSupport(onset))
	if err != nil {
		t.Fatalf("Encode sanitized incident: %v", err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode sanitized incident: %v", err)
	}
	for _, secret := range []string{"uniquesupporthost.local", "Unique Support SSID", "unique-wg-interface", "10.23.45.67"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("serialized support incident leaked %q", secret)
		}
	}
	for name, state := range map[string]*Snapshot{
		"onset": &got, "before": got.Incident.Before, "recovered": got.Incident.Recovered,
	} {
		if state.Redaction == nil || !state.Redaction.Sanitized {
			t.Errorf("%s snapshot has no redaction metadata", name)
		}
		if state.Target.Host != got.Target.Host {
			t.Errorf("%s target = %q, want shared pseudonym %q", name, state.Target.Host, got.Target.Host)
		}
	}
}

func TestOlderSnapshotRemainsFullFidelity(t *testing.T) {
	original := supportFixture()
	data, err := Encode(original)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Redaction != nil || decoded.Target.Host != original.Target.Host || !strings.Contains(string(data), original.Target.Host) {
		t.Errorf("ordinary snapshot was unexpectedly sanitized: %+v", decoded)
	}

	old, err := Decode([]byte(`{"schema":"` + Schema + `","created_at":"2026-08-25T12:00:00Z","tool":{"version":"dev","os":"linux","arch":"amd64"},"target":null,"options":{"probe_timeout_ms":0,"public_dns":""},"checks":[],"diagnosis":{"verdict":"ok","summary":"healthy"},"ok":true}`))
	if err != nil || old.Redaction != nil {
		t.Fatalf("older v1 compatibility changed: redaction=%+v err=%v", old.Redaction, err)
	}
}

// A /32 host route is ordinary on a VPN, and a mapped /32 holds exactly one
// address. When that one address collides with something the snapshot already
// contains, the pseudonym search cannot count its way out, so it has to give up
// and take a family-wide alias instead of spinning. This ran forever before the
// search was bounded.
func TestSupportSanitizerTerminatesOnNarrowRoutePrefix(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks: []Check{{ID: "route", Name: "route", Status: StatusPass, Observed: &Observed{
			// 10.0.1.0 is the address the mapped /32 below wants to hand out,
			// and it is already an original somewhere else in this snapshot.
			Addresses: []string{"10.0.1.0"},
			Routes:    []Route{{Destination: "10.9.9.9", Prefix: "10.9.9.9/32"}},
		}}},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"},
	}
	done := make(chan Snapshot, 1)
	go func() { done <- SanitizeForSupport(s) }()
	select {
	case got := <-done:
		observed := got.Checks[0].Observed
		if observed.Routes[0].Destination == "10.9.9.9" || observed.Addresses[0] == "10.0.1.0" {
			t.Errorf("narrow-prefix fallback stopped sanitizing: %+v", observed)
		}
		if observed.Routes[0].Destination == observed.Addresses[0] {
			t.Errorf("two different addresses collapsed onto %q", observed.Addresses[0])
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SanitizeForSupport did not terminate on a /32 route prefix")
	}
}

// The machine's own name and account name are in no structured field, and
// neither has a shape a pattern could match: "labbox" and "jrivera" are just
// words. They are seeded before the walk so the text passes replace them the
// way they replace any other known value.
func TestSupportRedactsLocalMachineIdentity(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks: []Check{{
			ID: "tls", Name: "TLS", Status: StatusFail, Ran: true, DurationMs: 1,
			Detail: "certificate is for sanitizer-test-box.example, presented to sanitizer-test-box",
			Fix:    "run as sanitizer-test-account or fix the name",
		}},
		Diagnosis: Diagnosis{Verdict: "tls", Summary: "sanitizer-test-box.example is not the expected name", FailedStage: "tls"},
	}
	data, err := Encode(SanitizeForSupport(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sanitizer-test-box", "sanitizer-test-account"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("support snapshot leaked local identity %q:\n%s", secret, data)
		}
	}
	// The fully qualified name and the short name are one machine, so they
	// share one alias rather than reading as two different hosts.
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	detail := got.Checks[0].Detail
	if before, after, ok := strings.Cut(detail, ", presented to "); !ok ||
		!strings.HasSuffix(before, after) {
		t.Errorf("the machine's long and short names did not share one alias: %q", detail)
	}
}

// A target the user typed as "host-<anything>.invalid" is still their
// hostname. It has to take the alias collection gave it, in both target
// fields, including when it is spelled exactly like the next alias to be
// handed out.
func TestSupportSanitizesAliasShapedTargetHost(t *testing.T) {
	pinLocalIdentity(t)
	for _, original := range []string{"host-atlas-prod.invalid", "host-2.invalid"} {
		t.Run(original, func(t *testing.T) {
			s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
				Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
				Target:    &Target{Raw: original + ":443", Host: original, Port: 443, Protocol: "tcp", PortExplicit: true},
				Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"}, OK: true,
			}
			got := SanitizeForSupport(s)
			if got.Target.Host == original {
				t.Errorf("Target.Host kept the original %q", original)
			}
			if host, _, err := net.SplitHostPort(got.Target.Raw); err != nil || host != got.Target.Host {
				t.Errorf("Target.Raw = %q, want the same host as Target.Host %q", got.Target.Raw, got.Target.Host)
			}
			data, err := Encode(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), original) {
				t.Errorf("support snapshot leaked %q:\n%s", original, data)
			}
		})
	}
}

// An alias the redactor generated is not an original, so meeting it again,
// as text rewriting does once a URL's host has been replaced, keeps it.
func TestSupportKeepsGeneratedHostAlias(t *testing.T) {
	pinLocalIdentity(t)
	r := newRedactor()
	r.collectSnapshot(Snapshot{Target: &Target{Raw: "corp.example:443", Host: "corp.example"}})
	r.finishCollection()
	generated := r.aliases["host"]["corp.example"]
	if generated == "" {
		t.Fatal("collection did not map the target host")
	}
	mapped := len(r.aliases["host"])
	if got := r.host(generated); got != generated {
		t.Errorf("host(%q) = %q, want the generated alias unchanged", generated, got)
	}
	if len(r.aliases["host"]) != mapped {
		t.Errorf("host(%q) allocated a new alias for a generated one", generated)
	}
}

// A generic account name identifies nobody and appears inside ordinary words,
// so seeding one would rewrite diagnostic text for no privacy gain.
func TestSupportLeavesGenericLocalIdentityAlone(t *testing.T) {
	original := localIdentity
	localIdentity = func() (string, string) { return "localhost", "root" }
	t.Cleanup(func() { localIdentity = original })
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks:    []Check{{ID: "dns", Name: "DNS", Status: StatusPass, Detail: "resolved via localhost as root"}},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"},
	}
	if got := SanitizeForSupport(s).Checks[0].Detail; got != "resolved via localhost as root" {
		t.Errorf("detail = %q, want the generic names left alone", got)
	}
}

// Text rewriting must not corrupt the diagnosis it is trying to protect. Both
// cases here came out of a real run: a check named "QUIC / UDP 443" registered
// a bare "/" as a known value, and every path separator in the artifact after
// it was rewritten.
func TestSupportKeepsUnrelatedTextIntact(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks: []Check{
			{ID: "quic", Name: "QUIC / UDP 443", Status: StatusPass,
				Detail: "QUIC v1 handshake with host.example over UDP/443 in 53ms (h3)"},
			{ID: "proxy", Name: "Proxy", Status: StatusNA,
				Detail: "no proxy in environment (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY unset)"},
			// "lo" is a real interface name and a substring of ordinary words.
			{ID: "iface", Name: "Interface", Status: StatusPass,
				Detail:   "hello from interface lo, below the loopback",
				Observed: &Observed{Interface: "lo"}},
		},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"},
	}
	got := SanitizeForSupport(s)
	if want := "no proxy in environment (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY unset)"; got.Checks[1].Detail != want {
		t.Errorf("proxy detail = %q, want %q", got.Checks[1].Detail, want)
	}
	if !strings.Contains(got.Checks[0].Detail, "UDP/443") {
		t.Errorf("QUIC detail lost its port separator: %q", got.Checks[0].Detail)
	}
	iface := got.Checks[2].Observed.Interface
	if iface == "lo" {
		t.Errorf("the interface name was not pseudonymized: %q", iface)
	}
	// The name is replaced where it stands alone and nowhere else.
	detail := got.Checks[2].Detail
	if !strings.HasPrefix(detail, "hello from interface "+iface+",") || !strings.HasSuffix(detail, "the loopback") {
		t.Errorf("interface detail = %q, want %q replaced only where it stands alone", detail, iface)
	}
}

// An address that appears in no structured field is caught by the text pass
// alone, which has to read the dot that ends a sentence as punctuation rather
// than as part of the address before it.
func TestSupportRedactsAddressesFoundOnlyInText(t *testing.T) {
	pinLocalIdentity(t)
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks: []Check{{ID: "route", Name: "Route", Status: StatusFail, Ran: true, DurationMs: 1,
			Detail: "no route to 192.168.7.31.",
			Fix:    "check the gateway at 192.168.7.31, then retry"}},
		Diagnosis: Diagnosis{Verdict: "route", Summary: "unreachable via 192.168.7.31.", FailedStage: "route"},
	}
	got := SanitizeForSupport(s)
	data, err := Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "192.168.7.31") {
		t.Errorf("an address reached the artifact through free text alone:\n%s", data)
	}
	// One address, one pseudonym, whether or not a period followed it.
	detail := strings.TrimSuffix(strings.TrimPrefix(got.Checks[0].Detail, "no route to "), ".")
	summary := strings.TrimSuffix(strings.TrimPrefix(got.Diagnosis.Summary, "unreachable via "), ".")
	if detail != summary || !strings.Contains(got.Checks[0].Fix, detail) {
		t.Errorf("one address got more than one pseudonym: detail=%q summary=%q fix=%q",
			detail, summary, got.Checks[0].Fix)
	}
}

// Whether the run named its second-opinion resolver is not an address and
// cannot be inferred from one: the automatic default and an explicit
// "--public-dns 8.8.8.8" leave the same value in public_dns. A support snapshot
// that dropped the bit would describe the wrong run, so it survives beside the
// well-known resolver the address pass already keeps.
func TestSanitizeKeepsWhetherThePublicResolverWasChosen(t *testing.T) {
	for _, auto := range []bool{true, false} {
		s := Snapshot{CreatedAt: "2026-01-02T03:04:05Z", Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"}, Schema: Schema, Options: Options{PublicDNS: "8.8.8.8", PublicDNSAuto: auto}}
		got := SanitizeForSupport(s).Options
		if got.PublicDNS != "8.8.8.8" || got.PublicDNSAuto != auto {
			t.Errorf("options = %+v, want 8.8.8.8 with auto=%v", got, auto)
		}
	}
}

// The answer comparison is the one conclusion in the artifact that cannot be
// recomputed after sanitization: it was drawn from the addresses the resolvers
// returned, and those are gone. So the sanitizer has to carry it through
// unchanged, in both directions. It carries no address, prefix, operator, or
// routability of its own, which is why copying it is allowed at all.
func TestSupportKeepsTheRecordedAnswerComparison(t *testing.T) {
	for _, comparison := range []AnswerComparison{AnswerComparisonAgree, AnswerComparisonDisagree} {
		s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
			Schema: Schema, CreatedAt: "2026-08-25T17:00:00Z",
			Checks: []Check{{
				ID: "dns_public", Name: "Public DNS", Status: StatusWarn, Ran: true, DurationMs: 1,
				Derived:  &Derived{AnswerComparison: comparison},
				Observed: &Observed{Resolver: "9.9.9.9", Addresses: []string{"198.51.100.20"}},
			}},
			Diagnosis: Diagnosis{Verdict: "degraded", Summary: "The resolvers answer differently."},
			OK:        true,
		}
		data, err := Encode(SanitizeForSupport(s))
		if err != nil {
			t.Fatalf("Encode %q: %v", comparison, err)
		}
		decoded, err := Decode(data)
		if err != nil {
			t.Fatalf("Decode %q: %v", comparison, err)
		}
		if got := decoded.Checks[0].Derived.AnswerComparison; got != comparison {
			t.Errorf("sanitized answer comparison = %q, want %q", got, comparison)
		}
		if strings.Contains(string(data), "198.51.100.20") {
			t.Errorf("keeping the comparison also kept the answer it was drawn from:\n%s", data)
		}
	}
}

// ConnectCleartext is a boolean about the proxy transport, not about anyone: it
// names no host, address, credential, or interface, so the sanitizer keeps it
// rather than dropping it with the text it was observed beside. A support
// artifact that lost it would report a proxied run as if the hop had never been
// looked at.
func TestSupportKeepsTheCleartextConnectObservation(t *testing.T) {
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T17:00:00Z",
		Checks: []Check{{
			ID: "proxy_connect", Name: "Internet (env proxy)", Status: StatusPass, Ran: true, DurationMs: 30,
			Detail:   "proxy proxy.corp:3128 tunnels to example.com:443 in 30ms",
			Observed: &Observed{ConnectCleartext: true, SourceIP: "192.0.2.44"},
		}},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "The network works."},
		OK:        true,
	}
	data, err := Encode(SanitizeForSupport(s))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Checks[0].Observed.ConnectCleartext {
		t.Errorf("sanitization dropped connect_cleartext:\n%s", data)
	}
	if strings.Contains(string(data), "proxy.corp") || strings.Contains(string(data), "192.0.2.44") {
		t.Errorf("keeping the observation also kept what it was observed beside:\n%s", data)
	}
}

// The other half of the policy: false is absent, so an artifact never asserts a
// TLS hop it did not confirm.
func TestSupportOmitsAnUnrecordedCleartextObservation(t *testing.T) {
	s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T17:00:00Z",
		Checks: []Check{{
			ID: "proxy_connect", Name: "Internet (env proxy)", Status: StatusPass, Ran: true, DurationMs: 30,
			Detail: "proxy tunnels", Observed: &Observed{ConnectCleartext: false},
		}},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "The network works."},
		OK:        true,
	}
	data, err := Encode(SanitizeForSupport(s))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "connect_cleartext") {
		t.Errorf("false connect_cleartext was encoded rather than omitted:\n%s", data)
	}
}

// A mapped IPv4 prefix has a 96-bit wrapper, unlike a native IPv6 prefix.
// Removing only the address wrapper produced the string "invalid Prefix".
func TestSupportMappedPrefixesRemainCIDR(t *testing.T) {
	for _, tc := range []struct {
		input string
		bits  int
		ipv4  bool
	}{
		{"::ffff:192.0.2.1/128", 32, true},
		{"::ffff:192.0.2.0/120", 24, true},
		{"::ffff:0.0.0.0/96", 24, true},
		{"::ffff:192.0.2.1/95", 24, true},
		{"2001:db8::1/64", 64, false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got := pseudonymPrefix(netip.MustParsePrefix(tc.input), 1)
			if !got.IsValid() || got.Bits() != tc.bits || got.Addr().Is4() != tc.ipv4 {
				t.Fatalf("pseudonym = %v, want IPv4=%t /%d", got, tc.ipv4, tc.bits)
			}
			if got.String() == tc.input {
				t.Fatal("prefix was not pseudonymized")
			}
		})
	}
}

// Validation reads a mapped prefix as IPv4 at any width, so a mapped prefix
// broader than /96 has to sanitize to IPv4 too. Before, /80 stayed IPv6 beside
// an IPv4 destination and the sanitized artifact would not encode.
func TestSupportMappedRoutePrefixKeepsRouteFamily(t *testing.T) {
	pinLocalIdentity(t)
	for _, tc := range []struct{ destination, family, prefix string }{
		{"10.9.9.9", "ipv4", "::ffff:10.9.9.9/80"},
		{"10.9.9.9", "ipv4", "::ffff:10.9.9.9/95"},
		{"10.9.9.9", "ipv4", "::ffff:10.9.9.0/96"},
		{"10.9.9.9", "ipv4", "::ffff:10.9.9.9/97"},
		{"10.9.9.9", "ipv4", "::ffff:10.9.9.0/120"},
		{"10.9.9.9", "ipv4", "10.9.9.0/24"},
		{"fd00:9::9", "ipv6", "fd00:9::/64"},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			s := Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
				Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
				Checks: []Check{{ID: "route", Name: "route", Status: StatusPass, Ran: true, Observed: &Observed{
					Routes: []Route{{Destination: tc.destination, Family: tc.family, Prefix: tc.prefix}},
				}}},
				Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"},
				OK:        true,
			}
			if err := Validate(s); err != nil {
				t.Fatalf("original artifact is invalid: %v", err)
			}
			safe := SanitizeForSupport(s)
			data, err := Encode(safe)
			if err != nil {
				t.Fatalf("sanitized artifact does not encode: %v", err)
			}
			route := safe.Checks[0].Observed.Routes[0]
			prefix, err := netip.ParsePrefix(route.Prefix)
			if err != nil {
				t.Fatalf("sanitized prefix %q: %v", route.Prefix, err)
			}
			v4 := tc.family == "ipv4"
			if destination := netip.MustParseAddr(route.Destination); destination.Is4() != v4 || prefix.Addr().Is4() != v4 {
				t.Errorf("sanitized route %q via %q is not in family %s", route.Destination, route.Prefix, tc.family)
			}
			original := netip.MustParsePrefix(tc.prefix)
			if route.Destination == tc.destination || prefix.Addr().Unmap() == original.Addr().Unmap() {
				t.Errorf("sanitized route kept an original address: %+v", route)
			}
			again, err := Encode(SanitizeForSupport(s))
			if err != nil || string(again) != string(data) {
				t.Errorf("sanitization is not deterministic:\n%s\n%s", data, again)
			}
		})
	}
}

func routePrefixSnapshot(routes ...Route) Snapshot {
	return Snapshot{Tool: Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Schema: Schema, CreatedAt: "2026-08-25T12:00:00Z",
		Checks:    []Check{{ID: "route", Name: "route", Status: StatusPass, Ran: true, Observed: &Observed{Routes: routes}}},
		Diagnosis: Diagnosis{Verdict: "ok", Summary: "healthy"},
		OK:        true,
	}
}

// A route prefix is pseudonymized as the network it names, not as the string
// it was recorded in: host bits and the IPv4-mapped spelling of an IPv4
// network at /96 or narrower do not make a second network. A mapped prefix
// broader than /96 has no IPv4 width, so each spelling stays its own identity.
func TestSupportEquivalentRoutePrefixesShareAPseudonym(t *testing.T) {
	pinLocalIdentity(t)
	for _, tc := range []struct {
		destination, family, first, second string
		same                               bool
	}{
		{"10.1.9.9", "ipv4", "10.1.0.0/16", "10.1.2.3/16", true},
		{"10.2.9.9", "ipv4", "10.2.0.0/16", "::ffff:10.2.0.0/112", true},
		{"10.2.9.9", "ipv4", "10.2.0.0/16", "::ffff:10.2.3.4/112", true},
		{"fd00:1::9", "ipv6", "fd00:1::/64", "fd00:1::1234/64", true},
		{"10.1.9.9", "ipv4", "10.1.0.0/16", "10.2.0.0/16", false},
		{"10.1.0.9", "ipv4", "10.1.0.0/16", "10.1.0.0/24", false},
		{"10.1.9.9", "ipv4", "::ffff:10.1.2.3/80", "::ffff:10.9.9.9/80", false},
	} {
		for _, order := range [][2]string{{tc.first, tc.second}, {tc.second, tc.first}} {
			t.Run(order[0]+"_"+order[1], func(t *testing.T) {
				s := routePrefixSnapshot(
					Route{Destination: tc.destination, Family: tc.family, Prefix: order[0]},
					Route{Destination: tc.destination, Family: tc.family, Prefix: order[1]},
				)
				if err := Validate(s); err != nil {
					t.Fatalf("original artifact is invalid: %v", err)
				}
				got, r := inspectSupport(t, s)
				data, err := Encode(got)
				if err != nil {
					t.Fatalf("sanitized artifact does not encode: %v", err)
				}
				routes := got.Checks[0].Observed.Routes
				if same := routes[0].Prefix == routes[1].Prefix; same != tc.same {
					t.Errorf("%q and %q sanitized to %q and %q, want same = %v",
						order[0], order[1], routes[0].Prefix, routes[1].Prefix, tc.same)
				}
				for _, route := range routes {
					if tc.same && !netip.MustParsePrefix(route.Prefix).Contains(netip.MustParseAddr(route.Destination)) {
						t.Errorf("destination %q left its prefix %q", route.Destination, route.Prefix)
					}
				}
				for i, a := range r.prefixOrder {
					for _, b := range r.prefixOrder[i+1:] {
						if a.Masked() == b.Masked() {
							t.Errorf("network %s is in prefixOrder twice: %v", a, r.prefixOrder)
						}
					}
				}
				again, err := Encode(SanitizeForSupport(s))
				if err != nil || string(again) != string(data) {
					t.Errorf("sanitization is not deterministic:\n%s\n%s", data, again)
				}
			})
		}
	}
}

// Every spelling of a default route names the default route, so each one is
// written as the default route the support format keeps. A mapped prefix
// broader than /96 names no IPv4 width, so it stays pseudonymized.
func TestSupportDefaultRouteSpellingsStayDefaultRoutes(t *testing.T) {
	pinLocalIdentity(t)
	s := routePrefixSnapshot(
		Route{Destination: "10.1.9.9", Family: "ipv4", Prefix: "0.0.0.0/0"},
		Route{Destination: "10.1.9.9", Family: "ipv4", Prefix: "1.2.3.4/0"},
		Route{Destination: "10.1.9.9", Family: "ipv4", Prefix: "::ffff:1.2.3.4/96"},
		Route{Destination: "2001:db8::9", Family: "ipv6", Prefix: "::/0"},
		Route{Destination: "2001:db8::9", Family: "ipv6", Prefix: "2001:db8::1/0"},
		Route{Destination: "10.1.9.9", Family: "ipv4", Prefix: "::ffff:1.2.3.4/0"},
	)
	if err := Validate(s); err != nil {
		t.Fatalf("original artifact is invalid: %v", err)
	}
	got := SanitizeForSupport(s)
	data, err := Encode(got)
	if err != nil {
		t.Fatalf("sanitized artifact does not encode: %v", err)
	}
	routes := got.Checks[0].Observed.Routes
	for i, want := range []string{"0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0", "::/0", "::/0"} {
		if routes[i].Prefix != want {
			t.Errorf("%q sanitized to %q, want %q", s.Checks[0].Observed.Routes[i].Prefix, routes[i].Prefix, want)
		}
	}
	if mapped := netip.MustParsePrefix(routes[5].Prefix); !mapped.Addr().Is4() || mapped.Bits() == 0 {
		t.Errorf("%q sanitized to %q, want an IPv4 pseudonym", s.Checks[0].Observed.Routes[5].Prefix, routes[5].Prefix)
	}
	if strings.Contains(string(data), "1.2.3.4") {
		t.Errorf("sanitized artifact contains an original address:\n%s", data)
	}
	again, err := Encode(SanitizeForSupport(s))
	if err != nil || string(again) != string(data) {
		t.Errorf("sanitization is not deterministic:\n%s\n%s", data, again)
	}
}

// Reserving original prefixes has to reserve the networks they name. Each
// original below is a non-canonical spelling of exactly the network the first
// prefix pseudonym would be, so a reservation keyed by spelling misses it.
func TestSupportPrefixPseudonymsAvoidEquivalentOriginalNetworks(t *testing.T) {
	pinLocalIdentity(t)
	for _, prefix := range []string{"10.1.2.3/16", "::ffff:10.1.0.0/112", "::ffff:10.1.2.3/112"} {
		t.Run(prefix, func(t *testing.T) {
			s := routePrefixSnapshot(Route{Destination: "10.1.9.9", Family: "ipv4", Prefix: prefix})
			if err := Validate(s); err != nil {
				t.Fatalf("original artifact is invalid: %v", err)
			}
			got := SanitizeForSupport(s)
			if sanitized := got.Checks[0].Observed.Routes[0].Prefix; netip.MustParsePrefix(sanitized) == netip.MustParsePrefix("10.1.0.0/16") {
				t.Errorf("%q sanitized to its own network %q", prefix, sanitized)
			}
		})
	}
}

// Every nested snapshot of a profile or an incident shares one mapping, so one
// network recorded in two spellings in two places is still one pseudonym.
func TestSupportEquivalentRoutePrefixesShareAPseudonymAcrossNestedSnapshots(t *testing.T) {
	pinLocalIdentity(t)
	withPrefix := func(s Snapshot, prefix string) Snapshot {
		s.Checks = append([]Check(nil), s.Checks...)
		observed := *s.Checks[0].Observed
		observed.Routes = []Route{{Destination: "10.23.9.9", Family: "ipv4", Prefix: prefix}}
		s.Checks[0].Observed = &observed
		return s
	}
	profile := profileFixture()
	for i, prefix := range []string{"10.23.0.0/16", "::ffff:10.23.4.5/112"} {
		c := &profile.Components[i]
		if c.Snapshot.Checks[0].Observed == nil {
			c.Snapshot.Checks[0].Observed = &Observed{}
		}
		c.Snapshot = withPrefix(c.Snapshot, prefix)
	}
	sanitized := SanitizeProfileForSupport(profile)
	if _, err := EncodeProfile(sanitized); err != nil {
		t.Fatal(err)
	}
	first := sanitized.Components[0].Snapshot.Checks[0].Observed.Routes[0].Prefix
	if second := sanitized.Components[1].Snapshot.Checks[0].Observed.Routes[0].Prefix; first != second {
		t.Errorf("profile components sanitized one network to %q and %q", first, second)
	}

	onset := withPrefix(supportFixture(), "10.23.0.0/16")
	before := withPrefix(supportFixture(), "10.23.4.5/16")
	before.CreatedAt, before.OK = "2026-08-25T16:59:55Z", true
	before.Checks[0].Status, before.Diagnosis.FailedStage = StatusPass, ""
	onset.Incident = &Incident{StartedAt: onset.CreatedAt, Passes: 1, Before: &before}
	got := SanitizeForSupport(onset)
	if _, err := Encode(got); err != nil {
		t.Fatal(err)
	}
	onsetPrefix := got.Checks[0].Observed.Routes[0].Prefix
	if beforePrefix := got.Incident.Before.Checks[0].Observed.Routes[0].Prefix; onsetPrefix != beforePrefix {
		t.Errorf("incident states sanitized one network to %q and %q", onsetPrefix, beforePrefix)
	}
}

func TestSupportPrefixAddressClass(t *testing.T) {
	public := func(a netip.Addr) bool {
		return !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
	}
	for _, tc := range []struct {
		name, first, second, prefix string
		class                       func(netip.Addr) bool
		contained                   bool
	}{
		{"private broad", "10.20.30.40", "10.20.30.41", "0.0.0.0/1", netip.Addr.IsPrivate, false},
		{"private compatible", "10.20.30.40", "10.20.30.41", "10.0.0.0/8", netip.Addr.IsPrivate, true},
		{"public broad", "93.184.216.34", "93.184.216.35", "0.0.0.0/1", public, true},
		{"loopback broad", "127.20.30.40", "127.20.30.41", "0.0.0.0/1", netip.Addr.IsLoopback, false},
		{"loopback compatible", "127.20.30.40", "127.20.30.41", "127.0.0.0/8", netip.Addr.IsLoopback, true},
		{"link-local broad", "169.254.30.40", "169.254.30.41", "128.0.0.0/1", netip.Addr.IsLinkLocalUnicast, false},
		{"link-local prefix", "169.254.30.40", "169.254.30.41", "169.254.0.0/16", netip.Addr.IsLinkLocalUnicast, false},
		{"multicast broad", "224.20.30.40", "224.20.30.41", "128.0.0.0/1", netip.Addr.IsMulticast, false},
		{"multicast compatible", "239.20.30.40", "239.20.30.41", "239.0.0.0/8", netip.Addr.IsMulticast, true},
		{"shared broad", "100.100.30.40", "100.100.30.41", "0.0.0.0/1", netip.Addr.IsPrivate, false},
		{"mapped private broad", "::ffff:10.20.30.40", "::ffff:10.20.30.41", "0.0.0.0/1", netip.Addr.IsPrivate, false},
		{"ULA broad", "fd12:3456::40", "fd12:3456::41", "8000::/1", netip.Addr.IsPrivate, false},
		{"ULA compatible", "fd12:3456::40", "fd12:3456::41", "fd00::/8", netip.Addr.IsPrivate, true},
		{"IPv6 public broad", "2001:db8:1234::40", "2001:db8:1234::41", "::/1", public, true},
		{"IPv6 link-local broad", "fe80::40", "fe80::41", "8000::/1", netip.Addr.IsLinkLocalUnicast, false},
		{"IPv6 link-local compatible", "fe80::40", "fe80::41", "fe80::/10", netip.Addr.IsLinkLocalUnicast, true},
		{"IPv6 multicast broad", "ff3e::40", "ff3e::41", "8000::/1", netip.Addr.IsMulticast, false},
		{"IPv6 multicast compatible", "ff3e::40", "ff3e::41", "ff00::/8", netip.Addr.IsMulticast, true},
		{"IPv6 link-local multicast", "ff02::40", "ff02::41", "ff00::/8", netip.Addr.IsLinkLocalUnicast, false},
		{"IPv6 site-local broad", "fec0::40", "fec0::41", "8000::/1", netip.Addr.IsPrivate, false},
		{"IPv4 host", "10.20.30.40", "10.20.30.41", "10.20.30.40/32", netip.Addr.IsPrivate, true},
		{"IPv6 host", "fd12:3456::40", "fd12:3456::41", "fd12:3456::40/128", netip.Addr.IsPrivate, true},
		{"IPv4 default", "10.20.30.40", "10.20.30.41", "0.0.0.0/0", netip.Addr.IsPrivate, true},
		{"IPv6 default", "fd12:3456::40", "fd12:3456::41", "::/0", netip.Addr.IsPrivate, true},
		{"unspecified policy", "0.0.0.0", "93.184.216.34", "0.0.0.0/1", public, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			family := "ipv6"
			if netip.MustParseAddr(tc.first).Unmap().Is4() {
				family = "ipv4"
			}
			s := routePrefixSnapshot(Route{Destination: tc.first, Gateway: tc.second, Source: tc.first, Family: family, Prefix: tc.prefix})
			// Reserve a candidate from each family-wide private namespace only
			// in text, protecting the collection pass used by fallback allocation.
			s.Checks[0].Detail = "peer " + tc.first + " reserved 10.0.0.1 fd00::1"
			data, err := Encode(SanitizeForSupport(s))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			route := got.Checks[0].Observed.Routes[0]
			first, second := netip.MustParseAddr(route.Destination), netip.MustParseAddr(route.Gateway)
			if !tc.class(first) || !tc.class(second) {
				t.Errorf("address class changed: %s, %s -> %s, %s", tc.first, tc.second, first, second)
			}
			if first == second || route.Source != route.Destination || !strings.HasPrefix(got.Checks[0].Detail, "peer "+route.Destination+" ") {
				t.Errorf("equality or distinctness lost: %+v detail=%q", route, got.Checks[0].Detail)
			}
			for _, alias := range []netip.Addr{first, second} {
				for _, original := range []string{tc.first, tc.second, "10.0.0.1", "fd00::1"} {
					if alias == netip.MustParseAddr(original).Unmap() {
						t.Errorf("alias leaked original %s", original)
					}
				}
			}
			prefix := netip.MustParsePrefix(route.Prefix)
			if prefix.Contains(first) != tc.contained {
				t.Errorf("%s contains %s = %t, want %t", prefix, first, prefix.Contains(first), tc.contained)
			}
			if original := netip.MustParsePrefix(tc.prefix); original.Bits() == 0 {
				if prefix != original {
					t.Errorf("default route changed: %s -> %s", original, prefix)
				}
			} else if prefix == netip.MustParsePrefix(tc.prefix).Masked() {
				t.Errorf("original prefix retained: %s", prefix)
			}
			again, err := Encode(SanitizeForSupport(s))
			if err != nil || string(again) != string(data) {
				t.Fatalf("non-deterministic support artifact: %v", err)
			}
		})
	}
}

// A scoped link-local target carries its zone in Raw alone. Support redaction
// must drop the interface name and give Raw the pseudonym Host and IP get,
// in the RFC 6874 URL spelling too.
func TestSanitizeScopedTargetRaw(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"[fe80::1%eth0]:22", "[fe80::2]:22"},
		{"ssh://[fe80::1%25eth0]:22", "ssh://[fe80::2]:22"},
		{"fe80::1%wlan0", "fe80::2"},
	} {
		out := SanitizeForSupport(Snapshot{Schema: Schema, Checks: []Check{},
			Target: &Target{Raw: c.raw, Host: "fe80::1", IP: "fe80::1", Port: 22, Protocol: "ssh"}})
		if out.Target.Raw != c.want || out.Target.Host != "fe80::2" || out.Target.IP != "fe80::2" {
			t.Errorf("SanitizeForSupport(%q) target = %+v, want raw %q with host and IP fe80::2", c.raw, *out.Target, c.want)
		}
	}
}
