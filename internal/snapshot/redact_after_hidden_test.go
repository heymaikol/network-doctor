package snapshot

import (
	"regexp/syntax"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestSupportOutputDoesNotTellHowAHiddenNameEnds pairs names that differ in one
// letter, which makes the second one a key. What follows the name has to read
// the same, or it tells of the name.
func TestSupportOutputDoesNotTellHowAHiddenNameEnds(t *testing.T) {
	t.Parallel()
	pinLocalIdentity(t)
	for _, text := range []string{
		"%s: no carrier, retrying", "%s: connection refused", "%s: redwood fig", "%s: 443", "%s:443", `"%s": "redwood"`, "%s = 192.0.2.80", "%s == redwood\nfig",
		"%s: https://nas.example/a: redwood", "https://nas.example/%s: redwood", "https://nas.example/%s: EOF", "dial https://nas.example/%s: permission denied",
		"SSID:%s\thost=maple.example", "fe80::1%%s: redwood", "%s: -----BEGIN RSA PRIVATE KEY-----\nfig\n-----END RSA PRIVATE KEY-----", "%s, then", "%s redwood",
		"%s:443)redwood", "%s:443: refused", "https://nas.example/?%s=cert is for a,redwood", "https://nas.example/?%s=Bearer a' 'redwood",
		"https://nas.example/?%s=-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----'x redwood' b",
	} {
		for _, names := range [][2]string{
			{"home_passworx", "home_password"}, {"GuestTokex", "GuestToken"}, {"my-secrex", "my-secret"}, {"wifi_psx", "wifi_psk"}, {"DBPwx", "DBPwd"},
			{"Guest-usex", "Guest-user"}, {"alice-hostnamx", "alice-hostname"}, {"home.ssix", "home.ssid"}, {"nas-interfacx", "nas-interface"}, {"bearex", "bearer"},
		} {
			if names[1] == "bearer" && strings.HasPrefix(text, "%s redwood") {
				continue // "bearer redwood" is a credential, and hiding it comes first.
			}
			var out [2]string
			for i, name := range names {
				s := supportFixture()
				s.Checks[0].Observed.SSID = name
				s.Checks[0].Detail = strings.ReplaceAll(text, "%s", name)
				out[i] = SanitizeForSupport(s).Checks[0].Detail
			}
			if out[0] != out[1] {
				t.Errorf("%q tells %q from %q:\n%s\n%s", text, names[0], names[1], out[0], out[1])
			}
			if strings.Contains(text, "redwood") && !strings.Contains(text, "%s redwood") && strings.Contains(out[0]+out[1], "redwood") {
				t.Errorf("%q shows the value: %q, %q", text, out[0], out[1])
			}
		}
	}
}

// TestSupportKeepsAnErrorAfterAHiddenName has what a person needs of a message:
// what a system says, a port, another name's alias, and all behind an address,
// which can be no key.
func TestSupportKeepsAnErrorAfterAHiddenName(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range [][2]string{
		{"home_password: connection refused", "ssid-1: connection refused"},
		{"home_password: no carrier, retrying", "ssid-1: no carrier, retrying"},
		{"home_password: dial tcp 192.0.2.80:443: i/o timeout", "ssid-1: dial tcp 198.18.0.1:443: i/o timeout"},
		{"read addresses for home_password: no such network interface", "read addresses for ssid-1: no such network interface"},
		{"home_password: Access is denied.", "ssid-1: Access is denied."},
		{"home_password:443 answered", "ssid-1:443 answered"},
		{"home_password:443: connection refused", "ssid-1:443: connection refused"},
		{"home_password:443)redwood", "ssid-1=<redacted>"},
		{"home_password: 192.0.2.80 answered", "ssid-1: 198.18.0.1 answered"},
		{"192.0.2.80: Zugriff verweigert", "198.18.0.1: Zugriff verweigert"},
		{"home_password: Zugriff verweigert", "ssid-1=<redacted> verweigert"},
		{"home_password: refusedRedwood", "ssid-1=<redacted>"},
		{"home_password: exit status 127", "ssid-1: exit status 127"},
		{"home_password: exit status 1redwood", "ssid-1=<redacted> status 1redwood"},
		{`Get "https://nas.example/token": connection reset by peer`, `Get "https://host-4.invalid/path": connection reset by peer`},
		{"https://nas.example/token: No such host is known.", "https://host-4.invalid/path: No such host is known."},
	} {
		s := supportFixture()
		s.Checks[0].Observed.SSID = "home_password"
		s.Checks[0].Detail = c[0]
		if got := SanitizeForSupport(s).Checks[0].Detail; got != c[1] {
			t.Errorf("%q\n got %q\nwant %q", c[0], got, c[1])
		}
	}
}

// TestSupportHidesWhatIsWrittenOntoAHiddenPart has values that go on after a
// port, a key block or a second name, which v2.6.0 hides.
func TestSupportHidesWhatIsWrittenOntoAHiddenPart(t *testing.T) {
	pinLocalIdentity(t)
	begin, end := "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
	block := begin + "x" + end
	for _, text := range []string{
		"password=a:b@c10.77.3.9:80)redwood", "cert is for user=a10.77.3.9:80=redwood", "https://h/?token=cert is for a,redwood",
		"https://h/?token=" + block + ";redwood", "https://h/?token=" + block + "'" + block + "' 'redwood", "password=a:b@c=" + block + ")redwood",
		"password=a:b@c" + block + "'" + block + " redwood", "b '\u201cnas\t`https://h/?token=\\\\\"cert is for  \"cert is for \tx@y&amp;x@y%" + begin + "password=" + end + "\tredwood", block + "=" + block + "' redwood'", block + "=" + block + "'" + block + " redwood",
		`password=cert is for a'C:\a b'x redwood' b`, "https://h/?token=cert is for a'x redwood' b",
		begin + "|passwd=" + end + ",redwood", begin + "Bearer\t" + end + ";redwood", "Bearer x\tHost=\"\"\t/r redwood", "/=\nmachine:\\\"\\\": /d redwood",
		"/x\tssid:redwood\tt:\\d redwood", "/x\tmachine=redwood\t/r redwood", "/=\tuser:redwood\t/d redwood",
	} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "redwood") {
			t.Errorf("%q shows the value: %q", text, got)
		}
	}
}

// TestSupportDecidesBehindAHiddenPart has for each condition of that rule the
// shortest text found that reads differently without it.
func TestSupportDecidesBehindAHiddenPart(t *testing.T) {
	pinLocalIdentity(t)
	begin, end := "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
	block := begin + "x" + end
	for _, c := range [][2]string{
		{`\\malformed HTTP status code "":redwood`, `path-1 HTTP status code ""=<redacted>`},
		{"aa:bb:cc:dd:ee:ff:00:11:redwood", "<redacted>"},
		{"aa:bb:cc:dd:ee:ff:00", "<redacted>"},
		{"::%r:redwood", "2001:db8::1=<redacted>"},
		{"0.7.3.9='", "198.18.0.1='"},
		{"/= redwood", "path-1=<redacted>"},
		{"/='", "path-1'"},
		{"/host::", "path-12001:db8::1"},
		{"::cert is for = redwood", "<redacted>=<redacted>"},
		{"= c(cert is for = 1", "host-4.invalid=<redacted>=<redacted>"},
		{"cert is for 0::\\\"a\\\" ", "<redacted><redacted>"},
		{"ssid=Authorization: e =x", "ssid=ssid-2=<redacted>"},
		{"Bearer host :Bearer >/g", "host-4.invalid <redacted> >path-1"},
		{`Bearer )\: A.hs://g`, "Bearer <redacted>: <url-redacted>"},
		{`/token=\b :e.eg`, "path-1 :host-4.invalid"},
		{`C:\"d:`, "path-1:"},
		{`/C:\a: :`, "<redacted> :"},
		{`/C:\a: 0::`, "<redacted>"},
		{begin + "=" + end + ")redwood", "<private-key-redacted>"},
		{"b@c=" + block + "'N redwood", "user-2@host-4.invalid=<redacted>"},
		{"cert is for " + block + block + ")a:", "<redacted>:"},
		{"4" + block + `\"x`, `4<private-key-redacted>\<redacted>`},
		{"/etc/pwd:failed@Bearer= 443:", "path-1=<redacted>"},
		{"user= 7391#73915@otp: 443:;", "user=user-2=<redacted>;"},
		{"https://a.example/QL7PskbP7Z: 443::", "https://host-4.invalid/path: 2001:db8::1"},
		{"fe80::1%QL7PskbP7Z:0:", "fe80::2=<redacted>"},
		{"eyJhbGciOiJIUzI1NiJ9.a.b:0'", "<redacted>"},
		{"QJwtDqNn58:p@h:7391'", "host-4.invalid:7391'"},
		{"QJwtDqNn58-Cookie:p@h:7391'", "<redacted>"},
		{"x@QJwtDqNn58-Cookie:7391", "user-2@host-4.invalid=<redacted>"},
		{"https://a.example/QJwtDqNn58-Cookie: 443::", "https://host-4.invalid/path=<redacted>"},
		{"pin:p@h:7391'", "<redacted>"},
		{"pw1:73915/abc", "pw1=<redacted>"},
		{"ssid=" + block + "(" + block + "'" + block + "& refused", "ssid=<redacted>"},
		{"10.1.2.3=10.1.2.3@unknown", "user-2=<redacted>"},
		{"cert is for ]2001:db8::7}refused", "<redacted><redacted>"},
		{block + ";`b;x@y\u201c", "<private-key-redacted>"},
		{"https://maple:pw@h.corp/:cedar\n\"'/)redwood&:\": ", "https://host-4.invalid/path\n\"<redacted>\""},
		{"/Bearer maple@user:cedar<: ;}.redwood", "path-1 <redacted>=<redacted>"},
		{"/a:  cert is for '" + block + "  \"zq\"b'cookie:\"cookie:=", "path-1=<redacted>"},
	} {
		s := supportFixture()
		s.Checks[0].Detail = c[0]
		if got := SanitizeForSupport(s).Checks[0].Detail; got != c[1] {
			t.Errorf("%q\n got %q\nwant %q", c[0], got, c[1])
		}
	}
}

// TestSupportHidesAValueItsKeyIsHiddenWith has credentials whose key is read as
// part of a host, an account or a generated word, with a value that begins as a
// port, a path or an error does. None of them is what follows a name.
func TestSupportHidesAValueItsKeyIsHiddenWith(t *testing.T) {
	skipUnderRace(t)
	t.Parallel()
	pinLocalIdentity(t)
	var texts []string
	for _, key := range []string{"token:", "password:p@h:", "password:(p@h:", "db.password:", "spring.datasource.password: ", "db.password:p@h:", "db.db_pwd:", "db.dbPwd:", "wifi-psk:p@h:", "x@password:", "a1B2c3D4e5F6g7H8token:", "token:(@:",
		"Cookie:", "X-Cookie:", "Authorization:", "db.cookie:", "x@cookie:", "db.authorization:",
		"pin:", "otp:", "pw1:", "db.pin:", "db.pw:", "x@pin:", "app-pass:", "db_key:", "db.app-pass:", "x@app-pass:", "a1B2c3D4e5F6g7H8_pin:", "recovery code:",
		"pwd1:", "dbpwd:", "dbpwd:p@h:", "db.pwd1:", "db.psk2:", "db.jwt1:", "wifipsk:", "db2pwd:",
		"myJWT:p@h:", "dbPWD:p@h:", "wifiPSK:p@h:", "pwdValue:p@h:", "jwtRaw:p@h:", "pskHex:p@h:", "PwdValue:p@h:", "JWTValue:p@h:", "dbPwdReset:p@h:", "userJWTs:p@h:", "https://a/myJWT: ", "https://a/pwdValue: ",
		"db.pass=", "db.key=", "db.auth=", "db.session=", "x@pass=", "https://a/token: ", "https://a/pin: ", "lookup token=p@h:", "proxy token=p@h:", "fe80::1%token=p@h:"} {
		for _, value := range []string{"73915", "73915/abc", "7391#73915", "/73915", "/(73915)t7yt7@", "refused:73915", "EOF,73915", "<redacted>73915", "<redacted>:73915"} {
			texts = append(texts, key+value)
		}
	}
	for _, text := range texts {
		for _, text := range []string{text, text + " refused", strconv.Quote(text + ", retrying")} {
			s := supportFixture()
			s.Checks[0].Detail = text
			if got := SanitizeForSupport(s).Checks[0].Detail + recognizedText(text); strings.Contains(got, "73915") {
				t.Errorf("%q shows the value: %q", text, got)
			}
		}
	}
	// The port behind such a name can be the credential. A path never stays.
	for _, name := range []string{"a@eyJhbGciOiJIUzI1NiJ9.a.b", "a:b@a'eyJhbGciOiJIUzI1NiJ9.a.b", "fd00::1%eyJhbGciOiJIUzI1NiJ9.a.b", "[fd00::1%token]", "fd00::1%Cookie", "db.password", "x@db_pwd", "db.dbPwd", "nas.redwood"} {
		for _, rest := range []string{"/zqkbgx", ":443/zqkbgx", "?zqkbgx", "#zqkbgx"} {
			s := supportFixture()
			s.Checks[0].Detail = "open " + name + rest + " refused"
			if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "zqkbgx") {
				t.Errorf("%q shows the path: %q", s.Checks[0].Detail, got)
			}
		}
	}
	// A host that a field records under such a name reads as any other does,
	// and so does an error after a host that only the text names.
	for _, c := range [][3]string{
		{"nas.token", "nas.token:443: refused", "host-2.invalid:443: refused"},
		{"nas.redwood", "nas.redwood:443: refused", "host-2.invalid:443: refused"},
		{"nas.token", "nas.token:443/a: EOF", "host-2.invalid:443/path: EOF"},
		{"nas.redwood", "nas.redwood:443/a: EOF", "host-2.invalid:443/path: EOF"},
		{"nas.token", "NAS.Token:443: refused", "host-2.invalid:443: refused"},
		{"NAS.Token.", "nas.token:443/a: EOF", "host-2.invalid:443/path: EOF"},
		{"nas.redwood", "db.password: connection refused", "host-3.invalid: connection refused"},
		{"nas.redwood", "h.corp:8080", "host-3.invalid:8080"},
		{"nas.redwood", "h.corp: refused, retrying", "host-3.invalid: refused, retrying"},
	} {
		s := Snapshot{Target: &Target{Host: c[0]}, Checks: []Check{{Detail: c[1]}}}
		if got := SanitizeForSupport(s).Checks[0].Detail; got != c[2] {
			t.Errorf("%q with the host %s\n got %q\nwant %q", c[1], c[0], got, c[2])
		}
	}
}

// TestAShortKeyIsAWord has names that are a key by a word in them, and generated
// ones that only have its letters.
func TestAShortKeyIsAWord(t *testing.T) {
	for _, name := range []string{"pwd", "db_pwd", "dbpwd", "wifipsk2", "pwd1", "DB_PWD", "Pwd", "dbPwd", "dbPwd1", "dbPwdReset", "myJWT", "dbPWD", "wifiPSK", "userJWTs", "pwdValue", "jwtRaw", "pskHex", "PwdValue", "JWTValue", "MyPwdValue", "userIDPwd", "PwdHEX"} {
		if !keyNameRE.MatchString(name) {
			t.Errorf("%s is a key", name)
		}
	}
	for _, name := range []string{"QL7PskbP7Z", "a7PSKb9Z", "x3kPwdqZ", "QJwtDqNn58"} {
		if keyNameRE.MatchString(name) {
			t.Errorf("%s only has the letters of a key", name)
		}
	}
}

// TestAChainOfHiddenPartsIsRedactedWhole has texts in which each hidden part is
// decided by the one before it, so each takes a pass of its own. Time would grow
// with the square of their number.
func TestAChainOfHiddenPartsIsRedactedWhole(t *testing.T) {
	for _, c := range [][2]string{{"password=a,", "certificate is for a\u00a0"}, {"ssid=", "token: Cookie: "}} {
		for _, n := range []int{maxPasses / 2, 2 * maxPasses} {
			s := supportFixture()
			s.Checks[0].Detail = c[0] + strings.Repeat(c[1], n) + "refused"
			s.Checks = append(s.Checks, Check{Detail: "lookup failed: i/o timeout"})
			checks := SanitizeForSupport(s).Checks
			if got := checks[0].Detail; (got == "<redacted>") != (n > maxPasses) {
				t.Errorf("%q and %d times %q\n got %q", c[0], n, c[1], got)
			}
			if got := checks[1].Detail; got != s.Checks[1].Detail {
				t.Errorf("the text after a chain reads %q", got)
			}
		}
	}
	s := supportFixture()
	s.Checks[0].Detail = strings.Repeat("password: x9k2q, user=alice, host=nas: refused\n", 400)
	if got := SanitizeForSupport(s).Checks[0].Detail; strings.Count(got, "refused") != 400 {
		t.Errorf("a long text of 400 lines loses some: %.200q", got)
	}
}

// TestKnownTextBeginsWithALetter holds what afterHidden relies on to look for a
// known text only where one can begin.
func TestKnownTextBeginsWithALetter(t *testing.T) {
	re, err := syntax.Parse(knownTextRE.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for next := []int{prog.Start}; len(next) > 0; {
		at := next[0]
		next = next[1:]
		if seen[at] {
			continue
		}
		seen[at] = true
		switch i := &prog.Inst[at]; i.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			next = append(next, int(i.Out), int(i.Arg))
		case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth:
			next = append(next, int(i.Out))
		case syntax.InstMatch:
			t.Error("a known text can be empty")
		default:
			for c := range byte(utf8.RuneSelf) {
				if i.MatchRune(rune(c)) && !beginsKnownText(c) {
					t.Errorf("a known text can begin with %q", c)
				}
			}
		}
	}
}

// TestSupportTellsNothingByAWordThatRepeatsAHiddenPart has texts whose second
// word is a part of what is hidden before it, or is not. Where neither shows,
// both must read the same.
func TestSupportTellsNothingByAWordThatRepeatsAHiddenPart(t *testing.T) {
	t.Parallel()
	pinLocalIdentity(t)
	support := func(text string) string {
		s := supportFixture()
		s.Checks[0].Detail = text
		return SanitizeForSupport(s).Checks[0].Detail
	}
	for _, hidden := range []string{"password=maple@basic", "passWD>maple@basic", "password=u:maple@h", "password=maple:pw@h", "password=u@maple:", "token: maple@h.corp", `password="maple@h"`, "user=maple; password:x", "https://h/?token=cert is for maple,", `password=u@maple; password=cert is for a'C:\a b'x `} {
		for _, rest := range []string{
			"\nmaple=x' redwood", "\nmaple=x'\nredwood", "\nmaple=x', redwood' b'", "\nmaple='x' redwood", "\nmaple='x' redwood\"", "\nmaple='lookup <,redwood", "\nmaple::1'\n''='redwood'='",
			" maple=' redwood b", "\n=maple: lookup redwood", "&maple>'=redwood, b", "@<maple={redwood b", `, -:"maple:" ='redwood b`, `, "maple='",token=redwood)`, " >maple'='}).redwood\n'", "\n'{maple='/= -redwood= =", "maple=' redwood b", "\n;maple>\n): password:redwood,",
		} {
			repeated, other := support(hidden+rest), support(hidden+strings.Replace(rest, "maple", "mopsy", 1))
			if repeated != other && !strings.Contains(other, "mopsy") {
				t.Errorf("%q before %q tells of the name in it: %q, not %q", hidden, rest, repeated, other)
			}
		}
	}
}

// TestSupportHidesANameWrittenOntoAnAddress has names whose first label is only
// a "-". v2.6.0 hides them behind an address that ends in "::".
func TestSupportHidesANameWrittenOntoAnAddress(t *testing.T) {
	pinLocalIdentity(t)
	for _, text := range []string{"::-.redwood", "10.0.0.1-.1redwood", "::--.redwood: refused", "fe80::-..redwood", "a::-.-.redwood", "[::]::-.redwood: refused", "a@b::-.aredwood"} {
		s := supportFixture()
		s.Checks[0].Detail = text
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "redwood") {
			t.Errorf("%q shows the name: %q", text, got)
		}
	}
}

// TestOnwardRemembersWhatItReads has values that run on from every place of a
// text. What was kept for one of them must not end another too early or late.
func TestOnwardRemembersWhatItReads(t *testing.T) {
	for _, text := range []string{
		`":--KEY--KEY--\"/n"cert is for \"cert is for `, `\"--KEY--\"?t"a is for \"a is for `, `a "b 'c d" e' f "g 'h" i' j`, `x='a "b c' d" e; "f 'g" h', i`,
	} {
		fresh := func() *onward {
			return &onward{t: newValueText(text), ends: map[[2]int]int{}, clean: map[int]int{}}
		}
		up, down := fresh(), fresh()
		for from := range len(text) + 1 {
			for to := from; to <= len(text); to++ {
				if got, want := up.end(from, to, [2]int{}), fresh().end(from, to, [2]int{}); got != want {
					t.Errorf("%q from %d to %d ends at %d, not %d", text, from, to, got, want)
				}
				// A word before it that runs on takes its own quotes with it.
				for word := 1; word < from; word += 7 {
					if got, want := up.end(from, to, [2]int{word}), fresh().end(word, max(to, word+up.t.valueEnd(word)), [2]int{}); got != want {
						t.Errorf("%q from %d to %d ends at %d with the word at %d, not %d", text, from, to, got, word, want)
					}
				}
				if got, want := down.end(len(text)-to, len(text)-from, [2]int{}), fresh().end(len(text)-to, len(text)-from, [2]int{}); got != want {
					t.Errorf("%q from %d to %d ends at %d, not %d", text, len(text)-to, len(text)-from, got, want)
				}
			}
		}
	}
}

// TestSupportHidesWhatFollowsANameThatEndsInAKey has values read on into a name
// that ends in a key, whose own value goes wherever the one before it ends.
func TestSupportHidesWhatFollowsANameThatEndsInAKey(t *testing.T) {
	pinLocalIdentity(t)
	for _, text := range []string{
		"alice: Net password:\nredwood b", "password=cert is for a'C:\\a b'x Net password=' redwood b", "password=cert is for a'C:\\a b'x Net password: 'redwood b",
		"password => x (passphrase=Net password\u00a0client_secret:\n[redwood b]/malformed HTTP status code \"4x\"/user=q", `alice='x Net password: 'redwood b`, `malformed HTTP response "x Net password": redwood b`,
	} {
		s := supportFixture()
		s.Checks[0].Observed.SSID, s.Checks[0].Detail, s.Checks[0].Fix = "Net password", text, "user=alice"
		if got := SanitizeForSupport(s).Checks[0].Detail; strings.Contains(got, "redwood") {
			t.Errorf("%q shows the value of a key: %q", text, got)
		}
	}
}
