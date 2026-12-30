package snapshot

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
)

// supportTexts sanitizes detail in a snapshot that names each of ssids as a
// Wi-Fi network, and returns the whole support file and the sanitized detail.
func supportTexts(t *testing.T, ssids []string, detail string) (file, sanitized string) {
	t.Helper()
	s := freeTextSnapshot("failed", detail, "")
	for i, ssid := range ssids {
		s.Checks = append(s.Checks, Check{ID: "w" + strconv.Itoa(i), Name: "WiFi", Status: StatusPass, Ran: true, DurationMs: 1, Observed: &Observed{SSID: ssid}})
	}
	got := SanitizeForSupport(s)
	data, err := Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	return string(data), got.Checks[0].Detail
}

// Each case is a way a secret or a name got through a support file of v2.6.0
// or of a candidate after it. SYNTH marks what must not.
func TestSupportTextKeepsNoRemoteOrNestedText(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range []struct {
		name         string
		ssids        []string
		detail, want string
	}{
		// What the other end wrote, which no pattern can be expected to read.
		{"reason phrase", nil, "proxy 10.0.0.5:3128 refused CONNECT: 403 Blocked for SYNTH", "proxy 10.0.0.1:3128 refused CONNECT: 403 <redacted>"},
		{"standard reason phrase", nil, "proxy 10.0.0.5:3128 refused CONNECT: 403 Forbidden, but another path works", "proxy 10.0.0.1:3128 refused CONNECT: 403 Forbidden, but another path works"},
		{"reason phrase before a finding", nil, "resolver answered HTTP 503 SYNTH, want a 2xx response with a DNS message; plain DNS resolved during this run", "resolver answered HTTP 503 <redacted>, want a 2xx response with a DNS message; plain DNS resolved during this run"},
		{"proxy schemes", nil, "proxy 10.0.0.5:3128 refused CONNECT: 407 Proxy Authentication Required; unsupported proxy authentication schemes: SYNTH", "proxy 10.0.0.1:3128 refused CONNECT: 407 Proxy Authentication Required; unsupported proxy authentication schemes: <redacted>"},
		{"known proxy schemes", nil, "proxy 10.0.0.5:3128 refused CONNECT: 407 Proxy Authentication Required; unsupported proxy authentication schemes: Negotiate, NTLM", "proxy 10.0.0.1:3128 refused CONNECT: 407 Proxy Authentication Required; unsupported proxy authentication schemes: Negotiate, NTLM"},
		{"greeting", nil, "banner: 220 welcome SYNTH", "banner: 220 <redacted>"},
		{"SSH greeting", nil, "banner: SSH-2.0-OpenSSH_9.7 SYNTH", "banner: SSH-2.0-OpenSSH_9.7 <redacted>"},
		{"quoted header", nil, `malformed MIME header: missing colon: "X SYNTH"`, `malformed MIME header: missing colon: "<redacted>"`},
		{"quoted placeholder shape", nil, `malformed HTTP response "<synth-SYNTH>"`, `malformed HTTP response "<redacted>"`},
		{"quoted web page", nil, `malformed HTTP response "<html>"`, `malformed HTTP response "<html>"`},
		{"quoted media type", nil, `resolver answered Content-Type "text/html; charset=utf-8"`, `resolver answered Content-Type "text/html; charset=utf-8"`},
		{"certificate name on macOS", nil, "x509: \u201cSYNTH NAS\u201d certificate is not standards compliant", "x509: \u201c<redacted>\u201d certificate is not standards compliant"},
		{"certificate name on macOS that is a host", nil, "x509: \u201cSYNTH.h.example\u201d certificate is not trusted", "x509: \u201chost-2.invalid\u201d certificate is not trusted"},
		{"certificate name with a quote", nil, "x509: \u201cSYNTH\u201d \u201cSYNTH1\u201d certificate is expired", "x509: \u201c<redacted>\u201d certificate is expired"},
		{"certificate name cut off", nil, "x509: \u201cSYNTH NAS", "x509: \u201c<redacted>"},
		{"certificate name cut off after a quote", nil, "x509: \u201cSYNTH \u201cSYNTH1 is", "x509: \u201c<redacted>"},
		{"certificate name in German", nil, "x509: Zertifikat \u201eSYNTH NAS\u201c ist abgelaufen", "x509: Zertifikat \u201e<redacted>\u201c ist abgelaufen"},
		{"certificate name in French", nil, "x509: Le certificat \u00ab\u00a0SYNTH NAS\u00a0\u00bb a expir\u00e9", "x509: Le certificat \u00ab<redacted>\u00bb a expir\u00e9"},
		{"certificate name in plain quotes", nil, "x509: 'SYNTH NAS' has expired", "x509: '<redacted>"},
		{"error with an apostrophe", nil, "x509: cannot validate certificate for 10.77.0.3 because it doesn't contain any IP SANs", "x509: cannot validate certificate for 10.0.0.1 because it doesn't contain any IP SANs"},
		{"text between quotes that do not pair", nil, `basic "a"b": x "SYNTH"`, `basic <redacted>`},
		{"quote nothing closes before a quoted answer", nil, `on Home "a malformed HTTP response "<synth SYNTH>" ok`, `on Home <redacted>`},
		{"answer that ends up between two quotes", nil, `on "x, malformed MIME header line: " SYNTH " ok`, `on <redacted>`},
		{"network named as a quote", []string{`"`}, `malformed HTTP response "<synth SYNTH>"`, `malformed HTTP response <redacted>`},
		{"network name that ends in a quote", []string{`response "`}, `malformed HTTP response "<synth SYNTH>"`, `malformed HTTP <redacted>`},
		// URLs hold every byte servers send, under any scheme.
		{"URL path with a quote", nil, "see https://h.example/o'brien/SYNTH ok", "see https://host-2.invalid/path ok"},
		{"URL query with a comma", nil, "see https://h.example/cb?n=a,b;code=SYNTH ok", "see https://host-2.invalid/path ok"},
		{"URL of an app", nil, "see acme-app://login/SYNTH ok", "see <url-redacted> ok"},
		{"URL as JSON escapes it", nil, `{"u":"https:\/\/h.example\/SYNTH"}`, `{"<redacted>":"<url-redacted>"}`},
		{"path and address as JSON escapes them", nil, `see \/home\/SYNTH\/x, 10.77.0.3\/reset\/SYNTH1 and h.example:8443\/SYNTH2 ok`, "see path-1, 10.0.0.1/path and host-2.invalid:8443/path ok"},
		{"quoted text in quoted text", nil, `err=\\\"a\\nuser=SYNTH\\\" x`, `err=\\\"<redacted>" x`},
		{"URL userinfo with a slash", nil, "dial https://svc:12/SYNTH@h.example/x failed", "dial <url-redacted> failed"},
		{"URL cut off in its userinfo", nil, "dial https://svc:9041799", "dial <url-redacted>"},
		{"URL with no scheme", nil, "see h.example:8443/reset/SYNTH ok", "see host-2.invalid:8443/path ok"},
		{"literal marker in a URL", nil, "see https://h.example/a<redacted>SYNTH ok", "see https://host-2.invalid/path ok"},
		// Names inside names, and names inside what holds them.
		{"name inside userinfo", []string{"SYNTH"}, "dial https://SYNTH:SYNTH1@h.example/x failed", "dial https://host-2.invalid/path failed"},
		{"name inside a host", []string{"corp-SYNTH"}, "dial https://a.corp-SYNTH.h.example/x failed", "dial https://host-2.invalid/path failed"},
		{"name inside a path", []string{"SYNTH"}, "see https://h.example/SYNTH/x ok", "see https://host-2.invalid/path ok"},
		{"local user in a URL", nil, "see https://h.example/~sanitizer-test-account/SYNTH ok", "see https://host-2.invalid/path ok"},
		{"value read on after a name", []string{"Home SYNTH"}, "passphrase: Home SYNTH: SYNTH1 ok", "passphrase=<redacted> ok"},
		{"value read on after a URL", nil, "get https://h.example/password:x := SYNTH ok", "get https://host-2.invalid/path=<redacted> ok"},
		{"value read on after a URL and its colon", nil, "get https://h.example/password:x: SYNTH ok", "get https://host-2.invalid/path=<redacted> ok"},
		{"error after a URL with a key", nil, "get https://h.example/x?token=SYNTH: connection refused", "get https://host-2.invalid/path: connection refused"},
		{"value read on after a name and its colon", []string{"Home"}, "passphrase: Home: SYNTH ok", "passphrase=<redacted> ok"},
		{"error after a value and its colon", nil, "token=SYNTH: connection refused", "token=<redacted> connection refused"},
		{"value read on into a quote", []string{"Home SYNTH"}, `passphrase: Home SYNTH"SYNTH1 SYNTH2" ok`, "passphrase=<redacted>"},
		{"value read on into a single quote", []string{"Home SYNTH"}, "passphrase: Home SYNTH'SYNTH1 SYNTH2' ok", "passphrase=<redacted> ok"},
		{"value read on from a quote in a name", []string{"Home 'a"}, "passphrase: Home 'a SYNTH' ok", "passphrase=<redacted> ok"},
		{"name that is a value and its separator", []string{": SYNTH"}, "passphrase: SYNTH, ok", "passphrase=<redacted>, ok"},
		{"value that is a name", []string{"Home SYNTH"}, "passphrase: 'Home SYNTH', ssid Home SYNTH", "passphrase=<redacted>, ssid ssid-1"},
		{"one word that is a value and a name", []string{"SYNTH"}, "passphrase: SYNTH, ssid SYNTH", "passphrase=<redacted>, ssid ssid-1"},
		{"value read on after a scheme", nil, "passphrase: Bearer SYNTH: SYNTH1 ok", "passphrase=<redacted> ok"},
		{"local account in userinfo", nil, "post https://sanitizer-test-account:SYNTH@h.example/hook/SYNTH1 done", "post https://host-2.invalid/path done"},
		{"known name in userinfo", []string{"svc"}, "post https://svc:SYNTH@h.example/hook?sig=SYNTH1 done", "post https://host-2.invalid/path done"},
		{"names that overlap in a path", []string{"syn.th", "th.box"}, "see https://h.example/syn.th.box/a/SYNTH ok", "see https://host-2.invalid/path ok"},
		{"names that overlap in a host", []string{"syn.th", "th.box"}, "see https://syn.th.box.h.example/x?sig=SYNTH ok", "see https://host-2.invalid/path ok"},
		{"names that overlap under a host", []string{"syn.th", "th.box"}, "resolve SYNTHcorp.syn.th.box failed", "resolve host-2.invalid failed"},
		{"value read on after names that touch", []string{":", "Home Lab"}, ":https://h.example/password:Home Lab = SYNTH ok", "ssid-1<redacted>=<redacted> ok"},
		{"escape before a URL", nil, `read \\srv\share then https://u:SYNTH@h.example/hook/SYNTH1 ok`, "read path-1 then https://host-2.invalid/path ok"},
		{"name that is a separator", []string{"."}, "peer 10.77.88.99, SYNTH.h.example refused", "peer 10.0.0.1, host-2.invalid refused"},
		// Hosts, accounts, directories.
		{"host with no dot", nil, "cannot reach proxy SYNTH:3128: dial tcp: lookup SYNTH: no such host", "cannot reach proxy host-2.invalid:3128: dial tcp: lookup host-2.invalid: no such host"},
		{"host with no dot after an account", nil, "root@SYNTH's password: SYNTH1, a@SYNTH2-10.77.1.2.", "user-2@host-2.invalid's password=<redacted>, user-3@host-3.invalid."},
		{"host with no dot before a path", nil, "see SYNTH:8443/reset/SYNTH1 or localhost/SYNTH2 ok", "see host-2.invalid:8443/path or host-3.invalid/path ok"},
		{"host before a query", nil, "see h.example?sig=SYNTH ok", "see host-2.invalid/path ok"},
		{"failed lookup", nil, "the reference proxy lookup failed: timeout", "the reference proxy lookup failed: timeout"},
		{"host that does not exist", nil, "nc: no such host: SYNTH", "nc: no such host=host-2.invalid"},
		{"host outside ASCII", nil, "lookup m\u00fcSYNTH.h.example on 10.0.0.5:53: no such host", "lookup host-2.invalid on 10.0.0.1:53: no such host"},
		{"userinfo with no URL", nil, "proxy svc:SYNTH!#1@h.example set", "proxy host-2.invalid set"},
		{"end of a web page", nil, "read up to </html> only", "read up to </html> only"},
		{"account", nil, "sign in as SYNTH@h.example first", "sign in as user-2@host-2.invalid first"},
		{"directory with a space", nil, `open C:\Users\Ana SYNTH\x.txt: denied`, "open path-1: denied"},
		{"path after what is no ASCII space", nil, "open\u00a0/home/SYNTH/x or \u2192C:\\SYNTH\\x, and/or IPv4/IPv6", "open\u00a0path-1 or \u2192path-2, and/or IPv4/IPv6"},
		{"text between two paths", nil, `read C:\Logs\SYNTH.log - /run/SYNTH, /home/SYNTH/x token=SYNTH1 | \\\\srv\SYNTH`, "read path-1 - path-2, path-3 token=<redacted> | path-4"},
		{"error after a path", nil, `C:\Logs\SYNTH.log i/o timeout, /home/SYNTH/x - i/o timeout`, "path-1 i/o timeout, path-2 - i/o timeout"},
		{"home directory with a space", nil, "open /Users/Ana SYNTH/x: denied", "open path-1: denied"},
		{"directory in a variable", nil, `open $HOME/SYNTH, ${HOME}/SYNTH, %APPDATA%\SYNTH, ./SYNTH or ..\SYNTH: denied`, "open path-1, path-2, path-3, path-4 or path-5: denied"},
		{"path after a dash", nil, "run cmd-../SYNTH or cmd-/home/SYNTH1/x ok", "run cmd-path-1 or cmd-path-2 ok"},
		{"root with nothing after it", nil, `a=b;.\, and $x/, ok`, `a=b;.\, and $x/, ok`},
		{"share in angle brackets", nil, `see <\\SYNTH\x> or 10.77.0.3://SYNTH/x ok`, "see <path-1> or 10.0.0.1:path-2 ok"},
		{"hardware address", nil, "neighbor de:ad:be:ef:12:34 stale", "neighbor <redacted> stale"},
		{"default route", nil, "a route (::/0) at the gateway", "a route (2001:db8::1/0) at the gateway"},
		{"range of addresses", nil, "range fd77::a-fd77::b, eth0:fd77::c up", "range fd00::1-fd00::2, eth0:fd00::3 up"},
		// A generated secret that nothing names.
		{"session id", nil, "rejected 4f9aQ27xK1bZ88dLw0Rt ok", "rejected <redacted> ok"},
		{"identifiers and dates", nil, "encrypted_dns_unavailable at 2026-12-21T23:00:00Z", "encrypted_dns_unavailable at 2026-12-21T23:00:00Z"},
		// Keys as queries, HTML, and command lines write them.
		{"escaped separator", nil, "token%3DSYNTH ok", "token=<redacted> ok"},
		{"flag", nil, "curl --password SYNTH ok", "curl --password <redacted> ok"},
		{"signature", nil, "sig=SYNTH ok", "sig=<redacted> ok"},
		{"other keys", nil, "X-Auth-Key: SYNTH, pw=SYNTH, signing_key=SYNTH, ENC-KEY=SYNTH ok", "X-Auth-Key=<redacted>, pw=<redacted>, signing_key=<redacted>, ENC-KEY=<redacted> ok"},
		{"words that are keys only before an equals sign", nil, "wrong key: check it, pass: 3", "wrong key: check it, pass: 3"},
		{"other separators", nil, "password -> SYNTH, token \u2192 SYNTH, secret%253DSYNTH ok", "password=<redacted>, token=<redacted>, secret=<redacted> ok"},
		{"short key joined to a word", nil, "SMTP_PASS: SYNTH, GH_PAT=SYNTH, wep-key0: SYNTH, pin=SYNTH, mfa_code=SYNTH, signingkey: SYNTH ok", "SMTP_PASS=<redacted>, GH_PAT=<redacted>, wep-key0=<redacted>, pin=<redacted>, mfa_code=<redacted>, signingkey=<redacted> ok"},
		{"separator of its own", nil, "password\tSYNTH, token= = SYNTH ok", "password=<redacted>, token=<redacted> ok"},
		{"characters that do not show", nil, "pass\u200bword=SYNTH, SSID:\u00a0SYNTH1, \x1b[31muser=SYNTH2, \x1b[1m\\\\SYNTH3\\x", "pass\u200bword=<redacted>, SSID=ssid-1, \x1b[31muser=user-2, \x1b[1mpath-1"},
		{"character spelled in bytes", nil, `password\xc2\xa0: x9k2 and pass\xe2\x80\x8bword=x9k2, retrying`, `password=<redacted> and pass\xe2\x80\x8bword=<redacted>, retrying`},
		{"spaces in a key block", nil, "-----BEGIN\u00a0OPENSSH  PRIVATE\tKEY-----\nSYNTH\n-----END\u00a0OPENSSH  PRIVATE\tKEY----- ok", "<private-key-redacted> ok"},
		{"challenge header", nil, "Proxy-Authenticate: Negotiate SYNTH", "Proxy-Authenticate: <redacted>"},
		{"user flag", nil, "curl --user SYNTH:SYNTH1 ok", "curl --user <redacted> ok"},
		{"user flag that names no secret", nil, "systemctl --user status", "systemctl --user status"},
		{"escaped space after a scheme", nil, "Bearer%20SYNTH ok", "Bearer <redacted> ok"},
		{"key and value in backquotes", nil, "`password`: `SYNTH SYNTH1` ok", "`password=<redacted> ok"},
		{"key and value in curly quotes", nil, "\u201cpassword\u201d: \u201cSYNTH SYNTH1\u201d, \u2018token\u2019: \u2018SYNTH SYNTH1\u2019 ok", "\u201c<redacted>, \u2018token=<redacted> ok"},
		{"other identity keys", nil, "login: SYNTH, account=SYNTH1, essid=SYNTH2, domain%3DSYNTH3 ok", "login=user-2, account=user-3, essid=ssid-1, domain=host-2.invalid ok"},
		{"identity keys in single quotes", nil, "{'user': 'SYNTH', 'User Id': 'SYNTH1'} CN=SYNTH2 user=SYNTH", "{'user=user-2, 'User Id=user-3 CN=host-2.invalid user=user-2"},
		{"longer hardware address", nil, "gid 80:00:02:08:fe:80:00:00:00:00:00:00:de:ad:be:ef:12:34:00:11 up", "gid <redacted> up"},
		{"proxy hint", nil, "proxy requires credentials: set user:pass@host in the proxy URL", "proxy requires credentials: set user:pass@host in the proxy URL"},
	} {
		t.Run(c.name, func(t *testing.T) {
			file, got := supportTexts(t, c.ssids, c.detail)
			if got != c.want {
				t.Errorf("sanitized %q as %q, want %q", c.detail, got, c.want)
			}
			for _, left := range []string{"SYNTH", "9041799", "de:ad", "4f9aQ27x", "sanitizer-test-account", "10.77", "fd77"} {
				if strings.Contains(file, left) {
					t.Errorf("support file for %q holds %q", c.detail, left)
				}
			}
		})
	}
}

// One host is one host wherever it is named: in a URL, on its own, and as a
// name a certificate carries.
func TestSupportSubdomainKeepsOneAlias(t *testing.T) {
	pinLocalIdentity(t)
	s := freeTextSnapshot("failed", "dial https://api.corp.example/x: certificate is for api.corp.example, not corp.example", "ask who runs api.corp.example")
	s.Target = &Target{Raw: "corp.example:443", Host: "corp.example", Port: 443, Protocol: "tcp", PortExplicit: true}
	got := SanitizeForSupport(s)
	host := strings.TrimPrefix(got.Checks[0].Fix, "ask who runs ")
	want := fmt.Sprintf("dial https://%s/path: certificate is for %s, not %s", host, host, got.Target.Host)
	if got.Checks[0].Detail != want || host == got.Target.Host || !strings.HasSuffix(host, ".invalid") {
		t.Errorf("detail = %q, want %q", got.Checks[0].Detail, want)
	}
}

// A host the run knows needs no dot or letters to be told by, and what is
// written around it is as much a part of a name or a URL as with any other.
func TestSupportKnownHostIsReadWithWhatIsAroundIt(t *testing.T) {
	pinLocalIdentity(t)
	for _, c := range []struct{ detail, want string }{
		{"lookup db.nas01 failed, nas01 ok", "lookup host-3.invalid failed, host-2.invalid ok"},
		{"see nas01:8443/reset/SYNTH ok", "see host-2.invalid:8443/path ok"},
		{"see NAS01/reset/SYNTH ok", "see host-2.invalid/path ok"},
		{"see SYNTH.nas01:8443/reset/SYNTH ok", "see host-3.invalid:8443/path ok"},
		{"see nas01.SYNTH9 ok", "see host-3.invalid ok"},
		{"dial https://db.nas01/x: lookup db.nas01.", "dial https://host-3.invalid/path: lookup host-3.invalid."},
		{"proxy nas01:3128 refused, nas01-SYNTHx", "proxy host-2.invalid:3128 refused, nas01-SYNTHx"},
	} {
		s := freeTextSnapshot("failed", c.detail, "")
		s.Target = &Target{Raw: "nas01:443", Host: "nas01", Port: 443, Protocol: "tcp", PortExplicit: true}
		if got := SanitizeForSupport(s).Checks[0].Detail; got != c.want {
			t.Errorf("sanitized %q as %q, want %q", c.detail, got, c.want)
		}
	}
}

// A name only one field marks as one is replaced in the fields before it too.
func TestSupportNameIsReplacedBeforeItIsMarked(t *testing.T) {
	pinLocalIdentity(t)
	s := freeTextSnapshot("synthbox did not answer", "ok", "")
	s.Checks = append(s.Checks, Check{ID: "p", Name: "Proxy", Status: StatusFail, Ran: true, DurationMs: 1, Detail: "cannot reach proxy synthbox:3128"})
	s.Checks[0].Detail = "synthbox did not answer"
	data, err := Encode(SanitizeForSupport(s))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "synthbox") {
		t.Errorf("support file names the host a later field marks:\n%s", data)
	}
}

// Two texts that differ only in a secret have to come out the same. This says
// more than that the secret is gone: a part of it, or its length, would tell
// them apart. The texts are put together from what RFC 3986 and RFC 9110 let
// a server send and from how Go reports it, not from the sanitizer's patterns.
func TestSupportTextSaysNothingOfASecret(t *testing.T) {
	skipUnderRace(t)
	t.Parallel()
	pinLocalIdentity(t)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: the texts have to be the same in every run.
	// No letters that spell a key word, so a secret is never one itself.
	secret := func() string {
		b := make([]byte, 4+r.IntN(12))
		for i := range b {
			b[i] = "bcdfghlmnqrvxyz2345678"[r.IntN(22)]
		}
		return "q" + string(b)
	}
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	for range 6000 {
		// Networks named like parts of the texts below, so that a name can
		// begin, end or overlap anything in one.
		var ssids []string
		for range r.IntN(3) {
			ssids = append(ssids, pick("svc", "h.example", "example/a", "a", "b/", "cb", ":", "://", "//", ".", "@h", "see https", "token",
				"Bearer", `next": `, "x failed", "5:3128", "=", "dial", "refused", "code", "https", `"`, `: "`, ` "`, `line: "`, `" `))
		}
		scheme := pick("https", "http", "wss", "redis", "smb", "acme-app", "HTTPS", "mongodb+srv")
		mark := pick("!", "$", "&", "'", "(", ")", "*", "+", ",", ";", "=", ":", "-", ".", "_", "~", "%27", "%2F", "|", "{", "]", "<", "^", "`")
		text := pick(
			scheme+"://h.example/a"+mark+"b/\x00"+mark+"\x01",
			scheme+"://h.example/cb?n=a"+mark+"b&code=\x00"+mark+"\x01",
			scheme+"://h.example/cb#a"+mark+"id=\x00",
			scheme+"://svc:\x00"+pick("!", "$", "'", "(", "*", ",", ";", "=", ":", "/", "?", "#")+"\x01@h.example/x",
			pick("Bearer ", "Basic ", "bearer: ", "Proxy-Authorization: Basic ")+"\x00"+pick(".", "/", "+", "=", ":")+"\x01",
			pick("token", "api_key", "X-Secret", "password")+pick("=", ": ", " = ", "%3D", ":=")+pick(`"`, "'", "")+"\x00"+mark+"\x01",
		)
		if r.IntN(3) == 0 {
			text = strings.ReplaceAll(text, `/`, `\/`)
		}
		// strconv.Quote would escape the stand-ins, so secrets go in first.
		wrap := r.IntN(7)
		write := func(a, b string) string {
			text := strings.NewReplacer("\x00", a, "\x01", b).Replace(text)
			switch wrap {
			case 0:
				return `Head "https://app.example": failed to parse Location header ` + strconv.Quote(text) + `: invalid URL escape "%zz"`
			case 1:
				return "proxy 10.0.0.5:3128 refused CONNECT: 403 see " + text
			case 2:
				return "'" + text + "' refused"
			case 3:
				return `{"next": "` + text + `", "ok": false}`
			case 4:
				return "malformed MIME header line: " + strconv.Quote(text)
			case 5:
				return `on Home "a malformed HTTP response ` + strconv.Quote("<synth "+a+" "+b+">") + " from " + text
			}
			return "dial " + text + " failed"
		}
		first, second := write(secret(), secret()), write(secret(), secret())
		fileA, a := supportTexts(t, ssids, first)
		fileB, b := supportTexts(t, ssids, second)
		if fileA != fileB {
			t.Fatalf("texts that differ in a secret, with the names %q:\n  %q as %q\n  %q as %q", ssids, first, a, second, b)
		}
	}
}

// A reader that finds nothing where it looked must not stop the writer.
func TestSupportTextWritesPastAnEmptySpan(t *testing.T) {
	spans := []span{{kind: spanPath, start: 2, end: 2, text: "x"}, {kind: spanSecret, start: 4, end: 5, marker: "<redacted>"}}
	if got := newRedactor().write("a b c d", spans); got != "a b <redacted> d" {
		t.Errorf("wrote %q", got)
	}
}

// A captive portal chooses all of the address it redirects to, its scheme too,
// and a snapshot from another machine can hold any text as a resolver.
func TestSupportFieldsKeepNoTextOfTheirOwn(t *testing.T) {
	for _, c := range []struct{ portal, resolver, wantPortal, wantResolver string }{
		{"SYNTH.device-7://portal.example/login?mac=SYNTH1", "https://dns.example/SYNTH", redactedURL, redactedAddress},
		{"HTTPS://portal.example/login?mac=SYNTH1", "10.77.0.3:53", "https://host-2.invalid/path", "10.0.0.1:53"},
	} {
		got := SanitizeForSupport(Snapshot{Checks: []Check{{ID: "internet", Observed: &Observed{
			Portal: &Portal{RedirectURL: c.portal}, ResolverTargets: []string{c.resolver}}}}}).Checks[0].Observed
		if got.Portal.RedirectURL != c.wantPortal || got.ResolverTargets[0] != c.wantResolver {
			t.Errorf("sanitized %q and %q as %q and %q", c.portal, c.resolver, got.Portal.RedirectURL, got.ResolverTargets[0])
		}
	}
}
