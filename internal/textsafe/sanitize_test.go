// The Clean contract, plus FuzzSanitize, the fuzz entry CI smokes.

package textsafe

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func noControl(t *testing.T, in, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Errorf("sanitize(%q) produced invalid UTF-8: %q", in, out)
	}
	for _, r := range out {
		if r != ' ' && unicode.IsControl(r) {
			t.Errorf("sanitize(%q) left control rune %U in %q", in, r, out)
		}
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			t.Errorf("sanitize(%q) left format rune %U in %q", in, r, out)
		}
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("sanitize(%q) left ESC: %q", in, out)
	}
}

func TestSanitize(t *testing.T) {
	cases := []string{
		"\x1b[31mred\x1b[0m",
		"\x1b]0;title\x07evil",
		"plain\x00\x07\x1bbad",
		"line1\nline2",
		"\x1b[2J\x1b[H",
		"tab\there",
		"\x9b31m raw c1 byte",
		"\xff\xfe invalid utf8",
		"\u202eLIAF\u202c row",
		"\u2066host\u2069\u200b\u00ad\u200e\u200f",
		"para sep here",
	}
	for _, in := range cases {
		noControl(t, in, Clean(in))
	}
	// A right-to-left override in a banner would render "LIAF" as "FAIL".
	if got := Clean("ok \u202eLIAF\u202c"); got != "ok LIAF" {
		t.Errorf("bidi override strip = %q, want %q", got, "ok LIAF")
	}
	if got := Clean("goo\u200bgle.com\u00ad"); got != "google.com" {
		t.Errorf("zero-width strip = %q, want %q", got, "google.com")
	}
	if got := Clean("\x1b[31mhello\x1b[0m"); got != "hello" {
		t.Errorf("escape strip = %q, want %q", got, "hello")
	}
	if got := Clean("\x1b[38:5:196mred\x1b[0m"); got != "red" {
		t.Errorf("colon CSI strip = %q, want %q", got, "red")
	}
	if got := Clean("\x1b[<65;4;12M after mouse"); got != " after mouse" {
		t.Errorf("private CSI strip = %q, want %q", got, " after mouse")
	}
	if got := Clean("\x1b[1mhost\x1b(B\x1b[m: up"); got != "host: up" {
		t.Errorf("character set strip = %q, want %q", got, "host: up")
	}
	if got := Clean("line1\nline2"); got != "line1line2" {
		t.Errorf("newline strip = %q, want %q", got, "line1line2")
	}
}

func cleanReference(s string) string {
	s = escapeRe.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case r == unicode.ReplacementChar:
			return -1
		case unicode.IsControl(r):
			return -1
		case unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return -1
		default:
			return r
		}
	}, s)
}

func FuzzSanitize(f *testing.F) {
	for _, s := range []string{"", "interface wlo1 is up", "\x1b[31mhi\x1b[0m", "\x1b]0;x\x07", "\xff\xfe", "ok", "\u202eabc", "a\x7fb", "a\tb", "caf\xc3\xa9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Clean(s)
		noControl(t, s, got)
		if want := cleanReference(s); got != want {
			t.Errorf("Clean(%q) = %q, want %q", s, got, want)
		}
	})
}
