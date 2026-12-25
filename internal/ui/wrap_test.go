package ui

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

func referenceColumnRow(width int, r string) []string {
	wrapped := lipgloss.NewStyle().Width(width).Render(r)
	var out []string
	for l := range strings.SplitSeq(wrapped, "\n") {
		l = strings.TrimRight(l, " ")
		w := lipgloss.Width(l)
		if w > width {
			l = ansi.Cut(l, 0, width)
			w = lipgloss.Width(l)
		}
		out = append(out, l+padSpaces(width-w))
	}
	return out
}

func TestWrapColumnFastParityAgainstLipgloss(t *testing.T) {
	// Exercise every Lip Gloss color profile and theme to verify SGR parity across
	// Ascii, ANSI, ANSI256, and TrueColor.
	orig := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(orig) })

	profiles := []struct {
		name string
		prof termenv.Profile
	}{
		{"ascii", termenv.Ascii},
		{"ansi", termenv.ANSI},
		{"ansi256", termenv.ANSI256},
		{"truecolor", termenv.TrueColor},
	}

	rawTexts := []string{
		"",
		"short",
		"Verify the destination service is listening on port 443 and allowed by local firewall rules.",
		"DNS and the general internet both work from here, so this machine's path is fine and the silence is specific to that endpoint. A closed port, a firewall that drops, and VPN routing all look the same from a client.",
		"· Trace the path to see how far the packets get before they stop.",
		"Run: ifconfig -a --very-long-flag-with-hyphens-everywhere -x -y",
		"hyphen-at-boundary-test foo-bar-baz-qux-quux",
		"supercalifragilisticexpialidociouswordwithoutspaces1234567890",
		"leading   multiple   spaces   and   trailing   ",
		"line one\nline two that wraps across multiple columns cleanly\n\nline four",
		"✓✓!✓✗✓✓○– · failed 3 of 20 runs with extra trailing explanation text",
		"日本語テスト wide CJK fallback with emoji 🔥🚀 and e\u0301 combining",
		"tabs\tshould\tfallback\nand\rCR too",
		"\x1b[31munclosed red should fallback safely",
		"\x1b[7mreverse style should fallback\x1b[0m",
		"\x1b[48;2;10;20;30mbg style should fallback\x1b[0m",
		"\x1b[4munderline style should fallback\x1b[0m",
		" \x1b[2mhello world foo bar\x1b[0m",
		"\x1b[2m   leading spaces inside faint style   \x1b[0m",
		"\x1b[1;38;2;255;128;0mbold truecolor wrapping across lines\x1b[0m",
		"\x1b[2;38;5;242mfaint 256-color wrapping across lines\x1b[0m",
		"\x1b[38;5;7mansi-indexed-7-should-fallback-safely wrapping\x1b[0m",
		"\x1b[1m\x1b[31mstacked SGR should fallback safely when wrapping across multiple lines\x1b[0m",
		"\x1b[31mred\x1b[0m-hyphen-\x1b[32mgreen\x1b[0m-hyphen-break-test",
		"\u00a0nonbreaking\u00a0space\u00a0should\u00a0fallback\u00a0safely",
		"\x1b[38;2;001;02;3mnon-canonical leading zeros should fallback\x1b[0m",
		"foo-bar",
		"a--b---c",
		// Regression cases: styled hyphen break and multi-space before SGR reset.
		"\x1b[2mRun: ifconfig -a\x1b[0m",
		"\x1b[31mabcde -f\x1b[0m",
		"\x1b[31mabc     \x1b[0m x",
		"\x1b[31m   \x1b[0m   ",
		"a\x1b[31m     \x1b[0m ",
	}

	widths := []int{1, 2, 3, 4, 5, 6, 7, 10, 13, 14, 24, 40, 56, 80}

	for _, pr := range profiles {
		t.Run(pr.name, func(t *testing.T) {
			lipgloss.SetColorProfile(pr.prof)
			for _, theme := range themes {
				st := newStyles(theme)
				samples := make([]string, 0, len(rawTexts)+7)
				samples = append(samples, rawTexts...)
				samples = append(samples,
					st.renderSkip("Fix: ")+rawTexts[2],
					st.renderFaint(rawTexts[3]),
					st.renderFaint("Run: ifconfig -a"),
					st.renderFaint("Expect: Either a trace that stops at an identifiable hop, or confirmation that the endpoint is down."),
					st.renderFail("FAIL")+": connection refused on all resolved endpoints across ipv4 and ipv6",
					st.renderFaint("History: ")+st.renderPass("✓")+st.renderFail("✗")+st.renderWarn("!")+st.renderFaint("  ·  failed 3 of 20 runs"),
					st.renderSel("› ")+st.renderPass("✓")+" "+st.renderSel("Service check 007 example.com:443")+"  "+st.renderFaint("changed  consequence"),
				)
				for _, s := range samples {
					for _, w := range widths {
						wantLines := referenceColumnRow(w, s)
						gotLines := appendColumnRow(nil, w, s)
						if !slices.Equal(gotLines, wantLines) {
							t.Fatalf("theme=%s width=%d input=%q\ncolumnRow mismatch:\ngot:  %q\nwant: %q",
								theme.Name, w, s, gotLines, wantLines)
						}
						wantCost := lipgloss.Height(lipgloss.NewStyle().Width(w).Render(s))
						gotCost := rowCost(s, w)
						if gotCost != wantCost {
							t.Fatalf("theme=%s width=%d input=%q\nrowCost=%d want %d",
								theme.Name, w, s, gotCost, wantCost)
						}
					}
				}
			}
		})
	}
}

func TestWrapColumnFastPathActivationAndFallback(t *testing.T) {
	// Inputs that MUST take the fast path (ok == true).
	fastCases := []struct {
		name  string
		input string
		width int
	}{
		{"plain_prose", "DNS and the general internet both work from here, so this path is fine.", 30},
		{"faint_prose", "\x1b[2mDNS and the general internet both work from here.\x1b[0m", 24},
		{"truecolor_prose", "\x1b[38;2;136;136;136mExpect: Either a trace that stops or confirmation.\x1b[0m", 28},
		{"bold_256_prose", "\x1b[1;38;5;208mFix: \x1b[0mVerify the destination service is listening on port 443.", 25},
		{"narrow_ui_glyphs", "· Check whether the endpoint needs a VPN ✓ ✗ ○ –", 20},
	}
	for _, tc := range fastCases {
		got, ok := appendWrappedColumnFast(nil, tc.input, tc.width)
		if !ok {
			t.Fatalf("%s: expected appendWrappedColumnFast ok=true", tc.name)
		}
		if want := referenceColumnRow(tc.width, tc.input); !slices.Equal(got, want) {
			t.Fatalf("%s: mismatch\ngot:  %q\nwant: %q", tc.name, got, want)
		}
		n, ok := countWrappedFast(tc.input, tc.width)
		if !ok {
			t.Fatalf("%s: expected countWrappedFast ok=true", tc.name)
		}
		if want := lipgloss.Height(lipgloss.NewStyle().Width(tc.width).Render(tc.input)); n != want {
			t.Fatalf("%s: countWrappedFast=%d want %d", tc.name, n, want)
		}
	}

	// Inputs that MUST fall back cleanly (ok == false) in appendWrappedColumnFast.
	fallbackCases := []struct {
		name  string
		input string
		width int
	}{
		{"zero_width", "abc", 0},
		{"cjk", "日本語テスト", 4},
		{"tab", "a\tb", 10},
		{"nbsp", "a\u00a0b", 10},
		{"unclosed_sgr", "\x1b[31mred text", 5},
		{"reverse_sgr", "\x1b[7mrev text\x1b[0m", 5},
		{"stacked_sgr", "\x1b[1m\x1b[31mbold red\x1b[0m", 5},
		{"styled_hyphen_overflow", "\x1b[2mRun: ifconfig -a\x1b[0m", 13},
		{"spaces_before_sgr_overflow", "\x1b[31mabc     \x1b[0m x", 5},
		{"narrow_ui_rune_overflow", "abc     \x1b[31m ✓✓✓\x1b[0m", 5},
	}
	for _, tc := range fallbackCases {
		if _, ok := appendWrappedColumnFast(nil, tc.input, tc.width); ok {
			t.Fatalf("%s: expected appendWrappedColumnFast fallback (ok=false)", tc.name)
		}
	}
	if _, ok := countWrappedFast("a\nb", 0); ok {
		t.Fatalf("countWrappedFast(width=0): expected ok=false")
	}
}

func TestWrapColumnFastRandomizedDifferentialParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261220, 742)) //nolint:gosec // deterministic PRNG for differential parity test
	tokens := []string{
		"a", "bc", "word", "ifconfig", "example.com:443", " ", "  ", "   ",
		"-", "--", "-a", "\n", "✓", "✗", "·", "–", "○", "日本語", "\t",
		"\x1b[2m", "\x1b[1m", "\x1b[31m", "\x1b[90m", "\x1b[38;5;242m",
		"\x1b[38;2;120;200;255m", "\x1b[1;38;2;255;128;0m", "\x1b[0m", "\x1b[m",
	}

	for iter := range 2500 {
		nTok := 1 + rng.IntN(16)
		var b strings.Builder
		open := false
		for range nTok {
			tok := tokens[rng.IntN(len(tokens))]
			// Keep most SGR spans balanced so we exercise the fast path heavily.
			if strings.HasPrefix(tok, "\x1b[") {
				if tok == "\x1b[0m" || tok == "\x1b[m" {
					open = false
				} else if open {
					b.WriteString("\x1b[0m")
					open = true
				} else {
					open = true
				}
			}
			b.WriteString(tok)
		}
		if open && rng.IntN(4) != 0 {
			b.WriteString("\x1b[0m")
		}
		s := b.String()
		w := 1 + rng.IntN(40)

		gotLines := appendColumnRow(nil, w, s)
		wantLines := referenceColumnRow(w, s)
		if !slices.Equal(gotLines, wantLines) {
			t.Fatalf("iter=%d width=%d input=%q\ncolumnRow mismatch:\ngot:  %q\nwant: %q",
				iter, w, s, gotLines, wantLines)
		}
		gotCost := rowCost(s, w)
		wantCost := lipgloss.Height(lipgloss.NewStyle().Width(w).Render(s))
		if gotCost != wantCost {
			t.Fatalf("iter=%d width=%d input=%q\nrowCost=%d want %d", iter, w, s, gotCost, wantCost)
		}
	}
}

func TestBodyLayoutReuseMatchesFreshRender(t *testing.T) {
	b := &testing.B{}
	for _, tc := range []struct {
		name     string
		rows     int
		width    int
		height   int
		deferred bool
		noSelect bool
	}{
		{"stacked_60x16", 20, 60, 16, false, false},
		{"stacked_79x20", 20, 79, 20, false, false},
		{"wide_80x12", 20, 80, 12, false, false},
		{"wide_120x40", 20, 120, 40, false, false},
		{"wide_120x40_100rows", 100, 120, 40, false, false},
		{"deferred_wide", 20, 120, 40, true, false},
		{"empty_right_rows", 20, 120, 40, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := benchChecksRowsModel(b, tc.rows, tc.width, tc.height)
			m.watch = true
			if tc.noSelect {
				m.selected = -1
			}
			shown, hp, hn := m.compactRows()

			// Exercise both shrinking (tryFull -> applyShrink) and growing
			// (bodyFloor -> tryFull -> budget, as in summaryOnScreen).
			for _, seq := range [][]int{
				{0, 28, 18, 10, 5, 0},
				{3, 5, 10, 0, 18, 8},
			} {
				var reused bodyLayout
				for _, budget := range seq {
					var fresh bodyLayout
					got := reused.render(&m, tc.deferred, budget, shown, hp, hn)
					want := fresh.render(&m, tc.deferred, budget, shown, hp, hn)
					if got != want {
						t.Fatalf("seq=%v budget=%d: reused bodyLayout diverged from fresh render\ngot:\n%s\nwant:\n%s",
							seq, budget, got, want)
					}
				}
			}
		})
	}
}
