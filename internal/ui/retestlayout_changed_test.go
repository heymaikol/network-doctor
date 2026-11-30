package ui

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// retestlayoutManyChanged is the screen with a retest pair that moved every check
// on the real probe plan from pass to fail. The live screen under it is still the
// healthy plain run, so only the pair is constructed; the layout invariants checked
// here do not depend on the live answer. The pair has more moves than any short
// screen can name, so the summary has to count what it hides.
func retestlayoutManyChanged(t *testing.T, m model) model {
	t.Helper()
	probes := diagnostic.ProbePlan(mustTarget(t, "example.com:443"), diagnostic.DefaultPublicDNS, true)
	before := retestCompleteRun(probes)
	after := make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(before))
	for id := range before {
		after[id] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: "timeout", Dur: time.Millisecond}
	}
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("the many-changed runs did not compare")
	}
	m.retestResult = &retestPair{before: b, after: a, rows: rows, gen: m.generation}
	return m
}

// retestlayoutHiddenCount reads the hidden-move count from every form the summary
// takes: ", N more changed", ", +N more", and the multi-line "N more changed, see
// Actions" and its parenthesised variant.
var retestlayoutHiddenCount = regexp.MustCompile(`\+?(\d+) more\b`)

// retestlayoutPlusCount reads the hidden count in the short form, ", +N", which
// carries no word after the number.
var retestlayoutPlusCount = regexp.MustCompile(`(?:^|[ ,])\+(\d+)\b`)

// retestlayoutSummaryCounts reads the summary's own counts from the screen: the
// moves it names, and the changed rows it says it hides. The summary is found by
// any of its parts: a transition ("PASS -> FAIL"), a hidden count, or a title. The
// title is optional, since the one-line form drops it at narrow widths, and the
// Actions pointer may drop too, so neither is required. ok is false only when no
// part of a summary is on the screen.
func retestlayoutSummaryCounts(screen string) (named, hidden int, ok bool) {
	for _, line := range strings.Split(screen, "\n") {
		if strings.Contains(line, "->") {
			named++
			ok = true
		}
		m := retestlayoutHiddenCount.FindStringSubmatch(line)
		if m == nil {
			m = retestlayoutPlusCount.FindStringSubmatch(line)
		}
		if m != nil {
			n, _ := strconv.Atoi(m[1])
			hidden = n
			ok = true
		}
	}
	if strings.Contains(screen, retestInlineTitle) || strings.Contains(screen, "Retest: ") {
		ok = true
	}
	return named, hidden, ok
}

// TestRetestlayoutManyChangedCountsWhatItHides: when a retest moves more checks
// than the summary has room for, the summary names some of them and counts the
// rest, so named plus hidden is the number of moves. It fits every approved size.
// In this run the summary is drawn at some sizes and not others, so the test does
// not require it at any particular size. It requires at least one drawn size, or
// the counts would prove nothing.
func TestRetestlayoutManyChangedCountsWhatItHides(t *testing.T) {
	base := retestlayoutManyChanged(t, completePlainRun(t, &tuiLink{}))
	moved := len(base.retestResult.rows)
	drawn := 0
	t.Cleanup(func() {
		if drawn == 0 {
			t.Error("no size drew the summary, so the counts prove nothing")
		}
	})
	for _, w := range retestlayoutWidths {
		for _, h := range retestlayoutHeights {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				assertViewFits(t, m)
				screen := ansi.Strip(m.View())
				if lost := retestlayoutAnswerLost(m, screen); len(lost) > 0 {
					t.Errorf("the answer lost %q under a many-changed retest:\n%s", lost, screen)
				}
				if !slices.Contains(menuNames(m), "Compare with last retest") {
					t.Errorf("Actions has no comparison row: %v", menuNames(m))
				}
				named, hidden, ok := retestlayoutSummaryCounts(screen)
				if !ok {
					// The summary must draw at every 20-row size and at 70x12, so a
					// missing summary there is a failure, not a silent skip.
					if h == 20 || (w == 70 && h == 12) {
						t.Errorf("no summary on a %dx%d screen, where the summary must draw:\n%s", w, h, screen)
					}
					return
				}
				drawn++
				if named+hidden != moved {
					t.Errorf("the summary names %d and hides %d, but %d checks moved:\n%s", named, hidden, moved, screen)
				}
			})
		}
	}
}

// TestRetestlayoutSummaryNamesReadInCheckOrder: the rows the summary keeps read
// in check order, the same order the comparison and the Checks table use, at the
// widths where the row names are shown.
func TestRetestlayoutSummaryNamesReadInCheckOrder(t *testing.T) {
	base := retestlayoutManyChanged(t, completePlainRun(t, &tuiLink{}))
	order := make(map[string]int, len(base.retestResult.rows))
	for i, r := range base.retestResult.rows {
		order[r.Name] = i
	}
	for _, w := range []int{80, 100, 120} {
		for _, h := range []int{20} {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				m, _ := sized(t, base, w, h)
				if _, _, ok := retestlayoutSummaryCounts(ansi.Strip(m.View())); !ok {
					t.Fatal("no summary is drawn, so there is no order to read")
				}
				prev := -1
				for _, line := range strings.Split(ansi.Strip(m.View()), "\n") {
					if !strings.Contains(line, " -> ") {
						continue
					}
					name, _, _ := strings.Cut(strings.TrimSpace(line), "  ")
					i, known := order[name]
					if !known {
						t.Errorf("summary row %q is not a check on this run", name)
						continue
					}
					if i <= prev {
						t.Errorf("summary row %q is out of check order after row %d:\n%s", name, prev, ansi.Strip(m.View()))
					}
					prev = i
				}
			})
		}
	}
}

// TestRetestlayoutAllUnchangedSaysSo: a retest that moved nothing says how many
// checks it checked and does not claim a change, at a height that shows the
// summary.
func TestRetestlayoutAllUnchangedSaysSo(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	checked := len(base.retestResult.rows)
	for _, w := range retestlayoutWidths {
		t.Run(fmt.Sprintf("%dx20", w), func(t *testing.T) {
			m, _ := sized(t, base, w, 20)
			assertViewFits(t, m)
			screen := ansi.Strip(m.View())
			want := fmt.Sprintf("%d checks unchanged", checked)
			if !strings.Contains(screen, want) {
				t.Errorf("the summary does not say %q:\n%s", want, screen)
			}
			if named, hidden, ok := retestlayoutSummaryCounts(screen); ok && (named != 0 || hidden != 0) {
				t.Errorf("an all-unchanged retest names %d moved rows and hides %d:\n%s", named, hidden, screen)
			}
		})
	}
}

// TestRetestlayoutSummaryCountsReadsEveryForm: the count helper reads every form
// the one-line summary takes at narrow widths: the full title, the short title,
// and no title at all, with the count as ", N more changed" or ", +N more", and
// the Actions pointer present or dropped. Red before the helper reads the title
// as optional and the short count: the no-title and "+N more" forms come back
// not drawn, so a count check would skip them silently.
func TestRetestlayoutSummaryCountsReadsEveryForm(t *testing.T) {
	cases := []struct {
		name          string
		screen        string
		named, hidden int
	}{
		{"full title, long count", "Retest complete: Interface PASS -> FAIL regressed, 12 more changed", 1, 12},
		{"full title, no count", "Retest complete: Interface PASS -> FAIL regressed, see Actions", 1, 0},
		{"short title, short count", "Retest: Interface PASS -> FAIL regressed, +12 more", 1, 12},
		{"no title, short count, pointer", "Interface PASS -> FAIL regressed, +12 more, see Actions", 1, 12},
		{"multi-line, pointer", "  Interface  PASS -> FAIL  regressed\n  6 more changed, see Actions", 1, 6},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			named, hidden, ok := retestlayoutSummaryCounts(c.screen)
			if !ok {
				t.Fatalf("the summary %q is not detected, so a count check would skip it silently", c.screen)
			}
			if named != c.named || hidden != c.hidden {
				t.Errorf("counts = (named %d, hidden %d), want (named %d, hidden %d) for %q", named, hidden, c.named, c.hidden, c.screen)
			}
		})
	}
}

// TestRetestlayoutSummaryCountsRecognizesCompactForms: the count helper recognizes
// the compact arrow, "PASS->FAIL", as a transition, and the ", +N" count without
// the word "more", as a hidden count. Each fixture is one representation the
// one-line summary takes at narrow widths. Red at db5d2256: the compact arrow is
// not counted as a named row, and ", +N" is not read as a hidden count.
func TestRetestlayoutSummaryCountsRecognizesCompactForms(t *testing.T) {
	cases := []struct {
		name          string
		screen        string
		named, hidden int
	}{
		{"compact arrow, +N count, full title", "Retest complete: TCP example.com:443 PASS->FAIL regressed, +2", 1, 2},
		{"compact arrow, +N count, no title", "PASS->FAIL regressed, +12", 1, 12},
		{"spaced arrow, +N count, short title", "Retest: PASS -> FAIL regressed, +2", 1, 2},
		{"compact arrow, no count", "PASS->FAIL regressed", 1, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			named, hidden, ok := retestlayoutSummaryCounts(c.screen)
			if !ok {
				t.Fatalf("the summary %q is not detected, so a count check would skip it silently", c.screen)
			}
			if named != c.named || hidden != c.hidden {
				t.Errorf("counts = (named %d, hidden %d), want (named %d, hidden %d) for %q", named, hidden, c.named, c.hidden, c.screen)
			}
		})
	}
}
