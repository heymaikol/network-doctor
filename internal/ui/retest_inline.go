// The inline summary of a completed manual retest. It reads only the frozen
// retest pair, so no later Watch pass changes what it says. Callers show it
// while retestInlineShown holds, and the Actions menu opens the full comparison
// for as long as the pair exists.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// retestInlineTitle opens the summary. The screen and the lifecycle tests both
// name it, so its wording is part of the contract.
const retestInlineTitle = "Retest complete"

// retestInlineNameWidth caps the check-name column, so a long name cannot push
// the status pair and the kind off a row. It is wide enough for the probe names
// a target run produces, such as "Path MTU example.com:443".
const retestInlineNameWidth = 24

// retestInlineShown reports whether the inline summary may be drawn. A pair
// stays in place for the Actions menu, but once the generation moves on (an
// automatic Watch pass, a restart, a target switch or a newer retest) its run is
// no longer the one on screen, so the inline summary steps aside.
func (m *model) retestInlineShown() bool {
	return m.retestResult != nil && m.retestResult.gen == m.generation
}

// retestInlineLines is the summary of the retest pair in at most maxRows lines,
// each at most width columns (width <= 0 means no limit). It names only the rows
// that moved and counts the rest. When the moves do not all fit, the most
// significant ones are kept (see retestInlineRank). The kept rows read in check
// order. At one row it collapses to a single line. It returns nil when there is
// no pair or no room.
func (m model) retestInlineLines(width, maxRows int) []string {
	p := m.retestResult
	if p == nil || maxRows <= 0 {
		return nil
	}
	var moved []retestRow
	for _, r := range p.rows {
		if r.Kind != retestUnchanged {
			moved = append(moved, r)
		}
	}
	rest := len(p.rows) - len(moved)

	if maxRows == 1 {
		return []string{retestInlineOneLine(moved, rest, width)}
	}

	nameWidth := 0
	for _, r := range moved {
		nameWidth = max(nameWidth, min(lipgloss.Width(r.Name), retestInlineNameWidth))
	}
	rowLines := make([]string, len(moved))
	for i, r := range moved {
		rowLines[i] = retestInlineRow(r, nameWidth, width)
	}
	tail := ""
	if rest > 0 {
		tail = retestInlineFit("  "+retestInlineChecks(rest)+" unchanged", width)
	}

	if maxRows == 2 && len(moved) > 0 {
		return []string{retestInlineFit(retestInlineTitle, width), retestInlineTwoRowBody(moved, nameWidth, width)}
	}

	body := rowLines
	if tail != "" {
		body = append(body, tail)
	}
	if 1+len(body) <= maxRows {
		return append([]string{retestInlineFit(retestInlineTitle, width)}, body...)
	}

	// Too many rows for the budget. The most significant move always stays, so a
	// regression survives even a two-line budget. The count of the moves it hides
	// is kept whenever a line can carry it, and the unchanged count last.
	title := retestInlineFit(retestInlineTitle, width)
	keepTail := tail != "" && maxRows >= 4
	shown := maxRows - 2
	if keepTail {
		shown = maxRows - 3
	}
	out := append([]string{title}, retestInlineKeep(moved, rowLines, shown)...)
	out = append(out, retestInlineFit(fmt.Sprintf("  %d more changed, see Actions", len(moved)-shown), width))
	if keepTail {
		out = append(out, tail)
	}
	return out
}

// retestInlineRow is one moved row: name, status pair and kind. On a row too
// narrow for the name, the name is dropped first, since the pair and the kind
// are what the row says.
func retestInlineRow(r retestRow, nameWidth, width int) string {
	line, _ := retestInlineRowWithin(r, nameWidth, width)
	return retestInlineFit(line, width)
}

// retestInlineRowWithin is one moved row as the multi-line summary draws it, and
// whether it fits the width without being cut. The name goes first when the row
// is too wide with it. A row that still does not fit is reported as not fitting.
func retestInlineRowWithin(r retestRow, nameWidth, width int) (string, bool) {
	pair := r.Before + " -> " + r.After
	kind := r.Kind.String()
	name := ansi.Truncate(r.Name, nameWidth, "")
	line := "  " + name + strings.Repeat(" ", nameWidth-lipgloss.Width(name)) + "  " + pair + "  " + kind
	if width > 0 && lipgloss.Width(line) > width {
		line = "  " + pair + "  " + kind
	}
	return line, width <= 0 || lipgloss.Width(line) <= width
}

// retestInlineTwoRowBody is the line under the title at a two-row budget. The row
// as the multi-line summary draws it is kept while it fits whole, with its count
// after it. Otherwise the best complete form of the top move is drawn, so a count,
// a word or the transition is never cut.
func retestInlineTwoRowBody(moved []retestRow, nameWidth, width int) string {
	top := retestInlineTop(moved)
	hidden := len(moved) - 1
	row, fits := retestInlineRowWithin(moved[top], nameWidth, width)
	if fits {
		if hidden == 0 {
			return row
		}
		withCount := row + fmt.Sprintf("  (%d more changed, see Actions)", hidden)
		if width <= 0 || lipgloss.Width(withCount) <= width {
			return withCount
		}
	}
	return retestInlineTwoRowForm(moved[top], hidden, width)
}

// retestInlineTwoRowForm is the best complete one-line form of the top move, drawn
// under the title with the same indent as a row. It is chosen by the same ranking
// as the one-line summary, with no title of its own.
func retestInlineTwoRowForm(top retestRow, hidden, width int) string {
	var best string
	bestKey, found := 0, false
	for _, f := range retestInlineOneLineForms(hidden) {
		if f.title != 0 {
			continue
		}
		line := "  " + retestInlineOneLineText(top, hidden, f)
		if width > 0 && lipgloss.Width(line) > width {
			continue
		}
		if key := retestInlineOneLineKey(f); !found || key > bestKey {
			best, bestKey, found = line, key, true
		}
	}
	if found {
		return best
	}
	return retestInlineFit("  "+top.Before+"->"+top.After+" "+top.Kind.String(), width)
}

// retestInlineOneLineForm is one way the one-line form can be drawn. Each field
// is an option in a fixed ranking, so a form is compared with another by the
// first field where they differ (see retestInlineOneLineKey).
type retestInlineOneLineForm struct {
	title   int  // 2 full title, 1 short title, 0 no title
	name    int  // 1 full check name, 0 no name (a name is never cut)
	count   int  // 3 "N more changed", 2 "+N more", 1 "+N", 0 no count
	spaced  bool // the arrow keeps its spaces
	pointer bool // ", see Actions"
}

// retestInlineOneLineKey ranks a form. The hidden count outranks everything, then
// the spaced arrow, then the title, then the count's wording, then the name, then
// the pointer. The arrow outranks the title, so a title is shortened or dropped
// before the arrow is compacted, and only a count makes the arrow compact. The
// transition and kind are in every form, so they are not ranked.
func retestInlineOneLineKey(f retestInlineOneLineForm) int {
	hasCount, spaced, pointer := 0, 0, 0
	if f.count > 0 {
		hasCount = 1
	}
	if f.spaced {
		spaced = 1
	}
	if f.pointer {
		pointer = 1
	}
	return hasCount*96 + spaced*48 + f.title*16 + f.count*4 + f.name*2 + pointer
}

// retestInlineOneLineText draws one form of the one-line summary. The counts are
// whole strings, never cut, and the arrow is spaced or compact as the form says.
func retestInlineOneLineText(top retestRow, hidden int, f retestInlineOneLineForm) string {
	title := [...]string{"", "Retest: ", retestInlineTitle + ": "}[f.title]
	name := ""
	if f.name == 1 {
		name = top.Name + " "
	}
	arrow := "->"
	if f.spaced {
		arrow = " -> "
	}
	move := top.Before + arrow + top.After + " " + top.Kind.String()
	count := ""
	switch f.count {
	case 3:
		count = fmt.Sprintf(", %d more changed", hidden)
	case 2:
		count = fmt.Sprintf(", +%d more", hidden)
	case 1:
		count = fmt.Sprintf(", +%d", hidden)
	}
	pointer := ""
	if f.pointer {
		pointer = ", see Actions"
	}
	return title + name + move + count + pointer
}

// retestInlineOneLineForms is every form the one-line summary may take.
func retestInlineOneLineForms(hidden int) []retestInlineOneLineForm {
	counts := []int{0}
	if hidden > 0 {
		counts = []int{3, 2, 1, 0}
	}
	var forms []retestInlineOneLineForm
	for _, title := range []int{2, 1, 0} {
		for _, name := range []int{1, 0} {
			for _, count := range counts {
				for _, spaced := range []bool{true, false} {
					for _, pointer := range []bool{true, false} {
						forms = append(forms, retestInlineOneLineForm{title: title, name: name, count: count, spaced: spaced, pointer: pointer})
					}
				}
			}
		}
	}
	return forms
}

// retestInlineOneLine is the single line a one-row budget gets, at most width
// columns (width <= 0 means no limit). It draws every form, keeps the ones that
// fit, and takes the best of them by retestInlineOneLineKey. A count is never
// cut: a form with a partial count does not fit, so it is never chosen. The
// transition and kind survive down to the width of the compact move.
func retestInlineOneLine(moved []retestRow, rest, width int) string {
	if len(moved) == 0 {
		return retestInlineUnchangedLine(rest, width)
	}
	top := moved[retestInlineTop(moved)]
	hidden := len(moved) - 1
	best, bestKey, found := "", -1, false
	for _, f := range retestInlineOneLineForms(hidden) {
		line := retestInlineOneLineText(top, hidden, f)
		if width > 0 && lipgloss.Width(line) > width {
			continue
		}
		if key := retestInlineOneLineKey(f); !found || key > bestKey {
			best, bestKey, found = line, key, true
		}
	}
	if found {
		return best
	}
	// Even the bare compact move does not fit, so the transition is cut. That is
	// the last resort below its own width, and no count is shown in it.
	return retestInlineFit(top.Before+"->"+top.After+" "+top.Kind.String(), width)
}

// retestInlineUnchangedLine is the one-line form of a retest that moved nothing:
// how many checks it kept. The title drops first, then the pointer to the Actions
// menu, and the count stays whole for as long as a short form of it fits.
func retestInlineUnchangedLine(total, width int) string {
	checks := retestInlineChecks(total)
	candidates := []string{
		retestInlineTitle + ": " + checks + " unchanged, see Actions",
		retestInlineTitle + ": " + checks + " unchanged",
		checks + " unchanged, see Actions",
		checks + " unchanged",
		fmt.Sprintf("%d unchanged", total),
	}
	for _, c := range candidates {
		if width <= 0 || lipgloss.Width(c) <= width {
			return c
		}
	}
	return retestInlineFit(candidates[len(candidates)-1], width)
}

// retestInlineTop is the index of the most significant move. Among equal ranks
// the first in check order wins, as it does in retestInlineKeep.
func retestInlineTop(moved []retestRow) int {
	best := 0
	for i := range moved {
		if retestInlineRank(moved[i].Kind) < retestInlineRank(moved[best].Kind) {
			best = i
		}
	}
	return best
}

// retestInlineRank orders the moves by what a reader most needs to know, most
// important first: regressed, improved, newly observable, no longer observable,
// cause changed, detail changed, changed (an unordered status move), and last
// evidence changed alone.
func retestInlineRank(k retestKind) int {
	switch k {
	case retestRegressed:
		return 0
	case retestImproved:
		return 1
	case retestNewlyObservable:
		return 2
	case retestNoLongerObservable:
		return 3
	case retestCauseChanged:
		return 4
	case retestDetailChanged:
		return 5
	case retestStatusChanged:
		return 6
	case retestEvidenceChanged:
		return 7
	}
	return 8
}

// retestInlineKeep returns the lines of the n most significant moves. Among equal
// ranks the check order decides, and the kept lines come back in check order.
func retestInlineKeep(moved []retestRow, lines []string, n int) []string {
	idx := make([]int, len(moved))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		return cmp.Compare(retestInlineRank(moved[a].Kind), retestInlineRank(moved[b].Kind))
	})
	idx = idx[:n]
	slices.Sort(idx)
	out := make([]string, 0, n)
	for _, i := range idx {
		out = append(out, lines[i])
	}
	return out
}

// retestInlineChecks is a count of checks with the noun in the right number.
func retestInlineChecks(n int) string {
	if n == 1 {
		return "1 check"
	}
	return fmt.Sprintf("%d checks", n)
}

// retestInlineFit cuts a line to width columns, and leaves it whole when width is
// unknown.
func retestInlineFit(s string, width int) string {
	if width <= 0 {
		return s
	}
	return ansi.Truncate(s, width, "")
}
