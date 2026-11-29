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
func (m model) retestInlineShown() bool {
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
	if maxRows == 2 {
		line := retestInlineKeep(moved, rowLines, 1)[0]
		if hidden := len(moved) - 1; hidden > 0 {
			line = retestInlineFit(line+fmt.Sprintf("  (%d more changed, see Actions)", hidden), width)
		}
		return []string{title, line}
	}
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
	pair := r.Before + " -> " + r.After
	kind := r.Kind.String()
	name := ansi.Truncate(r.Name, nameWidth, "")
	line := "  " + name + strings.Repeat(" ", nameWidth-lipgloss.Width(name)) + "  " + pair + "  " + kind
	if width > 0 && lipgloss.Width(line) > width {
		line = "  " + pair + "  " + kind
	}
	return retestInlineFit(line, width)
}

// retestInlineOneLineStep is one step of the one-line form's degradation. Each step
// gives up one more thing, in the order the owner set: the pointer to the full
// comparison, then the long count, then the check name, then the title, which is
// shortened and then dropped. The transition and kind are never given up.
type retestInlineOneLineStep struct {
	title     int  // 0 full title, 1 short title, 2 no title
	name      int  // 0 full name, 1 shortened to fit, 2 omitted
	longCount bool // ", N more changed" rather than ", +N more"
	pointer   bool // ", see Actions"
}

// retestInlineOneLineSteps is the order of degradation, from the most to the least
// said.
var retestInlineOneLineSteps = []retestInlineOneLineStep{
	{title: 0, name: 0, longCount: true, pointer: true},
	{title: 0, name: 0, longCount: true},
	{title: 0, name: 0},
	{title: 0, name: 1},
	{title: 0, name: 2},
	{title: 1, name: 2},
	{title: 2, name: 2},
}

// retestInlineOneLine is the single line a one-row budget gets, at most width
// columns (width <= 0 means no limit). It takes the first step that fits. The
// transition and kind are in every step. Below the full title's width the short
// title is used, and the title goes before the count does.
func retestInlineOneLine(moved []retestRow, rest, width int) string {
	if len(moved) == 0 {
		return retestInlineUnchangedLine(rest, width)
	}
	top := moved[retestInlineTop(moved)]
	move := top.Before + " -> " + top.After + " " + top.Kind.String()
	if width > 0 && lipgloss.Width(move) > width {
		// The spaced arrow does not fit with its kind. The spaces around the arrow
		// go, so the whole kind word still fits. At and above the spaced width the
		// arrow keeps its spaces.
		move = top.Before + "->" + top.After + " " + top.Kind.String()
	}
	hidden := len(moved) - 1
	titles := [...]string{retestInlineTitle + ": ", "Retest: ", ""}
	var line string
	for _, step := range retestInlineOneLineSteps {
		count := ""
		if hidden > 0 {
			if step.longCount {
				count = fmt.Sprintf(", %d more changed", hidden)
			} else {
				count = fmt.Sprintf(", +%d more", hidden)
			}
		}
		pointer := ""
		if step.pointer {
			pointer = ", see Actions"
		}
		title := titles[step.title]
		name := ""
		switch step.name {
		case 0:
			name = top.Name + " "
		case 1:
			if width > 0 {
				if room := width - lipgloss.Width(title+move+count+pointer) - 1; room >= min(3, lipgloss.Width(top.Name)) {
					name = ansi.Truncate(top.Name, room, "") + " "
				}
			}
		}
		line = title + name + move + count + pointer
		if width <= 0 || lipgloss.Width(line) <= width {
			return line
		}
	}
	return retestInlineFit(line, width)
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
