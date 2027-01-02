// The notice that a newer release exists: one row at the top of the main screen
// and a screen that says how to update. Nothing here installs anything.

package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// updateBannerMinRows is the shortest terminal that gives a row to the banner.
const updateBannerMinRows = 16

// updateTag is the shortest highlighted notice, for a context line that the
// full one would push onto another row.
func (m *model) updateTag() string {
	text := "Update " + m.updateLatest
	if key := m.keys.label(ctxList, actUpdate); key != "" {
		text += " · " + key
	}
	return m.st.title.Reverse(true).Render(" " + text + " ")
}

// updateLabel is the highlighted notice. A narrow terminal gets shorter
// wording, which keeps the key.
func (m *model) updateLabel() string {
	text := "Update available: " + m.updateLatest
	if key := m.keys.label(ctxList, actUpdate); key != "" {
		long := text + " · " + key + " how to update"
		if m.width > 0 && textWidth(long) > m.width-2 {
			long = text + " · " + key + " how to"
		}
		text = long
	}
	if m.width > 0 && textWidth(text) > m.width-2 {
		return m.updateTag()
	}
	return m.st.title.Reverse(true).Render(" " + text + " ")
}

// layout is layoutRows with the update notice placed where it costs the run
// nothing: on a row of its own above the screen, else on the context line, else
// nowhere, where Actions and Help still offer it. It reports what layoutRows
// reports without a notice, so a notice never changes which answer is picked.
// ponytail: up to three renders a frame, only while an update is waiting.
func (m *model) layout(elaborate bool) (string, bool) {
	if m.updateLatest == "" {
		return m.layoutRows(elaborate)
	}
	quiet := *m
	quiet.noNotice = true
	bare, kept := quiet.layoutRows(elaborate)
	// The line that counts the folded checks says what the run found, too. Its
	// end stands for it, since a narrow window wraps it. Reasons that stand
	// whole without the notice stay whole with it.
	whole := quiet.wholeReasonsOn(bare)
	keeps := func(screen string) bool {
		if strings.Contains(bare, " expand)") && !strings.Contains(screen, " expand)") {
			return false
		}
		return !whole || quiet.wholeReasonsOn(screen)
	}
	if kept && (m.height <= 0 || m.height >= updateBannerMinRows) {
		// The row comes out of the budget the copy works with, and a shorter
		// budget can also shorten the answer itself.
		under := quiet
		if under.height > 0 {
			under.height--
		}
		if rows, ok := under.layoutRows(elaborate); ok && under.answerBlockFor(elaborate) == m.answerBlockFor(elaborate) && keeps(rows) {
			return m.updateLabel() + "\n" + rows, true
		}
	}
	// On the context line it may take a row from the Checks list, or one the
	// screen leaves empty.
	out, ok := m.layoutRows(elaborate)
	added := m.headerRows() - quiet.headerRows()
	if ok == kept && keeps(out) && (kept || added == 0 || m.height <= 0 || strings.Count(strings.TrimRight(bare, "\n"), "\n")+1+added <= m.height) {
		return out, ok
	}
	return bare, kept
}

func (m *model) headerRows() int {
	if h := m.headerView(); h != "" {
		return lipgloss.Height(h)
	}
	return 0
}

// updateText is what the update screen says. netdoc cannot tell how it was
// installed, so it lists the ways and leaves the choice to the reader.
func (m *model) updateText() string {
	return strings.Join([]string{
		fmt.Sprintf("You have v%s. netdoc does not install updates itself.", strings.TrimPrefix(m.version, "v")),
		"",
		"Update the way you installed it:",
		"  Homebrew: brew upgrade network-doctor",
		"  Scoop: scoop update network-doctor",
		"  AUR: update network-doctor or network-doctor-bin",
		"  Package or file you downloaded: download the new one and replace the old",
		"",
		"Steps: https://networkdoctor.dev/docs/installation/",
		"What changed: https://github.com/heymaikol/network-doctor/releases/latest",
		"",
		"To turn this notice off, set NETDOC_NO_UPDATE_CHECK=1.",
	}, "\n")
}
