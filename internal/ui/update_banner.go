// The notice that a newer release exists: one row at the top of the main screen
// and a screen that says how to update. Nothing here installs anything.

package ui

import (
	"fmt"
	"strings"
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
	if m.width > 2 {
		text = truncateText(text, m.width-2, "…")
	}
	return m.st.title.Reverse(true).Render(" " + text + " ")
}

// layout is the main screen, layoutRows, with the notice on a row of its own
// above it when that costs the screen neither words of the answer nor the Checks
// section. Otherwise the screen stands as it is, with the notice on its context
// line. It reports what layoutRows reports: whether the body survived.
func (m *model) layout(elaborate bool) (string, bool) {
	out, kept := m.layoutRows(elaborate)
	if !kept || m.updateLatest == "" || m.height > 0 && m.height < updateBannerMinRows {
		return out, kept
	}
	// The row comes out of the budget the copy works with.
	under := *m
	under.bannered = true
	if under.height > 0 {
		under.height--
	}
	// A shorter budget can also shorten the answer itself.
	if rows, ok := under.layoutRows(elaborate); ok && under.answerBlockFor(elaborate) == m.answerBlockFor(elaborate) {
		return m.updateLabel() + "\n" + rows, true
	}
	return out, kept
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
