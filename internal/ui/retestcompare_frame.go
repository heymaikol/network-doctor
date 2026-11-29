package ui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// menuOnly reports whether an action is reached only from the Actions menu, so
// it has no key to bind.
func menuOnly(act keyAction) bool {
	return act == actRescanNetwork || act == actCompareRetest
}

// openRetestCompare opens the full comparison of the last retest. The viewer keeps
// the pair it was opened with, so a later retest cannot change the text under it.
func (m model) openRetestCompare() (tea.Model, tea.Cmd) {
	if m.retestResult == nil {
		return m, nil
	}
	m.retestView = m.retestResult
	m.retestVP = viewport.New(max(m.width, 1), 20)
	m.retestVP.KeyMap = viewport.KeyMap{}
	m.refreshRetestCompare()
	return m, nil
}

// refreshRetestCompare rewraps the open comparison to the current size and keeps
// the reader's place in it.
func (m *model) refreshRetestCompare() {
	if m.retestView == nil {
		return
	}
	offset := m.retestVP.YOffset
	m.retestVP.Width = max(m.width, 1)
	if m.height > 0 {
		m.retestVP.Height = m.retestCompareRows()
	}
	m.retestVP.SetContent(retestViewerOf(m.retestView, m.retestVP.Width))
	m.retestVP.SetYOffset(offset)
}

// handleRetestViewKey drives the open comparison through the viewer's key
// bindings, the same actions the Check details viewer answers to, so the active
// preset decides which key does what.
func (m model) handleRetestViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	act, pending := m.resolveKey(ctxViewer, msg.String())
	m.pendingKeys = pending
	if len(pending) > 0 {
		return m, nil
	}
	switch act {
	case actClearFilter, actBack:
		m.retestView = nil
	case actUp:
		m.retestVP.ScrollUp(1)
	case actDown:
		m.retestVP.ScrollDown(1)
	case actTop:
		m.retestVP.GotoTop()
	case actBottom:
		m.retestVP.GotoBottom()
	case actPageUp:
		m.retestVP.PageUp()
	case actPageDown:
		m.retestVP.PageDown()
	case actHalfPageUp:
		m.retestVP.HalfPageUp()
	case actHalfPageDown:
		m.retestVP.HalfPageDown()
	}
	return m, nil
}

// retestCompareFooter names the keys the comparison answers to, from the active
// preset, in the same order the Check details viewer lists them.
func (m model) retestCompareFooter() string {
	var kv []string
	addPair := func(a, b keyAction, desc string) {
		if label := m.keys.pairLabel(ctxViewer, a, b); label != "" {
			kv = append(kv, label, desc)
		}
	}
	addPair(actUp, actDown, "scroll")
	addPair(actPageUp, actPageDown, "page")
	addPair(actTop, actBottom, "top/bottom")
	addPair(actClearFilter, actBack, "back")
	return m.chordHint(helpKeys(m.st, m.width, kv...))
}

// retestCompareChrome is what frames the scrolled text at the current size: the
// title and the key footer as they render. The position line between them is
// always one row.
func (m model) retestCompareChrome() (header, footer string) {
	header = m.st.title.Render("Retest comparison")
	if m.width > 0 {
		header = ansi.Truncate(header, m.width, "")
	}
	// The quit notice takes the footer's place, as it does for the other overlays,
	// so an armed Ctrl+C is never hidden behind the comparison's keys.
	return header, m.quitNoticeFooter(m.retestCompareFooter())
}

// retestCompareRows is how many rows the scrolled text may take: the terminal less
// the measured title, position line and footer, so the frame is as tall as the
// terminal.
func (m model) retestCompareRows() int {
	header, footer := m.retestCompareChrome()
	return max(m.height-lipgloss.Height(header)-1-lipgloss.Height(footer), 1)
}

// retestCompareView is the comparison's frame: its title, the scrolled text, the
// position and the keys.
func (m model) retestCompareView() string {
	header, footer := m.retestCompareChrome()
	top, bottom, lines := m.retestVP.YOffset+1, m.retestVP.YOffset+m.retestVP.Height, m.retestVP.TotalLineCount()
	if bottom > lines {
		bottom = lines
	}
	if top > bottom {
		top = bottom
	}
	context := m.st.faint.Render(fmt.Sprintf("lines %d-%d of %d", top, bottom, lines))
	if m.width > 0 {
		context = ansi.Truncate(context, m.width, "")
	}
	return header + "\n" + m.retestVP.View() + "\n" + context + "\n" + footer
}
