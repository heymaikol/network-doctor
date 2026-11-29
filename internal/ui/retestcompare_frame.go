package ui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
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
	m.retestVP = viewport.New(max(m.width, 1), max(m.height-4, 1))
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
		m.retestVP.Height = max(m.height-4, 1)
	}
	m.retestVP.SetContent(retestViewerOf(m.retestView, m.retestVP.Width))
	m.retestVP.SetYOffset(offset)
}

// handleRetestViewKey drives the open comparison: esc or q closes it, and the
// arrows and page keys scroll it.
func (m model) handleRetestViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.retestView = nil
	case "up", "k":
		m.retestVP.ScrollUp(1)
	case "down", "j":
		m.retestVP.ScrollDown(1)
	case "pgup":
		m.retestVP.PageUp()
	case "pgdown":
		m.retestVP.PageDown()
	}
	return m, nil
}

// retestCompareView is the comparison's frame: its title, the scrolled text, the
// position and the keys.
func (m model) retestCompareView() string {
	header := m.st.title.Render("Retest comparison")
	top, bottom, lines := m.retestVP.YOffset+1, m.retestVP.YOffset+m.retestVP.Height, m.retestVP.TotalLineCount()
	if bottom > lines {
		bottom = lines
	}
	if top > bottom {
		top = bottom
	}
	context := m.st.faint.Render(fmt.Sprintf("lines %d-%d of %d", top, bottom, lines))
	footer := helpKeys(m.st, m.width, "↑/↓", "scroll", "pgup/pgdn", "page", "esc/q", "back")
	if m.width > 0 {
		header = ansi.Truncate(header, m.width, "")
		context = ansi.Truncate(context, m.width, "")
	}
	return header + "\n" + m.retestVP.View() + "\n" + context + "\n" + footer
}
