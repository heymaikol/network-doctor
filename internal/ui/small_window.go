package ui

import (
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// One rule for everything that takes the keyboard from the result: it opens
// where its title, three lines of it and its way out fit, and otherwise a
// message says no and nothing changes. When the window shrinks under something
// that is open, it says so, keeps everything as it is, and only its way out
// works until there is room again. A key that would only change something the
// window has no room for is refused the same way. A window whose size is not
// known has room for nothing. The list of keys is only read, so one line of it
// and its way out are enough.
const (
	viewMinCols = 20
	viewMinRows = 5
)

// overlay names what has the keyboard instead of the result, or "". The order
// is the one in which routeKey gives keys away.
func (m *model) overlay() string {
	switch {
	case m.helping:
		return "help"
	case m.confirmTool != nil:
		return "the question"
	case m.verifying:
		return "the SSH form"
	case m.theming:
		return "the themes"
	case m.entering:
		return "an address"
	case m.incidentViewing:
		return "incidents"
	case m.retestView != nil:
		return "the comparison"
	case m.detailsViewing && m.why != nil:
		return "the reasons"
	case m.detailsViewing:
		return "details"
	case m.viewing:
		return "the output"
	case m.actionsOpen:
		return "actions"
	}
	return ""
}

// overlayFits says whether the window shows enough of it to use and to leave.
func (m *model) overlayFits() bool {
	cols, rows := viewMinCols, viewMinRows
	switch {
	case m.overlay() == "actions":
		return m.compactActionsCanFit()
	case m.helping:
		rows = 2
	case m.confirmTool != nil:
		// Nobody can agree to half a question: the headline, all of it, the keys.
		rows = lipgloss.Height(m.wrap(m.confirmText())) + 2
	case m.verifying:
		cols, rows = 40, 10
	}
	if keys := m.dialogKeys(); keys != nil && lipgloss.Width(m.shortKeys(keys)) > m.width {
		return false
	}
	exit, _ := m.overlayExit()
	return exit != "" && m.width >= cols && m.height >= rows
}

var (
	promptKeys = []string{"↑/↓", "history", "enter", "run", "esc", "back"}
	themeKeys  = []string{"↑/↓", "preview", "enter", "keep", "esc", "cancel"}
	askKeys    = []string{"y", "run", "esc", "cancel"}
)

// dialogKeys is what a dialog names below itself. The key that acts and the one
// that leaves come last, and where they do not fit together neither is asked.
func (m *model) dialogKeys() []string {
	switch m.overlay() {
	case "the question":
		return askKeys
	case "the themes":
		return themeKeys
	case "an address":
		return promptKeys
	}
	return nil
}

// shortKeys are those two in the rows there are, closer together in one row.
func (m *model) shortKeys(keys []string) string {
	keys = keys[len(keys)-4:]
	if row := renderHelpKeys(&m.st, m.width, keys...); lipgloss.Height(row) <= m.keyRows() {
		return row
	}
	return renderHelpKeys(&m.st, 0, keys[:2]...) + "  " + renderHelpKeys(&m.st, 0, keys[2:]...)
}

// keyRows is how many rows of a short window go to the keys of a dialog.
func (m *model) keyRows() int { return max(m.height/6, 1) }

// overlayExit is a key that leaves it, with what the key does, as far as the
// two fit the width. The key is "" where none is set or none fits.
func (m *model) overlayExit() (key, does string) {
	switch {
	case m.helping, m.verifying:
		return "esc", "close"
	case m.confirmTool != nil, m.theming:
		return "esc", "cancel"
	case m.entering, m.incidentViewing:
		return "esc", "back"
	case m.overlay() == "actions":
		return "esc", "close"
	}
	if m.inOutput() && m.filtering {
		return "esc", "clear"
	}
	acts := m.exitActs()
	labels := []string{m.keys.pairLabel(ctxViewer, acts[0], acts[len(acts)-1])}
	if len(acts) == 1 {
		labels = nil
	}
	for _, act := range acts {
		for _, seq := range m.keys.keysFor(ctxViewer, act) {
			labels = append(labels, displaySeq(seq))
		}
	}
	if m.why != nil {
		for _, seq := range m.explainSeqs() {
			if !m.keys.takes(ctxViewer, splitSeq(seq)[0]) {
				labels = append(labels, displaySeq(seq))
			}
		}
	}
	for _, label := range labels {
		if label != "" && (m.width <= 0 || textWidth(label+" back") <= m.width) {
			return label, "back"
		}
	}
	return "", "back"
}

func (m *model) inOutput() bool { return m.viewing && !m.detailsViewing && m.retestView == nil }

// exitActs are the actions that leave a view. Of a filtered output only Back
// does, where it has a key: the other one takes the filter away and stays.
func (m *model) exitActs() []keyAction {
	if m.inOutput() && m.filter != "" && len(m.keys.keysFor(ctxViewer, actBack)) > 0 {
		return []keyAction{actBack}
	}
	return []keyAction{actClearFilter, actBack}
}

// exitSeqs are the keys of those actions, and the key that opened the reasons.
func (m *model) exitSeqs() (seqs []string) {
	for _, act := range m.exitActs() {
		seqs = append(seqs, m.keys.keysFor(ctxViewer, act)...)
	}
	if m.why != nil {
		seqs = append(seqs, m.explainSeqs()...)
	}
	return seqs
}

// exitRest is what is left to press of a way out whose first keys wait, or "".
func (m *model) exitRest() string {
	if len(m.pendingKeys) == 0 {
		return ""
	}
	for _, seq := range m.exitSeqs() {
		if rest, ok := strings.CutPrefix(seq, strings.Join(m.pendingKeys, " ")+" "); ok {
			return displaySeq(rest)
		}
	}
	return ""
}

// leaves says whether msg is a way out of what has the keyboard.
func (m *model) leaves(msg tea.KeyMsg) bool {
	key := msg.String()
	switch {
	case m.helping, m.verifying, m.confirmTool != nil, m.theming, m.entering:
		return key == "esc"
	case m.incidentViewing:
		return key == "esc" || key == "q" || key == "i"
	case m.overlay() == "actions":
		act, _ := m.resolveKey(ctxList, key)
		return key == "esc" || act == actActions || act == actQuit
	}
	if m.inOutput() && m.filtering {
		return key == "esc"
	}
	act, pending := m.resolveViewerKey(key)
	// Of the keys that take two presses, only the first press of a way out counts.
	begins := func(seq string) bool { return strings.HasPrefix(seq, strings.Join(pending, " ")+" ") }
	return act == actExplain || slices.Contains(m.exitActs(), act) || len(pending) > 0 && slices.ContainsFunc(m.exitSeqs(), begins)
}

// handleKeyMsg gives a key to what owns the keyboard, under the rule above.
func (m *model) handleKeyMsg(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	before := m.kept()
	m.frame = &keptFrame{} // the model that comes out of this key shares it
	if msg.Type == tea.KeyRunes && !msg.Paste && len(msg.Runes) > 1 && !m.helping {
		return m.routeKey(msg) // several presses in one read: each comes back here by itself
	}
	open := m.overlay()
	if open != "" && msg.Type != tea.KeyCtrlC && !m.overlayFits() && !m.leaves(msg) {
		return *m, nil
	}
	next, out, cmd := *m, tea.Model(nil), tea.Cmd(nil)
	move := m.moves(msg)
	if move != actNone {
		next.moveCursor(move) // the same as below, for the key that is held down
	} else {
		var ok bool
		out, cmd = m.routeKey(msg)
		if next, ok = out.(model); !ok {
			return out, cmd
		}
	}
	if next.notice == ctrlCNotice && len(next.pendingKeys) > 0 { // one thing waits at a time, or one is out of sight
		if msg.Type == tea.KeyCtrlC {
			next.pendingKeys = nil
		} else {
			next.notice, next.noticeDeadline = "", time.Time{}
		}
		next.refitView()
		out = nil
	}
	what := next.overlay()
	if what != "" && what != open && !next.overlayFits() {
		no := m.tooSmall(" for " + what)
		if next.width <= 0 || next.height <= 0 {
			no = "window size unknown"
		}
		next.width = 0
		if exit, _ := next.overlayExit(); exit == "" {
			no = "no key is set to leave " + what
		}
		m.closeActions()
		m.pendingKeys = nil
		cmd = m.setNotice(no, false)
		return *m, cmd
	}
	m.closeActions() // a menu that closed is no answer to what was chosen in it
	// A message of an earlier key is no answer to this one.
	said := next.notice != "" && !next.noticeDeadline.Equal(m.noticeDeadline)
	if what != "" || said {
		return next, cmd
	}
	if move != actNone && before != "" && m.cursor() == next.cursor() && m.explaining == next.explaining {
		m.frame.keep(&next, before) // at the end of the list: nothing moved
		return next, nil
	}
	view := next.draw()
	if next.jobSeq != m.jobSeq && !next.networkMap && !next.showsOutput() {
		// Without room under the result the output opens by itself, and so does
		// the reason a tool did not start. The map is the output of its scan.
		full := next
		full.openOutput()
		if full.overlayFits() {
			return full, cmd
		}
	}
	if next.cur.active != nil && next.cur.active != m.cur.active {
		// Other hints under the result do not say that something runs.
		if pane, _, _ := strings.Cut(next.jobTitle(), "\n"); !strings.Contains(view, pane) {
			return next, tea.Batch(cmd, next.setNotice("running "+next.cur.name, true))
		}
	}
	if before == "" {
		before = m.draw()
	}
	m.frame.keep(&next, view)
	// What already does something comes with a command and is not taken back.
	if view != before || cmd != nil || !hides(*m, next) {
		if out == nil {
			out = next
		}
		return out, cmd // as it came, not a second copy of it
	}
	no := m.tooSmall(" to show that")
	same := m.notice == no && len(m.pendingKeys) == 0
	m.pendingKeys = nil
	cmd = m.setNotice(no, false)
	if !same {
		before = m.draw()
	}
	m.frame.keep(m, before)
	return *m, cmd
}

// showsOutput says whether a line the tool writes would be on the screen.
func (m model) showsOutput() bool {
	const line = "\uE000" // no text of ours or of a tool's has it
	m.cur.lines = []string{line}
	return strings.Contains(m.draw(), line)
}

// tooSmall is the refusal, with the rest of the sentence where it fits a line.
func (m *model) tooSmall(rest string) string {
	const no = "window too small"
	if m.width > 0 && textWidth("✗ "+no+rest) > m.width {
		return no
	}
	return no + rest
}

// hides says whether two states that look the same here differ where nothing is
// cut, without a size. That would be a change nobody sees until the window
// grows.
func hides(m, next model) bool {
	if m.cursor() != next.cursor() {
		return true // every list marks its row
	}
	m.width, m.height, next.width, next.height = 0, 0, 0, 0
	return m.View() != next.View()
}

// moves is what a key does that only moves the row in use, or actNone.
func (m *model) moves(msg tea.KeyMsg) keyAction {
	if m.overlay() == "" && len(m.pendingKeys) == 0 && msg.Type != tea.KeyCtrlC {
		switch act, _ := m.lookupKey(ctxList, []string{msg.String()}); act {
		case actUp, actDown, actTop, actBottom:
			return act
		}
	}
	return actNone
}

// cursor is the row in use in the list on the screen.
func (m *model) cursor() int {
	if m.networkMap {
		at, _ := m.mapCursor()
		return *at
	}
	return m.selected
}

// keptFrame is the screen as the last key left it, so that nothing draws it a
// second time. It holds for one message and one window size, and everything but
// a key drops it, so the seconds of a running tool are at most a spinner step
// old.
type keptFrame struct {
	view, notice  string
	width, height int
}

func (f *keptFrame) keep(m *model, view string) {
	*f = keptFrame{view, m.notice, m.width, m.height}
}

func (m *model) kept() string {
	if m.frame == nil || m.frame.notice != m.notice || m.frame.width != m.width || m.frame.height != m.height {
		return ""
	}
	return m.frame.view
}

// smallView stands in for what has the keyboard until the window has room.
func (m *model) smallView() string {
	exit, does := m.overlayExit()
	if exit == "" {
		wide := *m
		wide.width = 0
		exit, _ = wide.overlayExit()
	}
	if rest := m.exitRest(); rest != "" && m.height == 1 {
		exit = rest // the first key is in the same row already
	}
	title := m.st.fail.Render("✗ window too small")
	armed := m.notice == ctrlCNotice
	if armed {
		title = m.noticeView()
	}
	rows := append([]string{title}, strings.Split(m.chordHint(m.wayOut("", exit, does)), "\n")...)
	if m.height == 1 && len(rows) > 2 {
		rows = []string{m.wayOut(rows[1]+" ", exit, does)} // the first key of two that waits, then the way out
	}
	rows = rows[max(len(rows)-max(m.height, 1), 0):] // the way out is the last to go
	if m.height == 1 && armed {
		quit := renderHelpKeys(&m.st, 0, "ctrl+c", "quit")
		rows[0] = renderHelpKeys(&m.st, 0, exit, does) + "  " + quit
		if textWidth(rows[0]) > max(m.width, 1) {
			rows[0] = m.st.renderKey(exit) + "  " + quit
		}
	}
	for i := range rows {
		rows[i] = truncateText(rows[i], max(m.width, 1), "…")
	}
	return strings.Join(rows, "\n")
}

// wayOut names a key that leaves, behind what else its row holds. A narrow window
// loses the word for it first, then the rest of the row, and the key last.
func (m *model) wayOut(before, exit, does string) string {
	key := m.st.renderKey(exit)
	named := renderHelpKeys(&m.st, 0, exit, does)
	for _, row := range []string{before + named, before + key, named} {
		if m.width <= 0 || textWidth(row) <= m.width {
			return row
		}
	}
	return key
}

// viewChrome is the title and the keys around a scrolling view, and whether the
// line count has a row too. Where all of it would leave the view less than
// three lines, one line of title and the way out remain.
func (m *model) viewChrome(header, footer, title string) (string, string, bool) {
	if m.height <= 0 || lipgloss.Height(header)+lipgloss.Height(footer)+viewMinRows-1 <= m.height {
		return header, footer, true
	}
	width := max(m.width, 1)
	exit, does := m.overlayExit()
	exits := truncateText(m.wayOut("", exit, does), width, "…")
	foot := m.chordHint(exits)
	scroll := "↑/↓"
	if !m.incidentViewing {
		scroll = m.keys.pairLabel(ctxViewer, actUp, actDown)
	}
	typing := m.filtering && m.viewing && !m.detailsViewing && m.retestView == nil
	label := "scroll"
	if typing {
		scroll, label = "enter", "apply"
	}
	if scroll != "" {
		if both := m.chordHint(renderHelpKeys(&m.st, 0, scroll, label, exit, does)); !strings.Contains(both, "\n") && textWidth(both) <= width {
			foot = both
		}
	}
	title = truncateText(title, width, "…")
	switch first, below, two := strings.Cut(foot, "\n"); {
	case m.notice == ctrlCNotice:
		title = m.wrap(m.noticeView()) // the next one quits, so all of it
	case m.notice != "":
		title = truncateText(m.noticeView(), width, "…") // what an earlier key was told
	case two:
		title, foot = first, below // the first key of two, where it has no room beside the way out
	}
	if typing {
		input := m.filterInput
		input.Width = max(width-textWidth(input.Prompt)-1, 1)
		foot = input.View() + "\n" + foot
	}
	return title, foot, false
}

// noticeAndExit is a message in place of the keys of a view. The way out stays,
// and so does the first key of two that waits.
func (m *model) noticeAndExit() string {
	exit, does := m.overlayExit()
	if exit == "" {
		return m.chordHint(m.wrap(m.noticeView()))
	}
	return m.wrap(m.noticeView()) + "\n" + m.chordHint(renderHelpKeys(&m.st, m.width, exit, does))
}

// viewRows is what the title and the keys leave for the view itself.
func (m *model) viewRows(header, footer string, full bool) int {
	rows := m.height - lipgloss.Height(header) - lipgloss.Height(footer)
	if full {
		rows--
	}
	return max(rows, 1)
}

// viewFrame puts them together. The keys are the last to go.
func (m *model) viewFrame(header, body, context, footer string, full bool) string {
	top := header + "\n" + body
	if full {
		top += "\n" + context
	}
	if rows := m.height - lipgloss.Height(footer); rows > 0 {
		top = clipLines(top, rows)
	}
	return top + "\n" + footer
}

// focusView frames a dialog, with its keys under it, the way out last. A window
// that would keep less than three lines of the result above it gets the lines
// from the one the reader is on, without a frame or blank lines, and as many of
// the last keys as one row takes.
func (m *model) focusView(body string, line, width int, keys ...string) string {
	footer := renderHelpKeys(&m.st, m.width, keys...)
	framed := m.st.focusPanel.Width(width).Render(body) + "\n" + m.quitNoticeAbove(footer)
	if m.height <= 0 || lipgloss.Height(framed)+3 <= m.height {
		return framed
	}
	for from := 2; lipgloss.Height(footer) > m.keyRows() && from < len(keys)-4; from += 2 {
		footer = renderHelpKeys(&m.st, m.width, keys[from:]...)
	}
	if lipgloss.Height(footer) > m.keyRows() {
		footer = m.shortKeys(keys)
	}
	footer = m.quitNoticeAbove(footer)
	var lines []string
	at := 0
	for i, text := range strings.Split(body, "\n") {
		if i == line {
			at = len(lines)
		}
		if strings.TrimSpace(text) != "" {
			lines = append(lines, strings.Split(m.wrap(text), "\n")...)
		}
	}
	rows := max(m.height-1-lipgloss.Height(footer), 1)
	start := max(min(at-rows/4, len(lines)-rows), 0)
	return strings.Join(lines[start:min(start+rows, len(lines))], "\n") + "\n" + footer
}
